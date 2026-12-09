{
  description = "Datum Connect — Go and Rust daemons and flat datumctl plugin";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay.url = "github:oxalica/rust-overlay";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, rust-overlay, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        overlays = [ (import rust-overlay) ];
        pkgs = import nixpkgs {
          inherit system overlays;
        };

        # Pinned to match connect-lib/rust-toolchain.toml. The plugin Rust binary only
        # builds for the native host target. The tag-triggered release workflow
        # installs each explicit cross target for its build matrix.
        rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./connect-lib/rust-toolchain.toml;
        rustPlatform = pkgs.makeRustPlatform {
          cargo = rustToolchain;
          rustc = rustToolchain;
        };

        # Native build inputs (tools needed at build time).
        nativeBuildInputs = with pkgs; [
          pkg-config
        ];

        # Build inputs (libraries linked against).
        # openssl is needed by openssl-sys (transitive via reqwest in
        # connect-lib). libiconv is required on darwin.
        buildInputs = with pkgs; [
          openssl
        ] ++ lib.optionals stdenv.isDarwin [
          libiconv
        ];

      in
      {
        # ── Packaged Rust binary ──────────────────────────────────────────
        # `nix build` produces the persistent daemon. The Go CLI talks to its API.
        packages.default = rustPlatform.buildRustPackage {
          pname = "datum-connectd";
          version = "0.1.0";
          src = ./connect-lib;

          cargoLock = {
            lockFile = ./connect-lib/Cargo.lock;
          };

          inherit nativeBuildInputs buildInputs;

          cargoBuildFlags = [ "-p" "datum-connect-daemon" ];
          doCheck = true;
          cargoTestFlags = [ "--workspace" "--locked" ];

          meta = with pkgs.lib; {
            description = "Persistent Datum Connect daemon";
            homepage = "https://github.com/datum-cloud/datumctl-plugins";
            license = licenses.agpl3Only;
            mainProgram = "datum-connectd";
          };
        };

        # ── Packaged Go daemon ────────────────────────────────────────────
        # `nix build .#connectd` produces the Go daemon and its network
        # helper under the names a macOS or Linux release ships them as:
        # datum-connectd and datum-connect-network-helper.
        packages.connectd = pkgs.buildGoModule {
          pname = "datum-connectd";
          version = "0.1.0";
          src = ./connect-daemon;

          # Update when connect-daemon/go.sum changes: set it to
          # pkgs.lib.fakeHash, build, and copy the hash nix reports.
          vendorHash = "sha256-M7SPQLwDva8MafGVIa2r/Ufl52Di5kQEiBVhsPMsoOY=";

          subPackages = [ "cmd/connectd" "cmd/connect-network-helper" ];
          env.CGO_ENABLED = 0;
          ldflags = [ "-s" "-w" "-X main.version=v0.1.0" ];

          postInstall = ''
            mv $out/bin/connectd $out/bin/datum-connectd
            mv $out/bin/connect-network-helper $out/bin/datum-connect-network-helper
          '';

          meta = with pkgs.lib; {
            description = "Datum Connect daemon and network helper (Go)";
            homepage = "https://github.com/datum-cloud/connect";
            license = licenses.agpl3Only;
            mainProgram = "datum-connectd";
          };
        };

        # ── Development shell ─────────────────────────────────────────────
        # Use via `nix develop` from this directory (or `nix develop
        # path:./connect` from the workspace root). Provides Rust + Go +
        # task + pkg-config + openssl, with PKG_CONFIG_PATH set so
        # openssl-sys finds its lib via pkg-config out of the box.
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            # Rust toolchain (stable, with clippy + rustfmt + rust-analyzer)
            rustToolchain

            # Go toolchain for the datumctl-connect plugin and the Go daemon
            # (connect-daemon). nixpkgs unstable's `go` is the active stable
            # Go release; connect-daemon/go.mod names the minimum.
            go

            # Task runner — Taskfile.yaml at connect root is the canonical
            # entry point for build / test / install workflows.
            go-task

            # Common build tools
            pkg-config
            openssl

            # Useful dev utilities
            git
          ] ++ lib.optionals stdenv.isDarwin [ libiconv ];

          # openssl-sys reads OpenSSL paths from pkg-config. nixpkgs splits
          # openssl into `out` (libs) and `dev` (headers + .pc files); the
          # latter is what pkg-config needs to be pointed at.
          PKG_CONFIG_PATH = "${pkgs.openssl.dev}/lib/pkgconfig";

          # rust-analyzer wants this to navigate to std/core sources.
          RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";

          shellHook = "";
        };

        # nix fmt
        formatter = pkgs.nixpkgs-fmt;
      });
}
