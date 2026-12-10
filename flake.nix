{
  description = "Datum Connect — Go daemon and flat datumctl plugin";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        # ── Packaged Go daemon ────────────────────────────────────────────
        # `nix build` (or `nix build .#connectd`) produces the Go daemon and
        # its network helper under the names a macOS or Linux release ships
        # them as: datum-connectd and datum-connect-network-helper.
        packages.default = self.packages.${system}.connectd;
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
        # path:./connect` from the workspace root). Provides Go and task.
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            # Go toolchain for the datumctl-connect plugin and the Go daemon
            # (connect-daemon). nixpkgs unstable's `go` is the active stable
            # Go release; connect-daemon/go.mod names the minimum.
            go

            # Task runner — Taskfile.yaml at connect root is the canonical
            # entry point for build / test / install workflows.
            go-task

            # Useful dev utilities
            git
          ];
        };

        # nix fmt
        formatter = pkgs.nixpkgs-fmt;
      });
}
