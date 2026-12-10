// Connectd is the Datum Connect daemon, built on the connect-go SDK. It
// joins project networks through managed gateways.
//
//	connectd serve [flags]    run the daemon (the default)
//	connectd tunnel [flags]   run one tunnel as root from flags, for debugging
//	connectd --version        print "datum-connectd VERSION"
//
// Releases ship this binary as datum-connectd, the name of the Rust daemon it
// replaces, so the service definitions the plugin installed and its upgrade
// checks keep working. --version prints the same form as the Rust daemon.
//
// serve runs as an ordinary user. It serves the local API the `datumctl
// connect` plugin drives, holds the Connector key, reads the project's
// bindings from the Datum API with the user's datumctl login session, and
// keeps every joined network attached. It changes nothing on the host
// itself: the root helper, connect-network-helper, creates each TUN
// interface and applies the address, routes and DNS an administrator
// approved.
//
//	connectd serve -state-dir ~/.local/state/datumctl/connect/daemon -port 47780
//
// With -credentials-file, a machine with no browser and no interactive
// user reads the Datum API with a connector or service-account credential
// instead of a datumctl login: `up` uses the file for a project that has no
// saved login. The flag carries the path; the secret stays in the file.
//
// With -forward-networks the machine is a site router on Linux: the project
// network may reach those of its LAN networks the project advertises for
// this Connector, and with -site-networks its hosts may reach the networks
// behind other Connectors. The helper's approval must cover both.
//
// tunnel is the daemon's first form, kept for debugging a gateway without
// the control plane or the helper. It needs Linux, root (or CAP_NET_ADMIN)
// and /dev/net/tun, and takes everything from flags:
//
//	connectd tunnel -key-file connector.key \
//	  -authority gw-example.connect.datum.net -vpc ns-example/default-us-central-1 \
//	  -allow-address fd20:db8:4c::6:0:0/96 -allow-route fd20:db8:4c::/48
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/masque"

	"go.datum.net/connect-daemon/internal/daemon"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
	"go.datum.net/connect-daemon/internal/site"
	"go.datum.net/connect-daemon/internal/tunnel"
)

// Exit codes.
const (
	exitRun          = 1 // the daemon, the tunnel or the network setup failed
	exitConfig       = 2 // bad flags or configuration
	exitRevoked      = 3 // tunnel: the gateway keeps refusing the Connector key
	exitReplaced     = 4 // tunnel: another session took over the Connector
	exitIncompatible = 5 // tunnel: the gateway does not support the SDK's contract version
)

// version is the release, set by the release build with
// -ldflags "-X main.version=vX.Y.Z".
var version = "v0.0.0-dev"

// versionLine is what --version prints. The plugin reads the release from
// it, in the form the Rust daemon prints: the executable name and version.
func versionLine() string { return "datum-connectd " + version }

func main() { os.Exit(run(os.Args[1:])) }

// run picks the mode. No subcommand means serve, so the flags a service
// manager passes work with or without the word.
func run(args []string) int {
	if len(args) == 1 {
		switch args[0] {
		case "--version", "-version", "version":
			fmt.Println(versionLine())
			return 0
		}
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "serve":
			return runServe(args[1:])
		case "tunnel":
			return runTunnel(args[1:])
		}
		fmt.Fprintf(os.Stderr, "connectd: unknown command %q; the commands are serve and tunnel\n", args[0])
		return exitConfig
	}
	return runServe(args)
}

// runServe is the daemon: the local API over the daemon core.
func runServe(args []string) int {
	fs := flag.NewFlagSet("connectd serve", flag.ContinueOnError)
	var stateDir string
	fs.StringVar(&stateDir, "state-dir", os.Getenv("DATUM_CONNECT_DIR"),
		"private state directory (default: datumctl/connect/daemon under the user's state directory)")
	// The plugin's service definition passes the Rust daemon's flag names.
	fs.StringVar(&stateDir, "repo", stateDir, "alias of -state-dir")
	port := fs.Uint("port", localapi.DefaultPort, "loopback TCP port of the local API")
	helperSocket := fs.String("helper-socket", "", "the root network helper's socket (default: connectd.sock in "+helper.StateDirTemplate()+")")
	logFile := fs.String("log-file", "", "also append the log to this file")
	debug := fs.Bool("debug", false, "log at debug level")
	forwardFlag := fs.String("forward-networks", os.Getenv("DATUM_CONNECT_FORWARD_NETWORKS"),
		"comma-separated IPv4 networks behind this machine the project network may reach, such as 192.168.1.0/24, when the project advertises them for this Connector (Linux; needs a site approval)")
	siteFlag := fs.String("site-networks", os.Getenv("DATUM_CONNECT_SITE_NETWORKS"),
		"comma-separated IPv4 networks behind other Connectors that hosts in -forward-networks may reach, such as 10.0.5.0/24, while another Connector advertises them")
	credentialsFile := fs.String("credentials-file", os.Getenv("DATUM_CONNECT_CREDENTIALS_FILE"),
		"absolute path of a connector or service-account credentials file that up uses for a project with no saved login (owned by this user, mode 0600)")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	forward, err := site.ParsePermitted(*forwardFlag)
	if err != nil {
		return usage(fs, fmt.Errorf("-forward-networks: %w", err))
	}
	sites, err := site.ParsePermitted(*siteFlag)
	if err != nil {
		return usage(fs, fmt.Errorf("-site-networks: %w", err))
	}
	if len(sites) > 0 && len(forward) == 0 {
		return usage(fs, errors.New("-site-networks takes effect with -forward-networks, which names the networks whose hosts may send"))
	}
	if fs.NArg() != 0 {
		return usage(fs, fmt.Errorf("unexpected argument %q", fs.Arg(0)))
	}
	if *credentialsFile != "" && !filepath.IsAbs(*credentialsFile) {
		return usage(fs, errors.New("-credentials-file must be an absolute path"))
	}
	if *port == 0 || *port > 65535 {
		return usage(fs, errors.New("-port must be between 1 and 65535"))
	}
	if os.Geteuid() == 0 {
		return usage(fs, errors.New("serve must run as the user whose datumctl login it uses, not as root; the root half is connect-network-helper"))
	}
	if stateDir == "" {
		if stateDir, err = daemon.DefaultStateDir(); err != nil {
			return usage(fs, err)
		}
	}

	var out io.Writer = os.Stderr
	if *logFile != "" {
		file, err := os.OpenFile(*logFile, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return usage(fs, fmt.Errorf("open -log-file: %w", err))
		}
		defer file.Close()
		out = io.MultiWriter(os.Stderr, file)
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: level}))
	log.Info("starting", "version", version)

	// A device upgraded from the Rust daemon keeps its projects and joined
	// networks. The import never changes what the Rust daemon left, so a
	// failure leaves the daemon to start without it, and status says so.
	importFailure := ""
	if _, err := daemon.ImportRustState(stateDir, log); err != nil {
		log.Warn("could not import the Rust daemon's state; starting without it", "err", err)
		importFailure = daemon.RustImportFailure(err)
	}

	core, err := daemon.New(daemon.Options{
		StateDir: stateDir, HelperSocket: *helperSocket, Logger: log,
		ForwardNetworks: forward, SiteNetworks: sites,
		RustImportFailure:      importFailure,
		DefaultCredentialsFile: *credentialsFile,
	})
	if err != nil {
		log.Error("cannot open the state directory", "err", err)
		return exitRun
	}
	defer core.Close()
	token, err := localapi.LoadOrCreateSetupToken(stateDir)
	if err != nil {
		log.Error("cannot prepare the setup token", "err", err)
		return exitRun
	}
	handler, err := localapi.NewHandler(core, localapi.Options{Token: token, Logger: log})
	if err != nil {
		log.Error("cannot build the local API", "err", err)
		return exitRun
	}
	listener, err := localapi.Listen(uint16(*port))
	if err != nil {
		log.Error("cannot bind the local API", "err", err)
		return exitRun
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	core.Start(ctx)
	log.Info("daemon ready", "api", listener.Addr().String(), "state_dir", stateDir,
		"setup_token_file", localapi.SetupTokenPath(stateDir))
	if err := localapi.Serve(ctx, listener, handler); err != nil {
		log.Error("stopped", "err", err)
		return exitRun
	}
	log.Info("stopping; removing every attached network")
	return 0
}

// runTunnel runs one tunnel as root from flags alone.
func runTunnel(args []string) int {
	fs := flag.NewFlagSet("connectd tunnel", flag.ContinueOnError)
	keyFile := fs.String("key-file", "", "file holding the Connector's Ed25519 device key: 32 raw bytes or 64 hex digits")
	authority := fs.String("authority", "", "gateway authority, from the binding's status")
	endpoint := fs.String("endpoint", "", "host:port to dial (default: the authority on port 443)")
	vpc := fs.String("vpc", "", "VPC selector, namespace/name, from the binding's status")
	ifname := fs.String("tun", "datum0", "TUN interface to create")
	allowAddresses := fs.String("allow-address", "", "comma-separated IPv6 prefixes the gateway may assign an address from")
	allowRoutes := fs.String("allow-route", "", "comma-separated IPv6 prefixes the gateway may route")
	httpVersion := fs.String("http", "auto", "HTTP version to reach the gateway on: auto, h3 or h2")
	debug := fs.Bool("debug", false, "log at debug level")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg := tunnel.Config{
		Authority: *authority,
		Endpoint:  *endpoint,
		VPC:       *vpc,
		Interface: *ifname,
		HTTP:      masque.HTTP(*httpVersion),
		Logger:    log.With("interface", *ifname),
	}
	var err error
	if cfg.Key, err = readKey(*keyFile); err != nil {
		return usage(fs, err)
	}
	if cfg.AllowedAddresses, err = parsePrefixes("-allow-address", *allowAddresses); err != nil {
		return usage(fs, err)
	}
	if len(cfg.AllowedAddresses) == 0 {
		return usage(fs, errors.New("-allow-address is required"))
	}
	if cfg.AllowedRoutes, err = parsePrefixes("-allow-route", *allowRoutes); err != nil {
		return usage(fs, err)
	}
	if cfg.Authority == "" || cfg.VPC == "" {
		return usage(fs, errors.New("-authority and -vpc are required"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err = tunnel.RunRoot(ctx, cfg)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, connect.ErrInvalidConfig):
		return usage(fs, err)
	case errors.Is(err, connect.ErrRevoked):
		log.Error("stopped: the gateway refused the Connector key", "err", err)
		return exitRevoked
	case errors.Is(err, connect.ErrReplaced):
		log.Error("stopped: another session took over the Connector", "err", err)
		return exitReplaced
	case errors.Is(err, connect.ErrIncompatibleContract):
		log.Error("stopped: the gateway does not support this SDK's contract version",
			"version", connect.ContractVersion, "err", err)
		return exitIncompatible
	}
	log.Error("stopped", "err", err)
	return exitRun
}

func usage(fs *flag.FlagSet, err error) int {
	fmt.Fprintln(fs.Output(), "connectd:", err)
	return exitConfig
}

// readKey reads the Connector's device key: the 32-byte Ed25519 seed, raw or
// as 64 hex digits. The error never includes the file's contents.
func readKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("-key-file is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read -key-file: %w", err)
	}
	if len(data) != ed25519.SeedSize {
		seed := make([]byte, ed25519.SeedSize)
		text := bytes.TrimSpace(data)
		if n, err := hex.Decode(seed, text); err != nil || n != ed25519.SeedSize || len(text) != 2*ed25519.SeedSize {
			return nil, fmt.Errorf("-key-file %s must hold 32 raw bytes or 64 hex digits", path)
		}
		data = seed
	}
	return ed25519.NewKeyFromSeed(data), nil
}

func parsePrefixes(flagName, list string) ([]netip.Prefix, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for value := range strings.SplitSeq(list, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix != prefix.Masked() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("%s: %q must be a canonical IPv6 prefix other than ::/0", flagName, value)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}
