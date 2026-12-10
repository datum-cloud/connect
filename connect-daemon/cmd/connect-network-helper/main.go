// Command connect-network-helper is the root half of the Datum Connect
// daemon. It creates the TUN interface, installs the address, routes and
// packet filter, sets up split DNS and, when approved, the site router's
// IPv4 interface for one local user's connectd, and only inside what an
// administrator approved. It holds no cloud credentials and no Connector
// key.
//
//	connect-network-helper serve   -uid UID   serve that user's daemon
//	connect-network-helper check   -uid UID   validate the approval file
//	connect-network-helper approve -uid UID   merge approvals and a policy read from stdin
//	connect-network-helper revoke  -uid UID -interface NAME | -policy
//	connect-network-helper show    -uid UID   print the approval file
//	connect-network-helper version            print the protocol and file versions
//
// Every subcommand but version runs as root. approve and revoke are how
// approvals and the policy change: an administrator runs them, usually
// through sudo from the datumctl plugin. The socket the daemon talks to has
// no request that writes an approval.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"go.datum.net/connect-daemon/internal/helper"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run returns the exit code: 0 done, 1 failed, 2 bad usage.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: connect-network-helper serve|check|approve|revoke|show -uid UID [flags], or version")
		return 2
	}
	cmd := args[0]
	if cmd == "version" {
		// The plugin runs this as the user, before it asks for root, to make
		// sure it holds this helper and not another.
		if len(args) != 1 {
			fmt.Fprintln(stderr, "connect-network-helper: version takes no arguments")
			return 2
		}
		fmt.Fprintf(stdout, "connect-network-helper protocol %d approvals %d\n", helper.Version, helper.ConfigVersion)
		return 0
	}
	flags := flag.NewFlagSet("connect-network-helper "+cmd, flag.ContinueOnError)
	flags.SetOutput(stderr)
	uid := flags.Uint64("uid", 0, "the user whose daemon the helper serves (id -u)")
	config := flags.String("config", "", "approval file (default: networks.json in the user's state directory)")
	socket := flags.String("socket", "", "socket to serve (default: connectd.sock in the user's state directory)")
	replace := flags.Bool("replace", false, "approve: replace an approval that differs for the same interface")
	iface := flags.String("interface", "", "revoke: the interface whose approval to remove")
	policy := flags.Bool("policy", false, "revoke: remove the policy")
	debug := flags.Bool("debug", false, "serve: log at debug level")
	if err := flags.Parse(args[1:]); err != nil {
		return 2
	}
	if flags.NArg() != 0 || *uid == 0 || *uid >= math.MaxUint32 {
		fmt.Fprintln(stderr, "connect-network-helper: pass -uid with the user who runs connectd, never root")
		return 2
	}
	user := uint32(*uid)
	if *config == "" {
		*config = helper.ConfigPath(user)
	}
	if *socket == "" {
		*socket = helper.SocketPath(user)
	}

	var err error
	switch cmd {
	case "serve":
		err = serve(user, *config, *socket, *debug, stderr)
	case "check":
		var cfg helper.Config
		if cfg, err = load(user, *config); err == nil {
			err = helper.CheckPlatform(cfg)
		}
	case "show":
		var cfg helper.Config
		if cfg, err = load(user, *config); err == nil {
			err = printConfig(stdout, cfg)
		}
	case "approve":
		err = approve(user, *config, *replace, stdin, stdout)
	case "revoke":
		err = revoke(user, *config, *iface, *policy, stdout)
	default:
		fmt.Fprintf(stderr, "connect-network-helper: unknown command %q\n", cmd)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "connect-network-helper: %v\n", err)
		return 1
	}
	return 0
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("this command must run as root")
	}
	return nil
}

// load reads the approval file and checks it is for this user.
func load(uid uint32, path string) (helper.Config, error) {
	cfg, err := helper.Load(path)
	if err != nil {
		return helper.Config{}, err
	}
	if cfg.AllowedUID != uid {
		return helper.Config{}, fmt.Errorf("%s approves user %d, not user %d", path, cfg.AllowedUID, uid)
	}
	return cfg, nil
}

func printConfig(w io.Writer, cfg helper.Config) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(cfg)
}

func serve(uid uint32, config, socket string, debug bool, stderr io.Writer) error {
	if err := requireRoot(); err != nil {
		return err
	}
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level}))
	if _, err := load(uid, config); err != nil {
		return err
	}
	backend, err := helper.NewKernelBackend(filepath.Dir(config))
	if err != nil {
		return err
	}
	listener, err := helper.Listen(socket, uid)
	if err != nil {
		return err
	}
	defer listener.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	server := &helper.Server{
		UID:       uid,
		Approvals: func() (helper.Config, error) { return helper.Load(config) },
		Backend:   backend,
		Logger:    log,
	}
	return server.Serve(ctx, listener)
}

// approve merges the approvals on stdin into the approval file. It is the
// only way an approval is written, and it runs as root.
func approve(uid uint32, config string, replace bool, stdin io.Reader, stdout io.Writer) error {
	if err := requireRoot(); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(stdin, helper.MaxConfigSize+1))
	if err != nil {
		return fmt.Errorf("read approvals: %w", err)
	}
	if len(data) > helper.MaxConfigSize {
		return fmt.Errorf("the approvals exceed %d bytes", helper.MaxConfigSize)
	}
	requested, err := helper.ParseConfig(data)
	if err != nil {
		return err
	}
	if requested.AllowedUID != uid {
		return fmt.Errorf("the approvals name user %d, not -uid %d", requested.AllowedUID, uid)
	}
	if len(requested.Networks) == 0 && requested.Policy == nil {
		return errors.New("the approvals name no network and no policy")
	}
	if err := helper.CheckPlatform(requested); err != nil {
		return err
	}
	if err := helper.EnsureStateDir(filepath.Dir(config)); err != nil {
		return err
	}
	existing, err := helper.Load(config)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	merged, changed, err := helper.Merge(existing, requested, replace)
	if err != nil {
		return err
	}
	if changed {
		if err := helper.Save(config, merged); err != nil {
			return err
		}
	}
	if p := requested.Policy; p != nil {
		dns := "no host DNS"
		if len(p.DNSDomains) > 0 {
			dns = fmt.Sprintf("DNS for %v and below", p.DNSDomains)
		}
		fmt.Fprintf(stdout, "approved the policy for user %d: assigned prefixes of /%d or narrower in %v, up to %d routes of /%d or narrower in %v, MTU %d to %d, %d networks at once, %s, never site routing\n",
			uid, p.MinAddressBits, p.AddressRanges, p.MaxRoutes, p.MinRouteBits, p.RouteRanges, p.MinMTU, p.MaxMTU, p.MaxActive, dns)
	}
	for _, a := range requested.Networks {
		dns := "no host DNS"
		if a.DNS != nil {
			dns = fmt.Sprintf("DNS for %v through %s", a.DNS.Domains, a.DNS.Resolver)
		}
		site := "no site routing"
		if a.Site != nil {
			site = fmt.Sprintf("site routing on %s for local networks %v and remote networks %v, MTU %d",
				a.Site.Interface, a.Site.LocalNetworks, a.Site.RemoteNetworks, a.Site.MTU)
		}
		fmt.Fprintf(stdout, "approved %s for user %d: addresses in %v, routes in %v, MTU up to %d, %s, %s\n",
			a.Interface, uid, a.AddressPrefixes, a.Routes, a.MTU, dns, site)
	}
	return nil
}

func revoke(uid uint32, config, name string, policy bool, stdout io.Writer) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if (name == "") == !policy {
		return errors.New("pass -interface with the approval to remove, or -policy")
	}
	cfg, err := load(uid, config)
	if err != nil {
		return err
	}
	if policy {
		cfg, removed := cfg.RevokePolicy()
		if !removed {
			return errors.New("there is no policy")
		}
		if err := helper.Save(config, cfg); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "revoked the policy for user %d; an open session it granted keeps its interface until it next applies a network or ends\n", uid)
		return nil
	}
	cfg, removed := cfg.Revoke(name)
	if !removed {
		return fmt.Errorf("no approval names interface %q", name)
	}
	if err := helper.Save(config, cfg); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %s for user %d; an open session keeps its interface until it next applies a network or ends\n", name, uid)
	return nil
}
