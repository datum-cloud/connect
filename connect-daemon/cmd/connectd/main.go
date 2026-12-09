// Connectd is the Datum Connect daemon, built on the connect-go SDK. It
// joins a project network through a managed gateway: it signs in with the
// Connector's device key, keeps a CONNECT-IP tunnel up, and applies the
// address and routes the gateway assigns to a TUN interface.
//
// It needs Linux, root (or CAP_NET_ADMIN) and /dev/net/tun. The values come
// from the ConnectNetworkBinding's status:
//
//	connectd -key-file connector.key \
//	  -authority gw-example.connect.datum.net -vpc ns-example/default-us-central-1 \
//	  -allow-address fd20:0:4c::6:0:0/96 -allow-route fd20:0:4c::/48
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/masque"

	"go.datum.net/connect-daemon/internal/tunnel"
)

// Exit codes.
const (
	exitRun          = 1 // the tunnel or the network setup failed
	exitConfig       = 2 // bad flags or configuration
	exitRevoked      = 3 // the gateway keeps refusing the Connector key
	exitReplaced     = 4 // another session took over the Connector
	exitIncompatible = 5 // the gateway does not support the SDK's contract version
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("connectd", flag.ContinueOnError)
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
		Logger:    log,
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

	err = tunnel.Run(ctx, cfg)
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
