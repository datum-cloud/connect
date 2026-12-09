// Package tunnel keeps one managed-gateway attachment up: a CONNECT-IP
// session to a Datum Connect gateway, the TUN interface it forwards on, and
// the address and routes the gateway assigns.
package tunnel

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"

	"go.datum.net/connect-daemon/keytoken"
)

// Config describes one attachment. Authority, VPC, Key and AllowedAddresses
// are required.
type Config struct {
	// Authority is the gateway's authority, as the ConnectNetworkBinding
	// status reports it.
	Authority string
	// Endpoint is the host:port to dial. Empty means Authority on port 443.
	Endpoint string
	// VPC is the binding's VPC selector, namespace/name.
	VPC string
	// Key is the Connector's device key. Its public half is the Connector's
	// spec.publicKey.
	Key ed25519.PrivateKey
	// Interface is the TUN interface to create.
	Interface string
	// AllowedAddresses must cover the address the gateway assigns. The
	// daemon refuses any other assignment.
	AllowedAddresses []netip.Prefix
	// AllowedRoutes must contain every route the gateway advertises. The
	// daemon refuses a route outside them, and never installs a default
	// route.
	AllowedRoutes []netip.Prefix
	// HTTP selects HTTP/3, HTTP/2 or both. Empty tries HTTP/3 first.
	HTTP masque.HTTP
	// Logger receives the attachment's logs. Nil means slog.Default.
	Logger *slog.Logger
}

// Run keeps the attachment up until ctx ends or the gateway refuses it for
// good. It returns nil when ctx ended it, and otherwise an error that wraps
// connect.ErrRevoked, connect.ErrReplaced or connect.ErrIncompatibleContract
// when the gateway gave that reason.
//
// It needs Linux, CAP_NET_ADMIN and /dev/net/tun.
func Run(ctx context.Context, cfg Config) error {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return keytoken.ErrInvalidKey
	}
	if len(cfg.AllowedAddresses) == 0 {
		return errors.New("tunnel: at least one allowed address prefix is required")
	}
	if _, err := keytoken.Audience(cfg.Authority); err != nil {
		return err
	}
	policy := netconfig.RoutePolicy{
		AllowedAddressPrefixes: cfg.AllowedAddresses,
		AllowedPrefixes:        cfg.AllowedRoutes,
	}

	client, err := connect.New(connect.Config{
		MASQUE: masque.Config{
			Endpoint:         cfg.Endpoint,
			Authority:        cfg.Authority,
			VPC:              cfg.VPC,
			HTTP:             cfg.HTTP,
			AssignmentPolicy: &masque.AssignmentPolicy{AllowedPrefixes: cfg.AllowedAddresses},
		},
		Credential: keySource{key: cfg.Key, vpc: cfg.VPC, authority: cfg.Authority},
		Logger:     log,
	})
	if err != nil {
		return err
	}

	dev, err := tun.Create(cfg.Interface, masque.InnerMTU)
	if err != nil {
		return fmt.Errorf("tunnel: create TUN %q (needs CAP_NET_ADMIN and /dev/net/tun): %w", cfg.Interface, err)
	}
	defer dev.Close()
	name, err := dev.Name()
	if err != nil {
		return fmt.Errorf("tunnel: TUN name: %w", err)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx, dev) }()

	return supervise(cancel, done, client.Events(), kernel{name: name, policy: policy}, log.With("interface", name))
}

// keySource signs a fresh Connector key token for every connection attempt.
type keySource struct {
	key            ed25519.PrivateKey
	vpc, authority string
}

func (s keySource) Credential(context.Context) (connect.Credential, error) {
	token, err := keytoken.Sign(s.key, s.vpc, s.authority)
	if err != nil {
		return nil, err
	}
	return connect.BearerToken(token), nil
}

// host applies a network to the machine and removes it again.
type host interface {
	Apply(connect.Network) error
	Clear(connect.Network) error
}

// kernel is the host that configures the TUN interface through netconfig.
type kernel struct {
	name   string
	policy netconfig.RoutePolicy
}

func (k kernel) Apply(nw connect.Network) error {
	return netconfig.ApplyWithPolicy(k.name, nw, k.policy)
}

func (k kernel) Clear(nw connect.Network) error { return netconfig.Clear(k.name, nw) }

// supervise applies each network the session reports and clears it when the
// session goes down, until the session's run ends. done carries the run's
// result and stop ends the run.
//
// Whatever was applied is cleared before supervise returns, including what a
// failed apply left behind. It returns the run's error, or the host error
// that made it stop the run.
func supervise(stop func(), done <-chan error, events <-chan connect.Event, h host, log *slog.Logger) (err error) {
	// applied is the last network handed to the host. Its address is valid
	// while the host may still hold some of it.
	var applied connect.Network
	clear := func() error {
		if !applied.Address.IsValid() {
			return nil
		}
		nw := applied
		applied = connect.Network{} // one attempt; a second clear would not do better
		if err := h.Clear(nw); err != nil {
			return fmt.Errorf("tunnel: clear network: %w", err)
		}
		return nil
	}
	defer func() {
		if cerr := clear(); cerr != nil {
			log.Error("clear network", "err", cerr)
			if err == nil {
				err = cerr
			}
		}
	}()

	for {
		select {
		case err := <-done:
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		case ev := <-events:
			switch ev.State {
			case connect.StateUp, connect.StateFallback:
				applied = ev.Network
				if err := h.Apply(ev.Network); err != nil {
					stop()
					<-done
					return fmt.Errorf("tunnel: apply network: %w", err)
				}
				log.Info("attached", "state", ev.State, "transport", ev.Path.Transport,
					"address", ev.Network.Address, "routes", ev.Network.Routes)
			case connect.StateDown:
				if err := clear(); err != nil {
					stop()
					<-done
					return err
				}
				// A Down error can carry the credential source's error.
				// The key source's errors hold no key material.
				log.Warn("attachment down, reconnecting", "err", ev.Err)
			}
		}
	}
}
