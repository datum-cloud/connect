// Package tunnel keeps one managed-gateway attachment up: a CONNECT-IP
// session to a Datum Connect gateway on a TUN device the caller supplies,
// with the address and routes the gateway assigns handed to a Host to apply.
package tunnel

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"

	"go.datum.net/connect-daemon/keytoken"
)

// Host applies a network to the machine and removes it again. The root
// helper's session is one, and so is the kernel host RunRoot uses.
type Host interface {
	Apply(connect.Network) error
	Clear(connect.Network) error
}

// Update is one change in the attachment that Config.Notify reports.
type Update struct {
	// Attached is true when the network was applied to the host, and false
	// when the session went down.
	Attached bool
	// Network is the applied network. It is set when Attached is.
	Network connect.Network
	// Transport is the HTTP version of the session, "h3" or "h2". It is set
	// when Attached is.
	Transport string
	// Stats returns the session's packet counters. It is set when Attached
	// is and stays usable afterwards.
	Stats func() connect.Stats
	// Err is why the session went down. It is set when Attached is false.
	Err error
}

// Config describes one attachment. Authority, VPC, Key, AllowedAddresses,
// Device and Host are required.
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
	// Device is the TUN device packets are forwarded on. Run never closes
	// it.
	Device connect.Device
	// Interface is the device's interface name. RunRoot creates the
	// interface under it. Logger names it, not Run: the daemon's logger
	// carries it already, and slog would repeat the key.
	Interface string
	// Host applies the networks the gateway assigns and clears them.
	Host Host
	// AllowedAddresses must cover the address the gateway assigns. The
	// daemon refuses any other assignment.
	AllowedAddresses []netip.Prefix
	// AllowedRoutes must contain every route the gateway advertises. A
	// network with a route outside them is refused whole, before the Host
	// sees it, and a default route is never accepted.
	AllowedRoutes []netip.Prefix
	// HTTP selects HTTP/3, HTTP/2 or both. Empty tries HTTP/3 first.
	HTTP masque.HTTP
	// Notify, when set, is called from Run's goroutine each time a network
	// is applied and each time the session goes down. It must not block.
	Notify func(Update)
	// Logger receives the attachment's logs. Nil means slog.Default.
	Logger *slog.Logger
}

// Run keeps the attachment up on cfg.Device until ctx ends, the gateway
// refuses it for good, or cfg.Host fails. It returns nil when ctx ended it.
// Otherwise the error wraps connect.ErrRevoked, connect.ErrReplaced or
// connect.ErrIncompatibleContract when the gateway gave that reason, or the
// Host's error when applying or clearing a network failed.
//
// Run changes nothing on the machine itself: it creates no interface and
// needs no privilege. Whatever the Host applied is cleared before Run
// returns.
func Run(ctx context.Context, cfg Config) error {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	client, err := newClient(cfg, log)
	if err != nil {
		return err
	}
	if cfg.Device == nil || cfg.Host == nil {
		return errors.New("tunnel: a device and a host are required")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx, cfg.Device) }()

	notify := cfg.Notify
	if notify != nil {
		notify = func(u Update) {
			if u.Attached {
				u.Stats = client.Stats
			}
			cfg.Notify(u)
		}
	}
	host := checked{Host: cfg.Host, routes: cfg.AllowedRoutes}
	return supervise(cancel, done, client.Events(), host, notify, log)
}

// RunRoot is Run for a process that holds CAP_NET_ADMIN itself: it creates
// the TUN interface cfg.Interface and configures it through netconfig,
// bounded by AllowedAddresses and AllowedRoutes. cfg.Device and cfg.Host are
// ignored. The daemon does not use it; it is the `connectd tunnel` debugging
// mode. It needs Linux and /dev/net/tun.
func RunRoot(ctx context.Context, cfg Config) error {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	// Check the configuration before creating anything.
	if _, err := newClient(cfg, log); err != nil {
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
	cfg.Device = dev
	cfg.Interface = name
	cfg.Host = kernel{name: name, policy: netconfig.RoutePolicy{
		AllowedAddressPrefixes: cfg.AllowedAddresses,
		AllowedPrefixes:        cfg.AllowedRoutes,
	}}
	return Run(ctx, cfg)
}

// newClient checks the configuration and builds the connect-go client.
func newClient(cfg Config, log *slog.Logger) (*connect.Client, error) {
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, keytoken.ErrInvalidKey
	}
	if len(cfg.AllowedAddresses) == 0 {
		return nil, errors.New("tunnel: at least one allowed address prefix is required")
	}
	if _, err := keytoken.Audience(cfg.Authority); err != nil {
		return nil, err
	}
	return connect.New(connect.Config{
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

// ErrRouteNotAllowed reports a network the gateway assigned with a route
// outside Config.AllowedRoutes. The network is not applied.
var ErrRouteNotAllowed = errors.New("tunnel: the gateway advertised a route outside the allowed routes")

// checked refuses a network with a route outside the allowed routes before
// the Host sees it. The network is refused whole: installing the routes that
// pass would hide that the gateway and the control plane disagree.
type checked struct {
	Host
	routes []netip.Prefix
}

func (c checked) Apply(nw connect.Network) error {
	for _, route := range nw.Routes {
		if route.Bits() == 0 || !slices.ContainsFunc(c.routes, func(allowed netip.Prefix) bool {
			return allowed.Bits() <= route.Bits() && allowed.Contains(route.Addr())
		}) {
			return fmt.Errorf("%w: %s", ErrRouteNotAllowed, route)
		}
	}
	return c.Host.Apply(nw)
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
// failed apply left behind. notify, when not nil, hears of each applied
// network and each time the session goes down. It returns the run's error, or the host error
// that made it stop the run.
func supervise(stop func(), done <-chan error, events <-chan connect.Event, h Host, notify func(Update), log *slog.Logger) (err error) {
	if notify == nil {
		notify = func(Update) {}
	}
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
				notify(Update{Attached: true, Network: ev.Network, Transport: ev.Path.Transport})
			case connect.StateDown:
				if err := clear(); err != nil {
					stop()
					<-done
					return err
				}
				// A Down error can carry the credential source's error.
				// The key source's errors hold no key material.
				log.Warn("attachment down, reconnecting", "err", ev.Err)
				notify(Update{Err: ev.Err})
			}
		}
	}
}
