package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"go.datum.net/connect-go"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/localapi"
	"go.datum.net/connect-daemon/internal/site"
)

const (
	// siteInterval is how often an attached site router re-reads the
	// project's advertisements: ADVERTISED_NETWORKS_INTERVAL of the Rust
	// daemon (connect-lib/daemon/src/runtime.rs).
	siteInterval = 30 * time.Second
	// siteFailures is how many reads in a row may fail before the router
	// stops forwarding: ADVERTISED_NETWORKS_FAILURES of the Rust daemon.
	siteFailures = 4
)

// siteRouting is an attachment's site router for one helper session. When
// the site interface could not be opened, router is nil and err says why;
// the attachment runs without it.
type siteRouting struct {
	iface    site.Interface
	router   *site.Router
	networks *site.Networks
	// remotes is nil when the operator permits no other site's network.
	remotes *site.Remotes
	err     error
}

// siteInterface is the site interface the daemon's operator permits beside
// the attachment interface iface, or false when the machine is no site
// router. local are the networks behind this machine the project network may
// reach and that may send to other sites; permitted are the networks behind
// other Connectors they may send to.
func siteInterface(iface string, mtu int, local, permitted []netip.Prefix) (site.Interface, bool) {
	if len(local) == 0 {
		return site.Interface{}, false
	}
	return site.NewInterface(iface, mtu, local, permitted), true
}

// openSite opens the site interface through the helper session and puts a
// router on it. A failure is returned inside the siteRouting and does not
// stop the attachment.
func (a *attachment) openSite(sess Session, plan binding.Plan) *siteRouting {
	iface, ok := siteInterface(a.iface, plan.MTU, a.d.forwardNetworks, a.d.siteNetworks)
	if !ok {
		return nil
	}
	s := &siteRouting{iface: iface}
	if err := iface.Validate(a.iface, plan.MTU); err != nil {
		s.err = err
		return s
	}
	dev, err := sess.OpenSite(iface.Local, iface.Routes)
	if err != nil {
		s.err = fmt.Errorf("open the site interface through the helper: %w", err)
		return s
	}
	s.networks = &site.Networks{}
	if len(iface.Routes) > 0 {
		s.remotes = &site.Remotes{}
	}
	cfg := site.Config{Host: sess.Device(), Site: dev, Interface: iface, Networks: s.networks, Logger: a.log}
	if s.remotes != nil {
		cfg.Remotes = s.remotes
	}
	router, err := site.NewRouter(cfg)
	if err != nil {
		s.err = err
		return s
	}
	s.router = router
	return s
}

// errorText returns why site routing does not work, or empty.
func (s *siteRouting) errorText() string {
	if s.err != nil {
		return s.err.Error()
	}
	if err := s.router.SiteErr(); err != nil {
		return err.Error()
	}
	return ""
}

// status renders the site routing for the API.
func (s *siteRouting) status() *localapi.SiteStatus {
	out := &localapi.SiteStatus{Error: s.errorText()}
	if s.router == nil {
		return out
	}
	out.InterfaceName = s.iface.Name
	for _, network := range s.networks.List() {
		out.ForwardedNetworks = append(out.ForwardedNetworks, network.String())
	}
	if s.remotes != nil {
		for _, remote := range s.remotes.List() {
			out.SiteNetworks = append(out.SiteNetworks, remote.Network.String())
		}
	}
	stats := s.router.Stats()
	out.Counters = localapi.SiteCounters{
		ToHost: stats.ToHost, ToLAN: stats.ToLAN, FromLAN: stats.FromLAN,
		ToSite: stats.ToSite, FromSite: stats.FromSite,
		Dropped: stats.Dropped, SiteDropped: stats.SiteDropped,
		NATFlows: s.router.Flows(),
	}
	return out
}

// run runs the router and keeps its lists in step with the project's
// advertisements until ctx ends, then stops the router. It returns once
// both are done. The devices stay open: the helper session owns them.
func (s *siteRouting) run(ctx context.Context, resolver Resolver, vpc, permitted []netip.Prefix, interval time.Duration, log *slog.Logger) {
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := s.router.Run(ctx); err != nil {
			log.Warn("the site router stopped", "err", err)
		}
	})
	wg.Go(func() { s.follow(ctx, resolver, vpc, permitted, interval, log) })
	<-ctx.Done()
	s.router.Close()
	wg.Wait()
}

// first reads the project's advertisements once. When the read fails
// nothing is forwarded until a later read works, and the failure does not
// count toward clearing the lists.
func (s *siteRouting) first(ctx context.Context, resolver Resolver, vpc, permitted []netip.Prefix, log *slog.Logger) {
	advertised, err := resolver.Site(ctx, vpc)
	if err != nil {
		if ctx.Err() == nil {
			log.Warn("could not read the project's advertisements; forwarding none", "err", err)
		}
		return
	}
	s.apply(advertised, permitted, vpc, log)
}

// follow is the Rust daemon's follow_advertised_networks and
// follow_advertised_routes in one loop: it reads every interval after the
// first read. A read the API refuses clears both lists at once, so access
// does not outlive the means to check it, and any other failure clears them
// after siteFailures reads in a row. Until then the last lists stay.
func (s *siteRouting) follow(ctx context.Context, resolver Resolver, vpc, permitted []netip.Prefix, interval time.Duration, log *slog.Logger) {
	read := func() error {
		advertised, err := resolver.Site(ctx, vpc)
		if err != nil {
			return err
		}
		s.apply(advertised, permitted, vpc, log)
		return nil
	}
	failures := 0
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		err := read()
		if err == nil {
			failures = 0
			continue
		}
		if ctx.Err() != nil {
			return
		}
		failures++
		if errors.Is(err, binding.ErrRefused) || failures >= siteFailures {
			changed := s.networks.Set(nil)
			if s.remotes != nil && s.remotes.Set(nil) {
				changed = true
			}
			if changed {
				log.Warn("could not re-read the project's advertisements; forwarding stopped", "failures", failures, "err", err)
			}
			continue
		}
		log.Warn("could not re-read the project's advertisements; keeping the last lists for now", "failures", failures, "err", err)
	}
}

// apply sets the router's lists from what the project advertises, inside
// what the operator permits.
func (s *siteRouting) apply(advertised *binding.Site, permitted, vpc []netip.Prefix, log *slog.Logger) {
	if advertised == nil {
		advertised = &binding.Site{}
	}
	own := make([]string, len(advertised.Networks))
	for i, network := range advertised.Networks {
		own[i] = network.String()
	}
	networks, refused := site.SelectNetworks(own, s.iface.Local)
	if s.networks.Set(networks) {
		log.Info("advertised networks changed", "networks", networks, "refused", refused)
	}
	if s.remotes == nil {
		return
	}
	routes := make([]site.Advertised, len(advertised.Routes))
	for i, route := range advertised.Routes {
		routes[i] = site.Advertised{Connector: route.Connector, Network: route.Network.String(), Range: route.Prefix.String()}
	}
	taken, refusedRoutes := site.SelectRemotes(routes, permitted, s.iface.Local, vpc)
	if s.remotes.Set(taken) {
		log.Info("other sites' routes changed", "remotes", len(taken), "refused", refusedRoutes)
	}
}

// siteHost wraps the tunnel's host so the router learns the network when
// the session comes up and forgets it when it goes down.
type siteHost struct {
	*sessionHost
	site *siteRouting
}

func (h *siteHost) Apply(nw connect.Network) error {
	if err := h.sessionHost.Apply(nw); err != nil {
		return err
	}
	if err := h.site.router.Attach(nw); err != nil {
		// The network cannot carry the site. The Connector's own address
		// still works, and the status says why the site does not.
		h.sessionHost.a.log.Warn("site routing cannot use the network", "err", err)
		return h.site.router.AttachHost(nw.Address, err)
	}
	return nil
}

func (h *siteHost) Clear(nw connect.Network) error {
	h.site.router.Detach()
	return h.sessionHost.Clear(nw)
}
