package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-go"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
	"go.datum.net/connect-daemon/internal/site"
)

var (
	siteLAN    = prefixes("192.168.1.0/24")
	siteOthers = prefixes("10.0.5.0/24")
)

// otherSite is a network behind another Connector, mapped into the VPC of
// testPlan(_, n).
func otherSite(n int, network string) binding.SiteRoute {
	prefix := netip.MustParsePrefix("fd20:db8:" + string(rune('0'+n)) + "::7:0:0/96")
	nw := netip.MustParsePrefix(network)
	return binding.SiteRoute{
		Connector: "other",
		Network:   nw,
		Prefix:    netip.PrefixFrom(site.Mapped(prefix, nw.Addr()), 96+nw.Bits()),
	}
}

// hostPacket is an IPv6 header addressed to dst, enough for the router to
// hand it to the attachment interface.
func hostPacket(dst netip.Addr) []byte {
	packet := make([]byte, 40)
	packet[0] = 0x60
	copy(packet[24:40], dst.AsSlice())
	return packet
}

func TestSiteComesUpWithTheAttachment(t *testing.T) {
	e := newSiteEnv(t, siteLAN, siteOthers)
	e.resolver.setSite(binding.Site{
		Networks: prefixes("192.168.1.0/24", "192.168.9.0/24"),
		Routes:   []binding.SiteRoute{otherSite(1, "10.0.5.0/24"), otherSite(1, "10.0.8.0/24")},
	}, nil)
	e.up()
	iface := e.network(testPlan("net-a", 1))
	siteName := "ds" + strings.TrimPrefix(iface, "dc")

	joined := e.join("net-a")
	if joined.State != localapi.StateConnected {
		t.Fatalf("join %+v", joined)
	}
	if !slices.Contains(e.helper.calls(), "site "+siteName+" [192.168.1.0/24] [10.0.5.0/24]") {
		t.Errorf("helper calls %q", e.helper.calls())
	}
	// Only what the project advertises and the operator permits is routed.
	got := e.status("net-a").Site
	want := &localapi.SiteStatus{
		InterfaceName:     siteName,
		ForwardedNetworks: []string{"192.168.1.0/24"},
		SiteNetworks:      []string{"10.0.5.0/24"},
	}
	if got == nil || got.InterfaceName != want.InterfaceName || got.Error != "" ||
		!slices.Equal(got.ForwardedNetworks, want.ForwardedNetworks) || !slices.Equal(got.SiteNetworks, want.SiteNetworks) {
		t.Errorf("site status %+v, want %+v", got, want)
	}

	// The tunnel runs on the router, which the session's Apply attached.
	cfg := e.tunnels.config(iface)
	router, ok := cfg.Device.(*site.Router)
	if !ok {
		t.Fatalf("the tunnel runs on %T, not the site router", cfg.Device)
	}
	address := testPlan("net-a", 1).AllowedAddress.Addr().Next()
	if _, err := router.Write([][]byte{hostPacket(address)}, 0); err != nil {
		t.Fatal(err)
	}
	if e.helper.session(iface).dev.packets() != 1 || router.Stats().ToHost != 1 {
		t.Errorf("a packet for the Connector did not reach its interface: %+v", router.Stats())
	}
	if c := e.status("net-a").Site.Counters; c.ToHost != 1 {
		t.Errorf("counters %+v", c)
	}
}

func TestSiteRefreshUpdatesTheRouter(t *testing.T) {
	e := newSiteEnv(t, siteLAN, siteOthers)
	e.up()
	e.network(testPlan("net-a", 1))
	e.join("net-a")
	if got := e.status("net-a").Site; got == nil || len(got.ForwardedNetworks) != 0 {
		t.Fatalf("site status before any advertisement %+v", got)
	}
	e.resolver.setSite(binding.Site{Networks: siteLAN, Routes: []binding.SiteRoute{otherSite(1, "10.0.5.0/24")}}, nil)
	eventually(t, "the advertisement to be followed", func() bool {
		got := e.status("net-a").Site
		return slices.Equal(got.ForwardedNetworks, []string{"192.168.1.0/24"}) && slices.Equal(got.SiteNetworks, []string{"10.0.5.0/24"})
	})
	e.resolver.setSite(binding.Site{}, nil)
	eventually(t, "the withdrawal to be followed", func() bool {
		got := e.status("net-a").Site
		return len(got.ForwardedNetworks) == 0 && len(got.SiteNetworks) == 0
	})
}

func TestSiteFailureLeavesTheAttachmentUp(t *testing.T) {
	e := newSiteEnv(t, siteLAN, siteOthers)
	e.up()
	plan := testPlan("net-a", 1)
	e.resolver.set(plan)
	iface := InterfaceName(testProject, "net-a")
	// The administrator approved the network and not its site routing.
	approval, err := approvalFor(iface, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.helper.approve(approval)

	// An interactive join asks for the site approval first.
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("interactive join without the site approval: %v", err)
	}
	joined := e.join("net-a")
	if joined.State != localapi.StateConnected || joined.Site == nil ||
		!strings.Contains(joined.Site.Error, "no administrator approved site routing") || joined.Site.InterfaceName != "" {
		t.Fatalf("join %+v site %+v", joined, joined.Site)
	}
	if _, isRouter := e.tunnels.config(iface).Device.(*site.Router); isRouter {
		t.Error("the tunnel runs on a router without a site interface")
	}
	if e.resolver.siteReadCount() != 0 {
		t.Error("advertisements were read with no site interface to use them")
	}
}

func TestSiteLeaveCleansUp(t *testing.T) {
	e := newSiteEnv(t, siteLAN, siteOthers)
	e.resolver.setSite(binding.Site{Networks: siteLAN}, nil)
	e.up()
	iface := e.network(testPlan("net-a", 1))
	e.join("net-a")
	sess := e.helper.session(iface)
	siteDev := sess.siteDevice()
	if _, err := e.d.Leave(context.Background(), testProject, "net-a", localapi.LeaveOptions{}); err != nil {
		t.Fatal(err)
	}
	if !siteDev.isClosed() || !sess.dev.isClosed() || e.helper.session(iface) != nil {
		t.Error("the site interface outlived the attachment")
	}
	reads := e.resolver.siteReadCount()
	time.Sleep(50 * time.Millisecond)
	if e.resolver.siteReadCount() != reads {
		t.Error("advertisements are still read after leave")
	}
}

// scriptedSite answers each Site call with the next result, and reports
// each call before it answers.
type scriptedSite struct {
	*fakeResolver
	calls   chan struct{}
	answers chan siteAnswer
}

type siteAnswer struct {
	site *binding.Site
	err  error
}

func (s *scriptedSite) Site(ctx context.Context, _ []netip.Prefix) (*binding.Site, error) {
	select {
	case s.calls <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case a := <-s.answers:
		return a.site, a.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestSiteFollowFailureRule(t *testing.T) {
	iface := site.NewInterface("dc0123456789", 1280, siteLAN, siteOthers)
	routing := &siteRouting{iface: iface, networks: &site.Networks{}, remotes: &site.Remotes{}}
	resolver := &scriptedSite{fakeResolver: newFakeResolver(), calls: make(chan struct{}), answers: make(chan siteAnswer)}
	vpc := prefixes("fd20:db8:1::/48")
	advertised := &binding.Site{Networks: siteLAN, Routes: []binding.SiteRoute{otherSite(1, "10.0.5.0/24")}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		routing.follow(ctx, resolver, vpc, siteOthers, time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	defer func() {
		cancel()
		<-done
	}()

	answer := func(a siteAnswer) {
		t.Helper()
		select {
		case <-resolver.calls:
		case <-time.After(5 * time.Second):
			t.Fatal("follow stopped reading")
		}
		resolver.answers <- a
	}
	// lists waits for the read after the last answer to start, so the
	// answer has been applied.
	lists := func() (int, int) {
		t.Helper()
		select {
		case <-resolver.calls:
		case <-time.After(5 * time.Second):
			t.Fatal("follow stopped reading")
		}
		n, r := len(routing.networks.List()), len(routing.remotes.List())
		return n, r
	}
	failed := siteAnswer{err: errors.New("connection reset")}
	refused := siteAnswer{err: &binding.APIError{Status: http.StatusForbidden, Resource: "/x"}}

	routing.apply(advertised, siteOthers, vpc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	answer(failed)
	// Each read starts after the answer before it was applied.
	for failures := 1; failures < siteFailures; failures++ {
		if n, r := lists(); n != 1 || r != 1 {
			t.Fatalf("after %d failures the lists are %d and %d; they must stay", failures, n, r)
		}
		resolver.answers <- failed
	}
	if n, r := lists(); n != 0 || r != 0 {
		t.Fatalf("after %d failures the lists are %d and %d; they must be empty", siteFailures, n, r)
	}
	resolver.answers <- siteAnswer{site: advertised}
	if n, r := lists(); n != 1 || r != 1 {
		t.Fatalf("a successful read did not restore the lists: %d and %d", n, r)
	}
	// A refusal clears at once.
	resolver.answers <- refused
	if n, r := lists(); n != 0 || r != 0 {
		t.Fatalf("after a refusal the lists are %d and %d", n, r)
	}
	resolver.answers <- siteAnswer{site: advertised}
}

func TestSiteSetupPlan(t *testing.T) {
	e := newSiteEnv(t, siteLAN, siteOthers)
	ctx := context.Background()
	e.up()
	plan := testPlan("net-a", 1)
	e.resolver.set(plan)
	iface := InterfaceName(testProject, "net-a")
	siteName := "ds" + strings.TrimPrefix(iface, "dc")

	got, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	want := &localapi.InterfaceApproval{
		InterfaceName:   siteName,
		AssignedAddress: netip.MustParsePrefix("192.0.0.2/32"),
		PeerAddress:     netip.MustParsePrefix("192.0.0.1/32"),
		MTU:             1260,
		Routes:          siteOthers,
		AdvertiseRoutes: siteLAN,
	}
	if !reflect.DeepEqual(got.SiteApproval, want) {
		t.Errorf("site approval %+v, want %+v", got.SiteApproval, want)
	}
	const document = `{"version":1,"allowed_uid":1000,"networks":[{"interface_name":"dcf94d11d731",` +
		`"address_prefixes":["fd20:db8:1::6:0:0/96"],"routes":["fd20:db8:1::/48"],"mtu":1280,` +
		`"site":{"interface_name":"dsf94d11d731","local_networks":["192.168.1.0/24"],"remote_networks":["10.0.5.0/24"],"mtu":1260}}],` +
		// The policy for later networks rides along, but site routing is
		// only ever the network's own approval.
		`"policy":{"address_ranges":["fd20:db8:1::6:0:0/96"],"minimum_address_prefix":96,"route_ranges":["fd20:db8:1::/48"],"minimum_route_prefix":48,` +
		`"maximum_routes_per_attachment":32,"minimum_mtu":1280,"maximum_mtu":1500,"maximum_active_attachments":8}}`
	if string(got.HelperApproval) != document {
		t.Errorf("helper approval\n got %s\nwant %s", got.HelperApproval, document)
	}
	approved, err := helper.ParseConfig(got.HelperApproval)
	if err != nil {
		t.Fatalf("the helper refuses the approval document: %v", err)
	}

	// Held without site routing, the approval needs replacing.
	without := approved.Networks[0]
	without.Site = nil
	e.helper.approve(without)
	if got, err := e.d.Setup(ctx, testProject, "net-a", ""); err != nil || got.ApprovalAction != localapi.ActionReplace ||
		!slices.Equal(got.ApprovalChanges, []string{"site routing"}) {
		t.Errorf("without site routing: %q %q %v", got.ApprovalAction, got.ApprovalChanges, err)
	}
	// Held wider, it covers the plan.
	wider := approved.Networks[0]
	wider.Site = &helper.SiteApproval{Interface: siteName, LocalNetworks: prefixes("192.168.0.0/16"),
		RemoteNetworks: prefixes("10.0.0.0/8"), MTU: 1260}
	e.helper.approve(wider)
	if got, err := e.d.Setup(ctx, testProject, "net-a", ""); err != nil || got.ApprovalAction != localapi.ActionUnchanged {
		t.Errorf("wider site routing: %q %q %v", got.ApprovalAction, got.ApprovalChanges, err)
	}
}

func TestSiteSetupPlanForTheLANAlone(t *testing.T) {
	e := newSiteEnv(t, siteLAN, nil)
	e.up()
	e.resolver.set(testPlan("net-a", 1))
	got, err := e.d.Setup(context.Background(), testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	// The plugin shows a site approval only with both lists, so this one is
	// in the helper's document alone.
	if got.SiteApproval != nil {
		t.Errorf("site approval %+v", got.SiteApproval)
	}
	if !strings.Contains(string(got.HelperApproval), `"site":{"interface_name":"dsf94d11d731","local_networks":["192.168.1.0/24"],"remote_networks":null,"mtu":1260}`) {
		t.Errorf("helper approval %s", got.HelperApproval)
	}
}

func TestSiteHostForAnUnusableNetwork(t *testing.T) {
	// A network the router cannot route for keeps its own address working.
	iface := site.NewInterface("dc0123456789", 1280, siteLAN, nil)
	host := newFakeDevice("dc0123456789")
	router, err := site.NewRouter(site.Config{Host: host, Site: newFakeDevice("ds0123456789"), Interface: iface, Networks: &site.Networks{}})
	if err != nil {
		t.Fatal(err)
	}
	h := &siteHost{sessionHost: &sessionHost{Session: &fakeSession{h: newFakeHelper(), approval: helper.Approval{
		Interface: "dc0123456789", AddressPrefixes: prefixes("fd20::/32"), MTU: 1400}}, a: &attachment{log: slog.New(slog.NewTextHandler(io.Discard, nil))}},
		site: &siteRouting{iface: iface, router: router}}
	nw := connect.Network{Prefix: netip.MustParsePrefix("fd20::6:0:0/96"), Address: netip.MustParseAddr("fd20::6:0:1"), MTU: 1400}
	if err := h.Apply(nw); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := router.SiteErr(); err == nil {
		t.Error("no site error for an MTU the site interface does not fit")
	}
	if _, err := router.Write([][]byte{hostPacket(nw.Address)}, 0); err != nil || host.packets() != 1 {
		t.Errorf("the Connector's own address stopped working: %v, %d", err, host.packets())
	}
}
