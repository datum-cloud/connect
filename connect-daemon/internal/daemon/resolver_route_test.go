package daemon

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/localapi"
)

// TestResolverRouteAppearsAfterJoin: a network joined before it had private
// DNS gains a resolver route later. The helper's approval does not cover the
// route, so the device stays connected without private DNS and says why,
// instead of staying down. An approval that arrives later reopens the
// session with the resolver.
func TestResolverRouteAppearsAfterJoin(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	a := e.network(plan)
	approval, err := approvalFor(a, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.helper.approve(approval)
	e.join("net-a")

	resolver := netip.MustParseAddr("fd53::53")
	next := plan
	next.AllowedRoutes = append(prefixes(resolver.String()+"/128"), plan.AllowedRoutes...)
	next.DNS = &binding.DNS{Resolver: resolver, Domains: []string{"vpc.internal"}}
	e.resolver.set(next)
	e.tunnels.advertise(a, next.AllowedRoutes...)

	eventually(t, "net-a to reconnect without the resolver", func() bool {
		got := e.status("net-a")
		return e.helper.opened(a) >= 2 && got.State == localapi.StateConnected && got.Resolver == nil &&
			len(got.Warnings) == 1 && strings.Contains(got.Warnings[0], "approval does not cover the resolver")
	})
	for _, call := range e.helper.calls() {
		if call == "refuse "+a {
			t.Fatal("the helper refused the network")
		}
	}

	full, err := approvalFor(a, next, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.helper.approve(full)
	e.join("net-a")
	eventually(t, "net-a to reopen with private DNS", func() bool {
		got := e.status("net-a")
		return got.State == localapi.StateConnected && got.Resolver != nil && got.Resolver.Suffix == "vpc.internal" && len(got.Warnings) == 0
	})
}

// TestOtherUncoveredRouteStillRefused: only the resolver route is withheld.
// A plan that gains any other route the approval lacks is not attached.
func TestOtherUncoveredRouteStillRefused(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	a := e.network(plan)
	approval, err := approvalFor(a, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.helper.approve(approval)
	e.join("net-a")

	next := plan
	next.AllowedRoutes = append(prefixes("fd30::/48"), plan.AllowedRoutes...)
	e.resolver.set(next)
	e.tunnels.advertise(a, next.AllowedRoutes...)
	eventually(t, "the unapproved route to be refused", func() bool {
		return e.helper.opened(a) >= 2 && e.status("net-a").State != localapi.StateConnected
	})
}

// TestResolverRouteApprovedWithoutDNS: an approval that covers the resolver
// route but sets up no DNS still reopens the session, so the route is not
// withheld for good.
func TestResolverRouteApprovedWithoutDNS(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	a := e.network(plan)
	approval, err := approvalFor(a, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.helper.approve(approval)
	e.join("net-a")

	resolver := netip.MustParseAddr("fd53::53")
	next := plan
	next.AllowedRoutes = append(prefixes(resolver.String()+"/128"), plan.AllowedRoutes...)
	next.DNS = &binding.DNS{Resolver: resolver, Domains: []string{"vpc.internal"}}
	e.resolver.set(next)
	e.tunnels.advertise(a, next.AllowedRoutes...)
	eventually(t, "net-a to reconnect without the resolver", func() bool {
		return e.helper.opened(a) >= 2 && len(e.status("net-a").Warnings) == 1
	})

	opens := e.helper.opened(a)
	wider := approval
	wider.Routes = append(prefixes(resolver.String()+"/128"), approval.Routes...)
	e.helper.approve(wider)
	eventually(t, "net-a to reopen once the resolver route is approved", func() bool {
		got := e.status("net-a")
		return e.helper.opened(a) > opens && slices.Contains(got.Routes, resolver.String()+"/128") &&
			!slices.ContainsFunc(got.Warnings, func(w string) bool { return strings.Contains(w, "approval does not cover the resolver") })
	})
}

// TestWithheldResolverWaitSurvivesPlanEvents: a plan event that leaves the
// routes as they are, here one that drops the DNS, must not end the wait for
// the approval of a withheld resolver route.
func TestWithheldResolverWaitSurvivesPlanEvents(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	a := e.network(plan)
	approval, err := approvalFor(a, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.helper.approve(approval)
	e.join("net-a")

	resolver := netip.MustParseAddr("fd53::53")
	next := plan
	next.AllowedRoutes = append(prefixes(resolver.String()+"/128"), plan.AllowedRoutes...)
	next.DNS = &binding.DNS{Resolver: resolver, Domains: []string{"vpc.internal"}}
	e.resolver.set(next)
	e.tunnels.advertise(a, next.AllowedRoutes...)
	eventually(t, "net-a to reconnect without the resolver", func() bool {
		return e.helper.opened(a) >= 2 && len(e.status("net-a").Warnings) == 1
	})

	noDNS := next
	noDNS.DNS = nil
	noDNS.Placement = "placement-2"
	e.resolver.set(noDNS)
	eventually(t, "the plan event to be taken", func() bool {
		got := e.status("net-a")
		return got.State == localapi.StateConnected && got.RequestedResolver == nil
	})

	opens := e.helper.opened(a)
	wider := approval
	wider.Routes = append(prefixes(resolver.String()+"/128"), approval.Routes...)
	e.helper.approve(wider)
	eventually(t, "net-a to reopen once the resolver route is approved", func() bool {
		got := e.status("net-a")
		return e.helper.opened(a) > opens && slices.Contains(got.Routes, resolver.String()+"/128")
	})
}
