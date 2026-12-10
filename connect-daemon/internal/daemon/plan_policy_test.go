package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
)

func dnsPlan(network string, n int, domain string) binding.Plan {
	plan := testPlan(network, n)
	plan.AllowedRoutes = prefixes(plan.AllowedRoutes[0].String(), "fd53::53/128")
	plan.DNS = &binding.DNS{Resolver: netip.MustParseAddr("fd53::53"), Domains: []string{domain}}
	return plan
}

func helperDoc(t *testing.T, plan localapi.SetupPlan) helper.Config {
	t.Helper()
	cfg, err := helper.ParseConfig(plan.HelperApproval)
	if err != nil {
		t.Fatalf("the helper refuses the plan's document: %v", err)
	}
	return cfg
}

// approveDocument is what `connect-network-helper approve` does with a
// plan's document, with -replace when the plan says replace: merge it into
// what the fake helper holds.
func approveDocument(t *testing.T, e *env, setup localapi.SetupPlan) {
	t.Helper()
	doc := helperDoc(t, setup)
	e.helper.mu.Lock()
	defer e.helper.mu.Unlock()
	existing := helper.Config{Version: helper.ConfigVersion, AllowedUID: testUID, Networks: e.helper.approvals, Policy: e.helper.policy}
	merged, _, err := helper.Merge(existing, doc, setup.ApprovalAction == localapi.ActionReplace)
	if err != nil {
		t.Fatalf("approve %s: %v", setup.HelperApproval, err)
	}
	e.helper.approvals, e.helper.policy = merged.Networks, merged.Policy
}

// The first plan proposes a policy of the joined network's own ranges and
// nothing of the rest of the unique local range.
func TestPolicyProposalIsTheNetworksOwn(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	e.resolver.set(dnsPlan("net-a", 1, "datum.internal"))

	setup, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	doc := helperDoc(t, setup)
	want := helper.Policy{
		AddressRanges:  prefixes("fd20:db8:1::6:0:0/96"),
		MinAddressBits: 96,
		RouteRanges:    prefixes("fd20:db8:1::/48", "fd53::53/128"),
		MinRouteBits:   48,
		MaxRoutes:      helper.MaxRoutes,
		MinMTU:         helper.MinMTU,
		MaxMTU:         helper.MaxMTU,
		MaxActive:      8,
		DNSDomains:     []string{"datum.internal"},
	}
	if doc.Policy == nil || len(doc.Networks) != 0 || !reflect.DeepEqual(*doc.Policy, want) {
		t.Fatalf("document %s, want the policy %+v", setup.HelperApproval, want)
	}
	shown := setup.HelperConfig.ManagedPolicy
	if !slices.Equal(shown.AddressRanges, want.AddressRanges) || !slices.Equal(shown.RouteRanges, want.RouteRanges) || shown.MinimumRoutePrefix != 48 {
		t.Errorf("displayed policy %+v", shown)
	}
	approveDocument(t, e, setup)

	// Another network, or a route of this one, elsewhere in the unique
	// local range is the policy's no longer.
	e.resolver.set(testPlan("net-z", 0x99))
	if _, err := e.d.Join(ctx, testProject, "net-z", localapi.JoinOptions{}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("join of a network outside the approved policy: %v", err)
	}
	if n := e.helper.opened(InterfaceName(testProject, "net-z")); n != 0 {
		t.Errorf("the helper was asked to open a network outside the policy %d times", n)
	}
}

// Once the helper holds the policy, the network it was proposed for joins,
// even interactively, with no further approval. A second network outside it
// asks again, for the policy widened by exactly its ranges, and approving
// that keeps the first network's grant.
func TestPolicyWidensForASecondNetwork(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	e.resolver.set(dnsPlan("net-a", 1, "datum.internal"))
	e.resolver.set(dnsPlan("net-b", 2, "other.internal"))

	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("first join with nothing approved: %v", err)
	}
	setup, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	if setup.ApprovalAction != localapi.ActionAdd {
		t.Errorf("first plan action %q", setup.ApprovalAction)
	}
	approveDocument(t, e, setup)
	first := *e.helper.policy

	joined, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true})
	if err != nil || joined.State != localapi.StateConnected {
		t.Fatalf("net-a: interactive join under the policy: %+v, %v", joined, err)
	}

	if _, err := e.d.Join(ctx, testProject, "net-b", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("net-b outside the policy: %v", err)
	}
	setup, err = e.d.Setup(ctx, testProject, "net-b", "")
	if err != nil {
		t.Fatal(err)
	}
	if setup.ApprovalAction != localapi.ActionReplace ||
		!slices.Equal(setup.ApprovalChanges, []string{"policy address ranges", "policy route ranges", "policy DNS domains"}) {
		t.Errorf("second plan action %q changes %q", setup.ApprovalAction, setup.ApprovalChanges)
	}
	doc := helperDoc(t, setup)
	wider := first
	wider.AddressRanges = prefixes("fd20:db8:1::6:0:0/96", "fd20:db8:2::6:0:0/96")
	// The resolver's host route is common to both and listed once.
	wider.RouteRanges = prefixes("fd20:db8:1::/48", "fd53::53/128", "fd20:db8:2::/48")
	wider.DNSDomains = []string{"datum.internal", "other.internal"}
	if doc.Policy == nil || len(doc.Networks) != 0 || !reflect.DeepEqual(*doc.Policy, wider) {
		t.Fatalf("second document %s, want the policy %+v", setup.HelperApproval, wider)
	}
	approveDocument(t, e, setup)

	for _, network := range []string{"net-a", "net-b"} {
		setup, err := e.d.Setup(ctx, testProject, network, "")
		if err != nil || setup.ApprovalAction != localapi.ActionUnchanged {
			t.Errorf("%s: plan action %q, %v", network, setup.ApprovalAction, err)
		}
		joined, err := e.d.Join(ctx, testProject, network, localapi.JoinOptions{Interactive: true})
		if err != nil || joined.State != localapi.StateConnected {
			t.Fatalf("%s: interactive join under the widened policy: %+v, %v", network, joined, err)
		}
		if !slices.Contains(e.helper.calls(), "open "+InterfaceName(testProject, network)+" by policy") {
			t.Errorf("%s: not opened by the policy: %q", network, e.helper.calls())
		}
	}
}

// A widened policy that would hold more ranges than a policy may is not
// proposed: the plan fails and says what the administrator can do.
func TestPolicyWideningOverTheLimitFails(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	held := helper.NetworkPolicy(helper.Approval{AddressPrefixes: prefixes("fd20:db8:1::6:0:0/96")})
	held.RouteRanges = nil
	for i := range helper.MaxPolicyRanges {
		held.RouteRanges = append(held.RouteRanges, netip.MustParsePrefix(fmt.Sprintf("fd20:db8:%x::/48", 0x10+i)))
	}
	e.helper.policy = &held
	e.resolver.set(testPlan("net-b", 2))

	_, err := e.d.Setup(ctx, testProject, "net-b", "")
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusConflict ||
		!strings.Contains(api.Message, "more than the 8") ||
		!strings.Contains(api.Message, "approve this network exactly") ||
		!strings.Contains(api.Message, "revoke -policy") {
		t.Fatalf("Setup over the limit: %v", err)
	}
	if !reflect.DeepEqual(*e.helper.policy, held) {
		t.Errorf("the held policy changed: %+v", e.helper.policy)
	}
}

// A helper that holds the wide policy earlier builds proposed, the Rust
// helper's default, keeps granting under it: nothing asks to narrow it.
func TestHeldRustDefaultPolicyStillGrants(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	wide := helper.RustDefaultPolicy([]string{"datum.internal"})
	e.helper.policy = &wide
	plan := dnsPlan("net-z", 0x99, "datum.internal")
	plan.AllowedRoutes = prefixes("fd99::/16", "fd53::53/128")
	e.resolver.set(plan)

	setup, err := e.d.Setup(ctx, testProject, "net-z", "")
	if err != nil || setup.ApprovalAction != localapi.ActionUnchanged {
		t.Fatalf("plan under the wide policy: %q, %v", setup.ApprovalAction, err)
	}
	if doc := helperDoc(t, setup); doc.Policy != nil || len(doc.Networks) != 0 {
		t.Errorf("document %s", setup.HelperApproval)
	}
	joined, err := e.d.Join(ctx, testProject, "net-z", localapi.JoinOptions{Interactive: true})
	if err != nil || joined.State != localapi.StateConnected {
		t.Fatalf("join under the wide policy: %+v, %v", joined, err)
	}
	if !slices.Contains(e.helper.calls(), "open "+InterfaceName(testProject, "net-z")+" by policy") {
		t.Errorf("not opened by the policy: %q", e.helper.calls())
	}
	if !reflect.DeepEqual(*e.helper.policy, wide) {
		t.Errorf("the held policy changed: %+v", e.helper.policy)
	}
}

// What the policy does not cover and its ranges cannot fix still asks for
// the network's own approval, and only for that.
func TestPolicyGapsAskForTheNetwork(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	p := helper.RustDefaultPolicy([]string{"datum.internal"})
	p.RouteRanges = prefixes("fd20::/16", "fd53::/16")
	e.helper.policy = &p

	// Private DNS under a domain the policy does not list.
	e.resolver.set(dnsPlan("net-c", 3, "other.example"))
	if _, err := e.d.Join(ctx, testProject, "net-c", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("interactive join with DNS outside the policy: %v", err)
	}
	setup, err := e.d.Setup(ctx, testProject, "net-c", "")
	if err != nil {
		t.Fatal(err)
	}
	if setup.ApprovalAction != localapi.ActionAdd || !slices.Equal(setup.ApprovalChanges, []string{"private DNS"}) {
		t.Errorf("plan action %q changes %q", setup.ApprovalAction, setup.ApprovalChanges)
	}
	doc := helperDoc(t, setup)
	if doc.Policy != nil || len(doc.Networks) != 1 || doc.Networks[0].DNS == nil || doc.Networks[0].Site != nil {
		t.Errorf("document %s", setup.HelperApproval)
	}
	// A script joins under the policy, without the DNS.
	if joined, err := e.d.Join(ctx, testProject, "net-c", localapi.JoinOptions{}); err != nil || joined.State != localapi.StateConnected {
		t.Errorf("scripted join: %+v, %v", joined, err)
	}

	// An MTU the policy does not allow, with a route outside it: widening
	// the ranges would not grant the network, so the plan asks for the
	// network itself and leaves the policy alone.
	e.helper.mu.Lock()
	narrowMTU := p
	narrowMTU.MinMTU = 1400
	e.helper.policy = &narrowMTU
	e.helper.mu.Unlock()
	big := testPlan("net-d", 4)
	big.AllowedRoutes = prefixes("fd30::/48")
	e.resolver.set(big)
	if _, err := e.d.Join(ctx, testProject, "net-d", localapi.JoinOptions{}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("join with an MTU outside the policy: %v", err)
	}
	setup, err = e.d.Setup(ctx, testProject, "net-d", "")
	if err != nil || setup.ApprovalAction != localapi.ActionAdd {
		t.Fatalf("plan %q, %v", setup.ApprovalAction, err)
	}
	if doc := helperDoc(t, setup); doc.Policy != nil || len(doc.Networks) != 1 {
		t.Errorf("document %s", setup.HelperApproval)
	}
}

// Site routing is never the policy's: the plan asks for the network's own
// approval with its site, even when the policy covers the rest.
func TestPolicyNeverCoversSiteRouting(t *testing.T) {
	lan := prefixes("192.168.1.0/24")
	e := newSiteEnv(t, lan, nil)
	e.up()
	ctx := context.Background()
	p := helper.RustDefaultPolicy(nil)
	e.helper.policy = &p
	e.resolver.set(testPlan("net-a", 1))

	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("interactive join of a site router under the policy alone: %v", err)
	}
	setup, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	if setup.ApprovalAction != localapi.ActionAdd || !slices.Equal(setup.ApprovalChanges, []string{"site routing"}) {
		t.Errorf("plan action %q changes %q", setup.ApprovalAction, setup.ApprovalChanges)
	}
	doc := helperDoc(t, setup)
	if doc.Policy != nil || len(doc.Networks) != 1 || doc.Networks[0].Site == nil {
		raw, _ := json.Marshal(doc)
		t.Errorf("document %s", raw)
	}
}

// A helper that cannot be asked, as before it is installed or while an
// older one runs, may hold a policy the daemon cannot see. The plan then
// asks for the network alone and proposes no policy, so approving it works
// whatever is saved.
func TestPlanWithoutAHelperAsksForTheNetworkAlone(t *testing.T) {
	for name, inspectErr := range map[string]error{
		"unreachable": errors.New("connect: no such file or directory"),
		"too old":     helper.ErrVersion,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.up()
			wide := helper.RustDefaultPolicy([]string{"datum.internal"})
			e.helper.policy = &wide
			e.helper.inspectErr = inspectErr
			plan := dnsPlan("net-a", 0x01, "datum.internal")
			e.resolver.set(plan)
			setup, err := e.d.Setup(context.Background(), testProject, "net-a", "")
			if err != nil {
				t.Fatal(err)
			}
			doc := helperDoc(t, setup)
			if doc.Policy != nil {
				t.Errorf("a policy was proposed without asking the helper: %s", setup.HelperApproval)
			}
			iface := InterfaceName(testProject, "net-a")
			if len(doc.Networks) != 1 || doc.Networks[0].Interface != iface {
				t.Fatalf("document %s, want the network alone", setup.HelperApproval)
			}
			// Approving it over the saved wide policy works and keeps it.
			saved := helper.Config{Version: helper.ConfigVersion, AllowedUID: doc.AllowedUID, Policy: &wide}
			merged, _, err := helper.Merge(saved, doc, false)
			if err != nil || !reflect.DeepEqual(*merged.Policy, wide) {
				t.Errorf("approve over the saved policy: %+v, %v", merged.Policy, err)
			}
		})
	}
}
