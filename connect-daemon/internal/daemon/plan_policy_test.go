package daemon

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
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

// Once the helper holds the policy, later networks inside it join, even
// interactively, with no further approval: that is the point of it.
func TestPolicyCoversLaterJoins(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	e.resolver.set(dnsPlan("net-a", 1, "datum.internal"))
	e.resolver.set(dnsPlan("net-b", 2, "datum.internal"))

	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("first join with nothing approved: %v", err)
	}
	setup, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	doc := helperDoc(t, setup)
	if doc.Policy == nil || len(doc.Networks) != 0 || !slices.Equal(doc.Policy.DNSDomains, []string{"datum.internal"}) {
		t.Fatalf("first plan's document %s", setup.HelperApproval)
	}
	if setup.HelperConfig.ManagedPolicy.MaximumActiveAttachments != 8 || setup.HelperConfig.ManagedPolicy.MinimumRoutePrefix != 16 {
		t.Errorf("displayed policy %+v", setup.HelperConfig.ManagedPolicy)
	}

	// The administrator approves the document; the helper now holds it.
	e.helper.mu.Lock()
	e.helper.policy = doc.Policy
	e.helper.mu.Unlock()

	for _, network := range []string{"net-a", "net-b"} {
		setup, err := e.d.Setup(ctx, testProject, network, "")
		if err != nil || setup.ApprovalAction != localapi.ActionUnchanged {
			t.Errorf("%s: plan action %q, %v", network, setup.ApprovalAction, err)
		}
		joined, err := e.d.Join(ctx, testProject, network, localapi.JoinOptions{Interactive: true})
		if err != nil || joined.State != localapi.StateConnected {
			t.Fatalf("%s: interactive join under the policy: %+v, %v", network, joined, err)
		}
		if !slices.Contains(e.helper.calls(), "open "+InterfaceName(testProject, network)+" by policy") {
			t.Errorf("%s: not opened by the policy: %q", network, e.helper.calls())
		}
	}
}

// What the policy does not cover still asks for the network's own
// approval, and only for that.
func TestPolicyGapsAskForTheNetwork(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	p := helper.DefaultPolicy([]string{"datum.internal"})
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

	// A route outside the policy.
	wide := testPlan("net-d", 4)
	wide.AllowedRoutes = prefixes("fd30::/48")
	e.resolver.set(wide)
	if _, err := e.d.Join(ctx, testProject, "net-d", localapi.JoinOptions{}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("join with a route outside the policy: %v", err)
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
	p := helper.DefaultPolicy(nil)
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
