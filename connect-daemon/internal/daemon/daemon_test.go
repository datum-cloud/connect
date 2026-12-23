package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.datum.net/connect-go"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
)

func TestInterfaceName(t *testing.T) {
	// "dc" and the first five bytes of SHA-256("proj" 0x00 "net-a"), the
	// Rust daemon's derivation.
	if got := InterfaceName("proj", "net-a"); got != "dcf94d11d731" {
		t.Errorf("InterfaceName = %q, want dcf94d11d731", got)
	}
	if InterfaceName("proj", "net-a") == InterfaceName("proj", "net-b") || InterfaceName("proj", "net-a") == InterfaceName("other", "net-a") {
		t.Error("two networks share an interface name")
	}
	approval := helper.Approval{Interface: InterfaceName("proj", "net-a"), AddressPrefixes: prefixes("fd00::/96"), MTU: 1280}
	if err := approval.Validate(); err != nil {
		t.Errorf("the helper refuses the derived name: %v", err)
	}
}

func TestJoinWithAndWithoutApproval(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	e.resolver.set(plan)
	iface := InterfaceName(testProject, "net-a")

	// No approval: the join is refused and nothing is kept or started.
	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
	if apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("Join without approval: %v, want %s", err, localapi.CodeNetworkSetupRequired)
	}
	if e.helper.opened(iface) != 0 || e.tunnels.started(iface) != 0 || len(e.status("net-a").Network) != 0 {
		t.Error("a refused join left something behind")
	}

	// An approval that does not cover the routes is no better.
	narrow, _ := approvalFor(iface, plan, nil, nil)
	narrow.Routes = prefixes("fd20:db8:1:1::/64")
	e.helper.approve(narrow)
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("Join with a narrow approval: %v", err)
	}

	// A helper that cannot be reached needs setting up as well.
	e.network(plan)
	e.helper.inspectErr = errors.New("connect: no such file or directory")
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("Join without a helper: %v", err)
	}
	e.helper.inspectErr = nil

	joined := e.join("net-a")
	want := localapi.Network{
		Network: "net-a", Project: testProject, BindingName: plan.Binding, GatewayResource: "gw-1",
		Authority: "gw-1.connect.example.com", Transport: "h3", AssignedAddress: "fd20:db8:1::6:0:1",
		Routes: []string{"fd20:db8:1::/48"}, InterfaceName: iface, MTU: 1280,
		DesiredAttached: true, Running: true, Connected: true, State: localapi.StateConnected,
		PacketsSent: 7, PacketsReceived: 9,
	}
	if !sameNetwork(joined, want) {
		t.Errorf("join response\n got %+v\nwant %+v", joined, want)
	}
	cfg := e.tunnels.config(iface)
	if cfg.Authority != plan.Authority || cfg.VPC != plan.VPC || cfg.Interface != iface || cfg.HTTP != "auto" ||
		!slices.Equal(cfg.AllowedAddresses, []netip.Prefix{plan.AllowedAddress}) || !slices.Equal(cfg.AllowedRoutes, plan.AllowedRoutes) ||
		len(cfg.Key) != ed25519.PrivateKeySize {
		t.Errorf("tunnel config %+v", cfg)
	}
	// A second join of an attached network answers with what is there.
	if again := e.join("net-a"); !sameNetwork(again, want) || e.tunnels.started(iface) != 1 {
		t.Errorf("second join: %+v, %d tunnels", again, e.tunnels.started(iface))
	}
}

// sameNetwork compares two networks apart from the resolver.
func sameNetwork(a, b localapi.Network) bool {
	a.Resolver, b.Resolver = nil, nil
	return reflect.DeepEqual(a, b)
}

// TestJoinOfANetworkBlockedOnTheHelper: a network that is joined already
// but waits for the helper, because the helper is not installed or not
// running, is too old or holds no approval for it, answers a join with
// network_setup_required, as a first join does, so the plugin runs its
// setup. Once the helper is ready a join wakes the attachment at once.
func TestJoinOfANetworkBlockedOnTheHelper(t *testing.T) {
	unreachable := fmt.Errorf("%w at /run/x.sock: connect: no such file or directory", helper.ErrUnreachable)
	tooOld := &helper.Error{Code: helper.CodeVersion, Message: "protocol version 1"}
	tests := []struct {
		name  string
		block func(e *env, iface string)
		ready func(e *env, iface string)
		state string
	}{
		{
			name:  "helper not installed or not running",
			block: func(e *env, _ string) { e.helper.openErr, e.helper.inspectErr = unreachable, unreachable },
			ready: func(e *env, _ string) { e.helper.openErr, e.helper.inspectErr = nil, nil },
			state: localapi.StateHelperUnavailable,
		},
		{
			name:  "helper too old",
			block: func(e *env, _ string) { e.helper.openErr, e.helper.inspectErr = tooOld, tooOld },
			ready: func(e *env, _ string) { e.helper.openErr, e.helper.inspectErr = nil, nil },
			state: localapi.StateHelperUnavailable,
		},
		{
			name:  "approval missing",
			block: func(e *env, iface string) { e.helper.revoke(iface) },
			ready: func(e *env, _ string) { e.network(testPlan("net-a", 1)) },
			state: localapi.StateApprovalRequired,
		},
		{
			name: "approval too narrow",
			block: func(e *env, iface string) {
				narrow, _ := approvalFor(iface, testPlan("net-a", 1), nil, nil)
				narrow.Routes = prefixes("fd20:db8:1:1::/64")
				e.helper.approve(narrow)
			},
			ready: func(e *env, _ string) { e.network(testPlan("net-a", 1)) },
			state: localapi.StateApprovalRequired,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			e.up()
			iface := e.network(testPlan("net-a", 1))
			e.join("net-a")
			e.d.Close()

			// The next start finds the helper blocked and waits an hour
			// between attempts.
			tt.block(e, iface)
			e.backoff = Backoff{Initial: time.Hour, Max: time.Hour}
			e.start()
			got := e.waitState("net-a", tt.state)
			if got.LastError == "" || got.LastErrorStage == "" {
				t.Errorf("a blocked network says nothing of why: %+v", got)
			}
			if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
				t.Fatalf("Join of a blocked network: %v, want %s", err, localapi.CodeNetworkSetupRequired)
			}

			tt.ready(e, iface)
			if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Interactive: true}); err != nil {
				t.Fatalf("Join once the helper is ready: %v", err)
			}
			e.waitState("net-a", localapi.StateConnected)
		})
	}
}

func TestJoinErrors(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{}); apiCode(err) != localapi.CodeProjectNotConfigured {
		t.Errorf("Join before up: %v", err)
	}
	e.up()

	// The binding is created, then gone before it could be read.
	_, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Code != localapi.CodeNetworkNotFound || api.Status != http.StatusNotFound ||
		!strings.Contains(api.Message, binding.Name("net-a", "laptop")) {
		t.Errorf("Join of a binding that vanished: %v", err)
	}
	if calls := e.control.calls(); calls[len(calls)-1] != "ensure-binding net-a" {
		t.Errorf("Join did not ensure the binding: %q", calls)
	}

	// What the control plane refuses, in the Rust daemon's codes.
	refusals := []struct {
		name   string
		err    error
		status int
		code   string
		text   string
	}{
		{"no such network", fmt.Errorf("%w: net-b", binding.ErrNetworkNotFound), http.StatusNotFound, localapi.CodeNetworkNotFound, `Network "net-b" was not found in this project.`},
		{"quota", &binding.QuotaError{Resource: "/apis/x/connectnetworkbindings"}, http.StatusForbidden, localapi.CodeQuotaExceeded, "project quota exceeded"},
		{"binding of another gateway", &binding.OwnershipError{Resource: "connectnetworkbindings/b", Reason: "it already targets another Connector or gateway"}, http.StatusConflict, "", "already targets another"},
		{"no managed gateway", &binding.UnavailableError{Message: "the project has no managed ConnectGateway"}, http.StatusNotImplemented, "", "no managed ConnectGateway"},
		{"two managed gateways", &binding.AmbiguousGatewayError{Network: "net-a", Gateways: []string{"g1", "g2"}}, http.StatusConflict, localapi.CodeGatewayRequired, "g1, g2; choose one with `datumctl connect join net-a --gateway GATEWAY`"},
		{"chosen gateway cannot serve it", &binding.GatewayNotFoundError{Network: "net-b", Gateway: "g3", Candidates: []string{"g1", "g2"}}, http.StatusBadRequest, localapi.CodeGatewayNotFound, "choose one of: g1, g2"},
		{"binding through another gateway", &binding.GatewayConflictError{Network: "net-b", Binding: "b", Gateway: "g1", Chosen: "g2"}, http.StatusConflict, localapi.CodeGatewayConflict, "`datumctl connect leave net-b --remove-binding`"},
		{"no gateway yet", &binding.GatewaySetupRequiredError{Network: "net-b", Gateway: "net-b"}, http.StatusConflict, localapi.CodeGatewaySetupRequired, "runs in every available location"},
		{"gateway still being set up", &binding.GatewayProvisioningError{Network: "net-b", Gateway: "gw-new"}, http.StatusServiceUnavailable, localapi.CodeGatewayProvisioning, "Run the same join again"},
		{"may not create gateways", &binding.GatewayPermissionError{Err: &binding.APIError{Status: http.StatusForbidden, Resource: "/apis/x/connectgateways"}}, http.StatusBadGateway, "", "administrator can create the gateway, or grant the Connect admin role"},
		{"two bindings", &binding.DuplicateBindingError{Network: "net-b", Bindings: []string{"b1", "b2"}}, http.StatusConflict, "", "b1, b2"},
		{"not ready in time", &binding.UnavailableError{Message: "timed out waiting for ConnectNetworkBinding b approval"}, http.StatusNotImplemented, "", "timed out"},
		{"permission denied", &binding.APIError{Status: http.StatusForbidden, Resource: "/apis/x/connectnetworkbindings"}, http.StatusBadGateway, "", "lacks permission"},
		{"validation", &binding.ValidationError{Method: "POST", Resource: "/x", Reason: "Invalid", Fields: []string{"spec.gatewayRef"}}, http.StatusBadGateway, "", "spec.gatewayRef"},
	}
	for _, tt := range refusals {
		e.control.bindErrs["net-b"] = tt.err
		_, err := e.d.Join(ctx, testProject, "net-b", localapi.JoinOptions{})
		if !errors.As(err, &api) || api.Status != tt.status || api.Code != tt.code || !strings.Contains(api.Message, tt.text) {
			t.Errorf("Join, %s: %v (%+v)", tt.name, err, api)
		}
		if _, err := e.d.Setup(ctx, testProject, "net-b", ""); !errors.As(err, &api) || api.Status != tt.status || api.Code != tt.code {
			t.Errorf("Setup, %s: %v", tt.name, err)
		}
		if got := e.status("net-b"); got.Network != "" {
			t.Errorf("Join, %s: a refused join left %+v", tt.name, got)
		}
	}

	e.resolver.withdraw("net-a", &binding.NotReadyError{Binding: "binding-x", Condition: "Ready", Status: "False", Reason: "PolicyDenied"})
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{}); !errors.As(err, &api) || api.Status != http.StatusConflict || !strings.Contains(api.Message, "PolicyDenied") {
		t.Errorf("Join of a binding that is not ready: %v", err)
	}
	e.resolver.withdraw("net-a", &binding.APIError{Status: http.StatusForbidden, Resource: "/x"})
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{}); apiCode(err) != localapi.CodeCredentialsRequired {
		t.Errorf("Join with a refused login: %v", err)
	}

	if _, err := e.d.Down(ctx, testProject); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{}); apiCode(err) != localapi.CodeProjectDown {
		t.Errorf("Join while down: %v", err)
	}
}

func TestJoinThatFailsIsTakenBack(t *testing.T) {
	e := newEnv(t)
	e.up()
	iface := e.network(testPlan("net-a", 1))
	// The gateway advertises a route the plan, and so the approval, lacks.
	e.tunnels.advertise(iface, netip.MustParsePrefix("fd99::/64"))
	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusBadGateway || !strings.Contains(api.Message, "fd99::/64 is outside the approved routes") {
		t.Fatalf("Join: %v", err)
	}
	if got := e.status("net-a"); got.Network != "" {
		t.Errorf("the failed join kept its intent: %+v", got)
	}
	if e.helper.session(iface) != nil {
		t.Error("the failed join left a helper session open")
	}
}

func TestTwoNetworksFailIndependently(t *testing.T) {
	e := newEnv(t)
	e.up()
	a, b := e.network(testPlan("net-a", 1)), e.network(testPlan("net-b", 2))
	e.join("net-a")
	e.join("net-b")
	if a == b || e.helper.session(a) == nil || e.helper.session(b) == nil {
		t.Fatal("each network needs its own helper session")
	}
	sessionB := e.helper.session(b)

	// net-a's gateway starts advertising a route outside the approval, and
	// its session ends. Every retry is refused by the helper.
	e.tunnels.advertise(a, netip.MustParsePrefix("fd99::/64"))
	e.tunnels.fail(a, connect.ErrReplaced)
	eventually(t, "net-a to be refused", func() bool {
		return e.status("net-a").LastErrorStage == stageApply
	})
	eventually(t, "net-a to retry", func() bool { return e.tunnels.started(a) >= 4 })
	got := e.status("net-a")
	if got.State != localapi.StateReconnecting || got.Connected || !got.Running || !got.DesiredAttached ||
		!strings.Contains(got.LastError, "outside the approved routes") || got.AssignedAddress != "" {
		t.Errorf("net-a status %+v", got)
	}
	// The refused network left nothing applied.
	if s := e.helper.session(a); s != nil && s.isApplied() {
		t.Error("a refused network is applied")
	}

	// The daemon and net-b carry on untouched.
	if other := e.status("net-b"); other.State != localapi.StateConnected || !other.Connected || e.tunnels.started(b) != 1 || e.helper.session(b) != sessionB {
		t.Errorf("net-b was disturbed: %+v, %d tunnels", other, e.tunnels.started(b))
	}
	if e.resolver.refreshed() == 0 {
		t.Error("a failed attachment did not ask the watch to re-read the binding")
	}

	// Once the gateway behaves, net-a comes back by itself.
	e.tunnels.advertise(a)
	e.waitState("net-a", localapi.StateConnected)
	if got := e.status("net-a"); got.LastError != "" || got.LastErrorStage != "" {
		t.Errorf("a recovered network still reports an error: %+v", got)
	}
}

func TestPlanChangeRestartsOnlyThatNetwork(t *testing.T) {
	e := newEnv(t)
	e.up()
	planA := testPlan("net-a", 1)
	a, b := e.network(planA), e.network(testPlan("net-b", 2))
	e.join("net-a")
	e.join("net-b")

	// A change that leaves the session alone, such as the placement,
	// restarts nothing.
	withDNS := planA
	withDNS.Placement = "placement-2"
	e.resolver.set(withDNS)
	eventually(t, "the informational change to arrive", func() bool {
		e.d.mu.Lock()
		a := e.d.projects[testProject].attachments["net-a"]
		e.d.mu.Unlock()
		return a.snapshot().plan.Placement == "placement-2"
	})
	if e.tunnels.started(a) != 1 {
		t.Fatalf("an informational change restarted the tunnel %d times", e.tunnels.started(a)-1)
	}

	// New routes are a new attachment: a new helper session and tunnel.
	changed := withDNS
	changed.AllowedRoutes = prefixes("fd20:db8:1::/48", "fd20:db8:1f::/48")
	approval, _ := approvalFor(a, changed, nil, nil)
	e.helper.approve(approval)
	e.resolver.set(changed)
	eventually(t, "net-a to restart with the new routes", func() bool {
		got := e.status("net-a")
		return e.tunnels.started(a) == 2 && got.State == localapi.StateConnected && len(got.Routes) == 2
	})
	if got := e.tunnels.config(a).AllowedRoutes; !slices.Equal(got, changed.AllowedRoutes) {
		t.Errorf("restarted with routes %v", got)
	}
	if e.helper.opened(a) != 2 || e.tunnels.started(b) != 1 || e.helper.opened(b) != 1 {
		t.Errorf("sessions opened: net-a %d (want 2), net-b %d (want 1)", e.helper.opened(a), e.helper.opened(b))
	}
	// The old session was cleared and closed before the new one opened.
	calls := e.helper.calls()
	if clear, reopen := slices.Index(calls, "close "+a), lastIndex(calls, "open "+a); clear < 0 || reopen < clear {
		t.Errorf("helper calls %q", calls)
	}
}

// TestDNSSuffixChangeReopensTheSession: the helper sets up private DNS from
// the approval a session opened under, so a plan that changes only the DNS
// suffix closes the session, which withdraws the old DNS, and opens one
// under the new approval. Status reports the DNS the approval sets up, and
// the binding's own when the host does not have it.
func TestDNSSuffixChangeReopensTheSession(t *testing.T) {
	e := newEnv(t)
	e.up()
	resolver := netip.MustParseAddr("fd20:db8:1::53")
	plan := testPlan("net-a", 1)
	plan.DNS = &binding.DNS{Resolver: resolver, Domains: []string{"old.internal"}}
	a := e.network(plan)
	b := e.network(testPlan("net-b", 2))
	e.join("net-a")
	e.join("net-b")
	first := e.status("net-a")
	if first.Resolver == nil || first.Resolver.Suffix != "old.internal" || first.RequestedResolver != nil {
		t.Fatalf("first status %+v", first)
	}
	withSuffix := func(suffix string) binding.Plan {
		next := plan
		next.DNS = &binding.DNS{Resolver: resolver, Domains: []string{suffix}}
		return next
	}
	sessionDNS := func() []string {
		if s := e.helper.session(a); s != nil && s.approval.DNS != nil {
			return s.approval.DNS.Domains
		}
		return nil
	}

	// Approved: the old session is cleared and closed, and a new one opens
	// with the new suffix.
	approved := withSuffix("new.internal")
	approval, _ := approvalFor(a, approved, nil, nil)
	e.helper.approve(approval)
	e.resolver.set(approved)
	eventually(t, "net-a to reopen with the new suffix", func() bool {
		got := e.status("net-a")
		return e.helper.opened(a) == 2 && got.State == localapi.StateConnected &&
			got.Resolver != nil && got.Resolver.Suffix == "new.internal"
	})
	if got := sessionDNS(); !slices.Equal(got, []string{"new.internal"}) {
		t.Errorf("the new session sets up DNS for %v", got)
	}
	calls := e.helper.calls()
	if clear, closed, reopen := slices.Index(calls, "clear "+a), slices.Index(calls, "close "+a), lastIndex(calls, "open "+a); clear < 0 || closed < clear || reopen < closed {
		t.Errorf("helper calls %q", calls)
	}
	if got := e.status("net-a"); got.RequestedResolver != nil || got.Warnings != nil {
		t.Errorf("approved status %+v", got)
	}
	if e.helper.opened(b) != 1 || e.tunnels.started(b) != 1 {
		t.Error("a DNS change of net-a disturbed net-b")
	}

	// Not approved: the exact approval still covers the network, with the
	// suffix it was approved with, so a new session would change nothing
	// and the session stays. Status tells the two suffixes apart.
	e.resolver.set(withSuffix("third.internal"))
	eventually(t, "the unapproved suffix to show as requested", func() bool {
		got := e.status("net-a")
		return got.RequestedResolver != nil && got.RequestedResolver.Suffix == "third.internal"
	})
	got := e.status("net-a")
	if got.State != localapi.StateConnected || got.Resolver == nil || got.Resolver.Suffix != "new.internal" ||
		*got.RequestedResolver != (localapi.Resolver{Host: "fd20:db8:1::53/128", Suffix: "third.internal"}) ||
		len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "third.internal") || !strings.Contains(got.Warnings[0], "new.internal") {
		t.Errorf("unapproved status %+v", got)
	}
	if e.helper.opened(a) != 2 || !slices.Equal(sessionDNS(), []string{"new.internal"}) {
		t.Errorf("an unapproved suffix reopened the session: %d opens, DNS %v", e.helper.opened(a), sessionDNS())
	}

	// Approved, but the helper cannot set it up: the approval sets up the
	// requested DNS and the helper's warning says the host lacks it.
	e.helper.mu.Lock()
	e.helper.warning = "private DNS is not set up: resolvectl failed"
	e.helper.mu.Unlock()
	failing := withSuffix("fourth.internal")
	approval, _ = approvalFor(a, failing, nil, nil)
	e.helper.approve(approval)
	e.resolver.set(failing)
	eventually(t, "net-a to reopen with the approved suffix and the warning", func() bool {
		got := e.status("net-a")
		return e.helper.opened(a) == 3 && got.State == localapi.StateConnected && len(got.Warnings) == 1 &&
			got.Resolver != nil && got.Resolver.Suffix == "fourth.internal"
	})
	failed := e.status("net-a")
	if failed.RequestedResolver == nil || failed.RequestedResolver.Suffix != "fourth.internal" ||
		!strings.Contains(failed.Warnings[0], "resolvectl failed") {
		t.Errorf("failed apply status %+v", failed)
	}
}

// TestDNSSuffixApprovedAfterTheChange: a suffix the helper holds no approval
// for leaves the session as it is, and an approval that comes later, with no
// binding event, reopens the session with the new suffix and clears the
// warning.
func TestDNSSuffixApprovedAfterTheChange(t *testing.T) {
	t.Run("recheck", func(t *testing.T) { testDNSSuffixApprovedAfterTheChange(t, false) })
	// With an hour between rechecks, only the join can pick up the approval.
	t.Run("join", func(t *testing.T) { testDNSSuffixApprovedAfterTheChange(t, true) })
}

func testDNSSuffixApprovedAfterTheChange(t *testing.T, slow bool) {
	e := newEnv(t)
	if slow {
		e.d.Close()
		e.backoff = Backoff{Initial: time.Hour, Max: time.Hour}
		e.start()
	}
	e.up()
	resolver := netip.MustParseAddr("fd20:db8:1::53")
	plan := testPlan("net-a", 1)
	plan.DNS = &binding.DNS{Resolver: resolver, Domains: []string{"old.internal"}}
	a := e.network(plan)
	e.join("net-a")
	next := plan
	next.DNS = &binding.DNS{Resolver: resolver, Domains: []string{"new.internal"}}
	e.resolver.set(next)
	eventually(t, "the unapproved suffix to show as requested", func() bool {
		got := e.status("net-a")
		return got.RequestedResolver != nil && got.RequestedResolver.Suffix == "new.internal" && len(got.Warnings) == 1
	})
	if got := e.status("net-a"); got.Resolver == nil || got.Resolver.Suffix != "old.internal" || e.helper.opened(a) != 1 {
		t.Fatalf("unapproved status %+v, %d opens", got, e.helper.opened(a))
	}

	approval, _ := approvalFor(a, next, nil, nil)
	e.helper.approve(approval)
	e.join("net-a")
	eventually(t, "net-a to reopen with the approved suffix", func() bool {
		got := e.status("net-a")
		return e.helper.opened(a) == 2 && got.State == localapi.StateConnected &&
			got.Resolver != nil && got.Resolver.Suffix == "new.internal"
	})
	if got := e.status("net-a"); got.RequestedResolver != nil || got.Warnings != nil {
		t.Errorf("approved status %+v", got)
	}
}

// TestDNSStatus covers the private DNS an attached network reports when the
// helper's approval differs from the binding in ways a session change does
// not reach.
func TestDNSStatus(t *testing.T) {
	resolver := netip.MustParseAddr("fd20:db8:1::53")
	dns := func(suffix string) *binding.DNS { return &binding.DNS{Resolver: resolver, Domains: []string{suffix}} }
	withDNS := func(d *binding.DNS) *binding.Plan {
		plan := testPlan("net-a", 1)
		plan.DNS = d
		return &plan
	}
	unrouted := withDNS(&binding.DNS{Resolver: netip.MustParseAddr("fd99::53"), Domains: []string{"vpc.internal"}})
	tests := []struct {
		name      string
		s         snapshot
		active    string
		requested string
		warning   string
	}{
		{"applied", snapshot{plan: withDNS(dns("vpc.internal")), dns: dns("vpc.internal"), dnsKnown: true}, "vpc.internal", "", ""},
		{"no DNS anywhere", snapshot{plan: withDNS(nil), dnsKnown: true}, "", "", ""},
		{"empty domains are no DNS", snapshot{plan: withDNS(&binding.DNS{Resolver: resolver}), dnsKnown: true}, "", "", ""},
		{"helper not asked", snapshot{plan: withDNS(dns("vpc.internal"))}, "vpc.internal", "vpc.internal", "could not be asked"},
		{"binding dropped DNS", snapshot{plan: withDNS(nil), dns: dns("old.internal"), dnsKnown: true}, "old.internal", "", "asks for no private DNS"},
		{"resolver the helper would refuse", snapshot{plan: unrouted, dnsKnown: true}, "", "vpc.internal", "would refuse"},
		{"not approved", snapshot{plan: withDNS(dns("vpc.internal")), dnsKnown: true}, "", "vpc.internal", "does not include it"},
	}
	a := &attachment{d: &Daemon{}, iface: InterfaceName(testProject, "net-a")}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var n localapi.Network
			a.dnsStatus(&n, tt.s)
			suffix := func(r *localapi.Resolver) string {
				if r == nil {
					return ""
				}
				return r.Suffix
			}
			if suffix(n.Resolver) != tt.active || suffix(n.RequestedResolver) != tt.requested {
				t.Errorf("resolver %q, requested %q; want %q, %q", suffix(n.Resolver), suffix(n.RequestedResolver), tt.active, tt.requested)
			}
			if tt.warning == "" && n.Warnings != nil || tt.warning != "" && (len(n.Warnings) != 1 || !strings.Contains(n.Warnings[0], tt.warning)) {
				t.Errorf("warnings %q, want one with %q", n.Warnings, tt.warning)
			}
		})
	}
}

func lastIndex(values []string, want string) int {
	for i := len(values) - 1; i >= 0; i-- {
		if values[i] == want {
			return i
		}
	}
	return -1
}

func TestWithdrawalTearsDownAndReattaches(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	a := e.network(plan)
	b := e.network(testPlan("net-b", 2))
	e.join("net-a")
	e.join("net-b")

	e.resolver.withdraw("net-a", &binding.NotReadyError{Binding: plan.Binding, Condition: "Ready", Status: "False", Reason: "PolicyDenied", Message: "no longer allowed"})
	got := e.waitState("net-a", localapi.StateInactive)
	if got.Running || got.Connected || !got.DesiredAttached || got.LastErrorStage != stageBinding ||
		!strings.Contains(got.LastError, "PolicyDenied: no longer allowed") || got.AssignedAddress != "" {
		t.Errorf("withdrawn status %+v", got)
	}
	eventually(t, "the withdrawn network to leave the host", func() bool { return e.helper.session(a) == nil })
	if calls := e.helper.calls(); !slices.Contains(calls, "clear "+a) || !slices.Contains(calls, "close "+a) {
		t.Errorf("helper calls %q", calls)
	}
	if e.tunnels.started(a) != 1 || e.status("net-b").State != localapi.StateConnected || e.tunnels.started(b) != 1 {
		t.Error("a withdrawal retried the tunnel or disturbed the other network")
	}

	// The binding returns, and the network with it.
	e.resolver.set(plan)
	back := e.waitState("net-a", localapi.StateConnected)
	if back.LastError != "" || !back.Running || e.tunnels.started(a) != 2 {
		t.Errorf("reattached status %+v after %d tunnels", back, e.tunnels.started(a))
	}
}

func TestHelperSessionLoss(t *testing.T) {
	e := newEnv(t)
	e.up()
	a := e.network(testPlan("net-a", 1))
	e.join("net-a")
	first := e.helper.session(a)

	first.end() // the helper restarted
	eventually(t, "a new helper session", func() bool {
		s := e.helper.session(a)
		return s != nil && s != first && e.status("net-a").State == localapi.StateConnected
	})
	if e.tunnels.started(a) != 2 {
		t.Errorf("%d tunnels ran, want 2: the old one must stop with its session", e.tunnels.started(a))
	}

	// While the helper stays away the attachment reports why and retries.
	e.helper.revoke(a)
	e.helper.session(a).end()
	got := e.waitState("net-a", localapi.StateApprovalRequired)
	if got.LastErrorStage != stageApproval || !got.Running || got.Connected {
		t.Errorf("status without an approval %+v", got)
	}
	approval, _ := approvalFor(a, testPlan("net-a", 1), nil, nil)
	e.helper.approve(approval)
	e.waitState("net-a", localapi.StateConnected)
}

// The gateway a join chose is saved, and a join after a leave, after a
// restart, or of a network the daemon attached without a join reuses it.
// TestJoinOfAnAttachedNetworkChecksTheGateway: a join that names another
// gateway than the attached network's binding is refused with the conflict
// a join after a plain leave answers, and changes nothing. The same
// gateway is a success.
func TestJoinOfAnAttachedNetworkChecksTheGateway(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	plan.Gateway = "gw-east"
	iface := e.network(plan)
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Gateway: "gw-east"}); err != nil {
		t.Fatal(err)
	}
	e.waitState("net-a", localapi.StateConnected)
	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Gateway: "gw-west"})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusConflict || api.Code != localapi.CodeGatewayConflict ||
		!strings.Contains(api.Message, "datumctl connect leave net-a --remove-binding") {
		t.Fatalf("Join through another gateway: %v", err)
	}
	if got := e.status("net-a"); got.State != localapi.StateConnected || got.GatewayResource != "gw-east" || e.tunnels.started(iface) != 1 {
		t.Errorf("the refused join changed the attachment: %+v, %d tunnels", got, e.tunnels.started(iface))
	}
	if joined, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Gateway: "gw-east"}); err != nil || joined.GatewayResource != "gw-east" {
		t.Errorf("Join through the same gateway: %+v, %v", joined, err)
	}
}

func TestJoinRemembersTheGateway(t *testing.T) {
	e := newEnv(t)
	e.up()
	// The binding the join creates names the chosen gateway, and so does
	// its plan.
	plan := testPlan("net-a", 1)
	plan.Gateway = "gw-east"
	e.network(plan)
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Gateway: "gw-east"}); err != nil {
		t.Fatal(err)
	}
	if calls := e.control.calls(); calls[len(calls)-1] != "ensure-binding net-a via gw-east!" {
		t.Fatalf("join asked the control plane %q", calls)
	}
	if _, err := e.d.Leave(context.Background(), testProject, "net-a", localapi.LeaveOptions{}); err != nil {
		t.Fatal(err)
	}
	e.d.Close()
	e.start()
	if _, err := e.d.Up(context.Background(), localapi.UpRequest{Project: testProject, Auth: "stored"}); err != nil {
		t.Fatal(err)
	}
	e.join("net-a")
	if calls := e.control.calls(); calls[len(calls)-1] != "ensure-binding net-a via gw-east" {
		t.Errorf("join after a leave and a restart asked %q, want the saved gateway", calls)
	}
	// Setup uses it as well.
	if _, err := e.d.Setup(context.Background(), testProject, "net-a", ""); err != nil {
		t.Fatal(err)
	}
	if calls := e.control.calls(); calls[len(calls)-1] != "ensure-binding net-a via gw-east nomeasure" {
		t.Errorf("setup asked %q", calls)
	}

	// A network attached from the saved state alone, as after an upgrade
	// from the Rust daemon, saves the gateway its binding names.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "daemon"), 0o700); err != nil {
		t.Fatal(err)
	}
	saved := `{"version":1,"projects":{"proj":{"desired_up":true,"connector":"laptop","connector_uid":"u",` +
		`"session":{"helper_path":"/usr/bin/datumctl","session":"me@example.com","api_endpoint":"https://api.example.com"},"networks":["net-c"]}}}`
	if err := os.WriteFile(filepath.Join(dir, "daemon", "connectd.json"), []byte(saved), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &env{t: t, dir: dir, resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels()}
	m.network(testPlan("net-c", 3))
	m.start()
	m.waitState("net-c", localapi.StateConnected)
	eventually(t, "the gateway to be saved", func() bool {
		data, _ := os.ReadFile(filepath.Join(dir, "daemon", "connectd.json"))
		var file fileState
		return json.Unmarshal(data, &file) == nil && file.Projects[testProject].Gateways["net-c"] == "gw-3"
	})
}

func TestRestartReattachesPersistedNetworks(t *testing.T) {
	e := newEnv(t)
	up := e.up()
	a := e.network(testPlan("net-a", 1))
	e.network(testPlan("net-b", 2))
	e.join("net-a")
	e.join("net-b")
	if _, err := e.d.Leave(context.Background(), testProject, "net-b", localapi.LeaveOptions{}); err != nil {
		t.Fatal(err)
	}
	e.d.Close()
	if e.helper.session(a) != nil {
		t.Fatal("stopping the daemon left a helper session open")
	}

	e.start()
	got := e.waitState("net-a", localapi.StateConnected)
	if got.InterfaceName != a || e.tunnels.started(a) != 2 {
		t.Errorf("restored %+v after %d tunnels", got, e.tunnels.started(a))
	}
	status, _ := e.d.Status(context.Background(), testProject)
	if len(status.Networks) != 1 || !status.Running || !status.DesiredUp || !status.Enrolled || !status.CredentialConfigured ||
		status.Connector == nil || *status.Connector != *up.Connector ||
		status.Authentication == nil || *status.Authentication != (localapi.Authentication{Kind: "oidc", Session: "me@example.com"}) {
		t.Errorf("restored project %+v", status)
	}
	if cfg := e.lastConfig(); cfg.Connector != "laptop" || cfg.Session != "me@example.com" || cfg.HelperPath != "/usr/bin/datumctl" || cfg.APIEndpoint != "https://api.example.com" {
		t.Errorf("resolver rebuilt from %+v", cfg)
	}

	// A project left down stays down across a restart and keeps its
	// networks.
	if _, err := e.d.Down(context.Background(), testProject); err != nil {
		t.Fatal(err)
	}
	e.d.Close()
	e.start()
	status, _ = e.d.Status(context.Background(), testProject)
	want := localapi.Network{Network: "net-a", Project: testProject, InterfaceName: a, DesiredAttached: true, State: localapi.StateInactive}
	if status.Running || status.DesiredUp || len(status.Networks) != 1 || !sameNetwork(status.Networks[0], want) || status.Connector == nil {
		t.Errorf("down project after restart %+v", status)
	}
	if e.tunnels.started(a) != 2 {
		t.Error("a project that is down attached a network")
	}
	// Up brings the saved networks back with the saved login.
	if _, err := e.d.Up(context.Background(), localapi.UpRequest{Project: testProject, Auth: "stored"}); err != nil {
		t.Fatal(err)
	}
	e.waitState("net-a", localapi.StateConnected)
}

func TestDownStopsEverythingAndKeepsTheNetworks(t *testing.T) {
	e := newEnv(t)
	e.up()
	a, b := e.network(testPlan("net-a", 1)), e.network(testPlan("net-b", 2))
	e.join("net-a")
	e.join("net-b")
	status, err := e.d.Down(context.Background(), testProject)
	if err != nil {
		t.Fatal(err)
	}
	if status.Running || status.DesiredUp || len(status.Networks) != 2 {
		t.Fatalf("status after down %+v", status)
	}
	for _, n := range status.Networks {
		if n.Running || n.Connected || !n.DesiredAttached || n.State != localapi.StateInactive {
			t.Errorf("network after down %+v", n)
		}
	}
	if e.helper.session(a) != nil || e.helper.session(b) != nil {
		t.Error("down left a helper session open")
	}
}

func TestLeaveCleansUp(t *testing.T) {
	e := newEnv(t)
	e.up()
	a, b := e.network(testPlan("net-a", 1)), e.network(testPlan("net-b", 2))
	e.join("net-a")
	e.join("net-b")

	before := len(e.control.calls())
	result, err := e.d.Leave(context.Background(), testProject, "net-a", localapi.LeaveOptions{})
	if err != nil || result.BindingRemoved || !result.IntentCleared || !result.BindingKept || result.BindingNotRemoved != "" {
		t.Fatalf("Leave: %+v, %v", result, err)
	}
	// A plain leave keeps the binding: nothing is asked of the control plane.
	if calls := e.control.calls(); len(calls) != before {
		t.Errorf("a plain leave called the control plane: %q", calls[before:])
	}
	// Leave returns once the host holds nothing of the network.
	calls := e.helper.calls()
	if clear, closed := slices.Index(calls, "clear "+a), slices.Index(calls, "close "+a); clear < 0 || closed < clear || e.helper.session(a) != nil {
		t.Errorf("helper calls %q", calls)
	}
	if got := e.status("net-a"); got.Network != "" {
		t.Errorf("a left network is still in the status: %+v", got)
	}
	if e.status("net-b").State != localapi.StateConnected || e.helper.session(b) == nil {
		t.Error("leaving one network disturbed the other")
	}
	saved, err := os.ReadFile(filepath.Join(e.dir, "daemon", "connectd.json"))
	var file fileState
	if err != nil || json.Unmarshal(saved, &file) != nil || !slices.Equal(file.Projects[testProject].Networks, []string{"net-b"}) {
		t.Errorf("state file after leave: %s (%v)", saved, err)
	}
	// The gateway of the network left stays saved for the next join.
	if got := file.Projects[testProject].Gateways["net-a"]; got == "" {
		t.Errorf("the gateway of a network left was forgotten: %s", saved)
	}
	// Leaving again, or a network never joined, is not an error. With no
	// attachment the control plane is asked: the binding of the network
	// left stays and is said to, and a network never joined has none.
	if result, err := e.d.Leave(context.Background(), testProject, "net-a", localapi.LeaveOptions{}); err != nil || result.IntentCleared || result.BindingRemoved || !result.BindingKept {
		t.Errorf("second Leave: %+v, %v", result, err)
	}
	if result, err := e.d.Leave(context.Background(), testProject, "net-z", localapi.LeaveOptions{}); err != nil || result.BindingKept {
		t.Errorf("Leave of a network never joined: %+v, %v", result, err)
	}
}

// A plain leave says the binding stays when no attachment read it, as
// after a restart whose reconnect has not got that far: the control plane
// still has it. One that is not Ready grants nothing, as for an
// attachment. While the project is down nothing can be read, so nothing is
// claimed.
func TestLeaveWithoutAnAttachmentSaysTheBindingStays(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.up()
	e.network(testPlan("net-a", 1))
	e.join("net-a")
	// The attachment is gone, as when the daemon restarted and has not
	// started it yet; the saved intent and the binding remain.
	e.d.mu.Lock()
	a := e.d.projects[testProject].attachments["net-a"]
	delete(e.d.projects[testProject].attachments, "net-a")
	e.d.mu.Unlock()
	a.stop()
	result, err := e.d.Leave(ctx, testProject, "net-a", localapi.LeaveOptions{})
	if err != nil || !result.IntentCleared || !result.BindingKept {
		t.Errorf("Leave without an attachment: %+v, %v", result, err)
	}

	e.resolver.withdraw("net-b", &binding.NotReadyError{Binding: "b", Reason: "waiting for the gateway"})
	if result, err := e.d.Leave(ctx, testProject, "net-b", localapi.LeaveOptions{}); err != nil || result.BindingKept {
		t.Errorf("Leave of a binding not Ready: %+v, %v", result, err)
	}

	if _, err := e.d.Down(ctx, testProject); err != nil {
		t.Fatal(err)
	}
	if result, err := e.d.Leave(ctx, testProject, "net-a", localapi.LeaveOptions{}); err != nil || result.BindingKept {
		t.Errorf("Leave while down: %+v, %v", result, err)
	}
}

// A join after a plain leave reuses the binding that stayed: it is not
// created again.
func TestJoinAfterLeaveReusesTheBinding(t *testing.T) {
	e := newEnv(t)
	e.up()
	e.network(testPlan("net-a", 1))
	e.join("net-a")
	if _, err := e.d.Leave(context.Background(), testProject, "net-a", localapi.LeaveOptions{}); err != nil {
		t.Fatal(err)
	}
	if !e.control.bindings["net-a"] {
		t.Fatal("a plain leave removed the binding")
	}
	e.join("net-a")
	if calls := e.control.calls(); calls[len(calls)-1] != "ensure-binding net-a via gw-1" || slices.Contains(calls, "remove-binding net-a") {
		t.Errorf("control plane calls %q", calls)
	}
	e.waitState("net-a", localapi.StateConnected)
}

// A plain leave of a network whose binding the control plane withdrew does
// not say a binding was kept: the daemon no longer knows of one that
// grants anything.
func TestLeaveOfAWithdrawnNetworkKeepsNothing(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	e.network(plan)
	e.join("net-a")
	e.resolver.withdraw("net-a", binding.ErrBindingNotFound)
	e.waitState("net-a", localapi.StateInactive)
	result, err := e.d.Leave(context.Background(), testProject, "net-a", localapi.LeaveOptions{})
	if err != nil || !result.IntentCleared || result.BindingKept {
		t.Errorf("Leave of a withdrawn network: %+v, %v", result, err)
	}
}

func TestLeaveDeletesTheBindingWhenAsked(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.up()
	e.network(testPlan("net-a", 1))
	e.join("net-a")
	remove := localapi.LeaveOptions{RemoveBinding: true}

	// A binding that changed in between is not deleted, and leave says so:
	// the device left, the binding stayed, and why. The local side is gone
	// already, as the Rust daemon orders it.
	e.control.removeErr = fmt.Errorf("%w: b", binding.ErrBindingChanged)
	result, err := e.d.Leave(ctx, testProject, "net-a", remove)
	if err != nil || !result.IntentCleared || result.BindingRemoved || result.BindingKept || !strings.Contains(result.BindingNotRemoved, "Run leave again") {
		t.Errorf("Leave of a changed binding: %+v, %v", result, err)
	}
	if got := e.status("net-a"); got.Network != "" {
		t.Errorf("a failed delete kept the attachment: %+v", got)
	}
	e.control.removeErr = &binding.OwnershipError{Resource: "connectnetworkbindings/b", Reason: "it belongs to another Connector"}
	if result, err := e.d.Leave(ctx, testProject, "net-a", remove); err != nil || result.BindingRemoved || !strings.Contains(result.BindingNotRemoved, "another Connector") {
		t.Errorf("Leave of another Connector's binding: %+v, %v", result, err)
	}
	e.control.removeErr = nil
	if result, err := e.d.Leave(ctx, testProject, "net-a", remove); err != nil || !result.BindingRemoved || result.IntentCleared || result.BindingNotRemoved != "" || result.BindingKept {
		t.Errorf("Leave after the conflict cleared: %+v, %v", result, err)
	}
	// A removal of an attached network never says the binding was kept.
	e.join("net-a")
	if result, err := e.d.Leave(ctx, testProject, "net-a", remove); err != nil || !result.BindingRemoved || result.BindingKept {
		t.Errorf("Leave --remove-binding of an attached network: %+v, %v", result, err)
	}

	// While the project is down nothing is deleted, as in the Rust daemon,
	// but the local leave goes ahead and the result says the binding stayed
	// and why.
	e.network(testPlan("net-b", 2))
	e.join("net-b")
	if _, err := e.d.Down(ctx, testProject); err != nil {
		t.Fatal(err)
	}
	before := len(e.control.calls())
	result, err = e.d.Leave(ctx, testProject, "net-b", remove)
	if err != nil || result.BindingRemoved || !result.IntentCleared || !strings.Contains(result.BindingNotRemoved, "not connected") || result.BindingKept {
		t.Errorf("Leave while down: %+v, %v", result, err)
	}
	if calls := e.control.calls(); len(calls) != before {
		t.Errorf("Leave while down called the control plane: %q", calls[before:])
	}
	if !e.control.bindings["net-b"] {
		t.Error("the binding of a leave while down is gone")
	}
	// A plain leave keeps the binding by choice: nothing to report.
	if result, err := e.d.Leave(ctx, testProject, "net-b", localapi.LeaveOptions{}); err != nil || result.BindingNotRemoved != "" {
		t.Errorf("plain Leave while down: %+v, %v", result, err)
	}
}

func TestStatusShapes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if status, err := e.d.Status(ctx, "unknown"); err != nil || status.Networks != nil || status.Running || status.Connector != nil {
		t.Errorf("unknown project %+v, %v", status, err)
	}
	e.up()
	plan := testPlan("net-a", 1)
	plan.AllowedRoutes = prefixes("fd20:db8:1::/48", "fd53::53/128")
	plan.DNS = &binding.DNS{Resolver: netip.MustParseAddr("fd53::53"), Domains: []string{"datum.internal"}}
	a := e.network(plan)

	// Attaching: the tunnel has not come up yet.
	hold := make(chan struct{})
	e.tunnels.setHold(a, hold)
	e.d.joinWait = 1 // answer at once with the attachment still connecting
	attaching := e.join("net-a")
	want := localapi.Network{
		Network: "net-a", Project: testProject, BindingName: plan.Binding, GatewayResource: "gw-1",
		Authority: plan.Authority, InterfaceName: a, MTU: 1280,
		DesiredAttached: true, Running: true, State: localapi.StateReconnecting,
	}
	if !sameNetwork(attaching, want) || attaching.Resolver != nil {
		t.Errorf("attaching\n got %+v\nwant %+v", attaching, want)
	}

	// Attached, with the helper's warning about DNS it could not set up.
	e.helper.mu.Lock()
	e.helper.warning = "hostdns: host DNS setup is not supported on this machine: no resolvectl; to use private DNS, configure the host's resolver by hand to send queries for datum.internal to [fd53::53]:53"
	e.helper.mu.Unlock()
	close(hold)
	attached := e.waitState("net-a", localapi.StateConnected)
	if !attached.Connected || attached.AssignedAddress != "fd20:db8:1::6:0:1" || attached.Transport != "h3" ||
		!slices.Equal(attached.Routes, []string{"fd20:db8:1::/48", "fd53::53/128"}) ||
		attached.Resolver == nil || *attached.Resolver != (localapi.Resolver{Host: "fd53::53/128", Suffix: "datum.internal"}) ||
		len(attached.Warnings) != 1 || !strings.Contains(attached.Warnings[0], "configure the host's resolver by hand") ||
		attached.LastError != "" {
		t.Errorf("attached %+v", attached)
	}

	// Down with the last error: the tunnel ended and the retries fail.
	e.tunnels.setHold(a, nil)
	e.tunnels.advertise(a, netip.MustParsePrefix("fd99::/64"))
	e.tunnels.fail(a, connect.ErrRevoked)
	eventually(t, "the failure to show", func() bool { return e.status("net-a").LastErrorStage == stageApply })
	down := e.status("net-a")
	if down.State != localapi.StateReconnecting || down.Connected || !down.Running || down.AssignedAddress != "" ||
		down.Routes != nil || down.Warnings != nil || down.Resolver != nil || down.LastError == "" {
		t.Errorf("down %+v", down)
	}

	// Setup required: the approval is gone.
	e.helper.revoke(a)
	needs := e.waitState("net-a", localapi.StateApprovalRequired)
	if needs.LastErrorStage != stageApproval || !strings.Contains(needs.LastError, "no administrator approval") || needs.Connected {
		t.Errorf("setup required %+v", needs)
	}

	// Withdrawn, with the reason.
	e.resolver.withdraw("net-a", binding.ErrStale)
	withdrawn := e.waitState("net-a", localapi.StateInactive)
	if withdrawn.Running || withdrawn.LastErrorStage != stageBinding || !strings.Contains(withdrawn.LastError, "could not be re-read") {
		t.Errorf("withdrawn %+v", withdrawn)
	}
}

func TestSetup(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.d.Setup(ctx, testProject, "net-a", ""); apiCode(err) != localapi.CodeProjectNotConfigured {
		t.Errorf("Setup before up: %v", err)
	}
	e.up()
	if _, err := e.d.Setup(ctx, testProject, "net-a", ""); apiCode(err) != localapi.CodeNetworkNotFound {
		t.Errorf("Setup without a binding: %v", err)
	}
	plan := testPlan("net-a", 1)
	plan.AllowedRoutes = prefixes("fd20:db8:1::/48", "fd53::53/128")
	plan.DNS = &binding.DNS{Resolver: netip.MustParseAddr("fd53::53"), Domains: []string{"datum.internal"}}
	e.resolver.set(plan)
	iface := InterfaceName(testProject, "net-a")

	got, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Network != "net-a" || got.GatewayResource != "gw-1" || got.ApprovalAction != localapi.ActionAdd ||
		got.HelperSocket != "/var/lib/datum-connect-network-1000/connectd.sock" || got.HelperConfig.AllowedUID != testUID ||
		!got.HelperConfig.ManagedPolicy.ClientOnly || got.HelperConfig.ManagedPolicy.InterfacePrefix != "dc" {
		t.Errorf("plan %+v", got)
	}
	display := localapi.InterfaceApproval{
		InterfaceName: iface, AssignedAddress: plan.AllowedAddress, PeerAddress: netip.MustParsePrefix("fc00::1/128"),
		MTU: 1280, Routes: plan.AllowedRoutes,
	}
	if got.Approval.InterfaceName != display.InterfaceName || got.Approval.AssignedAddress != display.AssignedAddress ||
		got.Approval.PeerAddress != display.PeerAddress || got.Approval.MTU != display.MTU ||
		!slices.Equal(got.Approval.Routes, display.Routes) || len(got.Approval.AdvertiseRoutes) != 0 {
		t.Errorf("displayed approval %+v", got.Approval)
	}

	// The helper approval is a document `connect-network-helper approve`
	// accepts. With nothing held, it is the one-time policy for this
	// network's ranges alone, with its DNS domain, and no network of its
	// own: the policy grants this one whole.
	const document = `{"version":1,"allowed_uid":1000,"networks":[],"policy":{"address_ranges":["fd20:db8:1::6:0:0/96"],` +
		`"minimum_address_prefix":96,"route_ranges":["fd20:db8:1::/48","fd53::53/128"],"minimum_route_prefix":48,"maximum_routes_per_attachment":32,` +
		`"minimum_mtu":1280,"maximum_mtu":1500,"maximum_active_attachments":8,"dns_domains":["datum.internal"]}}`
	if string(got.HelperApproval) != document {
		t.Errorf("helper approval\n got %s\nwant %s", got.HelperApproval, document)
	}
	if _, err := helper.ParseConfig(got.HelperApproval); err != nil {
		t.Fatalf("the helper refuses the approval document: %v", err)
	}
	exact, err := approvalFor(iface, plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	approved := helper.Config{Networks: []helper.Approval{exact}}

	tests := []struct {
		name    string
		held    func(a helper.Approval) *helper.Approval
		inspect error
		action  string
		changes []string
	}{
		{name: "helper unreachable", inspect: errors.New("no such file"), action: localapi.ActionInstall},
		{name: "helper of another protocol", inspect: helper.ErrVersion, action: localapi.ActionUpgrade},
		{name: "exactly this approval", held: func(a helper.Approval) *helper.Approval { return &a }, action: localapi.ActionUnchanged},
		{name: "a wider approval", held: func(a helper.Approval) *helper.Approval {
			a.AddressPrefixes, a.Routes, a.MTU = prefixes("fd20:db8::/32"), prefixes("fd20:db8::/32", "fd53::/64"), 1400
			return &a
		}, action: localapi.ActionUnchanged},
		{name: "no DNS approved", held: func(a helper.Approval) *helper.Approval { a.DNS = nil; return &a },
			action: localapi.ActionReplace, changes: []string{"private DNS"}},
		{name: "other routes and address", held: func(a helper.Approval) *helper.Approval {
			a.AddressPrefixes, a.Routes, a.DNS = prefixes("fd20:db8:2::6:0:0/96"), prefixes("fd20:db8:1::/48"), nil
			return &a
		}, action: localapi.ActionReplace, changes: []string{"local address", "routes", "private DNS"}},
	}
	for _, tt := range tests {
		e.helper.revoke(iface)
		e.helper.inspectErr = tt.inspect
		if tt.held != nil {
			e.helper.approve(*tt.held(approved.Networks[0]))
		}
		got, err := e.d.Setup(ctx, testProject, "net-a", "")
		if err != nil || got.ApprovalAction != tt.action || !slices.Equal(got.ApprovalChanges, tt.changes) {
			t.Errorf("%s: action %q changes %q (%v), want %q %q", tt.name, got.ApprovalAction, got.ApprovalChanges, err, tt.action, tt.changes)
		}
	}
	e.helper.inspectErr = nil

	// An interactive join asks for the approved DNS to match the plan's. A
	// script joins without it.
	e.helper.revoke(iface)
	without := approved.Networks[0]
	without.DNS = nil
	e.helper.approve(without)
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Errorf("interactive join without the DNS approval: %v", err)
	}
	if joined, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{}); err != nil || joined.State != localapi.StateConnected {
		t.Errorf("scripted join without the DNS approval: %+v, %v", joined, err)
	}

	// A plan the helper could never approve says so instead of a plan.
	public := testPlan("net-c", 3)
	public.AllowedRoutes = prefixes("2001:db8::/32")
	e.resolver.set(public)
	var api *localapi.Error
	if _, err := e.d.Setup(ctx, testProject, "net-c", ""); !errors.As(err, &api) || api.Status != http.StatusBadRequest || !strings.Contains(api.Message, "unique local") {
		t.Errorf("Setup of a plan with a public route: %v", err)
	}
}

func TestOneSessionPerGateway(t *testing.T) {
	e := newEnv(t)
	e.up()
	a := e.network(testPlan("net-a", 1))
	shared := testPlan("net-b", 2)
	shared.Authority = "gw-1.connect.example.com"
	b := e.network(shared)
	e.join("net-a")

	_, err := e.d.Join(context.Background(), testProject, "net-b", localapi.JoinOptions{})
	var api *localapi.Error
	if !errors.As(err, &api) || !strings.Contains(api.Message, "one session per Connector") || !strings.Contains(api.Message, "proj/net-a") {
		t.Fatalf("Join on a gateway already in use: %v", err)
	}
	if e.helper.opened(b) != 0 || e.tunnels.started(b) != 0 || e.status("net-a").State != localapi.StateConnected {
		t.Error("the second network reached the helper or disturbed the first")
	}
	// Leaving the first frees the gateway for the second.
	if _, err := e.d.Leave(context.Background(), testProject, "net-a", localapi.LeaveOptions{}); err != nil {
		t.Fatal(err)
	}
	if joined := e.join("net-b"); joined.State != localapi.StateConnected || e.helper.session(a) != nil {
		t.Errorf("join after the gateway was freed: %+v", joined)
	}
}

func TestUp(t *testing.T) {
	ctx := context.Background()
	t.Run("request fields", func(t *testing.T) {
		e := newEnv(t)
		tests := []struct {
			name    string
			request localapi.UpRequest
			code    string
			status  int
		}{
			{"no login at all", localapi.UpRequest{Project: testProject, Auth: "auto"}, localapi.CodeCredentialsRequired, http.StatusBadRequest},
			{"stored without a saved login", localapi.UpRequest{Project: testProject, Auth: "stored", Session: testSession}, localapi.CodeCredentialsRequired, http.StatusBadRequest},
			{"oidc without a session", localapi.UpRequest{Project: testProject, Auth: "oidc"}, localapi.CodeCredentialsRequired, http.StatusBadRequest},
			{"missing credentials file", localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: "/nonexistent/sa.json"}, "", http.StatusBadRequest},
			{"session the resolver refuses", localapi.UpRequest{Project: testProject, Auth: "auto", Session: &localapi.DatumctlSession{Session: "s", APIEndpoint: "https://api.example.com"}}, "", http.StatusBadRequest},
		}
		for _, tt := range tests {
			_, err := e.d.Up(ctx, tt.request)
			var api *localapi.Error
			if !errors.As(err, &api) || api.Code != tt.code || api.Status != tt.status {
				t.Errorf("%s: %v, want code %q status %d", tt.name, err, tt.code, tt.status)
			}
		}
		if status, _ := e.d.Status(ctx, testProject); status.Running || status.DesiredUp {
			t.Errorf("a refused up connected the project: %+v", status)
		}
	})

	t.Run("default name, saved login and override", func(t *testing.T) {
		e := newEnv(t)
		status, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", Session: testSession})
		if err != nil {
			t.Fatal(err)
		}
		key, err := hex.DecodeString(status.Connector.PublicKey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			t.Fatalf("public key %q", status.Connector.PublicKey)
		}
		if want := binding.ConnectorName(key); status.Connector.Name != want || e.lastConfig().Connector != want {
			t.Errorf("Connector %q, resolver for %q, want the key's name %q", status.Connector.Name, e.lastConfig().Connector, want)
		}
		if !status.Running || !status.DesiredUp || !status.Enrolled || !status.CredentialConfigured || status.Connector.UID != "uid-1" {
			t.Errorf("status %+v %+v", status, status.Connector)
		}
		if !slices.Equal(e.control.calls(), []string{"ensure-connector " + binding.ConnectorName(key)}) {
			t.Errorf("first up asked the control plane %q, want the Connector created", e.control.calls())
		}

		// auto keeps the saved login even when the caller offers another.
		other := &localapi.DatumctlSession{HelperPath: "/usr/bin/datumctl", Session: "other@example.com", APIEndpoint: "https://api.example.com"}
		status, err = e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", Session: other})
		if err != nil || status.Authentication.Session != "me@example.com" {
			t.Errorf("auto with a saved login: %+v, %v", status.Authentication, err)
		}
		// An enrolled device is only re-read, never created again.
		if calls := e.control.calls(); calls[len(calls)-1] != "refresh-connector "+binding.ConnectorName(key) {
			t.Errorf("second up asked the control plane %q", calls)
		}
		// oidc replaces it. The enrolled name stays: renaming is refused, as
		// the Rust daemon refuses it.
		_, err = e.d.Up(ctx, localapi.UpRequest{Project: testProject, Name: "laptop", Auth: "oidc", Session: other})
		var api *localapi.Error
		if !errors.As(err, &api) || api.Status != http.StatusConflict || !strings.Contains(api.Message, "Renaming an enrolled Connector is not supported") {
			t.Errorf("rename of an enrolled Connector: %v", err)
		}
		status, err = e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "oidc", Session: other})
		if err != nil || status.Authentication.Session != "other@example.com" || status.Connector.Name != binding.ConnectorName(key) ||
			status.Connector.PublicKey != hex.EncodeToString(key) {
			t.Errorf("oidc: %+v %+v, %v", status.Authentication, status.Connector, err)
		}
		if cfg := e.lastConfig(); cfg.Session != "other@example.com" || !slices.Equal(cfg.PublicKey, key) {
			t.Errorf("resolver built from %+v", cfg)
		}
	})

	t.Run("a new device takes the name hint", func(t *testing.T) {
		e := newEnv(t)
		status, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", NameHint: "hostname", Session: testSession})
		if err != nil || status.Connector.Name != "hostname" {
			t.Fatalf("Up with a hint: %+v, %v", status.Connector, err)
		}
		// A chosen name wins over the hint.
		e = newEnv(t)
		status, err = e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", Name: "chosen", NameHint: "hostname", Session: testSession})
		if err != nil || status.Connector.Name != "chosen" {
			t.Fatalf("Up with a name and a hint: %+v, %v", status.Connector, err)
		}
	})

	t.Run("enrollment failures", func(t *testing.T) {
		tests := []struct {
			name   string
			err    error
			status int
			code   string
			text   string
		}{
			{"name owned by another key", &binding.OwnershipError{Resource: "connectors/laptop", Reason: "x"}, http.StatusConflict, "", "Device name laptop is already owned by another Connector. Nothing was adopted."},
			{"quota", &binding.QuotaError{Resource: "/apis/x/connectors"}, http.StatusForbidden, localapi.CodeQuotaExceeded, "project quota exceeded"},
			{"no usable class", &binding.UnavailableError{Message: "expected one Ready Connect ConnectorClass advertising masque-v1; found 0"}, http.StatusNotImplemented, "", "found 0"},
			{"permission denied", &binding.APIError{Status: http.StatusForbidden, Resource: "/apis/x/connectors"}, http.StatusBadGateway, "", "lacks permission"},
			{"login refused", &binding.APIError{Status: http.StatusUnauthorized, Resource: "/apis/x/connectors"}, http.StatusForbidden, localapi.CodeCredentialsRequired, "datumctl login"},
		}
		for _, tt := range tests {
			e := newEnv(t)
			e.control.ensureErr = tt.err
			_, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Name: "laptop", Auth: "auto", Session: testSession})
			var api *localapi.Error
			if !errors.As(err, &api) || api.Status != tt.status || api.Code != tt.code || !strings.Contains(api.Message, tt.text) {
				t.Errorf("%s: %v (%+v)", tt.name, err, api)
			}
			if status, _ := e.d.Status(ctx, testProject); status.Running || status.Enrolled {
				t.Errorf("%s: a failed enrollment connected the project: %+v", tt.name, status)
			}
		}

		// A deleted Connector of an enrolled device is not created again.
		e := newEnv(t)
		e.up()
		e.control.refreshErr = fmt.Errorf("%w: laptop", binding.ErrConnectorNotFound)
		_, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", Session: testSession})
		var api *localapi.Error
		if !errors.As(err, &api) || api.Status != http.StatusBadGateway || !strings.Contains(api.Message, "no longer exists") {
			t.Errorf("up of a revoked device: %v", err)
		}
		if calls := e.control.calls(); slices.Contains(calls[1:], "ensure-connector laptop") {
			t.Errorf("a revoked device's Connector was created again: %q", calls)
		}
	})

	t.Run("a saved name without a UID is enrolled", func(t *testing.T) {
		// An earlier build saved the Connector's name and no UID. An
		// administrator has since deleted the Connector: up must not create
		// it again.
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "daemon"), 0o700); err != nil {
			t.Fatal(err)
		}
		saved := `{"version":1,"projects":{"proj":{"desired_up":false,"connector":"laptop","networks":[]}}}`
		if err := os.WriteFile(filepath.Join(dir, "daemon", "connectd.json"), []byte(saved), 0o600); err != nil {
			t.Fatal(err)
		}
		e := &env{t: t, dir: dir, resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels()}
		e.start()
		e.control.refreshErr = fmt.Errorf("%w: laptop", binding.ErrConnectorNotFound)
		_, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", Session: testSession})
		var api *localapi.Error
		if !errors.As(err, &api) || !strings.Contains(api.Message, "no longer exists") {
			t.Errorf("up of a device whose Connector was deleted: %v", err)
		}
		if calls := e.control.calls(); !slices.Equal(calls, []string{"refresh-connector laptop"}) {
			t.Errorf("up asked the control plane %q, want only a re-read", calls)
		}
		// The Connector is back with this device's key: up takes its UID.
		e.control.refreshErr = nil
		status, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", Session: testSession})
		if err != nil || status.Connector.Name != "laptop" || status.Connector.UID != "uid-1" || !status.Enrolled {
			t.Errorf("up: %+v %+v, %v", status, status.Connector, err)
		}
		if calls := e.control.calls(); slices.Contains(calls, "ensure-connector laptop") {
			t.Errorf("an enrolled device's Connector was created: %q", calls)
		}
	})

	t.Run("a device the Rust daemon enrolled keeps its identity", func(t *testing.T) {
		dir := t.TempDir()
		seed := make([]byte, ed25519.SeedSize)
		for i := range seed {
			seed[i] = byte(i)
		}
		projectDir := filepath.Join(dir, "daemon", "projects", testProject)
		if err := os.MkdirAll(projectDir, 0o755); err != nil {
			t.Fatal(err)
		}
		keyFile := filepath.Join(projectDir, "connector.key")
		if err := os.WriteFile(keyFile, seed, 0o644); err != nil {
			t.Fatal(err)
		}
		rust := `{"version":1,"projects":{"proj":{"desired_up":true,"connector":{"name":"example-laptop","uid":"u","public_key":"k"},"managed_networks":{}}},"tokens":[],"audit":[]}`
		if err := os.WriteFile(filepath.Join(dir, "daemon", "state.json"), []byte(rust), 0o600); err != nil {
			t.Fatal(err)
		}
		e := &env{t: t, dir: dir, resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels()}
		e.start()
		status, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", Session: testSession})
		if err != nil {
			t.Fatal(err)
		}
		public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if status.Connector.Name != "example-laptop" || status.Connector.PublicKey != hex.EncodeToString(public) {
			t.Errorf("Connector %+v", status.Connector)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "daemon", "state.json")); string(got) != rust {
			t.Error("the Rust daemon's state file was changed")
		}
		if runtime.GOOS != "windows" {
			if info, _ := os.Stat(keyFile); info.Mode().Perm() != 0o600 {
				t.Errorf("key file mode %v, want 0600", info.Mode().Perm())
			}
		}
	})
}

func TestStateIsPrivateAndLocked(t *testing.T) {
	e := newEnv(t)
	e.up()
	e.network(testPlan("net-a", 1))
	e.join("net-a")
	if runtime.GOOS == "windows" {
		t.Skip("modes and advisory locks are Unix's")
	}
	for path, want := range map[string]os.FileMode{
		"daemon":                             0o700,
		"daemon/connectd.json":               0o600,
		"daemon/.lock":                       0o600,
		"daemon/projects/proj":               0o700,
		"daemon/projects/proj/connector.key": 0o600,
	} {
		info, err := os.Stat(filepath.Join(e.dir, path))
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v (%v)", path, info.Mode().Perm(), want, err)
		}
	}
	// The state file names the login session and holds no secret.
	saved, _ := os.ReadFile(filepath.Join(e.dir, "daemon", "connectd.json"))
	key, _ := os.ReadFile(filepath.Join(e.dir, "daemon", "projects", "proj", "connector.key"))
	if len(key) != ed25519.SeedSize || strings.Contains(string(saved), hex.EncodeToString(key)) || !strings.Contains(string(saved), `"session": "me@example.com"`) {
		t.Errorf("state file: %s", saved)
	}
	// A second daemon on the same directory is refused.
	if _, err := New(Options{StateDir: e.dir, Helper: e.helper}); err == nil || !strings.Contains(err.Error(), "another daemon") {
		t.Errorf("second daemon on the state directory: %v", err)
	}
	if _, err := New(Options{StateDir: "relative"}); err == nil {
		t.Error("a relative state directory was accepted")
	}
}

// A join carries the consent to create a gateway to the control plane, and
// the errors that ask for it or report the wait carry their details.
func TestJoinCreateGatewayAndDetails(t *testing.T) {
	e := newEnv(t)
	e.up()
	e.network(testPlan("net-a", 1))
	ctx := context.Background()
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{CreateGateway: true}); err != nil {
		t.Fatal(err)
	}
	if calls := e.control.calls(); calls[len(calls)-1] != "ensure-binding net-a create" {
		t.Errorf("Join did not pass the consent: %q", calls)
	}

	e.control.bindErrs["net-b"] = &binding.GatewaySetupRequiredError{Network: "net-b", Gateway: "net-b"}
	_, err := e.d.Join(ctx, testProject, "net-b", localapi.JoinOptions{})
	var api *localapi.Error
	if !errors.As(err, &api) {
		t.Fatalf("Join: %v", err)
	}
	if want := (&localapi.GatewaySetupDetails{Network: "net-b", Gateway: "net-b"}); !reflect.DeepEqual(api.Details, want) {
		t.Errorf("details %+v, want %+v", api.Details, want)
	}
	if !strings.Contains(api.Message, "quota") {
		t.Errorf("message does not mention the quota: %q", api.Message)
	}

	e.control.bindErrs["net-b"] = &binding.GatewayProvisioningError{Network: "net-b", Gateway: "gw-new"}
	_, err = e.d.Join(ctx, testProject, "net-b", localapi.JoinOptions{CreateGateway: true})
	if !errors.As(err, &api) || !reflect.DeepEqual(api.Details, &localapi.GatewayProvisioningDetails{Network: "net-b", Gateway: "gw-new"}) {
		t.Errorf("provisioning details: %v", err)
	}
}

// TestReportsTheLocationTheNetworkIsServedFrom: the location the binding's
// status names is what join, status and setup report as the gateway's
// location, and one the control plane does not report is left out.
func TestReportsTheLocationTheNetworkIsServedFrom(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	plan.Location = "region-one"
	e.network(plan)

	if joined := e.join("net-a"); joined.GatewayLocation != "region-one" {
		t.Errorf("join reports location %q", joined.GatewayLocation)
	}
	e.waitState("net-a", localapi.StateConnected)
	if got := e.status("net-a"); got.GatewayLocation != "region-one" {
		t.Errorf("status reports location %q", got.GatewayLocation)
	}
	setup, err := e.d.Setup(context.Background(), testProject, "net-a", "")
	if err != nil || setup.GatewayLocation != "region-one" {
		t.Errorf("setup reports location %q, %v", setup.GatewayLocation, err)
	}

	other := newEnv(t)
	other.up()
	other.network(testPlan("net-a", 1))
	if joined := other.join("net-a"); joined.GatewayLocation != "" {
		t.Errorf("join reports location %q for a control plane that reports none", joined.GatewayLocation)
	}
}

// TestReportsWhyTheGatewayWasPicked: join and status say why the join picked
// the gateway.
func TestReportsWhyTheGatewayWasPicked(t *testing.T) {
	e := newEnv(t)
	e.up()
	e.network(testPlan("net-a", 1))
	e.control.mu.Lock()
	e.control.source = binding.GatewayFromDefault
	e.control.mu.Unlock()

	if joined := e.join("net-a"); joined.GatewaySelectedBy != "default" {
		t.Errorf("join reports %q", joined.GatewaySelectedBy)
	}
	e.waitState("net-a", localapi.StateConnected)
	if got := e.status("net-a"); got.GatewaySelectedBy != "default" {
		t.Errorf("status reports %q", got.GatewaySelectedBy)
	}
}

// lockedBuffer is a log destination safe for the daemon's goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestJoinLogsThePreferredLocation: the log line of a join says which
// location the binding asks to be served from, for a binding the join made
// and for one it found.
func TestJoinLogsThePreferredLocation(t *testing.T) {
	for name, existing := range map[string]bool{"a binding the join made": false, "a binding the join found": true} {
		t.Run(name, func(t *testing.T) {
			var logs lockedBuffer
			e := &env{t: t, dir: t.TempDir(), resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels(),
				log: slog.New(slog.NewTextHandler(&logs, nil))}
			e.start()
			e.up()
			e.control.preferred = map[string]string{"net-a": "region-two"}
			if existing {
				e.control.bindings = map[string]bool{"net-a": true}
				e.control.gateways = map[string]string{"net-a": "gw"}
			}
			e.network(testPlan("net-a", 1))
			e.join("net-a")
			if got := strings.Count(logs.String(), "preferred_location=region-two"); got != 1 {
				t.Errorf("the log names the preferred location %d times, want 1:\n%s", got, logs.String())
			}
		})
	}
}

// Only a refused gateway create gets the sentence about the Connect admin
// role; other 403s keep their message.
func TestOnlyAGatewayCreate403MentionsTheAdminRole(t *testing.T) {
	other := controlError("p", "net-a", "laptop", &binding.APIError{Status: http.StatusForbidden, Resource: "/apis/x/connectnetworkbindings"})
	if strings.Contains(other.Error(), "admin role") {
		t.Errorf("another 403: %v", other)
	}
	gateway := controlError("p", "net-a", "laptop", &binding.GatewayPermissionError{Err: &binding.APIError{Status: http.StatusForbidden, Resource: "/apis/x/connectgateways"}})
	if !strings.Contains(gateway.Error(), "grant the Connect admin role") {
		t.Errorf("gateway 403: %v", gateway)
	}
}

// TestOnlyJoinMeasuresTheNearestLocation: the setup plan changes nothing, so
// its call to make sure of the binding does not ask for a measurement, which
// may patch the binding; a join does.
func TestOnlyJoinMeasuresTheNearestLocation(t *testing.T) {
	e := newEnv(t)
	e.up()
	e.network(testPlan("net-a", 1))
	if _, err := e.d.Setup(context.Background(), testProject, "net-a", ""); err != nil {
		t.Fatal(err)
	}
	calls := e.control.calls()
	if got := calls[len(calls)-1]; got != "ensure-binding net-a nomeasure" {
		t.Errorf("Setup made the call %q", got)
	}
	e.join("net-a")
	calls = e.control.calls()
	if got := calls[len(calls)-1]; strings.Contains(got, "nomeasure") {
		t.Errorf("Join made the call %q", got)
	}
}

// resolverRoute is the private DNS resolver's address in the plans of the
// tests below.
var resolverRoute = netip.MustParsePrefix("fd20:db8:53::53/128")

// withResolver is plan as the control plane revises it when it adds the
// private DNS resolver: a new policy revision, the resolver's route and
// the DNS.
func withResolver(plan binding.Plan) binding.Plan {
	plan.PolicyRevision = "2"
	plan.AllowedRoutes = append(slices.Clone(plan.AllowedRoutes), resolverRoute)
	plan.DNS = &binding.DNS{Resolver: resolverRoute.Addr(), Domains: []string{"internal.example.com"}}
	return plan
}

// lateResolver sets up the sequence of a first join on a new network: the
// project's binding was read without the resolver and is revised before
// the first tunnel attempt. The gateway already advertises the resolver's
// route, and the tunnel refuses a route the plan lacks. The returned
// function approves the revised plan.
func lateResolver(t *testing.T) (e *env, iface string, planA, planB binding.Plan, approveB func()) {
	t.Helper()
	e = newEnv(t)
	e.up()
	planA = testPlan("net-a", 1)
	planB = withResolver(planA)
	iface = e.network(planA)
	e.resolver.setLater(planB)
	e.tunnels.strict = true
	e.tunnels.advertise(iface, resolverRoute)
	approvalB, err := approvalFor(iface, planB, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e, iface, planA, planB, func() { e.helper.approve(approvalB) }
}

func TestJoinFollowsAPlanThatChangedAfterTheRead(t *testing.T) {
	e, iface, _, planB, approveB := lateResolver(t)
	// The administrator's approval covers the revised plan when the first
	// tunnel tries to come up.
	e.tunnels.onStart = func(_ string, starts int) {
		if starts == 1 {
			time.Sleep(50 * time.Millisecond)
			approveB()
		}
	}
	joined, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Interactive: true})
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	// The retry's read spends what is left of the join's time: the first
	// attempt took at least 50ms of it.
	if r := e.resolver.remaining; len(r) != 2 || r[1] > e.d.joinWait-40*time.Millisecond {
		t.Errorf("time left at the reads %v, want the second under %s", r, e.d.joinWait-40*time.Millisecond)
	}
	if int(e.attachments.Load()) != 2 {
		t.Errorf("%d attachments started, want the first and one retry", int(e.attachments.Load()))
	}
	if joined.State != localapi.StateConnected || !slices.Contains(joined.Routes, resolverRoute.String()) {
		t.Errorf("join response %+v", joined)
	}
	if got := e.tunnels.config(iface).AllowedRoutes; !slices.Equal(got, planB.AllowedRoutes) {
		t.Errorf("tunnel routes %v, want the revised plan's %v", got, planB.AllowedRoutes)
	}
	if e.resolver.resolveCount("net-a") != 2 {
		t.Errorf("%d reads, want 2", e.resolver.resolveCount("net-a"))
	}
	if got := e.status("net-a"); !got.DesiredAttached || !got.Running {
		t.Errorf("status %+v", got)
	}
}

func TestJoinAsksForSetupWhenTheChangedPlanIsNotApproved(t *testing.T) {
	e, iface, _, _, _ := lateResolver(t)
	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Interactive: true})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusConflict || api.Code != localapi.CodeNetworkSetupRequired {
		t.Fatalf("Join: %v, want a 409 %s", err, localapi.CodeNetworkSetupRequired)
	}
	if got := e.status("net-a"); got.Network != "" {
		t.Errorf("the join kept its intent: %+v", got)
	}
	if e.helper.session(iface) != nil {
		t.Error("the join left a helper session open")
	}
	if int(e.attachments.Load()) != 1 {
		t.Errorf("%d attachments started, want only the first", int(e.attachments.Load()))
	}
	// The setup the plugin runs next sees the revised plan.
	if got := e.resolver.resolveCount("net-a"); got != 2 {
		t.Errorf("%d reads, want 2", got)
	}
}

func TestJoinKeepsTheRefusalWhenThePlanDidNotChange(t *testing.T) {
	e := newEnv(t)
	e.up()
	iface := e.network(testPlan("net-a", 1))
	e.tunnels.strict = true
	e.tunnels.advertise(iface, resolverRoute)
	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusBadGateway || !strings.Contains(api.Message, resolverRoute.String()) {
		t.Fatalf("Join: %v", err)
	}
	if got := e.status("net-a"); got.Network != "" {
		t.Errorf("the failed join kept its intent: %+v", got)
	}
	if e.resolver.resolveCount("net-a") != 2 {
		t.Errorf("%d reads, want the join's and one more", e.resolver.resolveCount("net-a"))
	}
	if int(e.attachments.Load()) != 1 {
		t.Errorf("%d attachments started, want only the first", int(e.attachments.Load()))
	}
}

func TestJoinRetriesOnlyOnce(t *testing.T) {
	e, iface, _, _, approveB := lateResolver(t)
	approveB()
	// The gateway also advertises a route no plan allows, so the retry
	// is refused as well.
	e.tunnels.advertise(iface, resolverRoute, netip.MustParsePrefix("2001:db8:ffff::/64"))
	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusBadGateway || !strings.Contains(api.Message, "2001:db8:ffff::/64") {
		t.Fatalf("Join: %v", err)
	}
	// One read for the join and one for the retry; a second refusal reads
	// nothing more.
	if e.resolver.resolveCount("net-a") != 2 {
		t.Errorf("%d reads, want 2", e.resolver.resolveCount("net-a"))
	}
	if got := e.status("net-a"); got.Network != "" {
		t.Errorf("the failed join kept its intent: %+v", got)
	}
	if e.helper.session(iface) != nil {
		t.Error("the failed join left a helper session open")
	}
}

// TestJoinFollowsAPlanThatTheHelperRefused: the helper's own refusal of the
// plan, not only the tunnel's, makes the join read the binding again.
func TestJoinFollowsAPlanThatTheHelperRefused(t *testing.T) {
	e, iface, _, _, approveB := lateResolver(t)
	// The tunnel lets the route through, so the helper session refuses it
	// under the first plan's approval.
	e.tunnels.strict = false
	e.tunnels.onStart = func(_ string, starts int) {
		if starts == 1 {
			approveB()
		}
	}
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Interactive: true}); err != nil {
		t.Fatalf("Join: %v", err)
	}
	if !slices.Contains(e.helper.calls(), "refuse "+iface) || int(e.attachments.Load()) != 2 {
		t.Errorf("helper calls %v, %d attachments", e.helper.calls(), e.attachments.Load())
	}
}

// TestJoinRetryHelperCheckKeepsTheJoinsTime: a helper that does not answer
// the check made after a refusal ends with the join's own wait, not the
// request's.
func TestJoinRetryHelperCheckKeepsTheJoinsTime(t *testing.T) {
	e, _, _, _, _ := lateResolver(t)
	e.d.joinWait = time.Second
	e.helper.inspectHook = func(ctx context.Context) error {
		// Only the check after the retry's read blocks, until its context
		// ends. The attachment that was taken back checks no more.
		if e.resolver.resolveCount("net-a") < 2 {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	began := time.Now()
	_, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true})
	if apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("Join: %v, want %s", err, localapi.CodeNetworkSetupRequired)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("the join took %s with a join wait of %s", took, e.d.joinWait)
	}
}

// TestJoinOfAKnownNetworkTheHelperRefuses: a join of a network that is
// joined already waits for the attempt it wakes. When the helper refuses the
// network, as it does for overlapping DNS domains after a restart, the join
// fails with the refusal rather than reporting a reconnect, and the
// attachment stays, so a join once the helper accepts it succeeds.
func TestJoinOfAKnownNetworkTheHelperRefuses(t *testing.T) {
	e := newEnv(t)
	e.up()
	e.network(testPlan("net-a", 1))
	e.join("net-a")
	e.d.Close()

	e.helper.openErr = &helper.Error{Code: helper.CodeRefused, Message: "dns domains overlap"}
	e.backoff = Backoff{Initial: time.Hour, Max: time.Hour}
	e.start()
	eventually(t, "the refusal", func() bool { return e.status("net-a").LastError != "" })

	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusBadGateway || !strings.Contains(api.Message, "dns domains overlap") {
		t.Fatalf("Join of a refused network: %v, want a 502 that names the refusal", err)
	}
	if got := e.status("net-a"); !got.DesiredAttached {
		t.Errorf("the failed join took the attachment back: %+v", got)
	}

	e.helper.mu.Lock()
	e.helper.openErr = nil
	e.helper.mu.Unlock()
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{}); err != nil {
		t.Fatalf("Join once the helper accepts the network: %v", err)
	}
	e.waitState("net-a", localapi.StateConnected)

	// A join of an attached network answers at once.
	if got, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{}); err != nil || got.State != localapi.StateConnected {
		t.Errorf("Join of an attached network: %+v, %v", got, err)
	}
}
