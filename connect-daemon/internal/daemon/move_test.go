package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/localapi"
)

// movedPlan is plan after the controller moved its binding to another
// preferred location: another gateway address and the address claim of
// that location, a /96 the first join's policy does not cover.
func movedPlan(plan binding.Plan) binding.Plan {
	moved := plan
	moved.Authority = "gw-9.connect.example.com"
	moved.AllowedAddress = netip.MustParsePrefix("fd20:db8:1::7:0:0/96")
	moved.Placement = "placement-2"
	return moved
}

// firstJoin joins net-a under the policy an administrator approves at the
// first join, as `datumctl connect join` walks it through, and returns its
// plan and interface.
func firstJoin(t *testing.T, e *env) (binding.Plan, string) {
	t.Helper()
	ctx := context.Background()
	plan := dnsPlan("net-a", 1, "datum.internal")
	e.resolver.set(plan)
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("first join with nothing approved: %v", err)
	}
	setup, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	approveDocument(t, e, setup)
	joined, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true})
	if err != nil || joined.State != localapi.StateConnected {
		t.Fatalf("first join under the policy: %+v, %v", joined, err)
	}
	return plan, InterfaceName(testProject, "net-a")
}

// waitPending waits until the status reports the move that waits for an
// approval.
func waitPending(t *testing.T, e *env) localapi.Network {
	t.Helper()
	var got localapi.Network
	eventually(t, "the pending move to be reported", func() bool {
		got = e.status("net-a")
		return slices.ContainsFunc(got.Warnings, func(w string) bool { return strings.Contains(w, "gw-9.connect.example.com") })
	})
	return got
}

// A move to a location the held policy does not cover keeps the working
// attachment, reports the approval it waits for, and switches once an
// administrator approves.
func TestMoveThatNeedsApprovalKeepsTheAttachment(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	plan, iface := firstJoin(t, e)
	session := e.helper.session(iface)

	moved := movedPlan(plan)
	e.resolver.set(moved)
	got := waitPending(t, e)
	if got.State != localapi.StateConnected || !got.Connected || got.Authority != plan.Authority ||
		got.AssignedAddress != plan.AllowedAddress.Addr().Next().String() {
		t.Fatalf("status while the move waits %+v", got)
	}
	if e.helper.session(iface) != session || e.tunnels.started(iface) != 1 || slices.Contains(e.helper.calls(), "close "+iface) {
		t.Fatalf("the waiting move disturbed the attachment: %d tunnels, helper calls %q", e.tunnels.started(iface), e.helper.calls())
	}

	// A join walks the administrator through the approval of the new
	// location, as a first join does.
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("join while the move waits for an approval: %v", err)
	}
	setup, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	approveDocument(t, e, setup)
	// The join after the approval reports the new location.
	got, err = e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{Interactive: true})
	if err != nil {
		t.Fatalf("join after the approval: %v", err)
	}
	if got.State != localapi.StateConnected || got.Authority != moved.Authority || e.tunnels.started(iface) != 2 {
		t.Fatalf("join after the approval reported %+v after %d tunnels", got, e.tunnels.started(iface))
	}
	if len(got.Warnings) != 0 || got.AssignedAddress != moved.AllowedAddress.Addr().Next().String() {
		t.Errorf("status after the move %+v", got)
	}
	if cfg := e.tunnels.config(iface); cfg.Authority != moved.Authority {
		t.Errorf("tunnel to %s, want %s", cfg.Authority, moved.Authority)
	}
}

// An approval given outside a join, such as by running the helper's
// approve command by hand, is picked up without a wake.
func TestMoveSwitchesOnAnApprovalItFinds(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan, iface := firstJoin(t, e)
	moved := movedPlan(plan)
	e.resolver.set(moved)
	waitPending(t, e)

	approval, err := approvalFor(iface, moved, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.helper.approve(approval)
	eventually(t, "the move to the new location", func() bool {
		got := e.status("net-a")
		return got.State == localapi.StateConnected && got.Authority == moved.Authority && len(got.Warnings) == 0
	})
}

// A binding that moves back before the approval clears the pending move
// and leaves the session alone.
func TestMoveBackClearsThePendingMove(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan, iface := firstJoin(t, e)
	e.resolver.set(movedPlan(plan))
	waitPending(t, e)

	e.resolver.set(plan)
	eventually(t, "the pending move to clear", func() bool {
		got := e.status("net-a")
		return got.State == localapi.StateConnected && len(got.Warnings) == 0
	})
	if e.tunnels.started(iface) != 1 {
		t.Errorf("%d tunnels ran, want 1", e.tunnels.started(iface))
	}
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{Interactive: true}); err != nil {
		t.Errorf("join after the move back: %v", err)
	}
}

// Revoking the original authorization while the move waits withdraws the
// network at once.
func TestWithdrawalDuringAPendingMove(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan, iface := firstJoin(t, e)
	e.resolver.set(movedPlan(plan))
	waitPending(t, e)

	e.resolver.withdraw("net-a", &binding.NotReadyError{Binding: plan.Binding, Condition: "Ready", Status: "False", Reason: "PolicyDenied", Message: "no longer allowed"})
	got := e.waitState("net-a", localapi.StateInactive)
	if got.Connected || len(got.Warnings) != 0 || !strings.Contains(got.LastError, "PolicyDenied") {
		t.Errorf("withdrawn status %+v", got)
	}
	eventually(t, "the withdrawn network to leave the host", func() bool { return e.helper.session(iface) == nil })
}

// A tunnel failure while the move waits reconnects to the original
// location and keeps waiting for the approval.
func TestPendingMoveSurvivesATunnelFailure(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan, iface := firstJoin(t, e)
	moved := movedPlan(plan)
	e.resolver.set(moved)
	waitPending(t, e)

	e.tunnels.fail(iface, errors.New("the gateway went away"))
	eventually(t, "the original location to reconnect", func() bool {
		return e.tunnels.started(iface) == 2 && e.status("net-a").State == localapi.StateConnected
	})
	got := waitPending(t, e)
	if got.Authority != plan.Authority || e.tunnels.config(iface).Authority != plan.Authority {
		t.Fatalf("reconnected %+v to %s", got, e.tunnels.config(iface).Authority)
	}

	approval, err := approvalFor(iface, moved, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.helper.approve(approval)
	eventually(t, "the move to the new location", func() bool {
		got := e.status("net-a")
		return got.State == localapi.StateConnected && got.Authority == moved.Authority && len(got.Warnings) == 0
	})
}

// A change other than a move of location, such as another VPC, restarts
// the attachment at once even when the helper holds no approval for it:
// the device never keeps access the control plane took away.
func TestOtherChangesDoNotWaitForApproval(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan, iface := firstJoin(t, e)
	other := movedPlan(plan)
	other.VPC = "ns/elsewhere"
	other.PolicyRevision = "2"
	e.resolver.set(other)
	got := e.waitState("net-a", localapi.StateApprovalRequired)
	if got.Connected || len(got.Warnings) != 0 {
		t.Errorf("status after a VPC change %+v", got)
	}
	eventually(t, "the old network to leave the host", func() bool { return e.helper.session(iface) == nil })
}

// A failed look at the helper never makes the move: the session stays
// until the helper is known to hold the approval.
func TestPendingMoveWaitsThroughAHelperOutage(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan, iface := firstJoin(t, e)
	e.resolver.set(movedPlan(plan))
	waitPending(t, e)

	e.helper.mu.Lock()
	e.helper.inspectErr = errors.New("the helper is restarting")
	e.helper.mu.Unlock()
	// Several rechecks run at the test's backoff.
	e.d.mu.Lock()
	a := e.d.projects[testProject].attachments["net-a"]
	e.d.mu.Unlock()
	for range 5 {
		a.wake()
		time.Sleep(25 * time.Millisecond)
	}
	got := e.status("net-a")
	if got.State != localapi.StateConnected || got.Authority != plan.Authority || e.tunnels.started(iface) != 1 {
		t.Fatalf("the move happened during a helper outage: %+v after %d tunnels", got, e.tunnels.started(iface))
	}
	// A further change of the moved binding during the outage waits too.
	further := movedPlan(plan)
	further.Placement = "placement-3"
	e.resolver.set(further)
	eventually(t, "the further change to arrive", func() bool {
		s := a.snapshot()
		return s.pending != nil && s.pending.Placement == "placement-3"
	})
	if got := e.status("net-a"); got.State != localapi.StateConnected || got.Authority != plan.Authority || e.tunnels.started(iface) != 1 {
		t.Fatalf("a change during a helper outage moved the device: %+v", got)
	}
	e.helper.mu.Lock()
	e.helper.inspectErr = nil
	e.helper.mu.Unlock()
	waitPending(t, e)
}

// A move that waits survives an old plan that can no longer be opened:
// once the helper holds the approval for the new location the attachment
// moves, and a join in the meantime still asks for that approval.
func TestPendingMoveWhenTheOldPlanCannotReopen(t *testing.T) {
	e := newEnv(t)
	e.up()
	ctx := context.Background()
	plan, iface := firstJoin(t, e)
	moved := movedPlan(plan)
	e.resolver.set(moved)
	waitPending(t, e)

	// The policy goes away, and with it the old plan's approval.
	e.helper.mu.Lock()
	e.helper.policy = nil
	e.helper.mu.Unlock()
	e.tunnels.fail(iface, errors.New("the gateway went away"))
	got := e.waitState("net-a", localapi.StateApprovalRequired)
	if !slices.ContainsFunc(got.Warnings, func(w string) bool { return strings.Contains(w, moved.Authority) }) {
		t.Errorf("status lost the waiting move %+v", got)
	}
	// A further change of the moved binding between attempts replaces
	// the waiting move and leaves the attachment on the old plan.
	moved.Placement = "placement-3"
	e.resolver.set(moved)
	e.d.mu.Lock()
	a := e.d.projects[testProject].attachments["net-a"]
	e.d.mu.Unlock()
	eventually(t, "the further change to wait", func() bool {
		s := a.snapshot()
		return s.pending != nil && s.pending.Placement == "placement-3"
	})
	if got := e.status("net-a"); got.Authority != plan.Authority {
		t.Fatalf("a change between attempts dropped the waiting move: %+v", got)
	}
	if _, err := e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{}); apiCode(err) != localapi.CodeNetworkSetupRequired {
		t.Fatalf("join while the move waits: %v", err)
	}
	setup, err := e.d.Setup(ctx, testProject, "net-a", "")
	if err != nil {
		t.Fatal(err)
	}
	approveDocument(t, e, setup)
	got, err = e.d.Join(ctx, testProject, "net-a", localapi.JoinOptions{})
	if err != nil {
		t.Fatalf("join after the approval: %v", err)
	}
	if got.State != localapi.StateConnected || got.Authority != moved.Authority || len(got.Warnings) != 0 {
		t.Fatalf("join after the approval reported %+v", got)
	}
}

// A withdrawal while a carried move waits between attempts clears it.
func TestWithdrawalClearsACarriedMove(t *testing.T) {
	e := newEnv(t)
	e.up()
	plan, iface := firstJoin(t, e)
	e.resolver.set(movedPlan(plan))
	waitPending(t, e)
	e.helper.mu.Lock()
	e.helper.policy = nil
	e.helper.mu.Unlock()
	e.tunnels.fail(iface, errors.New("the gateway went away"))
	e.waitState("net-a", localapi.StateApprovalRequired)

	e.resolver.withdraw("net-a", &binding.NotReadyError{Binding: plan.Binding, Condition: "Ready", Status: "False", Reason: "PolicyDenied"})
	got := e.waitState("net-a", localapi.StateInactive)
	if len(got.Warnings) != 0 {
		t.Errorf("a withdrawn network still reports a waiting move: %+v", got)
	}
	if _, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{}); err != nil {
		t.Errorf("join of the withdrawn network: %v", err)
	}
}
