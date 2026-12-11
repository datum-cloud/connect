package controller

import (
	"context"
	"testing"
	"time"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// restart replaces the Service with a new one over the same API objects, as a
// new controller process: the process-local evidence tracker starts empty.
func (world *demandWorld) restart() {
	old := world.service
	world.service = &endpoints.Service{Demand: old.Demand, Reconciler: old.Reconciler, Root: old.Root, Customer: old.Customer, Namespace: old.Namespace, Domain: old.Domain, Provision: old.Provision, CheckReachability: old.CheckReachability, RunReachabilityCheck: old.RunReachabilityCheck}
}

func (world *demandWorld) readyTimes() (placement, gateway metav1.Time) {
	world.t.Helper()
	stored := &connectv1alpha1.ConnectGatewayPlacement{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.placement), stored); err != nil {
		world.t.Fatal(err)
	}
	parent := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), parent); err != nil {
		world.t.Fatal(err)
	}
	return meta.FindStatusCondition(stored.Status.Conditions, "Ready").LastTransitionTime, meta.FindStatusCondition(parent.Status.Conditions, "Ready").LastTransitionTime
}

func (world *demandWorld) requireRoutes(context string) {
	world.t.Helper()
	if records := world.records(); records["route-a"] != "A 192.0.2.10" || records["route-aaaa"] != "AAAA 2001:db8::10" {
		world.t.Fatalf("%s: address records %v", context, records)
	}
}

// A restart alone changes nothing that was serving: through the whole window
// before the member's first report postdates the new process, the endpoint,
// its placement and its gateway stay Ready without rewriting their conditions,
// and the address records stay.
func TestDemandRestartKeepsServingPlacementReady(t *testing.T) {
	world, _ := servedWorld(t)
	// Move the clock on, as a real stretch of serving would, so a rewritten
	// lastTransitionTime differs from the one recorded while serving.
	world.sweep(5)
	world.requireReady(true, "before restart")
	placementBefore, gatewayBefore := world.readyTimes()
	world.clock = world.clock.Add(20 * time.Second)
	world.sweep(1)
	world.restart()

	// The member's last report predates the new process, so the controller
	// has no evidence it may count yet. It has no contrary evidence either.
	for second := range 40 {
		world.sweep(1)
		world.requireReady(true, "after restart, before the first report")
		world.requireRoutes("after restart")
		if second == 20 {
			// A report observed after the restart resumes ordinary evidence.
			world.report("Serving", "", nil)
		}
	}
	placementAfter, gatewayAfter := world.readyTimes()
	if !placementAfter.Equal(&placementBefore) || !gatewayAfter.Equal(&gatewayBefore) {
		t.Fatalf("restart rewrote Ready transition times: placement %v -> %v, gateway %v -> %v", placementBefore, placementAfter, gatewayBefore, gatewayAfter)
	}
	if reason := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready").Reason; reason != "Serving" {
		t.Fatalf("endpoint reason %s", reason)
	}
}

// Past one evidence window after a restart with no report at all, the
// controller no longer vouches for the placement: it goes not Ready, and a
// reflection gap still never withdraws the address records.
func TestDemandRestartWithoutEvidenceLapsesButKeepsRoutes(t *testing.T) {
	world, _ := servedWorld(t)
	world.restart()
	world.sweep(30)
	world.requireReady(true, "inside the evidence window")
	world.sweep(60)
	world.requireReady(false, "no evidence past the window")
	world.clock = world.clock.Add(10 * time.Minute)
	world.sweep(3)
	world.requireRoutes("reflection gap after restart")
}

// A placement whose edge really stopped serving is not kept Ready by a
// restart: the first authenticated report of it not serving makes it not
// Ready, and the records go only after the usual two minutes of such reports.
func TestDemandRestartDoesNotMaskStoppedServing(t *testing.T) {
	world, _ := servedWorld(t)
	world.restart()
	world.sweep(1)
	world.requireReady(true, "just after restart")
	world.sweep(1)
	world.clock = world.clock.Add(time.Second)
	world.report("CapacityVerified", "ProviderPending", nil)
	world.sweep(1)
	world.requireReady(false, "member reports not serving")
	world.requireRoutes("before the withdrawal window")
	for range 130 {
		world.clock = world.clock.Add(time.Second)
		world.report("CapacityVerified", "ProviderPending", nil)
		world.sweep(1)
	}
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records kept after sustained not-serving reports: %v", records)
	}
}

// A binding created while the placements are re-establishing after a restart
// still finds its gateway's placement.
func TestDemandRestartPlacementStaysSelectable(t *testing.T) {
	world, _ := servedWorld(t)
	world.restart()
	world.sweep(1)
	world.requireReady(true, "just after restart")
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "new"}}
	target, _, _, err := selectDemandPlacements(context.Background(), world.customer, binding, world.gateway)
	if err != nil || target == nil || target.Name != world.placement.Name {
		t.Fatalf("new binding found no ready placement: %v %v", target, err)
	}
}

// Restarts do not extend the bound: with no report at all, Ready ends 60s
// after the last real verification however often the process restarts.
func TestDemandCrashLoopDoesNotCarryForever(t *testing.T) {
	world, _ := servedWorld(t)
	last := world.clock
	var ready bool
	for cycle := range 10 {
		world.restart()
		world.sweep(25)
		_, ready = world.gatewayReady()
		if elapsed := world.clock.Sub(last); elapsed >= 62*time.Second && ready {
			t.Fatalf("cycle %d: still Ready %v after the last real verification", cycle, elapsed)
		}
	}
	if ready {
		t.Fatal("ready after a crash loop with no report")
	}
	world.requireRoutes("crash loop")
}

// A restart after a long outage finds a verification older than 60s and
// carries nothing.
func TestDemandRestartAfterLongOutageNotReady(t *testing.T) {
	world, _ := servedWorld(t)
	world.clock = world.clock.Add(90 * time.Second)
	world.restart()
	world.sweep(1)
	world.requireReady(false, "verification older than the window")
	world.requireRoutes("long outage")
}

// Ready for another generation, revision or certificate is not carried.
func TestDemandRestartDoesNotCarryStaleState(t *testing.T) {
	for name, stale := range map[string]func(*connectv1alpha1.ConnectEndpoint){
		"generation":  func(e *connectv1alpha1.ConnectEndpoint) { e.Status.Conditions[0].ObservedGeneration = e.Generation - 1 },
		"revision":    func(e *connectv1alpha1.ConnectEndpoint) { e.Status.Revision = 0 },
		"certificate": func(e *connectv1alpha1.ConnectEndpoint) { e.Status.CertificateRevision = "" },
	} {
		t.Run(name, func(t *testing.T) {
			world, _ := servedWorld(t)
			endpoint := world.endpoint()
			stale(endpoint)
			if err := world.store.Status().Update(world.ctx, endpoint); err != nil {
				t.Fatal(err)
			}
			world.restart()
			world.sweep(1)
			if ready := endpoints.Ready(world.endpoint(), world.clock, 5*time.Minute); ready {
				t.Fatal("stale Ready carried")
			}
		})
	}
}

// The carry is bounded by the last real verification, not by the restart: a
// restart 40s after it, with no report, is not Ready 61s after it.
func TestDemandRestartCarryEndsSixtySecondsAfterVerification(t *testing.T) {
	world, _ := servedWorld(t)
	verified := *world.endpoint().Status.VerifiedAt
	world.clock = verified.Add(40 * time.Second)
	world.restart()
	world.sweep(1)
	world.requireReady(true, "inside the bound")
	for world.clock.Before(verified.Add(61 * time.Second)) {
		world.sweep(1)
	}
	world.requireReady(false, "61s after the last real verification")
	world.requireRoutes("carry ended")
}
