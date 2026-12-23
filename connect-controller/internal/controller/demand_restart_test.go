package controller

import (
	"context"
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// restart replaces the Service with a new one over the same API objects, as a
// new controller process: the process-local evidence tracker starts empty.
func (world *demandWorld) restart() {
	old := world.service
	world.service = &endpoints.Service{Demand: old.Demand, Reconciler: old.Reconciler, Root: old.Root, Customer: old.Customer, Namespace: old.Namespace, Domain: old.Domain, Provision: old.Provision}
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

// A restart alone changes nothing that was serving: however long it takes the
// member's first report to postdate the new process, the endpoint,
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

	// The report the member made before the restart still names the request,
	// its binding and the assignment, so it is evidence in the new process.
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

// Ready for another generation, revision or certificate is not kept.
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
			// The member has no report that counts, so only Ready for the
			// current generation, revision and certificate could be kept.
			binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
			if err := world.hubGet(binding); err != nil {
				t.Fatal(err)
			}
			binding.Status.AggregatedStatus[0].Status = &runtime.RawExtension{Raw: []byte(`{"phase":"Pending"}`)}
			if err := world.hubRaw.Update(world.ctx, binding); err != nil {
				t.Fatal(err)
			}
			world.sweep(1)
			if ready := endpoints.ServingReady(world.endpoint(), world.clock, 5*time.Minute); ready {
				t.Fatal("stale Ready carried")
			}
		})
	}
}

// Once programmed, a placement stays Ready with no report and no sweep for
// as long as nothing changes, and a restart after a long outage keeps it.
func TestDemandProgrammedPlacementStaysReadyWithoutSweeps(t *testing.T) {
	world, _ := servedWorld(t)
	for range 4 {
		world.clock = world.clock.Add(5 * time.Minute)
		world.requireReady(true, "five minutes with no sweep")
	}
	world.restart()
	world.sweep(1)
	world.requireReady(true, "restart after a long outage")
	world.clock = world.clock.Add(10 * time.Minute)
	world.sweep(3)
	world.requireReady(true, "no report after the restart")
	world.requireRoutes("reflection gap")
}

// A new generation is not programmed yet, so it is not Ready.
func TestDemandNewGenerationNotReady(t *testing.T) {
	world, _ := servedWorld(t)
	endpoint := world.endpoint()
	endpoint.Generation++
	if endpoints.ServingReady(endpoint, world.clock, 5*time.Minute) {
		t.Fatal("new generation still Ready")
	}
}

// The expiry margin and a withdrawn or deleted endpoint end Ready.
func TestDemandReadyEndsAtExpiryWithdrawalAndDeletion(t *testing.T) {
	world, _ := servedWorld(t)
	endpoint := world.endpoint()
	if !endpoints.ServingReady(endpoint, world.clock, 5*time.Minute) {
		t.Fatal("not Ready")
	}
	if endpoints.ServingReady(endpoint, endpoint.Status.NotAfter.Add(-4*time.Minute), 5*time.Minute) {
		t.Fatal("Ready inside the expiry margin")
	}
	for name, change := range map[string]func(*connectv1alpha1.ConnectEndpoint){
		"deleting":   func(e *connectv1alpha1.ConnectEndpoint) { e.Spec.Lifecycle = "Deleting" },
		"withdrawn":  func(e *connectv1alpha1.ConnectEndpoint) { e.Status.CertificateRevision = "" },
		"timestamp":  func(e *connectv1alpha1.ConnectEndpoint) { now := metav1.Now(); e.DeletionTimestamp = &now },
		"unassigned": func(e *connectv1alpha1.ConnectEndpoint) { e.Spec.Assignment.Cell = "" },
	} {
		copy := endpoint.DeepCopy()
		change(copy)
		if endpoints.ServingReady(copy, world.clock, 5*time.Minute) {
			t.Fatalf("%s: still Ready", name)
		}
	}
}

// A restart after a long quiet spell keeps a programmed endpoint Ready:
// nothing ages Ready out, so a quiet endpoint cannot lapse.
func TestDemandRestartAfterQuietKeepsReady(t *testing.T) {
	world, _ := servedWorld(t)
	world.sweep(1)
	world.requireReady(true, "before the quiet spell")
	world.clock = world.clock.Add(10 * time.Minute)
	world.sweep(1)
	world.requireReady(true, "after ten quiet minutes")
	world.restart()
	world.observe("Serving", "", nil)
	world.requireReady(true, "first report after restart")
	for range 5 {
		world.sweep(1)
		world.requireReady(true, "after restart")
		world.requireRoutes("after restart")
	}
}
