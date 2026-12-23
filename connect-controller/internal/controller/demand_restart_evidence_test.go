package controller

import (
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// clearReport leaves the member with no report, as before its first.
func (world *demandWorld) clearReport() {
	world.t.Helper()
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
	if err := world.hubGet(binding); err != nil {
		world.t.Fatal(err)
	}
	binding.Status.AggregatedStatus[0].Status = &runtime.RawExtension{Raw: []byte(`{"phase":"Pending"}`)}
	if err := world.hubRaw.Update(world.ctx, binding); err != nil {
		world.t.Fatal(err)
	}
}

// An endpoint that is not Ready yet is judged by the report's identity, not by
// when this process first saw the placement: a restart between the report and
// the next pass, with no report after it, still ends Ready.
func TestDemandRestartBeforeProgrammedNeedsNoNewReport(t *testing.T) {
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.place()
	world.sweep(1)
	world.clock = world.clock.Add(time.Second)
	world.report("Serving", "", nil)
	world.restart()
	world.sweep(10)
	world.requireReady(true, "restart before the endpoint was programmed")
}

// The same when the pass that held the assignment could not publish, and the
// Location was edited meanwhile: nothing resets what counts as evidence.
func TestDemandRestartAfterLocationEditNeedsNoNewReport(t *testing.T) {
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.place()
	world.sweep(1)
	world.clock = world.clock.Add(time.Second)
	world.report("Serving", "", nil)
	world.failRoutes = true
	world.sweep(1)
	world.failRoutes = false
	location := unstructuredObject(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "dfw")
	if err := world.customer.Get(world.ctx, clientKey(location), location); err != nil {
		t.Fatal(err)
	}
	location.SetLabels(map[string]string{"edited": "yes"})
	if err := world.customer.Update(world.ctx, location); err != nil {
		t.Fatal(err)
	}
	world.restart()
	world.sweep(10)
	world.requireReady(true, "restart after a Location edit")
}

// Cleanup does not wait out the ten minute disable deadline because the
// process restarted: the member's report that it is disabled counts at once.
func TestDemandDrainAfterRestartNeedsNoNewReport(t *testing.T) {
	world, _ := servedWorld(t)
	if err := world.customer.Delete(world.ctx, world.gateway); err != nil {
		t.Fatal(err)
	}
	world.sweep(3)
	world.observe("CapacityVerified", "", nil)
	world.restart()
	world.sweep(12)
	if endpoint := world.endpoint(); endpoint.Spec.Lifecycle != "Retired" {
		t.Fatalf("cleanup after a restart did not finish on the member's report: %+v", endpoint.Status.Conditions)
	}
}

// Records withdrawn because the member stayed not serving are not published
// again by a restarted controller, whether the not-serving report is still
// there or has gone, until the member serves.
func TestDemandWithdrawalSurvivesRestart(t *testing.T) {
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.observe("CapacityVerified", "ProviderPending", nil)
	if records := world.records(); records["route-a"] == "" {
		t.Fatalf("records not published for the new endpoint: %v", records)
	}
	for range 130 {
		world.clock = world.clock.Add(time.Second)
		world.report("CapacityVerified", "ProviderPending", nil)
		world.sweep(1)
	}
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records kept after sustained not-serving reports: %v", records)
	}
	if !meta.IsStatusConditionTrue(world.endpoint().Status.Conditions, "DNSWithdrawn") {
		t.Fatalf("conditions %+v, want DNSWithdrawn", world.endpoint().Status.Conditions)
	}
	world.restart()
	for range 5 {
		world.clock = world.clock.Add(time.Second)
		world.report("CapacityVerified", "ProviderPending", nil)
		world.sweep(1)
		if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
			t.Fatalf("restart published records again for a member that is not serving: %v", records)
		}
	}
	// With the report expired there is no evidence at all.
	world.restart()
	world.clearReport()
	world.sweep(3)
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records published with no evidence: %v", records)
	}
	world.observe("Serving", "", nil)
	world.requireReady(true, "serving again")
	world.requireRoutes("serving again")
}

// A restarted controller never publishes a new endpoint's records without an
// authentic report that carries the assignment.
func TestDemandNoEarlyPublishWithoutEvidenceAfterRestart(t *testing.T) {
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.observe("CapacityVerified", "ProviderPending", nil)
	for _, suffix := range []string{"route-a", "route-aaaa"} {
		if err := world.store.Delete(world.ctx, unstructuredObject(demandRecordGVK, "service", world.name+"-"+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	world.restart()
	world.clearReport()
	world.sweep(5)
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records published with no evidence: %v", records)
	}
}

// withdrawnWorld is a new endpoint whose records were published early and then
// withdrawn because its member stayed not serving.
func withdrawnWorld(t *testing.T) *demandWorld {
	t.Helper()
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.observe("CapacityVerified", "ProviderPending", nil)
	for range 130 {
		world.clock = world.clock.Add(time.Second)
		world.report("CapacityVerified", "ProviderPending", nil)
		world.sweep(1)
	}
	if records := world.records(); records["route-a"] != "" || !meta.IsStatusConditionTrue(world.endpoint().Status.Conditions, "DNSWithdrawn") {
		t.Fatalf("records %v and conditions %+v, want them withdrawn", records, world.endpoint().Status.Conditions)
	}
	return world
}

func (world *demandWorld) requireStillWithdrawn(context string) {
	world.t.Helper()
	for range 3 {
		world.clock = world.clock.Add(time.Second)
		world.report("CapacityVerified", "ProviderPending", nil)
		world.sweep(1)
	}
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		world.t.Fatalf("%s: records published again for a member that is not serving: %v", context, records)
	}
	if !meta.IsStatusConditionTrue(world.endpoint().Status.Conditions, "DNSWithdrawn") {
		world.t.Fatalf("%s: withdrawal forgotten: %+v", context, world.endpoint().Status.Conditions)
	}
}

// The CertificatePlacementPending Ready write, made when the member reports the
// current Secret missing, does not erase the withdrawal.
func TestDemandWithdrawalSurvivesCertificatePlacementPending(t *testing.T) {
	world := withdrawnWorld(t)
	secret := world.name + "-" + world.endpoint().Status.CertificateRevision
	world.reschedule(secret, "cell-b")
	world.clock = world.clock.Add(time.Second)
	world.report("CapacityVerified", "CertificateMissing", nil)
	world.sweep(1)
	if condition := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready"); condition == nil || condition.Reason != "CertificatePlacementPending" {
		t.Fatalf("Ready condition %+v, want CertificatePlacementPending", condition)
	}
	world.restart()
	world.requireStillWithdrawn("after CertificatePlacementPending")
}

// The ServingPending Ready write, made when a renewed certificate is
// delivered under a new revision, does not erase the withdrawal.
func TestDemandWithdrawalSurvivesServingPending(t *testing.T) {
	world := withdrawnWorld(t)
	before := world.endpoint().Status.Revision
	world.issue()
	world.sweep(3)
	if after := world.endpoint().Status.Revision; after <= before {
		t.Fatalf("renewed certificate not delivered under a new revision: %d", after)
	}
	world.restart()
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.requireStillWithdrawn("after ServingPending")
	world.observe("Serving", "", nil)
	world.requireReady(true, "serving again")
	world.requireRoutes("serving again")
	if meta.IsStatusConditionTrue(world.endpoint().Status.Conditions, "DNSWithdrawn") {
		t.Fatal("withdrawal kept after the member served")
	}
}
