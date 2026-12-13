package controller

import (
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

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
	if condition := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready"); condition == nil || condition.Reason != "DNSWithdrawn" {
		t.Fatalf("Ready condition %+v, want reason DNSWithdrawn", condition)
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
	world.clock = world.clock.Add(5 * time.Minute)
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
	world.clock = world.clock.Add(5 * time.Minute)
	world.sweep(5)
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records published with no evidence: %v", records)
	}
}
