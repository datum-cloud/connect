package controller

import (
	"context"
	"fmt"
	"testing"
	"time"

	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
)

const (
	// disableTimeout equals demandDisableTimeout in the endpoints package: the
	// longest time that a drain waits for the member's report.
	disableTimeout = 10 * time.Minute
	// deadlineMargin sets the clock before the disable deadline. The next
	// sweep adds one second, so it runs one second before the deadline.
	deadlineMargin = 2 * time.Second
)

// releaseProject runs the consumer provider's teardown of the customer
// project, which moves the project's endpoints to Deleting. With engaged
// false the provider has disengaged the project first, as service-catalog's
// consumer provider does: from then on the project's client is gone.
func (world *demandWorld) releaseProject(engaged bool) {
	world.t.Helper()
	if !engaged {
		world.service.Customer = func(_ context.Context, project string) (client.Client, error) {
			return nil, fmt.Errorf("customer project %q not engaged: %w", project, multicluster.ErrClusterNotFound)
		}
	}
	release := &endpoints.Release{Project: world.store, Namespace: "service", Demand: true}
	if err := release.TeardownConsumer(world.ctx, "customer", nil, nil); err != nil {
		world.t.Fatal(err)
	}
}

// drainStarts holds the events that start the drain of a served endpoint.
// The consumer provider releases the project, with its client still there or
// already gone, or the customer deletes the endpoint's Location.
var drainStarts = map[string]func(*demandWorld){
	// The control case: the project's client is still there.
	"project released, still engaged": func(world *demandWorld) { world.releaseProject(true) },
	"project released and disengaged": func(world *demandWorld) { world.releaseProject(false) },
	"Location deleted": func(world *demandWorld) {
		location := unstructuredObject(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "dfw")
		if err := world.customer.Delete(world.ctx, location); err != nil {
			world.t.Fatal(err)
		}
		world.sweep(1) // starts the Location hold
		world.clock = world.clock.Add(endpoints.LocationHold)
	},
}

// drainingWorld returns a world whose served endpoint started its drain. The
// drain disables the request under a higher revision. The address records
// stay until the member reports that revision.
func drainingWorld(t *testing.T, start func(*demandWorld)) *demandWorld {
	t.Helper()
	world, _ := servedWorld(t)
	start(world)
	world.sweep(3)
	if endpoint := world.endpoint(); endpoint.Spec.Lifecycle != "Deleting" || endpoint.Status.WithdrawnAt == nil {
		t.Fatalf("drain not started: lifecycle %s, withdrawn at %v", endpoint.Spec.Lifecycle, endpoint.Status.WithdrawnAt)
	}
	if spec := world.request().Object["spec"].(map[string]any); spec["certificateRef"] != nil {
		t.Fatalf("drain did not disable the request first: %v", spec)
	}
	world.requireRoutes("before the member reports")
	return world
}

// The drain reads the member's report from the hub and needs nothing from the
// customer project. It ends within seconds of the assigned cell's report that
// it applied the disabled revision, not at the ten minute disable deadline.
func TestDemandDrainEndsOnTheMemberReport(t *testing.T) {
	for name, start := range drainStarts {
		t.Run(name, func(t *testing.T) {
			world := drainingWorld(t, start)
			world.observe("CapacityVerified", "", nil)
			world.sweep(12)
			if endpoint := world.endpoint(); endpoint.Spec.Lifecycle != "Retired" {
				t.Fatalf("drain did not end on the member's report: lifecycle %s, records %v, conditions %+v", endpoint.Spec.Lifecycle, world.records(), endpoint.Status.Conditions)
			}
			world.requireNoRoutes("after the member's report")
		})
	}
}

// With no authentic report of the disabled revision from the assigned cell,
// the drain keeps the records until the ten minute disable deadline.
// This guard keeps a forged report from ending the drain early.
func TestDemandDrainWaitsForAnAuthenticReport(t *testing.T) {
	for name, report := range map[string]func(*demandWorld){
		"no new report": func(*demandWorld) {},
		"another cell": func(world *demandWorld) {
			world.assignment.Cell = "cell-b"
			world.observe("CapacityVerified", "", nil)
		},
		"an earlier revision": func(world *demandWorld) {
			disabled := world.endpoint().Status.Revision
			world.observe("CapacityVerified", "", func(evidence map[string]any) { evidence["revision"] = disabled - 1 })
		},
		"an earlier member": func(world *demandWorld) {
			created := world.request().GetCreationTimestamp()
			world.observe("CapacityVerified", "", func(evidence map[string]any) { evidence["memberCreated"] = created.Add(-time.Second) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := drainingWorld(t, drainStarts["project released and disengaged"])
			report(world)
			world.sweep(12)
			endpoint := world.endpoint()
			if endpoint.Spec.Lifecycle != "Deleting" {
				t.Fatalf("drain ended without an authentic report: lifecycle %s", endpoint.Spec.Lifecycle)
			}
			world.requireRoutes("without an authentic report")
			world.clock = endpoint.Status.WithdrawnAt.Add(disableTimeout - deadlineMargin)
			world.sweep(1)
			world.requireRoutes("before the disable deadline")
			world.sweep(12)
			if endpoint := world.endpoint(); endpoint.Spec.Lifecycle != "Retired" {
				t.Fatalf("drain did not end at the disable deadline: lifecycle %s, records %v", endpoint.Spec.Lifecycle, world.records())
			}
		})
	}
}
