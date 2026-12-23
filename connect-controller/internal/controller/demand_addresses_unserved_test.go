package controller

import (
	"testing"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
)

// claimsAt counts the gateway's address claims by Location.
func (world *keyWorld) claimsAt() map[string]int {
	world.t.Helper()
	counts := map[string]int{}
	for _, claim := range world.claims(world.gateway) {
		counts[claim.GetLabels()[demandAddressLocationLabel]]++
	}
	return counts
}

func (world *keyWorld) requireClaims(context string, dfw, ord int) {
	world.t.Helper()
	if got := world.claimsAt(); got["dfw"] != dfw || got["ord"] != ord {
		world.t.Fatalf("%s: claims by Location %v, want dfw %d and ord %d", context, got, dfw, ord)
	}
}

// assign sets or clears the endpoint's assignment.
func (world *keyWorld) assign(assignment connectv1alpha1.EndpointAssignment) {
	world.t.Helper()
	endpoint := world.endpoint()
	endpoint.Spec.Assignment = assignment
	if err := world.store.Update(world.ctx, endpoint); err != nil {
		world.t.Fatal(err)
	}
}

// A Connector claims addresses, and gets a key, only at a Location whose cell
// has reported that it can serve the gateway.
func TestDemandClaimsNoAddressesBeforeACapacityReport(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	placement := world.matchLocation("ord")
	world.sweep(4)
	world.requireClaims("ord has not reported", 4, 0)
	world.at("ord", func() {
		if world.keyNamed(laptopKey) != nil || world.keyNamed(phoneKey) != nil {
			t.Fatal("a key was delivered to a Location that has not reported it can serve")
		}
	})

	world.serveLocation("ord", placement)
	world.sweep(1)
	world.requireClaims("ord serves", 4, 4)
	world.at("ord", func() {
		if world.keyNamed(laptopKey) == nil || world.keyNamed(phoneKey) == nil {
			t.Fatal("no key was delivered once the Location could serve")
		}
	})
}

// The reconcile that first sees the cell's report also makes the claims, so
// they need no event of their own.
func TestDemandClaimsAddressesWithTheCapacityReport(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	world.matchLocation("ord")
	world.at("ord", func() {
		world.sweep(2)
		world.hostname = world.endpoint().Spec.Hostname
		world.sweep(2)
		world.place()
		world.requireClaims("before the report", 4, 0)
		world.report("CapacityVerified", "ProviderPending", nil)
		world.reconcileEndpoint()
	})
	world.requireClaims("one reconcile after the report", 4, 4)
}

// Claims made at a Location that never could serve are released with their
// keys, and those at a serving Location stay as they are.
func TestDemandReleasesAddressesOfAnUnservedLocation(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	world.matchLocation("ord")
	world.at("ord", func() {
		world.sweep(2)
		world.assign(world.assignment)
		world.sweep(1)
		// Karmada delivered the keys to a cluster that never reports on them.
		for _, publicKey := range []string{laptopKey, phoneKey} {
			key := world.keyNamed(publicKey)
			if key == nil {
				t.Fatal("no key at ord to release")
			}
			world.placeKey(key, "cell-a", nil)
		}
	})
	world.requireClaims("claimed before the release", 4, 4)
	prefix, pool := world.claimed(world.gateway, laptopKey)

	world.at("ord", func() { world.assign(connectv1alpha1.EndpointAssignment{}) })
	world.sweep(3)
	world.requireClaims("ord never served", 4, 0)
	world.at("ord", func() {
		if world.keyNamed(laptopKey) != nil || world.keyNamed(phoneKey) != nil {
			t.Fatal("a key outlived its released addresses")
		}
		if condition := world.revocationPending(); condition != nil {
			t.Fatalf("still waiting on a cell that never served: %+v", condition)
		}
	})
	if again, againPool := world.claimed(world.gateway, laptopKey); again != prefix || againPool != pool {
		t.Fatalf("a serving Location's addresses moved from %s, %s to %s, %s", prefix, pool, again, againPool)
	}
}

// A Location that served keeps its Connectors' addresses and keys while its
// endpoint has no assignment, as when it moves to another cell.
func TestDemandKeepsAddressesOfALocationThatServed(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	world.sweep(1)
	prefix, pool := world.claimed(world.gateway, laptopKey)

	endpoint := world.endpoint()
	if endpoint.Status.PreviousServing == nil {
		t.Fatal("the endpoint never served")
	}
	endpoint.Spec.Assignment = connectv1alpha1.EndpointAssignment{}
	endpoint.Status.Conditions = nil
	if err := world.store.Update(world.ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	desired, err := DemandAuthorizedKeys(world.ctx, world.customer, world.service, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if len(desired.Keys) != 2 {
		t.Fatalf("keys while the endpoint is unassigned: %+v", desired.Keys)
	}
	if again, againPool := world.claimed(world.gateway, laptopKey); again != prefix || againPool != pool {
		t.Fatalf("addresses moved from %s, %s to %s, %s", prefix, pool, again, againPool)
	}
}
