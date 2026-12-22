package controller

import (
	"context"
	"testing"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
)

// Checks and sweeps read a gateway's reservations from the cache, at any number
// of Locations, and list every project's only while the cache isn't ready.
func TestReservationsComeFromTheCache(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addLocation("location-b")
	f.addLocation("location-c")
	ready, asked := false, map[string]bool{}
	f.renderer.Reservations = func(_ context.Context, gatewayUID string) ([]connectv1alpha1.ConnectEndpoint, bool) {
		asked[gatewayUID] = true
		var list connectv1alpha1.ConnectEndpointList
		if err := f.service.List(context.Background(), &list); err != nil {
			t.Fatal(err)
		}
		f.serviceListings--
		return list.Items, ready
	}
	round := func() (check, sweep int) {
		before := f.serviceListings
		f.serve()
		check, before = f.serviceListings-before, f.serviceListings
		if err := f.renderer.Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
		return check, f.serviceListings - before
	}
	if check, sweep := round(); check != 1 || sweep != 3 {
		t.Fatalf("without the cache: %d listings in a check, %d in a sweep of 3 Locations", check, sweep)
	}
	ready = true
	if check, sweep := round(); check != 0 || sweep != 0 {
		t.Fatalf("with the cache: %d listings in a check, %d in a sweep", check, sweep)
	}
	if len(asked) != 1 || !asked["gw-uid"] || len(f.objects()) != 3 {
		t.Fatalf("asked for %v; %d objects delivered", asked, len(f.objects()))
	}
}

// A reservation the cache doesn't have yet ends nothing: the sweep waits before
// it withdraws, and a check only adds nothing.
func TestACacheThatIsBehindEndsNothing(t *testing.T) {
	f := newWIFixture(t, nil)
	f.serve()
	before := settingsOf(t, f.at(wiMetro))
	f.renderer.Reservations = func(context.Context, string) ([]connectv1alpha1.ConnectEndpoint, bool) { return nil, true }
	f.serve()
	if err := f.renderer.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if after := settingsOf(t, f.at(wiMetro)); len(after.Rules) != len(before.Rules) || !f.enabled(f.at(wiMetro).GetName()) {
		t.Fatalf("%d rules left of %d", len(after.Rules), len(before.Rules))
	}
	f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter)
	if err := f.renderer.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.enabled(f.at(wiMetro).GetName()) {
		t.Fatal("still served after it has had no endpoint for so long")
	}
}
