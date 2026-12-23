package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/workloadidentity"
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

// restartWriter is a restart that also forgets what the writer noted.
func (f *wiFixture) restartWriter() {
	old := f.renderer.Writer
	f.renderer.Writer = &workloadidentity.Writer{Hub: old.Hub, Namespace: old.Namespace, Provider: old.Provider, Now: old.Now,
		Names: old.Names}
}

// nameAt is the name of the hub's object for "net" at metro.
func nameAt(metro string) string {
	return workloadidentity.ObjectName("project-a", "default", "net", metro)
}

type requestQueue struct{ added []string }

func (q *requestQueue) Add(r mcreconcile.Request) {
	q.added = append(q.added, string(r.ClusterName)+"/"+r.NamespacedName.String())
}

// Checks never list the whole hub while the watch is ready, however many there
// are, and list it twice each while it isn't.
func TestChecksDontListTheWholeHub(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addLocation("location-b")
	f.serve()
	listings := func(check func()) int {
		before := f.hubListings
		check()
		return f.hubListings - before
	}
	if got := listings(func() {
		for range 40 {
			f.serve()
		}
	}); got != 0 {
		t.Fatalf("40 checks listed the hub %d times", got)
	}
	if got := listings(func() {
		if err := f.renderer.Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}); got != 1 {
		t.Fatalf("a sweep listed the hub %d times", got)
	}
	f.noWatch = true
	if got := listings(func() { f.serve() }); got != 2 {
		t.Fatalf("a check without the watch listed the hub %d times", got)
	}
}

// An object the watch lacks, at a Location no placement names any more, is what
// a former leader's last write leaves. The sweep finds it and wakes the network's
// gateways, whose next check then withdraws what its rule no longer allows.
func TestTheSweepHandsOnWhatTheWatchLacks(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addLocation("location-b")
	f.serve()
	f.removePlacement("location-b")
	f.watchLacks = map[string]bool{nameAt("location-b"): true}
	f.restartWriter()
	queue := &requestQueue{}
	f.renderer.queue = queue
	f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) {
		mustSet(t, u, true, "spec", "disabled")
		u.SetGeneration(2)
	})
	rules := func() int { return len(settingsOf(t, f.at("location-b")).Rules) }
	if f.serve(); rules() != 1 {
		t.Fatal("the check found an object nothing here knew of")
	}
	for range 2 {
		if err := f.renderer.Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"project-a/default/gw"}; !slices.Equal(queue.added, want) {
		t.Fatalf("two sweeps woke %v, want %v once", queue.added, want)
	}
	if f.serve(); rules() != 0 {
		t.Fatal("the check it woke didn't withdraw from the object")
	}
}

// While an issuer's status is behind its spec, a rule stays only as it is
// delivered everywhere. A Location the watch lacks, where it is delivered with
// other claims, still counts.
func TestARuleKeptForBeingDeliveredIsComparedEverywhere(t *testing.T) {
	for name, tc := range map[string]struct {
		claims, says string
	}{
		"the same claims everywhere": {"app-1", "True Accepted@1"},
		"other claims there":         {"app-0", "False IssuerStatusBehind@1"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.addLocation("location-b")
			f.serve()
			f.removePlacement("location-b")
			other := f.at("location-b")
			configuration, _, _ := unstructured.NestedString(other.Object, "spec", "configuration")
			mustSet(t, other, strings.ReplaceAll(configuration, "app-1", tc.claims), "spec", "configuration")
			if err := f.hub.Update(context.Background(), other); err != nil {
				t.Fatal(err)
			}
			f.watchLacks = map[string]bool{nameAt("location-b"): true}
			f.restartWriter()
			f.change(workloadIdentityIssuerGVK, "idp", func(u *unstructured.Unstructured) { u.SetGeneration(2) })
			if f.serve(); f.accepted("join") != tc.says {
				t.Fatalf("the rule says %s, want %s", f.accepted("join"), tc.says)
			}
		})
	}
}

// A hub that no longer serves the kind fails a check, which ends nothing.
func TestAKindTheHubDoesntServeEndsNothing(t *testing.T) {
	f := newWIFixture(t, nil)
	f.serve()
	before := settingsOf(t, f.at(wiMetro))
	f.hubLists = errors.New("the server could not find the requested resource")
	f.clock = f.clock.Add(2 * workloadidentity.RefreshAfter)
	if _, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net"); err == nil {
		t.Fatal("the check passed")
	}
	f.hubLists = nil
	if after := settingsOf(t, f.at(wiMetro)); len(after.Rules) != 1 || !after.RenderedAt.Equal(before.RenderedAt) {
		t.Fatalf("%+v", after)
	}
}

// Addresses are never given back on what the watch says: an object it lacks
// still uses them.
func TestAddressesDontGoBackOnWhatTheWatchLacks(t *testing.T) {
	f := newWIFixture(t, nil)
	f.serve()
	f.watchLacks = map[string]bool{nameAt(wiMetro): true}
	f.restartWriter()
	claims := func() int {
		var list unstructured.UnstructuredList
		list.SetGroupVersionKind(ipClaimGVK.GroupVersion().WithKind(ipClaimGVK.Kind + "List"))
		if err := f.project.List(context.Background(), &list); err != nil {
			t.Fatal(err)
		}
		return len(list.Items)
	}
	before := claims()
	for range 2 {
		left, err := f.renderer.releaseStrays(context.Background(), "project-a", f.project, "default", "network-uid")
		if err != nil || left != before || claims() != before || before == 0 {
			t.Fatalf("%d claims of %d left, reported %d: %v", claims(), before, left, err)
		}
		f.clock = f.clock.Add(2 * workloadidentity.ReleaseAfter)
	}
}
