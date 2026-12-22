package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/workloadidentity"
)

// reported delivers project-a's network, reports on the gateway's placements
// and returns the one at the fixture's metro.
func (f *wiFixture) reported() *connectv1alpha1.ConnectGatewayPlacement {
	f.t.Helper()
	ctx := context.Background()
	delivery, err := f.renderer.Deliver(ctx, "project-a", f.project, "default", "net")
	if err != nil {
		f.t.Fatal(err)
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := f.project.Get(ctx, client.ObjectKey{Namespace: "default", Name: "gw"}, gateway); err != nil {
		f.t.Fatal(err)
	}
	if delivery != nil {
		if f.pending, err = f.renderer.reportPlacements(ctx, f.project, gateway, delivery); err != nil {
			f.t.Fatal(err)
		}
	}
	return f.placement()
}

func (f *wiFixture) placement() *connectv1alpha1.ConnectGatewayPlacement {
	f.t.Helper()
	placement := &connectv1alpha1.ConnectGatewayPlacement{}
	if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "gw-" + wiMetro}, placement); err != nil {
		f.t.Fatal(err)
	}
	return placement
}

// apply makes the one cell of the hub's object at the fixture's metro report
// its settings applied at revision.
func (f *wiFixture) apply(revision int64) {
	f.t.Helper()
	name := f.at(wiMetro).GetName()
	f.bind(name, "Applied")
	binding := &unstructured.Unstructured{}
	binding.SetGroupVersionKind(resourceBindingGVK)
	key := client.ObjectKey{Namespace: "masque-system", Name: name + "-networkworkloadidentity"}
	if err := f.hub.Get(context.Background(), key, binding); err != nil {
		f.t.Fatal(err)
	}
	mustSet(f.t, binding, []any{map[string]any{"clusterName": "cell-a", "status": map[string]any{"revision": revision,
		"conditions": []any{map[string]any{"type": "Ready", "status": "True", "reason": "Applied"}}}}},
		"status", "aggregatedStatus")
	if err := f.hub.Update(context.Background(), binding); err != nil {
		f.t.Fatal(err)
	}
}

// claimed counts project-a's address claims.
func (f *wiFixture) claimed() int {
	f.t.Helper()
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(ipClaimGVK.GroupVersion().WithKind("IPClaimList"))
	if err := f.project.List(context.Background(), &list); err != nil {
		f.t.Fatal(err)
	}
	return len(list.Items)
}

// A placement says what a workload uses to join there, and whether it can yet.
func TestWorkloadIdentityRendererReportsHowToJoin(t *testing.T) {
	f := newWIFixture(t, nil)
	check := func(when, want string) {
		t.Helper()
		placement := f.reported()
		join := placement.Status.WorkloadJoin
		if join == nil || join.Audience != "https://"+wiHost+"/projects/"+wiProjectUID ||
			join.VPCSelector != "ns-"+wiNamespaceUID+"/net-"+wiMetro {
			t.Fatalf("%s: join %+v", when, join)
		}
		c := meta.FindStatusCondition(placement.Status.Conditions, connectv1alpha1.ConditionWorkloadIdentityProgrammed)
		if c == nil || string(c.Status)+" "+c.Reason != want || c.Message == "" {
			t.Fatalf("%s: %+v, want %s", when, c, want)
		}
		if waiting := want == "False AddressesPending" || want == "False NotApplied"; f.pending != waiting {
			t.Fatalf("%s: pending %t", when, f.pending)
		}
		if !meta.IsStatusConditionTrue(placement.Status.Conditions, "Ready") {
			t.Fatalf("%s: the placement's own condition is gone", when)
		}
		if again := f.reported(); again.ResourceVersion != placement.ResourceVersion {
			t.Fatalf("%s: written again with nothing changed", when)
		}
	}
	f.ipam.pending = true
	check("with no addresses", "False AddressesPending")
	f.ipam.pending = false
	for _, claim := range f.claims() {
		if err := f.project.Delete(context.Background(), claim); err != nil {
			t.Fatal(err)
		}
	}
	check("delivered", "False NotApplied")
	f.apply(1)
	check("applied", "True Programmed")
	f.addSecondIssuer()
	check("with a newer revision", "False NotApplied")
	f.apply(2)
	check("applied again", "True Programmed")
	f.disableIssuer()
	f.change(workloadidentity.NetworkRuleGVK, "join-2", func(u *unstructured.Unstructured) { mustSet(t, u, true, "spec", "disabled") })
	check("with no accepted rule", "False NoAcceptedRule")

	// While the network can't be read, nothing is said anew.
	before := f.placement().ResourceVersion
	f.unserveNetworks(staleMapping)
	if after := f.reported(); after.ResourceVersion != before {
		t.Fatalf("reported with the network unreadable: %+v", after.Status)
	}
	f.readable()

	// A Location taken off the renderer's list, or a host of another gateway's,
	// says neither.
	f.renderer.Locations = map[string]bool{"elsewhere": true}
	placement := f.reported()
	if placement.Status.WorkloadJoin != nil ||
		meta.FindStatusCondition(placement.Status.Conditions, connectv1alpha1.ConditionWorkloadIdentityProgrammed) != nil {
		t.Fatalf("off the list: %+v", placement.Status)
	}
}

// A placement whose hostname isn't its endpoint's says nothing of joining: the
// audience would be another host's.
func TestWorkloadIdentityRendererReportsOnlyItsOwnHost(t *testing.T) {
	f := newWIFixture(t, func(placement *connectv1alpha1.ConnectGatewayPlacement, _ *unstructured.Unstructured) {
		placement.Status.Hostname = "stale.example.com"
	})
	if join := f.reported().Status.WorkloadJoin; join != nil {
		t.Fatalf("join %+v", join)
	}
}

// A project that stops using Connect has every network's settings withdrawn,
// its addresses given back once the cells are done, and no other project's
// touched.
func TestWorkloadIdentityRendererTearsDownAProject(t *testing.T) {
	ctx := context.Background()
	f := newWIFixture(t, nil)
	f.addLocation("location-b")
	f.deliver()
	b := f.addProject("project-b")
	if _, err := f.renderer.Deliver(ctx, "project-b", b, "default", "net"); err != nil {
		t.Fatal(err)
	}
	// The manager no longer serves the project, as when its teardown runs.
	delete(f.projects, "project-a")
	teardown := func() error { return f.renderer.TeardownConsumer(ctx, "project-a", f.project, nil) }
	if err := teardown(); err == nil {
		t.Fatal("done before any cell said so")
	}
	for _, metro := range []string{wiMetro, "location-b"} {
		name := f.at(metro).GetName()
		if f.enabled(name) {
			t.Fatalf("%s: still enabled", metro)
		}
		f.bind(name, "Applied")
	}
	f.sweep()
	if err := teardown(); err == nil || f.claimed() != 4 {
		t.Fatalf("with cells still serving: %v, %d claims", err, f.claimed())
	}
	for _, metro := range []string{wiMetro, "location-b"} {
		f.bind(f.at(metro).GetName(), "Disabled")
	}
	if err := teardown(); err == nil || f.claimed() != 4 {
		t.Fatalf("with sessions that may still be ending: %v, %d claims", err, f.claimed())
	}
	f.clock = f.clock.Add(workloadidentity.ReleaseAfter)
	f.ipam.err = errors.New("no addresses service")
	if err := teardown(); err == nil || len(f.objects()) != 3 {
		t.Fatalf("with its addresses not given back: %v, %d objects", err, len(f.objects()))
	}
	f.ipam.err = nil
	if err := teardown(); err != nil {
		t.Fatal(err)
	}
	if objects := f.objects(); len(objects) != 1 || f.claimed() != 0 ||
		!f.enabled(workloadidentity.ObjectName("project-b", "default", "net", wiMetro)) {
		t.Fatalf("%d objects, %d claims left", len(objects), f.claimed())
	}
	if err := teardown(); err != nil {
		t.Fatalf("run again: %v", err)
	}
}

// A project that leaves Connect also gives back claims nothing was delivered on:
// nothing would find them later.
func TestWorkloadIdentityRendererTearsDownUndeliveredClaims(t *testing.T) {
	ctx := context.Background()
	f := newWIFixture(t, nil)
	f.ipam.pending = true
	f.deliver()
	if len(f.objects()) != 0 || f.claimed() != 2 {
		t.Fatalf("before: %d objects, %d claims", len(f.objects()), f.claimed())
	}
	if err := f.renderer.TeardownConsumer(ctx, "project-a", f.project, nil); err == nil || f.claimed() != 2 {
		t.Fatalf("at first: %v, %d claims", err, f.claimed())
	}
	f.clock = f.clock.Add(workloadidentity.ReleaseAfter)
	if err := f.renderer.TeardownConsumer(ctx, "project-a", f.project, nil); err != nil || f.claimed() != 0 {
		t.Fatalf("after the wait: %v, %d claims", err, f.claimed())
	}
}

// A cell that never answers holds a project that left Connect only until no
// session can be left. Its addresses are then given back, and the disabled
// object stays for the cell to follow.
func TestWorkloadIdentityRendererLetsAProjectGoOnceNoSessionIsLeft(t *testing.T) {
	ctx := context.Background()
	f := newWIFixture(t, nil)
	f.deliver()
	name := f.at(wiMetro).GetName()
	f.bind(name, "Applied")
	teardown := func() error { return f.renderer.TeardownConsumer(ctx, "project-a", f.project, nil) }
	f.clock = f.clock.Add(workloadidentity.SettledAfter - 1)
	for range 2 {
		if err := teardown(); err == nil || f.claimed() != 2 {
			t.Fatalf("a moment too soon: %v, %d claims", err, f.claimed())
		}
	}
	f.clock = f.clock.Add(1)
	if err := teardown(); err != nil || f.claimed() != 0 || f.enabled(name) {
		t.Fatalf("26 hours on: %v, %d claims, enabled %t", err, f.claimed(), f.enabled(name))
	}
}

// Only a managed gateway that isn't being deleted serves workloads. Another
// one on the network delivers nothing, and its passes write the rules' status
// once, not back and forth.
func TestWorkloadIdentityRendererServesOnlyManagedGateways(t *testing.T) {
	now := metav1.Now()
	managed := connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{UID: "uid"},
		Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract}}
	legacy, deleting, unnamed := managed, managed, managed
	legacy.Spec.ContractVersion = "older"
	deleting.DeletionTimestamp = &now
	unnamed.UID = ""
	for name, tc := range map[string]struct {
		gateway connectv1alpha1.ConnectGateway
		serves  bool
	}{"managed": {managed, true}, "legacy": {legacy, false}, "deleting": {deleting, false}, "with no UID": {unnamed, false}} {
		if got := servesWorkloads(&tc.gateway); got != tc.serves {
			t.Errorf("%s: %t", name, got)
		}
	}

	ctx := context.Background()
	f := newWIFixture(t, nil)
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := f.project.Get(ctx, client.ObjectKey{Namespace: "default", Name: "gw"}, gateway); err != nil {
		t.Fatal(err)
	}
	gateway.Spec.ContractVersion = "older"
	if err := f.project.Update(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	serve := func() string {
		if _, _, err := f.renderer.serve(ctx, "project-a", f.project, gateway); err != nil {
			t.Fatal(err)
		}
		rule := acceptedNetworkRule(t)
		if err := f.project.Get(ctx, client.ObjectKeyFromObject(rule), rule); err != nil {
			t.Fatal(err)
		}
		return rule.GetResourceVersion()
	}
	if first, second := serve(), serve(); first != second || f.accepted("join") != "False NoGateway@1" || len(f.objects()) != 0 {
		t.Fatalf("a legacy gateway: status versions %s and %s, %s, %d objects", first, second, f.accepted("join"), len(f.objects()))
	}
}

// A gateway that waits for addresses or a Location is checked again soon, then
// less and less often, and at the usual pace once it no longer waits.
func TestWorkloadIdentityRendererChecksAWaitingGatewaySooner(t *testing.T) {
	f := newWIFixture(t, nil)
	wait := func(after time.Duration, pending bool, want time.Duration) {
		t.Helper()
		f.clock = f.clock.Add(after)
		if got := f.renderer.recheckAfter("project-a/default/gw", pending); got != want {
			t.Fatalf("checked again after %s, want %s", got, want)
		}
	}
	wait(0, false, WorkloadIdentityResync)
	wait(0, true, WorkloadIdentityPendingRecheck)
	wait(3*time.Second, true, 3*time.Second)
	wait(9*time.Second, true, 12*time.Second)
	wait(time.Hour, true, WorkloadIdentityResync)
	wait(0, false, WorkloadIdentityResync)
	wait(time.Hour, true, WorkloadIdentityPendingRecheck)
	if got := f.renderer.recheckAfter("project-b/default/gw", true); got != WorkloadIdentityPendingRecheck {
		t.Fatalf("another gateway: %s", got)
	}
}
