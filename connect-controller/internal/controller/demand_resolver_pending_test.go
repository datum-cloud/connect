package controller

import (
	"slices"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"go.datum.net/connect-controller/internal/networkdns"
)

var resolverDNS = map[string]any{"nameservers": []any{"fd53::53"}, "contextRef": map[string]any{"name": "dns"}, "accessBindingRef": map[string]any{"name": "access"}, "searches": []any{"example.internal"}}

// networkContext creates the Network's context in the world, created at the
// given time and holding dns when it is not nil.
func (world *keyWorld) networkContext(created time.Time, dns map[string]any) *unstructured.Unstructured {
	world.t.Helper()
	obj := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkContext"}, "default", world.vpc.Name)
	obj.SetGeneration(1)
	obj.SetCreationTimestamp(metav1.NewTime(created))
	obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network-uid"})
	spec := map[string]any{"network": map[string]any{"name": "default"}, "location": map[string]any{"name": "dfw"}}
	if dns != nil {
		spec["dns"] = dns
	}
	obj.Object["spec"] = spec
	if err := world.customer.Create(world.ctx, obj); err != nil {
		world.t.Fatal(err)
	}
	return obj
}

func (world *keyWorld) setContextDNS(obj *unstructured.Unstructured, dns map[string]any) {
	world.t.Helper()
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		world.t.Fatal(err)
	}
	if dns == nil {
		unstructured.RemoveNestedField(obj.Object, "spec", "dns")
	} else if err := unstructured.SetNestedField(obj.Object, dns, "spec", "dns"); err != nil {
		world.t.Fatal(err)
	}
	if err := world.customer.Update(world.ctx, obj); err != nil {
		world.t.Fatal(err)
	}
}

func (world *keyWorld) resolve(endpointCreated time.Time) (*networkdns.Candidate, string, time.Duration) {
	world.t.Helper()
	endpoint := world.endpoint()
	endpoint.CreationTimestamp = metav1.NewTime(endpointCreated)
	ctx, wake := endpoints.CollectWakes(world.ctx)
	candidate, pending, conflict, err := demandResolver(ctx, world.customer, world.service, endpoint, "default", networkPrefixValue, world.vpc)
	if err != nil || conflict != "" {
		world.t.Fatalf("resolver: conflict %q, %v", conflict, err)
	}
	return candidate, pending, wake()
}

// A resolver that does not derive, because spec.dns is partial, holds the
// grant as long as one that is absent: only a resolver that would be granted
// ends the wait before the settle period does.
func TestDemandKeyWaitsForADerivableResolver(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	partial := map[string]any{"nameservers": []any{"fd53::53"}}
	obj := world.networkContext(world.clock, partial)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	if world.keyNamed(laptopKey) != nil {
		t.Fatal("a key was granted on a partial resolver")
	}
	world.setContextDNS(obj, resolverDNS)
	world.sweep(1)
	got, _, err := unstructured.NestedStringSlice(world.keyNamed(laptopKey).Object, "spec", "routes")
	if want := []string{networkPrefixValue, "fd53::53/128"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("first grant routes %v, want %v: %v", got, want, err)
	}
}

// A creation time ahead of the controller's clock must not stretch the wait.
func TestDemandResolverWaitIsCappedAtTheSettlePeriod(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	world.networkContext(world.clock.Add(time.Hour), nil)
	_, pending, left := world.resolve(world.clock)
	if pending == "" || left <= 0 || left > demandResolverSettle {
		t.Fatalf("pending %q, wake %s; want a wake within %s", pending, left, demandResolverSettle)
	}
	// The whole wait is capped too: one settle period after it began, the
	// grant goes ahead whatever the creation time says.
	world.clock = world.clock.Add(demandResolverSettle + time.Second)
	if _, pending, left = world.resolve(world.clock); pending != "" || left != 0 {
		t.Fatalf("a creation time in the future kept the grant waiting: pending %q, wake %s", pending, left)
	}
}

// A context that does not exist yet is waited for as long as a young one,
// counted from when the endpoint was created.
func TestDemandKeyWaitsForAnAbsentContext(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	_, pending, left := world.resolve(world.clock)
	if pending == "" || left <= 0 || left > demandResolverSettle {
		t.Fatalf("absent context: pending %q, wake %s", pending, left)
	}
	world.clock = world.clock.Add(demandResolverSettle + time.Second)
	if _, pending, left = world.resolve(world.clock.Add(-demandResolverSettle - time.Second)); pending != "" || left != 0 {
		t.Fatalf("absent context after the settle period: pending %q, wake %s", pending, left)
	}
	if got := world.service.ResolverWaits.Len(); got != 0 {
		t.Fatalf("%d waits still counted after the wait ended", got)
	}
}

// A key already delivered stays as it is while the grant waits for a
// resolver, instead of being revoked, for example after the hold-down
// on a lost resolver has run out.
func TestDemandPendingResolverHoldsDeliveredKeys(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	obj := world.networkContext(world.clock.Add(-time.Hour), resolverDNS)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	if key == nil {
		t.Fatal("key not delivered")
	}
	// The context is recreated young and without a resolver after the
	// hold-down on the lost one has run out.
	if err := world.customer.Delete(world.ctx, obj); err != nil {
		t.Fatal(err)
	}
	// A pass while the context is gone runs the lost resolver's hold-down
	// out, so the recreated context below meets no hold.
	world.sweep(1)
	world.clock = world.clock.Add(demandResolverHoldDown + time.Second)
	world.networkContext(world.clock, nil)
	world.sweep(2)
	held := world.keyNamed(laptopKey)
	if held == nil {
		t.Fatal("a delivered key was revoked while the resolver is pending")
	}
	if want, _, _ := unstructured.NestedStringSlice(key.Object, "spec", "routes"); want != nil {
		got, _, _ := unstructured.NestedStringSlice(held.Object, "spec", "routes")
		if !slices.Equal(got, want) {
			t.Fatalf("held key routes %v, want %v", got, want)
		}
	}
}

// The wait for a resolver reaches the controller as a requeue, for the
// binding and the endpoint alike, because no object announces its end.
func TestDemandPendingResolverRequeuesThroughTheReconcilers(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	world.networkContext(world.clock, nil)
	world.bind("laptop-default", "laptop")
	manager := fixedManager{clients: map[multicluster.ClusterName]client.Client{"customer": world.customer}}
	reconciler := &ConnectReconciler{mgr: manager, kind: "connectnetworkbinding", Endpoints: world.service}
	result, err := reconciler.Reconcile(t.Context(), requestFor("customer", "default", "laptop-default"))
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter <= 0 || result.RequeueAfter > demandResolverSettle+time.Second {
		t.Fatalf("binding requeue after %s, want the end of the %s settle period", result.RequeueAfter, demandResolverSettle)
	}
	if ready := meta.FindStatusCondition(world.getBinding("laptop-default").Status.Conditions, "Ready"); ready == nil || ready.Reason != "ResolverPending" {
		t.Fatalf("binding Ready %+v, want ResolverPending", ready)
	}
	endpointResult := world.reconcileEndpoint()
	if endpointResult.RequeueAfter <= 0 || endpointResult.RequeueAfter > demandResolverSettle+time.Second {
		t.Fatalf("endpoint requeue after %s, want the end of the %s settle period", endpointResult.RequeueAfter, demandResolverSettle)
	}
}

// Two endpoints of the same name in different namespaces wait for the same
// Network's resolver apart, so retiring one never ends the other's wait.
func TestResolverWaitsAreKeptPerNamespace(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	first := world.endpoint()
	first.Namespace = "service"
	second := first.DeepCopy()
	second.Namespace = "other-service"
	for _, endpoint := range []*connectv1alpha1.ConnectEndpoint{first, second} {
		endpoint.CreationTimestamp = metav1.NewTime(world.clock)
		ctx, _ := endpoints.CollectWakes(world.ctx)
		if _, pending, _, err := demandResolver(ctx, world.customer, world.service, endpoint, "default", networkPrefixValue, world.vpc); err != nil || pending == "" {
			t.Fatalf("pending %q, err %v; want a wait", pending, err)
		}
	}
	if got := world.service.ResolverWaits.Len(); got != 2 {
		t.Fatalf("%d waits for two endpoints, want 2", got)
	}
	world.service.ResolverWaits.Forget(endpoints.ResolverKeyPrefix(first), "")
	if got := world.service.ResolverWaits.Len(); got != 1 {
		t.Fatalf("%d waits after one endpoint retired, want the other's 1", got)
	}
}
