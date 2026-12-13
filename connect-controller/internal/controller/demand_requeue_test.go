package controller

import (
	"context"
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// reconcileEndpoint runs one controller reconcile of the world's endpoint, a
// second after the last, and returns when the controller would run it next.
func (world *demandWorld) reconcileEndpoint() reconcile.Result {
	world.t.Helper()
	world.clock = world.clock.Add(time.Second)
	world.schedule()
	result, err := world.service.Reconcile(world.ctx, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "service", Name: world.name}})
	if err != nil {
		world.t.Fatal(err)
	}
	world.schedule()
	return result
}

// syncFailures reads connect_endpoint_sync_failures_total across its steps.
func syncFailures(t *testing.T) float64 {
	t.Helper()
	families, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	total := 0.0
	for _, family := range families {
		if family.GetName() == "connect_endpoint_sync_failures_total" {
			for _, metric := range family.GetMetric() {
				total += metric.GetCounter().GetValue()
			}
		}
	}
	return total
}

// A member that reports not serving ends the endpoint's DNS only after the
// withdrawal window, and the controller comes back when the window ends: no
// event marks it.
func TestDemandReconcileReturnsWhenTheWithdrawalWindowEnds(t *testing.T) {
	world, _ := servedWorld(t)
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.clock = world.clock.Add(30 * time.Second)
	world.report("CapacityVerified", "ProviderPending", nil)
	result := world.reconcileEndpoint()
	// Not serving was first seen about a minute and a half before the window
	// ends.
	if result.RequeueAfter < 60*time.Second || result.RequeueAfter > 2*time.Minute {
		t.Fatalf("requeue after %v, want what is left of the two minute withdrawal window", result.RequeueAfter)
	}
}

// A serving endpoint asks for no later look but the one deadline it knows:
// the certificate's expiry margin.
func TestDemandReconcileOfServingEndpointAsksForNoRecheck(t *testing.T) {
	world, _ := servedWorld(t)
	for range 3 {
		world.report("Serving", "", nil)
		result := world.reconcileEndpoint()
		margin := world.endpoint().Status.NotAfter.Sub(world.clock) - 5*time.Minute
		if result.RequeueAfter < margin-5*time.Second || result.RequeueAfter > margin {
			t.Fatalf("serving endpoint asked to run again after %v, want only the %v until the expiry margin", result.RequeueAfter, margin)
		}
	}
}

// At the certificate's expiry margin, with no renewal delivered, the endpoint
// stops being Ready on its own wake, and its records stay.
func TestDemandCertificateExpiryEndsReady(t *testing.T) {
	world, _ := servedWorld(t)
	world.requireReady(true, "before the margin")
	world.clock = world.endpoint().Status.NotAfter.Add(-5 * time.Minute).Add(time.Second)
	world.report("Serving", "", nil)
	result := world.reconcileEndpoint()
	if result.RequeueAfter != 0 {
		t.Fatalf("expired endpoint asks to run again after %v", result.RequeueAfter)
	}
	endpoint := world.endpoint()
	if condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready"); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != "CertificateExpiring" {
		t.Fatalf("Ready condition %+v, want False/CertificateExpiring", condition)
	}
	world.requireRoutes("after the margin")
}

// A Location that stops matching is held for ten minutes before its endpoint
// drains, and the controller comes back when the hold ends.
func TestDemandReconcileReturnsWhenTheLocationHoldEnds(t *testing.T) {
	world, _ := servedWorld(t)
	location := unstructuredObject(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "dfw")
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(location), location); err != nil {
		t.Fatal(err)
	}
	location.Object["spec"] = map[string]any{"topology": map[string]any{"region": "elsewhere"}}
	if err := world.customer.Update(world.ctx, location); err != nil {
		t.Fatal(err)
	}
	result := world.reconcileEndpoint()
	if hold := endpoints.LocationHold; result.RequeueAfter < hold-5*time.Second || result.RequeueAfter > hold {
		t.Fatalf("requeue after %v, want the %v hold", result.RequeueAfter, hold)
	}
	world.clock = world.clock.Add(4 * time.Minute)
	result = world.reconcileEndpoint()
	if hold := endpoints.LocationHold - 4*time.Minute; result.RequeueAfter < hold-5*time.Second || result.RequeueAfter > hold {
		t.Fatalf("requeue after %v, want what is left of the hold, about %v", result.RequeueAfter, hold)
	}
}

// A request Karmada scheduled to no cluster is retried on a backoff, and the
// controller comes back when the backoff ends.
func TestDemandReconcileReturnsForTheScheduleRetry(t *testing.T) {
	world := newDemandWorld(t)
	world.noCell = true
	world.gatewayReady()
	// The pass that makes the attempt and the pass that waits on the backoff
	// both come back when it ends.
	for _, pass := range []string{"request", "attempt", "wait"} {
		result := world.reconcileEndpoint()
		if pass == "request" {
			continue // creates the request; nothing is scheduled yet
		}
		if result.RequeueAfter <= 0 || result.RequeueAfter > 5*time.Second {
			t.Fatalf("%s pass: requeue after %v, want the end of the 5s schedule backoff", pass, result.RequeueAfter)
		}
	}
}

// A certificate Secret Karmada put on another cluster is sent again on a
// backoff, and the controller comes back when the backoff ends.
func TestDemandReconcileReturnsForTheSecretRedelivery(t *testing.T) {
	world, _ := servedWorld(t)
	second := world.issue()
	newName := world.name + "-" + second
	world.secretCluster[newName] = "cell-b"
	var result reconcile.Result
	for pass := range 4 {
		world.report("Serving", "", nil)
		result = world.reconcileEndpoint()
		if pass != 1 {
			continue // the pass that finds the misplaced Secret and waits on the backoff
		}
		if result.RequeueAfter <= 0 || result.RequeueAfter > 10*time.Second {
			t.Fatalf("requeue after %v, want the end of the Secret re-delivery backoff", result.RequeueAfter)
		}
	}
}

// A key Karmada put on another cluster is deleted and sent again on a backoff.
// The controller comes back when the backoff ends, both on the pass that finds
// the key misplaced and on the passes that wait.
func TestDemandReconcileReturnsForTheKeyRedelivery(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	world.placeKey(world.keyNamed(laptopKey), "cell-b", galacticStatus(true, "Authorized", 4))
	found := world.reconcileEndpoint()
	if found.RequeueAfter <= 0 || found.RequeueAfter > 5*time.Second {
		t.Fatalf("pass that found the misplaced key: requeue after %v, want the 5s backoff", found.RequeueAfter)
	}
	waiting := world.reconcileEndpoint()
	if waiting.RequeueAfter <= 0 || waiting.RequeueAfter > 5*time.Second {
		t.Fatalf("pass that waits on the backoff: requeue after %v, want what is left of 5s", waiting.RequeueAfter)
	}
}

// Cleanup waits for the member to report the endpoint disabled. That wait is
// not a failure and is not counted as one, and no timer polls it: the member's
// report arrives through the request's binding, and the endpoint comes back
// at the deadline after which cleanup goes on without it.
func TestDemandReconcileTreatsCleanupWaitsAsWaits(t *testing.T) {
	world, _ := servedWorld(t)
	if err := world.customer.Delete(world.ctx, world.gateway); err != nil {
		t.Fatal(err)
	}
	world.reconcileEndpoint() // the gateway is gone: the endpoint starts to drain
	failures := syncFailures(t)
	result := world.reconcileEndpoint()
	if result.RequeueAfter < 9*time.Minute || result.RequeueAfter > 10*time.Minute {
		t.Fatalf("requeue after %v while waiting for the member, want the end of the ten minute disable deadline", result.RequeueAfter)
	}
	if got := syncFailures(t) - failures; got != 0 {
		t.Fatalf("a wait was counted as %v failures", got)
	}
}

// A delete decided from the hub cache is confirmed with the API server. A
// cache that still shows a Secret on the wrong cluster, after Karmada moved it
// to the request's, does not delete the Secret.
func TestDemandMisplacedSecretNotDeletedOnAStaleCache(t *testing.T) {
	world, _ := servedWorld(t)
	second := world.issue()
	newName := world.name + "-" + second
	world.secretCluster[newName] = "cell-b"
	world.reconcileEndpoint() // delivers the Secret; Karmada puts it on cell-b
	var frozen []bindingapi.ResourceBinding
	list := &bindingapi.ResourceBindingList{}
	if err := world.hubRaw.List(world.ctx, list, client.InNamespace(endpoints.CellNamespace)); err != nil {
		t.Fatal(err)
	}
	frozen = list.Items
	// Karmada then moves the Secret to the request's cluster, but the cache
	// the controller reads has not seen it.
	world.reschedule(newName, "cell-a")
	world.service.Demand.KarmadaReader = world.hub
	world.service.Demand.Karmada = interceptor.NewClient(world.hub.(client.WithWatch), interceptor.Funcs{List: func(ctx context.Context, target client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if err := target.List(ctx, list, opts...); err != nil {
			return err
		}
		if bindings, ok := list.(*bindingapi.ResourceBindingList); ok {
			bindings.Items = frozen
		}
		return nil
	}})
	world.deletions = nil
	world.clock = world.clock.Add(time.Minute)
	world.report("Serving", "", nil)
	world.reconcileEndpoint()
	if countOf(world.deletions, "hub/Secret/"+newName) != 0 {
		t.Fatalf("deleted a correctly placed Secret on a stale cache: %v", world.deletions)
	}
	if err := world.hubGet(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: newName}}); err != nil {
		t.Fatal(err)
	}
}

// The same for a hub key the cache shows on the wrong cluster after Karmada
// moved it: it is not deleted and delivered again.
func TestDemandMisplacedKeyNotDeletedOnAStaleCache(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	world.placeKey(key, "cell-b", galacticStatus(true, "Authorized", 4))
	list := &bindingapi.ResourceBindingList{}
	if err := world.hubRaw.List(world.ctx, list, client.InNamespace(endpoints.CellNamespace)); err != nil {
		t.Fatal(err)
	}
	frozen := list.Items
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	world.service.Demand.KarmadaReader = world.hub
	world.service.Demand.Karmada = interceptor.NewClient(world.hub.(client.WithWatch), interceptor.Funcs{List: func(ctx context.Context, target client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if err := target.List(ctx, list, opts...); err != nil {
			return err
		}
		if bindings, ok := list.(*bindingapi.ResourceBindingList); ok {
			bindings.Items = frozen
		}
		return nil
	}})
	world.deletions = nil
	world.reconcileEndpoint()
	if countOf(world.deletions, "hub/MASQUEAuthorizedKey/"+key.GetName()) != 0 {
		t.Fatalf("deleted a correctly placed key on a stale cache: %v", world.deletions)
	}
	if current := world.keyNamed(laptopKey); current == nil || current.GetUID() != key.GetUID() {
		t.Fatal("key replaced")
	}
}

var _ = connectv1alpha1.GroupVersion
