package endpoints

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestIneligibleGatewayCannotCreatePresenceNamespace(t *testing.T) {
	ctx := context.Background()
	placement := &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "west"}}}
	for name, spec := range map[string]connect.ConnectGatewaySpec{
		"legacy":              {ContractVersion: "legacy-v1", Placement: placement},
		"no placement":        {ContractVersion: "managed-network-v1"},
		"deselected location": {ContractVersion: "managed-network-v1", Placement: placement},
	} {
		t.Run(name, func(t *testing.T) {
			gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: spec}
			location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "home")
			location.Object["spec"] = map[string]interface{}{"topology": map[string]interface{}{"region": "east"}}
			project := resourceClient(t, gateway, location, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: "tenant-ns"}})
			hub := resourceClient(t)
			svc := &Service{Customer: func(context.Context, string) (client.Client, error) { return project, nil }, Demand: &KubernetesDriver{Karmada: hub}, PresenceNetworks: func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error) {
				t.Fatal("resolved networks for ineligible gateway")
				return nil, nil
			}}
			ep := &connect.ConnectEndpoint{Spec: connect.ConnectEndpointSpec{CustomerProject: "tenant", GatewayNamespace: "default", GatewayName: "gw", GatewayUID: "gw-uid", Metro: "home"}}
			if err := svc.syncPresence(ctx, ep); err == nil {
				t.Fatal("accepted ineligible gateway")
			}
			if err := hub.Get(ctx, client.ObjectKey{Name: "ns-tenant-ns"}, &corev1.Namespace{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected absent mapped namespace, got %v", err)
			}
		})
	}
}

func TestMappedPresenceWithoutWorkloads(t *testing.T) {
	ctx := context.Background()
	projectNamespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: "tenant-ns"}}
	project := resourceClient(t, projectNamespace)
	for _, name := range []string{"west", "east"} {
		location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", name)
		location.Object["spec"] = map[string]interface{}{"topology": map[string]interface{}{"region": "selected"}}
		if err := project.Create(ctx, location); err != nil {
			t.Fatal(err)
		}
	}
	hub := resourceClient(t)
	store := resourceClient(t)
	svc := &Service{Customer: func(context.Context, string) (client.Client, error) { return project, nil }, Reconciler: &Reconciler{Project: store}, Demand: &KubernetesDriver{Project: store, Karmada: hub, RuntimeNamespace: "runtime"}, PresenceNetworks: func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error) {
		return map[string]string{"shared": "network-uid"}, nil
	}}
	allocate := func(name, location string) *connect.ConnectEndpoint {
		t.Helper()
		gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name, UID: types.UID("gateway-" + name)}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "selected"}}}}}
		if err := project.Create(ctx, gateway); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		ep, err := reserve(ctx, store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "project", CustomerProjectUID: "p-uid", GatewayName: name, GatewayNamespace: "default", GatewayUID: string(gateway.UID), Metro: location}, demandScope)
		if err != nil {
			t.Fatal(err)
		}
		assignCell(t, svc, ep, "cell")
		if err := svc.syncPresence(ctx, ep); err != nil {
			t.Fatal(err)
		}
		return ep
	}
	first := allocate("one", "west")
	second := allocate("two", "west")
	moved := allocate("one", "east")
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(bindingGVK.GroupVersion().WithKind("NetworkBindingList"))
	if err := hub.List(ctx, list); err != nil || len(list.Items) != 3 {
		t.Fatalf("claims=%v error=%v", list.Items, err)
	}
	var kept *unstructured.Unstructured
	for index := range list.Items {
		claim := &list.Items[index]
		owner := metav1.GetControllerOf(claim)
		if claim.GetNamespace() != "ns-tenant-ns" || owner == nil || owner.Kind != placementGVK.Kind || owner.UID == "" {
			t.Fatal("not a mapped local owner", claim)
		}
		if owner.Name == second.Name {
			kept = claim.DeepCopy()
		}
	}
	if kept == nil {
		t.Fatal("missing second gateway claim")
	}
	labels := kept.GetLabels()
	labels[networkUIDLabel] = "network-uid"
	labels["nso.example/test"] = "keep"
	kept.SetLabels(labels)
	if err := hub.Update(ctx, kept); err != nil {
		t.Fatal(err)
	}
	if err := svc.syncPresence(ctx, second); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		_ = svc.removePresence(ctx, first)
	}
	if err := hub.List(ctx, list); err != nil || len(list.Items) != 2 {
		t.Fatalf("other gateway or destination claim lost: %d %v", len(list.Items), err)
	}
	if err := hub.Get(ctx, client.ObjectKeyFromObject(kept), kept); err != nil || kept.GetLabels()["nso.example/test"] != "keep" || kept.GetLabels()[networkUIDLabel] != "network-uid" {
		t.Fatalf("NSO metadata changed %v", err)
	}
	if err := hub.Delete(ctx, kept); err != nil {
		t.Fatal(err)
	}
	foreign := object(bindingGVK, kept.GetNamespace(), kept.GetName())
	foreign.SetUID("foreign")
	foreign.Object["spec"] = kept.Object["spec"]
	if err := hub.Create(ctx, foreign); err != nil {
		t.Fatal(err)
	}
	if err := svc.syncPresence(ctx, second); err == nil {
		t.Fatal("adopted foreign claim")
	}
	for range 4 {
		_ = svc.removePresence(ctx, second)
		_ = svc.removePresence(ctx, moved)
	}
	if err := hub.List(ctx, list); err != nil || len(list.Items) != 1 || list.Items[0].GetUID() != "foreign" {
		t.Fatal("cleanup changed unowned consumer", err)
	}
}

// presenceFixture is a service, the endpoint of a gateway that selects one
// Location, and the capacity report of a cell there, not yet on the hub.
func presenceFixture(t *testing.T) (*Service, *connect.ConnectEndpoint, *bindingapi.ResourceBinding) {
	t.Helper()
	now := time.Now()
	placed := newPlacementFixture(t, now)
	spec := placed.endpoint.Spec
	placed.location.Object["spec"] = map[string]interface{}{"topology": map[string]interface{}{"region": "selected"}}
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: spec.GatewayNamespace, Name: spec.GatewayName, UID: types.UID(spec.GatewayUID)}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "selected"}}}}}
	project := resourceClient(t, placed.location, gateway, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: spec.GatewayNamespace, UID: "tenant-ns"}})
	store := resourceClient(t, placed.endpoint)
	hub := resourceClient(t, placed.source, placed.policy)
	if err := bindingapi.AddToScheme(hub.Scheme()); err != nil {
		t.Fatal(err)
	}
	// Each object made again is a new incarnation, as on a real hub.
	creates := 0
	hub = interceptor.NewClient(hub.(client.WithWatch), interceptor.Funcs{Create: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		creates++
		obj.SetUID(types.UID(fmt.Sprintf("%s-%d", obj.GetName(), creates)))
		return target.Create(ctx, obj, opts...)
	}})
	svc := &Service{Customer: func(context.Context, string) (client.Client, error) { return project, nil }, Reconciler: &Reconciler{Project: store, Now: func() time.Time { return now.Add(2 * time.Second) }}, Demand: &KubernetesDriver{Project: store, Karmada: hub, RuntimeNamespace: CellNamespace}, PresenceNetworks: declare(map[string]string{"shared": "network-uid"})}
	endpoint := &connect.ConnectEndpoint{}
	if err := store.Get(context.Background(), client.ObjectKeyFromObject(placed.endpoint), endpoint); err != nil {
		t.Fatal(err)
	}
	return svc, endpoint, placed.binding
}

// declare is a gateway's network list that never changes.
func declare(networks map[string]string) func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error) {
	return func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error) {
		return networks, nil
	}
}

// assignCell persists the assignment that a cell's capacity report gives.
func assignCell(t *testing.T, svc *Service, endpoint *connect.ConnectEndpoint, cell string) {
	t.Helper()
	endpoint.Spec.Assignment.Cell = cell
	if err := svc.Reconciler.Project.Update(context.Background(), endpoint); err != nil {
		t.Fatal(err)
	}
}

// presenceObjects lists what the hub holds of one presence kind.
func presenceObjects(t *testing.T, svc *Service, gvk schema.GroupVersionKind) []unstructured.Unstructured {
	t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
	if err := svc.Demand.Karmada.List(context.Background(), list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

// expectPresence checks the count of placements and NetworkBindings, and the reason.
func expectPresence(t *testing.T, svc *Service, endpoint *connect.ConnectEndpoint, count int, reason string) {
	t.Helper()
	for _, gvk := range []schema.GroupVersionKind{placementGVK, bindingGVK} {
		if items := presenceObjects(t, svc, gvk); len(items) != count {
			t.Fatalf("%d %ss, want %d", len(items), gvk.Kind, count)
		}
	}
	expectReason(t, endpoint, reason)
}

func expectReason(t *testing.T, endpoint *connect.ConnectEndpoint, reason string) {
	t.Helper()
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "NetworkPresenceReady")
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != reason {
		t.Fatalf("NetworkPresenceReady = %+v, want False/%s", condition, reason)
	}
}

// A Location that never reported that it can serve is asked for no network.
func TestNoPresenceBeforeALocationCanServe(t *testing.T) {
	svc, endpoint, _ := presenceFixture(t)
	svc.reconcileDemand(context.Background(), endpoint)
	expectPresence(t, svc, endpoint, 0, ReasonCapacityPending)
}

// An endpoint that never served and has no assignment loses the presence it
// has. The next report brings it back.
func TestPresenceWhereNoCellEverServedIsRemoved(t *testing.T) {
	ctx := context.Background()
	svc, endpoint, _ := presenceFixture(t)
	assignCell(t, svc, endpoint, "cell")
	svc.reconcileDemand(ctx, endpoint)
	expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")

	if err := svc.reassignDemand(ctx, endpoint, "CellChanged"); err != nil {
		t.Fatal(err)
	}
	removeUntilEnding(t, svc, endpoint, placementGVK)
	svc.reconcileDemand(ctx, endpoint)
	expectPresence(t, svc, endpoint, 0, ReasonCapacityPending)

	assignCell(t, svc, endpoint, "other-cell")
	svc.reconcileDemand(ctx, endpoint)
	expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")
}

// setFinalizers sets what keeps the objects of one presence kind from ending.
func setFinalizers(t *testing.T, svc *Service, gvk schema.GroupVersionKind, finalizers ...string) {
	t.Helper()
	for _, item := range presenceObjects(t, svc, gvk) {
		item.SetFinalizers(finalizers)
		if err := svc.Demand.Karmada.Update(context.Background(), &item); err != nil {
			t.Fatal(err)
		}
	}
}

// removeUntilEnding reconciles until the object of a kind is ending or gone.
func removeUntilEnding(t *testing.T, svc *Service, endpoint *connect.ConnectEndpoint, gvk schema.GroupVersionKind) {
	t.Helper()
	for range 6 {
		items := presenceObjects(t, svc, gvk)
		if len(items) == 0 || items[0].GetDeletionTimestamp() != nil {
			return
		}
		if svc.reconcileDemand(context.Background(), endpoint) {
			t.Fatal("a pass of the removal failed")
		}
	}
	t.Fatalf("the removal never ended the %s", gvk.Kind)
}

// Networks that are wanted again during their removal come back by themselves.
// Until then the endpoint gives the reason for the removal, and writes it once.
func TestPresenceComesBackAfterAnInterruptedRemoval(t *testing.T) {
	ctx := context.Background()
	shared, held := map[string]string{"shared": "network-uid"}, []string{"test/hold"}
	report := func(svc *Service, report client.Object) error { return svc.Demand.Karmada.Create(ctx, report) }
	refill := func(svc *Service, _ client.Object) error { svc.PresenceNetworks = declare(shared); return nil }
	for _, test := range []struct {
		name, reason string
		ending       schema.GroupVersionKind // the object whose end the removal has reached
		finalizers   []string                // what keeps that object terminating
		cell         string                  // the assignment during the removal
		networks     map[string]string       // the gateway's networks during the removal
		resume       func(*Service, client.Object) error
	}{
		{"the binding is terminating", ReasonCapacityPending, bindingGVK, held, "", shared, report},
		{"the placement is terminating", ReasonCapacityPending, placementGVK, held, "", shared, report},
		{"the placement is gone and not yet recorded", ReasonCapacityPending, placementGVK, nil, "", shared, report},
		{"the same after an empty network list", "PresenceUnverified", placementGVK, nil, "cell-a", nil, refill},
	} {
		t.Run(test.name, func(t *testing.T) {
			svc, endpoint, report := presenceFixture(t)
			assignCell(t, svc, endpoint, "cell-a")
			svc.reconcileDemand(ctx, endpoint)
			expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")

			setFinalizers(t, svc, test.ending, test.finalizers...)
			svc.PresenceNetworks = declare(test.networks)
			assignCell(t, svc, endpoint, test.cell)
			removeUntilEnding(t, svc, endpoint, test.ending)
			expectReason(t, endpoint, test.reason)
			written := endpoint.ResourceVersion
			if test.finalizers != nil && (svc.reconcileDemand(ctx, endpoint) || endpoint.ResourceVersion != written || len(presenceObjects(t, svc, placementGVK)) != 1) {
				t.Fatal("a pass that only waits failed, wrote the endpoint or lost the placement")
			}

			if err := test.resume(svc, report); err != nil {
				t.Fatal(err)
			}
			svc.reconcileDemand(ctx, endpoint)
			setFinalizers(t, svc, test.ending)
			svc.reconcileDemand(ctx, endpoint)
			expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")
		})
	}
}

// A missing capacity report does not hide an error.
func TestPresenceErrorBeforeALocationCanServe(t *testing.T) {
	svc, endpoint, _ := presenceFixture(t)
	svc.Customer = func(context.Context, string) (client.Client, error) { return nil, errors.New("no project API") }
	svc.reconcileDemand(context.Background(), endpoint)
	expectPresence(t, svc, endpoint, 0, "PresenceUnverified")
}

// An endpoint that served keeps its networks while it moves to another cell.
func TestServedEndpointKeepsItsPresenceWithoutACell(t *testing.T) {
	ctx := context.Background()
	svc, endpoint, _ := presenceFixture(t)
	assignCell(t, svc, endpoint, "cell")
	if err := svc.syncPresence(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	endpoint.Status.PreviousServing = &connect.ServingCertificate{Revision: 1}
	if err := svc.reassignDemand(ctx, endpoint, "CellChanged"); err != nil {
		t.Fatal(err)
	}
	if err := svc.syncPresence(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.Spec.Assignment.Cell != "" {
		t.Fatal("the endpoint still has a cell")
	}
	expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")
}

// The reconcile that first sees the cell's capacity report also asks for the
// networks, so nothing else has to wake the endpoint.
func TestPresenceFollowsTheCapacityReportInOneReconcile(t *testing.T) {
	ctx := context.Background()
	svc, endpoint, report := presenceFixture(t)
	svc.reconcileDemand(ctx, endpoint)
	expectPresence(t, svc, endpoint, 0, ReasonCapacityPending)

	if err := svc.Demand.Karmada.Create(ctx, report); err != nil {
		t.Fatal(err)
	}
	svc.reconcileDemand(ctx, endpoint)
	expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")
}

// fakePlacementCache stands in for the placements cache. GetInformer fails
// when the cache was never started, and the informer reports whether it
// synced.
type fakePlacementCache struct {
	cache.Cache
	err    error
	synced bool
}

type syncedInformer struct {
	cache.Informer
	synced bool
}

func (i syncedInformer) HasSynced() bool { return i.synced }

func (c fakePlacementCache) GetInformer(context.Context, client.Object, ...cache.InformerGetOption) (cache.Informer, error) {
	if c.err != nil {
		return nil, c.err
	}
	return syncedInformer{synced: c.synced}, nil
}

// A wait for a hub placement to terminate relies on the placements cache to
// announce its removal. That holds only while the cache's watch is running;
// a cache that is configured but never started, or has not synced, announces
// nothing, so the wait must ask to be rechecked.
func TestPresenceTeardownWaitFollowsTheRunningWatch(t *testing.T) {
	for _, test := range []struct {
		name      string
		placement cache.Cache
		unwatched bool
	}{
		{"no cache", nil, true},
		{"cache never started", fakePlacementCache{err: errors.New("the cache is not started")}, true},
		{"cache not synced", fakePlacementCache{}, true},
		{"cache synced", fakePlacementCache{synced: true}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			svc, endpoint, _ := presenceFixture(t)
			svc.sources.Placements = test.placement
			hub := svc.Demand.Karmada
			assignCell(t, svc, endpoint, "cell")
			if err := svc.syncPresence(ctx, endpoint); err != nil {
				t.Fatal(err)
			}
			// A finalizer keeps the hub placement terminating.
			owner := object(placementGVK, "ns-tenant-ns", endpoint.Name)
			if err := hub.Get(ctx, client.ObjectKeyFromObject(owner), owner); err != nil {
				t.Fatal(err)
			}
			owner.SetFinalizers([]string{"test/hold"})
			if err := hub.Update(ctx, owner); err != nil {
				t.Fatal(err)
			}
			// The wait for the placement is the pass that deletes it.
			var wait *waitingError
			for range 6 {
				err := svc.removePresence(ctx, endpoint)
				if errors.As(err, &wait) && wait.message == "waiting for hub placement to terminate" {
					break
				}
				wait = nil
			}
			if wait == nil {
				t.Fatal("teardown never waited for the hub placement")
			}
			if wait.unwatched != test.unwatched {
				t.Fatalf("wait unwatched = %v, want %v", wait.unwatched, test.unwatched)
			}
		})
	}
}
