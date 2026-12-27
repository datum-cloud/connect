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

// presenceFixture is a service and the endpoint of a gateway that selects one
// Location, before any cell there reported that it can serve. The report is
// what the hub holds once a cell did.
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
	svc := &Service{Customer: func(context.Context, string) (client.Client, error) { return project, nil }, Reconciler: &Reconciler{Project: store, Now: func() time.Time { return now.Add(2 * time.Second) }}, Demand: &KubernetesDriver{Project: store, Karmada: hub, RuntimeNamespace: CellNamespace}, PresenceNetworks: func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error) {
		return map[string]string{"shared": "network-uid"}, nil
	}}
	endpoint := &connect.ConnectEndpoint{}
	if err := store.Get(context.Background(), client.ObjectKeyFromObject(placed.endpoint), endpoint); err != nil {
		t.Fatal(err)
	}
	return svc, endpoint, placed.binding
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

// expectPresence checks how many hub placements and NetworkBindings exist, and
// the reason the endpoint gives for its network presence.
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
	if err := svc.syncPresence(context.Background(), endpoint); err != nil {
		t.Fatal(err)
	}
	expectPresence(t, svc, endpoint, 0, ReasonCapacityPending)
}

// An endpoint that never served and has no assignment loses the presence it
// has. The next report brings it back.
func TestPresenceWhereNoCellEverServedIsRemoved(t *testing.T) {
	ctx := context.Background()
	svc, endpoint, _ := presenceFixture(t)
	sync := func() {
		t.Helper()
		// Each removal is confirmed on a later pass.
		var wait *waitingError
		for range 4 {
			if err := svc.syncPresence(ctx, endpoint); err != nil && !errors.As(err, &wait) {
				t.Fatal(err)
			}
		}
	}
	assignCell(t, svc, endpoint, "cell")
	sync()
	expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")

	if err := svc.reassignDemand(ctx, endpoint, "CellChanged"); err != nil {
		t.Fatal(err)
	}
	sync()
	expectPresence(t, svc, endpoint, 0, ReasonCapacityPending)

	assignCell(t, svc, endpoint, "other-cell")
	sync()
	expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")
}

// Networks that are wanted again while their removal is under way come back by
// themselves, whatever the hub still holds at that moment. Until then the
// endpoint gives the reason for the removal, and writes it once.
func TestPresenceComesBackAfterAnInterruptedRemoval(t *testing.T) {
	for _, test := range []struct {
		name string
		// The removal has reached the end of this object, and held says that
		// a finalizer keeps it terminating.
		ending schema.GroupVersionKind
		held   bool
		// emptied removes the networks from the gateway, not the capacity.
		emptied bool
		reason  string
	}{
		{"the binding is terminating", bindingGVK, true, false, ReasonCapacityPending},
		{"the placement is terminating", placementGVK, true, false, ReasonCapacityPending},
		{"the placement is gone and not yet recorded", placementGVK, false, false, ReasonCapacityPending},
		{"the same after an empty network list", placementGVK, false, true, "PresenceUnverified"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			svc, endpoint, report := presenceFixture(t)
			networks := svc.PresenceNetworks
			assignCell(t, svc, endpoint, "cell-a")
			if err := svc.syncPresence(ctx, endpoint); err != nil {
				t.Fatal(err)
			}
			hold := func(finalizers ...string) {
				t.Helper()
				item := presenceObjects(t, svc, test.ending)[0]
				item.SetFinalizers(finalizers)
				if err := svc.Demand.Karmada.Update(ctx, &item); err != nil {
					t.Fatal(err)
				}
			}
			if test.held {
				hold("test/hold")
			}
			if test.emptied {
				svc.PresenceNetworks = func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error) {
					return nil, nil
				}
			} else {
				assignCell(t, svc, endpoint, "")
			}
			live := func() bool {
				items := presenceObjects(t, svc, test.ending)
				return len(items) == 1 && items[0].GetDeletionTimestamp() == nil
			}
			for pass := 0; live(); pass++ {
				if pass == 6 {
					t.Fatalf("the removal never ended the %s", test.ending.Kind)
				}
				svc.reconcileDemand(ctx, endpoint)
			}
			expectReason(t, endpoint, test.reason)
			written := endpoint.ResourceVersion
			if test.held && (svc.reconcileDemand(ctx, endpoint) || endpoint.ResourceVersion != written) {
				t.Fatal("a pass that only waits failed or wrote the endpoint")
			}

			if test.emptied {
				svc.PresenceNetworks = networks
			} else if err := svc.Demand.Karmada.Create(ctx, report); err != nil {
				t.Fatal(err)
			}
			svc.reconcileDemand(ctx, endpoint)
			if test.held {
				hold()
			}
			svc.reconcileDemand(ctx, endpoint)
			expectPresence(t, svc, endpoint, 1, "AwaitingNetworkPresence")
			if !live() {
				t.Fatalf("the %s is still the one that was removed", test.ending.Kind)
			}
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
