package endpoints

import (
	"context"
	"errors"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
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
			project := resourceClient(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: "tenant-ns"}})
			location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "west")
			location.Object["spec"] = map[string]interface{}{"topology": map[string]interface{}{"region": "selected"}}
			if err := project.Create(ctx, location); err != nil {
				t.Fatal(err)
			}
			gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "one", UID: "gateway-one"}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "selected"}}}}}
			if err := project.Create(ctx, gateway); err != nil {
				t.Fatal(err)
			}
			hub := resourceClient(t)
			store := resourceClient(t)
			svc := &Service{Customer: func(context.Context, string) (client.Client, error) { return project, nil }, Reconciler: &Reconciler{Project: store}, Demand: &KubernetesDriver{Project: store, Karmada: hub, RuntimeNamespace: "runtime"}, PresenceNetworks: func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error) {
				return map[string]string{"shared": "network-uid"}, nil
			}}
			svc.sources.Placements = test.placement
			endpoint, err := reserve(ctx, store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "project", CustomerProjectUID: "p-uid", GatewayName: "one", GatewayNamespace: "default", GatewayUID: "gateway-one", Metro: "west"}, demandScope)
			if err != nil {
				t.Fatal(err)
			}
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
