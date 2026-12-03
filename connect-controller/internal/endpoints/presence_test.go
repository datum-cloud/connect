package endpoints

import (
	"context"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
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
