package controller

import (
	"context"
	"reflect"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestConsumerPlacementLifecycle(t *testing.T) {
	ctx := t.Context()
	settings := ConsumerPlacement{Project: "canary-project", SourceNamespace: "default", Gateway: "edge-unattended-canary", Location: "us-central-1", Member: "central-only", Domain: "example.test"}
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: settings.SourceNamespace, Name: settings.Gateway, UID: "gateway-uid"}}
	source := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: placementName(gateway.Name, settings.Location), Namespace: gateway.Namespace, UID: "source-one", OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}, Annotations: map[string]string{projectionHostname: "untrusted.example", "unrelated": "preserve"}}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: gateway.Name, LocationRef: settings.Location}}
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gateway, source).Build()
	settings.Hub = fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, hub client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		obj.SetUID(types.UID(obj.GetName() + obj.GetObjectKind().GroupVersionKind().Kind))
		return hub.Create(ctx, obj, opts...)
	}, Delete: func(ctx context.Context, hub client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
		options := (&client.DeleteOptions{}).ApplyOptions(opts)
		if options.Preconditions == nil || *options.Preconditions.UID != obj.GetUID() || *options.Preconditions.ResourceVersion != obj.GetResourceVersion() {
			t.Fatal("missing deletion fences")
		}
		return hub.Delete(ctx, obj, opts...)
	}}).Build()
	key := client.ObjectKeyFromObject(source)
	sync := func() {
		t.Helper()
		if _, err := settings.sync(ctx, project, key); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	sync()
	children := settings.children(source)
	read := func(want *unstructured.Unstructured) *unstructured.Unstructured {
		t.Helper()
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(want.GroupVersionKind())
		if err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(want), obj); err != nil {
			t.Fatal(err)
		}
		return obj
	}
	placement, policy := read(children[0]), read(children[1])
	if placement.GetAnnotations()[projectionHostname] != placement.GetName()+".example.test" || len(placement.GetAnnotations()) != 1 || placement.GetNamespace() != "masque-system" {
		t.Fatal(placement)
	}
	selectors, _, _ := unstructured.NestedSlice(policy.Object, "spec", "resourceSelectors")
	target, _, _ := unstructured.NestedMap(policy.Object, "spec", "placement")
	if !reflect.DeepEqual(selectors, []any{map[string]any{"kind": "ConnectGatewayPlacement", "apiVersion": connect.GroupVersion.String(), "namespace": "masque-system", "name": placement.GetName()}}) || !reflect.DeepEqual(target, map[string]any{"clusterAffinity": map[string]any{"clusterNames": []any{"central-only"}}}) {
		t.Fatal(policy)
	}
	sync()
	if read(children[0]).GetResourceVersion() != placement.GetResourceVersion() || read(children[1]).GetResourceVersion() != policy.GetResourceVersion() {
		t.Fatal("idempotent sync rewrote children")
	}
	if err := project.Delete(ctx, source); err != nil {
		t.Fatal(err)
	}
	sync()
	sync()
	sync()
	if err := project.Get(ctx, key, &connect.ConnectGatewayPlacement{}); !apierrors.IsNotFound(err) {
		t.Fatalf("source not removed: %v", err)
	}
	for _, child := range children {
		if err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(child), child); !apierrors.IsNotFound(err) {
			t.Fatalf("old child not removed: %v", err)
		}
	}
	source.UID = "source-two"
	source.ResourceVersion = ""
	if err := project.Create(ctx, source); err != nil {
		t.Fatal(err)
	}
	sync()
	sync()
	newChildren := settings.children(source)
	if read(newChildren[0]).GetName() == placement.GetName() {
		t.Fatal("new source reused old identity")
	}
	foreign := read(newChildren[1])
	foreign.SetLabels(map[string]string{projectionUID: "another-source"})
	if err := settings.Hub.Update(ctx, foreign); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.sync(ctx, project, key); err == nil {
		t.Fatal("accepted foreign policy")
	}
	if err := project.Delete(ctx, source); err != nil {
		t.Fatal(err)
	}
	sync()
	if _, err := settings.sync(ctx, project, key); err == nil {
		t.Fatal("removed foreign policy")
	}
	if read(newChildren[1]).GetLabels()[projectionUID] != "another-source" {
		t.Fatal("foreign policy modified")
	}
}

func TestConsumerPlacementIsolation(t *testing.T) {
	settings := ConsumerPlacement{Project: "project-a", SourceNamespace: "default", Gateway: "edge-unattended-canary", Location: "us-central-1"}
	selected := client.ObjectKey{Namespace: "default", Name: placementName(settings.Gateway, settings.Location)}
	if !settings.selected("project-a", selected) {
		t.Fatal("canary not selected")
	}
	for _, item := range []struct{ project, namespace, name string }{{"project-b", "default", selected.Name}, {"project-a", "other", selected.Name}, {"project-a", "default", "smoke-masque-central-us-central-1"}, {"project-a", "default", "edge-unattended-canary-us-east-1"}} {
		if settings.selected(item.project, client.ObjectKey{Namespace: item.namespace, Name: item.name}) {
			t.Fatal("selected sibling", item)
		}
	}
	source := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: selected.Name, Namespace: selected.Namespace, UID: "placement-id"}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: settings.Gateway, LocationRef: settings.Location}}
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: settings.Gateway, Namespace: settings.SourceNamespace, UID: "new-gateway"}}
	source.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}
	source.OwnerReferences[0].UID = "old-gateway"
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(source, gateway).Build()
	if _, err := settings.sync(t.Context(), project, selected); err != nil {
		t.Fatal(err)
	}
	if err := project.Get(t.Context(), selected, source); err != nil || len(source.Finalizers) != 0 {
		t.Fatalf("touched stale gateway child: %v", err)
	}
}
