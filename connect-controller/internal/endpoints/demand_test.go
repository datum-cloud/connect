package endpoints

import (
	"context"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"strings"
	"testing"
	"time"
)

func TestProjectGatewayDemandLifecycle(t *testing.T) {
	ctx := context.Background()
	project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", "customer")
	project.SetUID("customer-uid")
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "a"}}}}}
	location := func(name string) *unstructured.Unstructured {
		obj := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", name)
		obj.Object["spec"] = map[string]interface{}{"topology": map[string]interface{}{"region": name}}
		return obj
	}
	customer := resourceClient(t, gateway, location("a"), location("b"))
	store, hub := resourceClient(t), resourceClient(t)
	driver := &KubernetesDriver{Project: store, Karmada: hub, Certificates: resourceClient(t), CertificateNamespace: "certificates", RuntimeNamespace: "runtime"}
	svc := &Service{Demand: driver, Reconciler: &Reconciler{Project: store, Now: time.Now}, Root: resourceClient(t, project), Customer: func(context.Context, string) (client.Client, error) { return customer, nil }, Namespace: "service", Domain: "example.test", Provision: true}
	syncLocation := func(loc string) {
		t.Helper()
		if err := svc.Sync(ctx, customer, "customer", gateway, map[string]string{loc: loc}); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			if err := svc.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	request := func(loc string) *unstructured.Unstructured {
		return object(demandGVK, "runtime", Name("customer-uid", "gw-uid", loc))
	}
	a, b := request("a"), request("b")
	syncLocation("a")
	if err := hub.Get(ctx, client.ObjectKeyFromObject(a), a); err != nil {
		t.Fatal(err)
	}
	first := a.GetUID()
	if spec := a.Object["spec"].(map[string]interface{}); len(spec) != 2 || spec["location"] != "a" || spec["hostname"] == "" {
		t.Fatal(spec)
	}
	policy := object(policyGVK, "runtime", a.GetName())
	if err := hub.Get(ctx, client.ObjectKeyFromObject(policy), policy); err != nil {
		t.Fatal(err)
	}
	target, _, _ := unstructured.NestedString(policy.Object, "spec", "placement", "clusterAffinity", "labelSelector", "matchLabels", "topology.datum.net/location")
	if target != "a" {
		t.Fatal(target)
	}
	syncLocation("a")
	if err := hub.Get(ctx, client.ObjectKeyFromObject(a), a); err != nil || a.GetUID() != first {
		t.Fatal("unstable delivery", err)
	}
	gateway.Spec.Placement.LocationSelector.MatchLabels["region"] = "b"
	if err := customer.Update(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	syncLocation("b")
	if err := hub.Get(ctx, client.ObjectKeyFromObject(a), a); !apierrors.IsNotFound(err) {
		t.Fatal("removed Location not drained", err)
	}
	retired := &connect.ConnectEndpoint{}
	if err := store.Get(ctx, client.ObjectKey{Namespace: "service", Name: a.GetName()}, retired); err != nil || retired.Spec.Lifecycle != "Retired" || retired.Status.CertificateRef.Name == "" {
		t.Fatal("removed Location not retired after its certificate request", err, retired.Spec.Lifecycle)
	}
	if err := store.Get(ctx, client.ObjectKey{Namespace: "service", Name: retired.Status.CertificateRef.Name}, object(certificateGVK, "service", retired.Status.CertificateRef.Name)); !apierrors.IsNotFound(err) {
		t.Fatal("certificate request outlived the retired reservation", err)
	}
	if err := hub.Get(ctx, client.ObjectKeyFromObject(b), b); err != nil {
		t.Fatal(err)
	}
	if err := customer.Delete(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	if err := hub.Delete(ctx, b); err != nil {
		t.Fatal(err)
	}
	replacement := request("b")
	replacement.SetUID("foreign")
	replacement.Object["spec"] = b.Object["spec"]
	if err := hub.Create(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := svc.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := hub.Get(ctx, client.ObjectKeyFromObject(b), b); err != nil || b.GetUID() != "foreign" {
		t.Fatal("destroyed replacement", err)
	}
	pending := &connect.ConnectEndpoint{}
	if err := store.Get(ctx, client.ObjectKey{Namespace: "service", Name: b.GetName()}, pending); err != nil || pending.Spec.Lifecycle != "Deleting" {
		t.Fatal("cleanup reported prematurely", err)
	}
}

// Hub admission cannot compare a policy's Location label with its request, so
// the controller refuses to adopt either child when it targets another Location.
func TestDemandRefusesChildForAnotherLocation(t *testing.T) {
	for _, kind := range []schema.GroupVersionKind{demandGVK, policyGVK} {
		t.Run(kind.Kind, func(t *testing.T) {
			ctx := context.Background()
			store := resourceClient(t)
			endpoint, err := reserve(ctx, store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "tenant", CustomerProjectUID: "p", GatewayUID: "g", GatewayNamespace: "default", GatewayName: "gw", Metro: "west"}, demandScope)
			if err != nil {
				t.Fatal(err)
			}
			request, policy := demandChildren(endpoint, "runtime")
			foreign := request
			if kind == policyGVK {
				foreign = policy
				if err := unstructured.SetNestedField(foreign.Object, "east", "spec", "placement", "clusterAffinity", "labelSelector", "matchLabels", "topology.datum.net/location"); err != nil {
					t.Fatal(err)
				}
			} else {
				foreign.Object["spec"].(map[string]interface{})["location"] = "east"
			}
			foreign.SetUID("foreign")
			hub := resourceClient(t, foreign)
			driver := &KubernetesDriver{Project: store, Karmada: hub, RuntimeNamespace: "runtime"}
			if err := driver.syncDemand(ctx, endpoint); err == nil || !strings.Contains(err.Error(), `targets Location "east", not "west"`) {
				t.Fatalf("adopted %s for another Location: %v", kind.Kind, err)
			}
			stored := object(kind, "runtime", endpoint.Name)
			if err := hub.Get(ctx, client.ObjectKeyFromObject(stored), stored); err != nil || stored.GetUID() != "foreign" {
				t.Fatal("foreign child changed", err)
			}
			if location, _ := demandLocation(stored); location != "east" {
				t.Fatal("foreign child rewritten", location)
			}
			if receipt := deliveryReceipt(endpoint, stored); receipt != nil && receipt.UID != "" {
				t.Fatalf("receipt recorded foreign child: %+v", receipt)
			}
			if endpoint.Annotations[demandUIDAnnotation(stored)] == "foreign" {
				t.Fatal("foreign UID remembered")
			}
		})
	}
}
