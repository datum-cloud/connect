package endpoints

import (
	"context"
	"errors"
	"strings"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// An update interrupted after the receipt advanced, or rejected by the hub,
// completes on the next round instead of reading as foreign drift; a request
// that was changed by someone else is still refused.
func TestDemandRequestRevisionRecovers(t *testing.T) {
	ctx := context.Background()
	store := resourceClient(t)
	endpoint, err := reserve(ctx, store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "tenant", CustomerProjectUID: "p", GatewayUID: "g", GatewayNamespace: "default", GatewayName: "gw", Metro: "west"}, demandScope)
	if err != nil {
		t.Fatal(err)
	}
	failUpdate := true
	base := resourceClient(t).(client.WithWatch)
	hub := interceptor.NewClient(base, interceptor.Funcs{Update: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if failUpdate {
			return errors.New("hub update lost")
		}
		return target.Update(ctx, obj, opts...)
	}})
	driver := &KubernetesDriver{Project: store, Karmada: hub, RuntimeNamespace: CellNamespace}
	if err := driver.syncDemand(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("c", 64)
	endpoint.Status.Revision, endpoint.Status.CertificateRevision = 1, digest
	if err := store.Status().Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	if err := driver.syncDemand(ctx, endpoint); err == nil {
		t.Fatal("lost update reported success")
	}
	failUpdate = false
	reloaded := &connect.ConnectEndpoint{}
	if err := store.Get(ctx, client.ObjectKeyFromObject(endpoint), reloaded); err != nil {
		t.Fatal(err)
	}
	if err := driver.syncDemand(ctx, reloaded); err != nil {
		t.Fatal(err)
	}
	request := object(demandGVK, CellNamespace, endpoint.Name)
	if err := base.Get(ctx, client.ObjectKeyFromObject(request), request); err != nil {
		t.Fatal(err)
	}
	if name, _, _ := unstructured.NestedString(request.Object, "spec", "certificateRef", "name"); name != DemandSecretName(endpoint.Name, digest) {
		t.Fatalf("revision not completed: %v", request.Object["spec"])
	}
	_ = unstructured.SetNestedField(request.Object, "elsewhere", "spec", "location")
	if err := base.Update(ctx, request); err != nil {
		t.Fatal(err)
	}
	reloaded.Status.Revision++
	if err := store.Status().Update(ctx, reloaded); err != nil {
		t.Fatal(err)
	}
	if err := driver.syncDemand(ctx, reloaded); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("foreign identity change accepted: %v", err)
	}
}

// A hub request whose revision is ahead of the reservation was written by
// someone else; the controller must not move it back.
func TestDemandRequestRevisionAheadIsNotUpdated(t *testing.T) {
	ctx := context.Background()
	store := resourceClient(t)
	endpoint, err := reserve(ctx, store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "tenant", CustomerProjectUID: "p", GatewayUID: "g", GatewayNamespace: "default", GatewayName: "gw", Metro: "west"}, demandScope)
	if err != nil {
		t.Fatal(err)
	}
	base := resourceClient(t).(client.WithWatch)
	var requestUpdates int
	hub := interceptor.NewClient(base, interceptor.Funcs{Update: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if obj.GetObjectKind().GroupVersionKind() == demandGVK {
			requestUpdates++
		}
		return target.Update(ctx, obj, opts...)
	}})
	driver := &KubernetesDriver{Project: store, Karmada: hub, RuntimeNamespace: CellNamespace}
	if err := driver.syncDemand(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	endpoint.Status.Revision, endpoint.Status.CertificateRevision = 1, strings.Repeat("c", 64)
	if err := store.Status().Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	if err := driver.syncDemand(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	request := object(demandGVK, CellNamespace, endpoint.Name)
	if err := base.Get(ctx, client.ObjectKeyFromObject(request), request); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedField(request.Object, int64(5), "spec", "revision"); err != nil {
		t.Fatal(err)
	}
	if err := base.Update(ctx, request); err != nil {
		t.Fatal(err)
	}
	requestUpdates = 0
	if err := driver.syncDemand(ctx, endpoint); err == nil || !strings.Contains(err.Error(), "ahead of the reservation") {
		t.Fatalf("revision-ahead request accepted: %v", err)
	}
	if requestUpdates != 0 {
		t.Fatalf("sent %d request updates for a revision-ahead request", requestUpdates)
	}
	if err := base.Get(ctx, client.ObjectKeyFromObject(request), request); err != nil {
		t.Fatal(err)
	}
	if revision, _, _ := unstructured.NestedInt64(request.Object, "spec", "revision"); revision != 5 {
		t.Fatalf("hub revision moved back to %d", revision)
	}
}
