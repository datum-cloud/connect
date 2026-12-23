package endpoints

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	connect "go.datum.net/connect-controller/api/v1alpha1"
)

// reservationCache lists what a client holds, once its informers have synced.
type reservationCache struct {
	*informertest.FakeInformers
	reader client.Reader
	synced bool
}

func (c reservationCache) GetInformer(context.Context, client.Object, ...cache.InformerGetOption) (cache.Informer, error) {
	return syncedInformer{synced: c.synced}, nil
}

func (c reservationCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return c.reader.List(ctx, list, opts...)
}

var _ cache.Cache = reservationCache{}

// A gateway's reservations are its own, in the service's namespace, and a cache
// that can't answer yet says so at once.
func TestGatewayReservations(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	reserve := func(namespace, name, gateway string) *connect.ConnectEndpoint {
		return &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: connect.ConnectEndpointSpec{GatewayUID: gateway}}
	}
	reader := fake.NewClientBuilder().WithScheme(scheme).WithIndex(&connect.ConnectEndpoint{}, indexGatewayUID,
		func(o client.Object) []string { return []string{o.(*connect.ConnectEndpoint).Spec.GatewayUID} }).
		WithObjects(reserve("service", "a", "gw-1"), reserve("service", "b", "gw-2"), reserve("elsewhere", "c", "gw-1")).Build()
	service := &Service{Namespace: "service"}
	if _, ready := service.GatewayReservations(t.Context(), "gw-1"); ready {
		t.Fatal("answered without a cache")
	}
	service.sources.Project = reservationCache{reader: reader}
	if _, ready := service.GatewayReservations(t.Context(), "gw-1"); ready {
		t.Fatal("answered before the cache synced")
	}
	service.sources.Project = reservationCache{reader: reader, synced: true}
	got, ready := service.GatewayReservations(t.Context(), "gw-1")
	if !ready || len(got) != 1 || got[0].Name != "a" {
		t.Fatalf("ready %t: %+v", ready, got)
	}
	if _, ready := service.GatewayReservations(t.Context(), ""); ready {
		t.Fatal("answered for no gateway")
	}
}
