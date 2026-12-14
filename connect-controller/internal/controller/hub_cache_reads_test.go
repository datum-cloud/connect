package controller

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// A key the cell reports Ready is Ready even when the hub cache still holds
// an older copy of the key: the cached copy says the delivery is not current,
// and the read is confirmed on the API server before the key is reported
// pending.
func TestAuthorizedKeyIsConfirmedLiveWhenTheCacheIsStale(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	if key == nil {
		t.Fatal("key not delivered")
	}
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))

	stale := key.DeepCopy()
	routes, _, _ := unstructured.NestedStringSlice(stale.Object, "spec", "routes")
	if err := unstructured.SetNestedStringSlice(stale.Object, append(routes, "fd99::/64"), "spec", "routes"); err != nil {
		t.Fatal(err)
	}
	stale.SetResourceVersion("")
	world.service.Demand.HubCache = fake.NewClientBuilder().WithObjects(stale).Build()

	binding := world.reconcile("laptop-default")
	if ready := readyCondition(binding); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("binding Ready %+v with a stale cache and a Ready key on the hub", ready)
	}
}

// failingCache answers every read with an error, as a cache whose watch never
// runs does once its wait for a sync runs out.
type failingCache struct{ reads int }

func (c *failingCache) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	c.reads++
	return errors.New("timed out waiting for cache to be synced")
}

func (c *failingCache) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("timed out waiting for cache to be synced")
}

// A hub cache that cannot answer does not stop the key from being reported:
// the read falls back to the API server.
func TestAuthorizedKeyReadFallsBackWhenTheCacheFails(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	cache := &failingCache{}
	world.service.Demand.HubCache = cache

	binding := world.reconcile("laptop-default")
	if ready := readyCondition(binding); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("binding Ready %+v with a failing cache", ready)
	}
	if cache.reads == 0 {
		t.Fatal("the cache was never asked")
	}
	world.sweep(2)
	if world.keyNamed(laptopKey) == nil {
		t.Fatal("the endpoint lost the key while its cache failed")
	}
}
