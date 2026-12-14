package endpoints

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// countingHub returns a hub client that counts live reads, and a cache reader
// over the same objects.
func countingHub(t *testing.T, objs ...client.Object) (hub client.Client, cache client.Reader, reads *atomic.Int64) {
	t.Helper()
	scheme := runtime.NewScheme()
	store := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	reads = &atomic.Int64{}
	hub = interceptor.NewClient(store, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		reads.Add(1)
		return c.Get(ctx, key, obj, opts...)
	}})
	return hub, fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), reads
}

func hubRequest(namespace, name string) *unstructured.Unstructured {
	return object(demandGVK, namespace, name)
}

// Reading a cached hub child costs no API read while the cache holds it, and
// one confirming read when the cache says it is absent.
func TestHubChildReadsComeFromTheCache(t *testing.T) {
	const namespace = "masque-system"
	present := hubRequest(namespace, "present")
	hub, cache, reads := countingHub(t, present)
	driver := &KubernetesDriver{Karmada: hub, HubCache: cache, RuntimeNamespace: namespace}

	for range 100 {
		got := hubRequest(namespace, "present")
		fromCache, err := driver.getHubChild(context.Background(), got)
		if err != nil || !fromCache {
			t.Fatalf("cached read: fromCache %v, err %v", fromCache, err)
		}
	}
	if got := reads.Load(); got != 0 {
		t.Fatalf("100 reads of a cached object made %d API reads, want 0", got)
	}

	absent := hubRequest(namespace, "absent")
	if _, err := driver.getHubChild(context.Background(), absent); err == nil {
		t.Fatal("an absent object was found")
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("an absent object cost %d API reads, want 1 to confirm it", got)
	}
}

// A check that fails on a stale cached copy is retried once on the live copy,
// and a copy the cache already held is not read again.
func TestSettleHubChildRetriesOnceOnLiveCopy(t *testing.T) {
	const namespace = "masque-system"
	stale := hubRequest(namespace, "request")
	stale.SetLabels(map[string]string{"state": "old"})
	hub, cache, reads := countingHub(t, stale)
	live := hubRequest(namespace, "request")
	if err := hub.Get(context.Background(), client.ObjectKeyFromObject(live), live); err != nil {
		t.Fatal(err)
	}
	live.SetLabels(map[string]string{"state": "new"})
	if err := hub.Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	reads.Store(0)
	driver := &KubernetesDriver{Karmada: hub, HubCache: cache, RuntimeNamespace: namespace}

	current := hubRequest(namespace, "request")
	fromCache, err := driver.getHubChild(context.Background(), current)
	if err != nil || !fromCache {
		t.Fatalf("read: fromCache %v, err %v", fromCache, err)
	}
	checks := 0
	err = driver.settleHubChild(context.Background(), current, fromCache, func(obj *unstructured.Unstructured) error {
		checks++
		if obj.GetLabels()["state"] != "new" {
			return errors.New("stale")
		}
		return nil
	})
	if err != nil || checks != 2 || reads.Load() != 1 {
		t.Fatalf("settle: err %v, checks %d, API reads %d; want success after 2 checks and 1 read", err, checks, reads.Load())
	}
}

type failingReader struct{ reads atomic.Int64 }

func (r *failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	r.reads.Add(1)
	return errors.New("timed out waiting for cache to be synced")
}

func (r *failingReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("timed out waiting for cache to be synced")
}

// A cache that errors, as one does when its watch never runs, is answered on
// the API server, so an unsynced cache costs one live read and not its
// timeout on every reconcile.
func TestHubChildReadFallsBackOnACacheError(t *testing.T) {
	const namespace = "masque-system"
	present := hubRequest(namespace, "present")
	hub, _, reads := countingHub(t, present)
	broken := &failingReader{}
	driver := &KubernetesDriver{Karmada: hub, HubCache: broken, RuntimeNamespace: namespace}
	got := hubRequest(namespace, "present")
	fromCache, err := driver.getHubChild(context.Background(), got)
	if err != nil || fromCache {
		t.Fatalf("read with a failing cache: fromCache %v, err %v; want a live read", fromCache, err)
	}
	if broken.reads.Load() != 1 || reads.Load() != 1 {
		t.Fatalf("cache reads %d, API reads %d; want 1 and 1", broken.reads.Load(), reads.Load())
	}
}
