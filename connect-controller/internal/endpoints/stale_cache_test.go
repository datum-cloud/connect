package endpoints

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// staleCacheWorld is a driver whose hub cache is a separate store that tests
// advance by hand, so the cache can be behind the hub in either direction.
type staleCacheWorld struct {
	driver   *KubernetesDriver
	endpoint *connect.ConnectEndpoint
	hub      client.Client
	cache    client.Client
	creates  atomic.Int64
	// loseReply makes a create succeed on the hub and report a timeout.
	loseReply atomic.Bool
	request   *unstructured.Unstructured
	key       *unstructured.Unstructured
	policy    *unstructured.Unstructured
}

func newStaleCacheWorld(t *testing.T) *staleCacheWorld {
	t.Helper()
	ctx := context.Background()
	world := &staleCacheWorld{}
	store := resourceClient(t)
	endpoint, err := reserve(ctx, store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "tenant", CustomerProjectUID: "p", GatewayUID: "g", GatewayNamespace: "default", GatewayName: "gw", Metro: "west"}, demandScope)
	if err != nil {
		t.Fatal(err)
	}
	world.endpoint = endpoint
	world.hub = resourceClient(t)
	world.cache = resourceClient(t)
	karmada := interceptor.NewClient(world.hub.(client.WithWatch), interceptor.Funcs{Create: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		obj.SetUID(types.UID(fmt.Sprintf("%s-%d", obj.GetName(), world.creates.Add(1))))
		if err := target.Create(ctx, obj, opts...); err != nil {
			return err
		}
		if world.loseReply.Load() {
			return context.DeadlineExceeded
		}
		return nil
	}})
	world.driver = &KubernetesDriver{Project: store, RuntimeNamespace: "runtime", Karmada: karmada, HubCache: world.cache}
	world.request, _ = demandChildren(endpoint, "runtime")
	world.key, world.policy = authorizedKeyChildren(endpoint, AuthorizedKey{PublicKey: "key", Routes: []string{"fd00::/64"}}, "runtime")
	return world
}

// ensures are the two paths that create a hub child when it is absent.
type ensurePath struct {
	child  *unstructured.Unstructured
	ensure func(context.Context) error
	// recreates is whether the path makes a child that is really gone again.
	// The request's path does not: its receipt says the request existed, so a
	// request that disappeared is an error for an operator, not a gap to fill.
	recreates bool
}

func (w *staleCacheWorld) ensures() map[string]ensurePath {
	return map[string]ensurePath{
		"ensureDemandChild": {w.request, func(ctx context.Context) error { return w.driver.ensureDemandChild(ctx, w.endpoint, w.request) }, false},
		"ensureHubChild":    {w.key, func(ctx context.Context) error { return w.driver.ensureHubChild(ctx, w.endpoint, w.key, true) }, true},
	}
}

// copyToCache gives the cache the hub's current copy of a child.
func (w *staleCacheWorld) copyToCache(t *testing.T, child *unstructured.Unstructured) {
	t.Helper()
	live := object(child.GroupVersionKind(), child.GetNamespace(), child.GetName())
	if err := w.hub.Get(context.Background(), client.ObjectKeyFromObject(live), live); err != nil {
		t.Fatal(err)
	}
	live.SetResourceVersion("")
	if err := w.cache.Create(context.Background(), live); err != nil {
		t.Fatal(err)
	}
}

// A cache that has not yet seen a child says it is absent. Absence leads to a
// create, so it is confirmed on the API server first: the child is found, and
// nothing is created or forgotten.
func TestStaleAbsenceCreatesNothing(t *testing.T) {
	for name := range newStaleCacheWorld(t).ensures() {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			world := newStaleCacheWorld(t)
			path := world.ensures()[name]
			world.driver.HubCache = nil
			if err := path.ensure(ctx); err != nil {
				t.Fatal(err)
			}
			created := world.creates.Load()
			live := object(path.child.GroupVersionKind(), path.child.GetNamespace(), path.child.GetName())
			if err := world.hub.Get(ctx, client.ObjectKeyFromObject(live), live); err != nil {
				t.Fatal(err)
			}
			receipt := *deliveryReceipt(world.endpoint, path.child)

			// The cache is empty: it has not seen the child made above.
			world.driver.HubCache = world.cache
			for range 3 {
				if err := path.ensure(ctx); err != nil {
					t.Fatalf("a stale absence failed the reconcile: %v", err)
				}
			}
			if got := world.creates.Load(); got != created {
				t.Fatalf("a stale absence made %d more creates, want 0", got-created)
			}
			again := object(path.child.GroupVersionKind(), path.child.GetNamespace(), path.child.GetName())
			if err := world.hub.Get(ctx, client.ObjectKeyFromObject(again), again); err != nil || again.GetUID() != live.GetUID() {
				t.Fatalf("the child was replaced after a stale absence: %v", err)
			}
			if after := deliveryReceipt(world.endpoint, path.child); after == nil || *after != receipt {
				t.Fatalf("the delivery record changed after a stale absence: %+v, want %+v", after, receipt)
			}
		})
	}
}

// A cache that has not yet seen a deletion still says the child is present.
// That copy is trusted for the reconcile, so the delivery record keeps the
// incarnation that is gone until the delete event reaches the cache; the next
// reconcile then finds the child absent and recreates it, and the record
// follows the new one. A request that disappeared is not recreated, as it
// would not be without the cache.
func TestStalePresenceHealsOnceTheCacheSeesTheDeletion(t *testing.T) {
	for name := range newStaleCacheWorld(t).ensures() {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			world := newStaleCacheWorld(t)
			path := world.ensures()[name]
			world.driver.HubCache = nil
			if err := path.ensure(ctx); err != nil {
				t.Fatal(err)
			}
			world.copyToCache(t, path.child)
			old := deliveryReceipt(world.endpoint, path.child).UID
			if old == "" {
				t.Fatal("the first reconcile recorded no UID")
			}
			live := object(path.child.GroupVersionKind(), path.child.GetNamespace(), path.child.GetName())
			if err := world.hub.Get(ctx, client.ObjectKeyFromObject(live), live); err != nil {
				t.Fatal(err)
			}
			if err := world.hub.Delete(ctx, live); err != nil {
				t.Fatal(err)
			}

			// The cache still holds the deleted child.
			world.driver.HubCache = world.cache
			created := world.creates.Load()
			if err := path.ensure(ctx); err != nil {
				t.Fatalf("a stale presence failed the reconcile: %v", err)
			}
			if got := world.creates.Load(); got != created {
				t.Fatalf("a stale presence made %d creates, want 0 until the cache sees the delete", got-created)
			}
			if got := deliveryReceipt(world.endpoint, path.child).UID; got != old {
				t.Fatalf("the record holds %q during the window, want the deleted incarnation %q", got, old)
			}

			// The delete event arrives.
			stale := object(path.child.GroupVersionKind(), path.child.GetNamespace(), path.child.GetName())
			if err := world.cache.Get(ctx, client.ObjectKeyFromObject(stale), stale); err != nil {
				t.Fatal(err)
			}
			if err := world.cache.Delete(ctx, stale); err != nil {
				t.Fatal(err)
			}
			if !path.recreates {
				if err := path.ensure(ctx); err == nil {
					t.Fatal("a request that disappeared was accepted")
				}
				if got := world.creates.Load(); got != created {
					t.Fatalf("a request that disappeared was created again (%d creates)", got-created)
				}
				return
			}
			if err := path.ensure(ctx); err != nil {
				t.Fatalf("the reconcile after the delete event failed: %v", err)
			}
			recreated := object(path.child.GroupVersionKind(), path.child.GetNamespace(), path.child.GetName())
			if err := world.hub.Get(ctx, client.ObjectKeyFromObject(recreated), recreated); err != nil {
				t.Fatalf("the child was not recreated after the cache saw its deletion: %v", err)
			}
			if got := deliveryReceipt(world.endpoint, path.child).UID; got != string(recreated.GetUID()) || got == old {
				t.Fatalf("the record holds %q, want the new incarnation %q", got, recreated.GetUID())
			}
		})
	}
}

// A create whose reply was lost leaves a pending record, and the next
// reconcile records the child's UID from what it reads. When the cache's copy
// is of a child that has since been deleted, the record takes the UID of the
// incarnation that is gone, and the reconcile fails when it writes to it. The
// reconcile after the cache sees the deletion forgets that record and creates
// the child again, so the record follows the new incarnation.
func TestRememberDeliveryOfAStaleCopyHeals(t *testing.T) {
	ctx := context.Background()
	world := newStaleCacheWorld(t)
	world.driver.HubCache = nil
	world.loseReply.Store(true)
	if err := world.driver.ensureHubChild(ctx, world.endpoint, world.key, true); err == nil {
		t.Fatal("the lost reply was not reported")
	}
	world.loseReply.Store(false)
	if receipt := deliveryReceipt(world.endpoint, world.key); receipt == nil || receipt.State != "Planned" || receipt.UID != "" {
		t.Fatalf("record %+v, want a pending one", receipt)
	}

	// The cache holds the created child, the child is deleted from the hub,
	// and the spec wanted has moved on from what the record was made for, so
	// the reconcile takes the child's UID before it updates it.
	world.copyToCache(t, world.key)
	cached := object(world.key.GroupVersionKind(), world.key.GetNamespace(), world.key.GetName())
	if err := world.cache.Get(ctx, client.ObjectKeyFromObject(cached), cached); err != nil {
		t.Fatal(err)
	}
	world.key.Object["spec"].(map[string]interface{})["routes"] = []interface{}{"fd00:1::/64"}
	live := object(world.key.GroupVersionKind(), world.key.GetNamespace(), world.key.GetName())
	if err := world.hub.Get(ctx, client.ObjectKeyFromObject(live), live); err != nil {
		t.Fatal(err)
	}
	gone := string(live.GetUID())
	if err := world.hub.Delete(ctx, live); err != nil {
		t.Fatal(err)
	}

	world.driver.HubCache = world.cache
	err := world.driver.ensureHubChild(ctx, world.endpoint, world.key, true)
	if err == nil {
		t.Fatal("writing to a child that is gone succeeded")
	}
	if receipt := deliveryReceipt(world.endpoint, world.key); receipt.UID != gone || receipt.State != "Created" {
		t.Fatalf("record %+v, want the gone incarnation %q during the window", receipt, gone)
	}

	if err := world.cache.Delete(ctx, cached); err != nil {
		t.Fatal(err)
	}
	if err := world.driver.ensureHubChild(ctx, world.endpoint, world.key, true); err != nil {
		t.Fatalf("the reconcile after the delete event failed: %v", err)
	}
	recreated := object(world.key.GroupVersionKind(), world.key.GetNamespace(), world.key.GetName())
	if err := world.hub.Get(ctx, client.ObjectKeyFromObject(recreated), recreated); err != nil {
		t.Fatal(err)
	}
	if got := deliveryReceipt(world.endpoint, world.key).UID; got != string(recreated.GetUID()) || got == gone {
		t.Fatalf("record holds %q, want the new incarnation %q", got, recreated.GetUID())
	}
}
