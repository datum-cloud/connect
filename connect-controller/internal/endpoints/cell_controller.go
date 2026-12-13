package endpoints

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"reflect"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

const (
	// CellRoundTimeout bounds one agent round.
	CellRoundTimeout = 45 * time.Second
	// CellDebounce is how long a burst of changes is gathered before the round
	// that serves them starts.
	CellDebounce = 200 * time.Millisecond
)

// cellKey is the only request the controller ever reconciles: a round
// reconciles the whole cell at once, so every change maps to it and a burst of
// changes collapses to one round in the work queue.
var cellKey = reconcile.Request{NamespacedName: client.ObjectKey{Namespace: CellNamespace, Name: "cell"}}

var edgeInstanceGVK = registrationGVK.GroupVersion().WithKind("EdgeInstance")

// CellReconciler runs one agent round per reconcile.
type CellReconciler struct {
	// Client serves the reads a round can take from the cache and every write.
	Client client.Client
	// Reader serves the reads that must be fresh, and kinds the cache does not
	// hold.
	Reader client.Reader
	Config Capacity
	// Resync is the longest wait between rounds: the safety net for changes
	// no watch announces.
	Resync time.Duration
	// Timeout bounds a round; zero means CellRoundTimeout.
	Timeout time.Duration

	mu        sync.Mutex
	lastRound *time.Time
	lastErr   error
}

// roundDone records that a round finished and how.
func (r *CellReconciler) roundDone(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := time.Now()
	r.lastRound, r.lastErr = &at, err
}

// ReadyCheck reports readiness. A replica that does not hold the leader Lease
// is ready: it has nothing to do until it does. The leader is ready only when
// its caches have synced and its latest round completed without being denied,
// so a rollout whose RBAC or CRDs are missing stops at the first new replica
// instead of replacing a working one.
func (r *CellReconciler) ReadyCheck(elected <-chan struct{}, cachesSynced func() bool) healthz.Checker {
	return func(*http.Request) error {
		select {
		case <-elected:
		default:
			return nil
		}
		if !cachesSynced() {
			return errors.New("caches have not synced")
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		switch {
		case r.lastRound == nil:
			return errors.New("no round has completed")
		case apierrors.IsForbidden(r.lastErr) || apierrors.IsUnauthorized(r.lastErr):
			return fmt.Errorf("latest round was denied: %w", r.lastErr)
		}
		return nil
	}
}

// Reconcile runs a round and asks to run again when the round needs it, and
// no later than the resync interval.
func (r *CellReconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	timeout := r.Timeout
	if timeout == 0 {
		timeout = CellRoundTimeout
	}
	round, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	next, err := reconcileCellPlanned(round, cellClient{Client: r.Client, reader: r.Reader}, r.Config, time.Now)
	r.roundDone(err)
	if err != nil {
		// The error is not returned: the work queue would back off for far
		// longer than a round may wait, and one failing request must not slow
		// the rest. The round has already asked to run again.
		log.Printf("cell agent round: %v", err)
	}
	wait := r.Resync
	if next > 0 && next < wait {
		wait = next
	}
	return reconcile.Result{RequeueAfter: wait}, nil
}

// cellWatch is a kind a round reads, with the updates of it that can change
// the round's outcome.
type cellWatch struct {
	object client.Object
	update func(event.UpdateEvent) bool
}

// cellWatches lists what starts a round:
//
//   - requests, when created, deleted, or when their spec or deletion changes;
//     the agent's own status writes do not count;
//   - MASQUEEndpoints, so the provider's acknowledgements and the agent's own
//     endpoint writes count, but not a heartbeat that only moves its timestamp;
//   - EdgeInstances, when created, deleted or their spec changes.
//
// Certificate Secrets are not watched. Watching them needs list and watch on
// every Secret in the namespace. Placing a certificate bumps the request's
// revision and certificateRef, which the request watch announces, and a round
// that finds the Secret missing runs again after secretRetry.
//
// Leases, and the provider, service, listener and attachment the round pins,
// are not watched: leases renew every few seconds and would start a round
// each time, and the rest only matter to a request that is already waiting,
// which the round runs again for by itself.
func cellWatches() []cellWatch {
	return []cellWatch{
		{unstructuredOf(demandGVK), func(e event.UpdateEvent) bool { return demandChanged(e.ObjectOld, e.ObjectNew) }},
		{unstructuredOf(registrationGVK), func(e event.UpdateEvent) bool { return endpointChanged(e.ObjectOld, e.ObjectNew) }},
		{unstructuredOf(edgeInstanceGVK), func(e event.UpdateEvent) bool { return demandChanged(e.ObjectOld, e.ObjectNew) }},
	}
}

// cellHandler maps any object to the one cell request, a debounce later.
func cellHandler(debounce time.Duration) handler.EventHandler {
	mapped := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{cellKey}
	})
	return debouncedHandler{EventHandler: mapped, delay: debounce}
}

type debouncedHandler struct {
	handler.EventHandler
	delay time.Duration
}

func (h debouncedHandler) Create(ctx context.Context, e event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	h.EventHandler.Create(ctx, e, delayed{q, h.delay})
}

func (h debouncedHandler) Update(ctx context.Context, e event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	h.EventHandler.Update(ctx, e, delayed{q, h.delay})
}

func (h debouncedHandler) Delete(ctx context.Context, e event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	h.EventHandler.Delete(ctx, e, delayed{q, h.delay})
}

func (h debouncedHandler) Generic(ctx context.Context, e event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	h.EventHandler.Generic(ctx, e, delayed{q, h.delay})
}

// delayed adds items after a delay, and a delayed item already waiting keeps
// its earlier time, so the first change of a burst opens the window.
type delayed struct {
	workqueue.TypedRateLimitingInterface[reconcile.Request]
	delay time.Duration
}

func (d delayed) Add(item reconcile.Request) { d.AddAfter(item, d.delay) }

// startup asks for the first round, which no object change announces in a
// cell that holds none.
var startup = source.Func(func(_ context.Context, q workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
	q.Add(cellKey)
	return nil
})

// cellControllerOptions are the controller's settings.
func cellControllerOptions() controller.Options {
	return controller.Options{
		// Rounds never overlap, and a burst of changes shares one round.
		MaxConcurrentReconciles: 1,
		// A panic in one round (a malformed object, say) is logged and the
		// round retried, not allowed to restart the agent and lose the
		// leader Lease.
		RecoverPanic: ptr.To(true),
		// A missing CRD or a Forbidden list keeps the sources retrying and
		// logging every few seconds, as the polling loop did, instead of
		// exiting when the default two minutes pass. Readiness reports the
		// stall.
		CacheSyncTimeout: 24 * time.Hour,
	}
}

// SetupWithManager registers the agent's controller. MaxConcurrentReconciles
// stays 1 so rounds never overlap.
func (r *CellReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).Named("cell-agent").
		WithOptions(cellControllerOptions()).
		WatchesRawSource(startup)
	for _, watch := range cellWatches() {
		b = b.Watches(watch.object, cellHandler(CellDebounce), builder.WithPredicates(predicate.Funcs{UpdateFunc: watch.update}))
	}
	return b.Complete(r)
}

func unstructuredOf(kind schema.GroupVersionKind) *unstructured.Unstructured {
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(kind)
	return object
}

// cachedKinds are the kinds a round reads from the manager's cache: the
// watched kinds in the cell namespace. A read that lags the cache by a few
// milliseconds only makes the round act on the object's previous state, and
// the update that follows carries the resourceVersion it read, so a stale
// write is refused and the next round redoes it.
var cachedKinds = map[schema.GroupKind]bool{
	demandGVK.GroupKind():       true,
	registrationGVK.GroupKind(): true,
	edgeInstanceGVK.GroupKind(): true,
}

// cellClient reads cached kinds from the cache and everything else from the
// API server. That is the certificate Secrets, which are never cached so no
// Secret list or watch is needed; the pinned provider, service, listener and
// attachment, which live outside the cell namespace; and the leases, which
// renew every few seconds and whose freshness the round judges.
type cellClient struct {
	client.Client
	reader client.Reader
}

func (c cellClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.cached(obj) {
		return c.Client.Get(ctx, key, obj, opts...)
	}
	return c.reader.Get(ctx, key, obj, opts...)
}

func (c cellClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if c.cached(list) {
		return c.Client.List(ctx, list, opts...)
	}
	return c.reader.List(ctx, list, opts...)
}

func (c cellClient) cached(obj runtime.Object) bool {
	gvk, err := apiutil.GVKForObject(obj, c.Scheme())
	return err == nil && cachedKinds[schema.GroupKind{Group: gvk.Group, Kind: trimList(gvk.Kind)}]
}

// demandChanged reports whether an update touched the object's spec (its
// generation), identity or deletion. Status writes leave all three alone.
func demandChanged(before, after client.Object) bool {
	return before.GetGeneration() != after.GetGeneration() || before.GetUID() != after.GetUID() || (before.GetDeletionTimestamp() == nil) != (after.GetDeletionTimestamp() == nil)
}

// endpointChanged reports whether an update changed anything but the
// heartbeat times a provider rewrites every few seconds.
func endpointChanged(previous, current client.Object) bool {
	before, ok := previous.(*unstructured.Unstructured)
	after, okAfter := current.(*unstructured.Unstructured)
	if !ok || !okAfter {
		return true
	}
	return !reflect.DeepEqual(withoutHeartbeats(before), withoutHeartbeats(after))
}

func withoutHeartbeats(endpoint *unstructured.Unstructured) map[string]any {
	copied := endpoint.DeepCopy().Object
	if metadata, ok := copied["metadata"].(map[string]any); ok {
		delete(metadata, "resourceVersion")
		delete(metadata, "managedFields")
	}
	instances, _, _ := unstructured.NestedSlice(copied, "status", "instances")
	for _, entry := range instances {
		if instance, ok := entry.(map[string]any); ok {
			delete(instance, "lastHeartbeatTime")
		}
	}
	if len(instances) != 0 {
		_ = unstructured.SetNestedSlice(copied, instances, "status", "instances")
	}
	return copied
}
