package endpoints

import (
	"context"
	"fmt"
	"log"
	"reflect"
	"runtime/debug"
	"sync"
	"time"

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
	waits     *certificateWaits // rounds never overlap, so only one uses it
	clock     func() time.Time  // tests only
}

func (r *CellReconciler) now() time.Time {
	if r.clock != nil {
		return r.clock()
	}
	return time.Now()
}

// roundDone records that a round finished and how.
func (r *CellReconciler) roundDone(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := r.now()
	r.lastRound, r.lastErr = &at, err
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
	next, err := r.round(round)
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

// round runs one round. A panic in it (a malformed object, say) becomes the
// round's error, so the round is retried on the agent's own schedule: left to
// the work queue, a panic would be retried with a backoff that doubles without
// a useful cap and soon outlasts the consumer's status expiry.
func (r *CellReconciler) round(ctx context.Context) (next time.Duration, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("cell agent round panicked: %v\n%s", recovered, debug.Stack())
			next, err = pendingRetry, roundPanic{recovered}
		}
	}()
	r.mu.Lock()
	if r.waits == nil {
		r.waits = newCertificateWaits()
	}
	waits := r.waits
	r.mu.Unlock()
	return reconcileCellPlanned(ctx, cellClient{Client: r.Client, reader: r.Reader}, r.Config, time.Now, waits)
}

// roundPanic is the error of a round that panicked. Readiness treats it as a
// failed round: an image that panics on every round stops its own rollout.
type roundPanic struct{ value any }

func (p roundPanic) Error() string { return fmt.Sprintf("cell agent round panicked: %v", p.value) }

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
		// Reconcile turns a panic in a round into the round's error (see
		// round); this catches one anywhere else, so the agent does not
		// restart and lose the leader Lease.
		RecoverPanic: ptr.To(true),
		// A missing CRD or a Forbidden list keeps the sources retrying and
		// logging every few seconds, as the polling loop did, instead of
		// exiting when the default two minutes pass. The caches start on
		// every replica, and readiness (ReadyCheck) fails on any replica whose
		// caches cannot sync or whose permissions are missing, so a rollout
		// stops at that replica and the working one is not replaced.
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
