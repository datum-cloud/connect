package endpoints

import (
	"context"
	"fmt"
	"log"
	"reflect"
	"regexp"
	"runtime/debug"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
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
	// Timeout bounds a round; zero means CellRoundTimeout.
	Timeout time.Duration

	mu        sync.Mutex
	lastRound *time.Time
	lastErr   error
	clock     func() time.Time // tests only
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

// Reconcile runs a round and asks to run again only when the round needs it:
// after a failure, or at a deadline it computed from what it observed. With
// nothing to retry, only a watched change starts the next round.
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
	return reconcile.Result{RequeueAfter: next}, nil
}

// round runs one round. A panic in it (a malformed object, say) becomes the
// round's error, so the round is retried on the agent's own schedule: left to
// the work queue, a panic would be retried with a backoff that doubles without
// a useful cap.
func (r *CellReconciler) round(ctx context.Context) (next time.Duration, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("cell agent round panicked: %v\n%s", recovered, debug.Stack())
			next, err = errorRetry, roundPanic{recovered}
		}
	}()
	return reconcileCellPlanned(ctx, cellClient{Client: r.Client, reader: r.Reader}, r.Config, time.Now)
}

// roundPanic is the error of a round that panicked. Readiness treats it as a
// failed round: an image that panics on every round stops its own rollout.
type roundPanic struct{ value any }

func (p roundPanic) Error() string { return fmt.Sprintf("cell agent round panicked: %v", p.value) }

// cellWatch is a kind a round reads, with the updates of it that can change
// the round's outcome.
type cellWatch struct {
	name   string
	object client.Object
	update func(event.UpdateEvent) bool
	// accept, when set, drops events for objects that cannot change a round.
	accept func(client.Object) bool
}

// predicate turns the watch's filters into the controller's predicate.
func (w cellWatch) predicate() predicate.Predicate {
	accepted := func(object client.Object) bool { return w.accept == nil || w.accept(object) }
	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return accepted(e.Object) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return accepted(e.Object) },
		GenericFunc: func(e event.GenericEvent) bool { return accepted(e.Object) },
		UpdateFunc:  func(e event.UpdateEvent) bool { return accepted(e.ObjectNew) && (w.update == nil || w.update(e)) },
	}
}

// cellWatches lists what starts a round:
//
//   - requests, when created, deleted, or when their spec or deletion changes;
//     the agent's own status writes do not count;
//   - MASQUEEndpoints, so the provider's acknowledgements and the agent's own
//     endpoint writes count, but not a heartbeat that only moves its timestamp;
//   - EdgeInstances, when created, deleted or their spec changes;
//   - certificate Secrets, which a request waits for and which can land after
//     the request that names them. The cache holds only Secrets that carry
//     DeliveredSecretLabel (see CellCacheOptions), and only those named like a
//     request's certificate Secret start a round.
//
// Leases, and the provider, service, listener and attachment the round pins,
// are not watched: leases renew every few seconds and would start a round
// each time.
func cellWatches() []cellWatch {
	return []cellWatch{
		{name: "GatewayProvisioningRequest", object: unstructuredOf(demandGVK), update: func(e event.UpdateEvent) bool { return demandChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "MASQUEEndpoint", object: unstructuredOf(registrationGVK), update: func(e event.UpdateEvent) bool { return endpointChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "EdgeInstance", object: unstructuredOf(edgeInstanceGVK), update: func(e event.UpdateEvent) bool { return demandChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "Secret", object: &corev1.Secret{}, update: func(e event.UpdateEvent) bool { return secretChanged(e.ObjectOld, e.ObjectNew) }, accept: func(object client.Object) bool {
			_, ok := secretRequest(object.GetName())
			return ok
		}},
	}
}

// DeliveredSecretLabel is the label the agent's Secret cache selects on.
// Karmada stamps its work's permanent-id on every object it applies to a
// member, the same label the request carries (capacity reflection reads it),
// so delivered certificate Secrets have it and the cluster's other Secrets
// do not.
const DeliveredSecretLabel = "work.karmada.io/permanent-id"

// CellCacheOptions is the agent's cache: only the cell namespace, and of the
// Secrets in it only those Karmada delivered, so the agent never lists or
// holds every Secret.
func CellCacheOptions() cache.Options {
	delivered, err := labels.NewRequirement(DeliveredSecretLabel, selection.Exists, nil)
	if err != nil {
		panic(err) // the key is a constant
	}
	namespaces := map[string]cache.Config{CellNamespace: {}}
	return cache.Options{
		DefaultNamespaces: namespaces,
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}: {Namespaces: map[string]cache.Config{CellNamespace: {LabelSelector: labels.NewSelector().Add(*delivered)}}},
		},
	}
}

// secretRequest names the request a certificate Secret belongs to, from the
// content-addressed Secret name; ok is false for any other Secret. A round
// serves every request, so the request only filters events.
func secretRequest(secret string) (string, bool) {
	match := deliveredSecretName.FindStringSubmatch(secret)
	if match == nil {
		return "", false
	}
	return match[1], true
}

var deliveredSecretName = regexp.MustCompile(`^(ce-[a-f0-9]{40})-[0-9a-f]{64}$`)

// secretChanged reports whether an update changed what a round reads from a
// certificate Secret.
func secretChanged(previous, current client.Object) bool {
	before, ok := previous.(*corev1.Secret)
	after, okAfter := current.(*corev1.Secret)
	if !ok || !okAfter {
		return true
	}
	return before.Type != after.Type || !reflect.DeepEqual(before.Data, after.Data) || before.Annotations[certificateRevisionAnnotation] != after.Annotations[certificateRevisionAnnotation] || (before.DeletionTimestamp == nil) != (after.DeletionTimestamp == nil)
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
		// logging every few seconds instead of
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
		b = b.Watches(watch.object, cellHandler(CellDebounce), builder.WithPredicates(watch.predicate()))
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
	{Kind: "Secret"}:            true,
}

// cellClient reads cached kinds from the cache and everything else from the
// API server. That is the pinned provider, service, listener and attachment,
// which live outside the cell namespace, and the leases, which renew every
// few seconds and whose freshness the round judges. A Secret the cache does
// not hold (one without DeliveredSecretLabel, or not yet delivered to the
// cache) is read live once before it counts as missing.
type cellClient struct {
	client.Client
	reader client.Reader
}

func (c cellClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.cached(obj) {
		err := c.Client.Get(ctx, key, obj, opts...)
		if _, secret := obj.(*corev1.Secret); secret && apierrors.IsNotFound(err) {
			return c.reader.Get(ctx, key, obj, opts...)
		}
		return err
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
