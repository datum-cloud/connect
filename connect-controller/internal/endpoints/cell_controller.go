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

	connect "go.datum.net/connect-controller/api/v1alpha1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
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

	// AccessRecheck, when set, is called when a round is refused (Forbidden or
	// Unauthorized), so the permission check runs again then and only then.
	AccessRecheck func()

	mu        sync.Mutex
	lastRound *time.Time
	lastErr   error
	failures  int         // rounds in a row that asked for a retry
	waiting   cellWaiting // what the last round waits for
	// requeueAt and requeueCause describe the timer the last round asked the
	// queue for, so the round that starts after it can be told from one a
	// change started. Zero requeueAt means no timer was asked for.
	requeueAt    time.Time
	requeueCause string
	clock        func() time.Time // tests only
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

// startCause says what started the round that begins now: the timer the last
// round asked for, if it has passed, otherwise a change. A change that lands
// before the timer runs the round early and counts as an event; the timer is
// still pending then, and fires its own round later. consumed is true when
// the round answers the pending timer.
//
// The bookkeeping (requeueAt, requeueCause, this method and the end of
// Reconcile) relies on MaxConcurrentReconciles being 1: with concurrent
// rounds, one could consume or replace the timer another is counted against.
func (r *CellReconciler) startCause() (cause string, consumed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.requeueAt.IsZero() && !r.now().Before(r.requeueAt) {
		return r.requeueCause, true
	}
	return roundCauseEvent, false
}

// roundRetryBase and roundRetryCap bound the backoff between rounds that keep failing:
// 1s, 2s, 4s and so on up to 5 minutes, starting over after a clean round.
const (
	roundRetryBase = time.Second
	roundRetryCap  = 5 * time.Minute
)

// roundRetryDelay is the wait after the streak'th failed round in a row.
func roundRetryDelay(streak int) time.Duration {
	delay := roundRetryBase
	for ; streak > 1 && delay < roundRetryCap; streak-- {
		delay *= 2
	}
	return min(delay, roundRetryCap)
}

// Reconcile runs a round and asks to run again only after a failure, with
// exponential backoff while failures continue. A clean round asks for
// nothing: only a watched change starts the next one.
func (r *CellReconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	startedBy, consumed := r.startCause()
	cellAgentRounds.WithLabelValues(startedBy).Inc()
	timeout := r.Timeout
	if timeout == 0 {
		timeout = CellRoundTimeout
	}
	round, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	plan, err := r.round(round)
	retry := plan.retry || err != nil
	r.roundDone(err)
	if err != nil {
		// The error is not returned: the backoff is the agent's own, so it
		// restarts after a clean round and a panic is retried like any failure.
		log.Printf("cell agent round: %v", err)
		if r.AccessRecheck != nil && (apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err)) {
			r.AccessRecheck()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var wait time.Duration
	cause := roundCauseRetry
	if retry {
		r.failures++
		wait = roundRetryDelay(r.failures)
	} else {
		r.failures = 0
	}
	// A one-shot wake: a time a round computed from an object it read (a
	// certificate that is not yet valid, a request created a moment ahead of
	// this clock). It fires once and is planned again only if still needed.
	if plan.wake > 0 && (wait == 0 || plan.wake < wait) {
		wait, cause = plan.wake, roundCauseWake
	}
	// The work queue keeps the earliest entry for the cell, so the pending
	// timer is replaced only when this round's is earlier, or when this round
	// answered it. A timer that passed during the round stays: it starts the
	// next round.
	if consumed {
		r.requeueAt, r.requeueCause = time.Time{}, ""
	}
	if due := r.now().Add(wait); wait > 0 && (r.requeueAt.IsZero() || due.Before(r.requeueAt)) {
		r.requeueAt, r.requeueCause = due, cause
	}
	return reconcile.Result{RequeueAfter: wait}, nil
}

// round runs one round. A panic in it (a malformed object, say) becomes the
// round's error, so the round is retried on the agent's own schedule: left to
// the work queue, a panic would be retried with a backoff that doubles without
// a useful cap.
func (r *CellReconciler) round(ctx context.Context) (plan *roundPlan, err error) {
	plan = &roundPlan{}
	r.waiting.begin()
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("cell agent round panicked: %v\n%s", recovered, debug.Stack())
			plan.retry, err = true, roundPanic{recovered}
		}
		r.waiting.finish(plan)
	}()
	err = reconcileCellWithPlan(ctx, cellClient{Client: r.Client, reader: r.Reader}, r.Config, time.Now, plan)
	return plan, err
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
//     request's certificate Secret start a round;
//   - EdgeAttachments in the cell namespace, and the pinned EdgeProvider,
//     EdgeService and EdgeListener, when created, deleted, or changed in spec
//     or status (conditions, backends, addresses) but not in a heartbeat or
//     probe time;
//   - provider Leases, when created, deleted or changed in anything but the
//     renewal time, so a released or replaced lease starts a round and the
//     renewals every few seconds do not.
//
// Everything a round reads is watched, so a request that is not serving waits
// on an object whose change announces itself.
func cellWatches() []cellWatch { return cellWatchesFor(nil) }

// watches is cellWatches with the heartbeats and renewals this reconciler's
// last round waits for let through.
func (r *CellReconciler) watches() []cellWatch { return cellWatchesFor(&r.waiting) }

func cellWatchesFor(waiting *cellWaiting) []cellWatch {
	return []cellWatch{
		{name: "GatewayProvisioningRequest", object: unstructuredOf(demandGVK), update: func(e event.UpdateEvent) bool { return demandChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "MASQUEEndpoint", object: unstructuredOf(registrationGVK), update: func(e event.UpdateEvent) bool {
			return endpointChanged(e.ObjectOld, e.ObjectNew) || (waiting != nil && waiting.endpointHeartbeat(e.ObjectNew))
		}},
		{name: "EdgeInstance", object: unstructuredOf(edgeInstanceGVK), update: func(e event.UpdateEvent) bool { return demandChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "Secret", object: &corev1.Secret{}, update: func(e event.UpdateEvent) bool { return secretChanged(e.ObjectOld, e.ObjectNew) }, accept: func(object client.Object) bool {
			_, ok := secretRequest(object.GetName())
			return ok
		}},
		{name: "EdgeAttachment", object: unstructuredOf(galacticKind("EdgeAttachment")), update: func(e event.UpdateEvent) bool { return stateChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "EdgeProvider", object: unstructuredOf(galacticKind("EdgeProvider")), update: func(e event.UpdateEvent) bool { return stateChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "EdgeService", object: unstructuredOf(galacticKind("EdgeService")), update: func(e event.UpdateEvent) bool { return stateChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "EdgeListener", object: unstructuredOf(galacticKind("EdgeListener")), update: func(e event.UpdateEvent) bool { return stateChanged(e.ObjectOld, e.ObjectNew) }},
		{name: "Lease", object: &coordinationv1.Lease{}, update: func(e event.UpdateEvent) bool {
			return leaseChanged(e.ObjectOld, e.ObjectNew) || (waiting != nil && waiting.leaseRenewal(e.ObjectNew))
		}, accept: func(object client.Object) bool {
			return object.GetLabels()[providerLeaseLabel] != ""
		}},
	}
}

// providerLeaseLabel marks the Leases of provider instances, as opposed to the
// agent's own election Lease.
const providerLeaseLabel = "galactic.datumapis.com/edge-provider"

// leaseChanged reports whether an update changed what a round reads from a
// provider lease other than when it was renewed: its holder, incarnation,
// duration, release marker or deletion. Renewals, which also move the
// edge-sequence and edge-renew-start annotations, do not count. A renewal
// the last round was waiting for does; see cellWaiting.
func leaseChanged(previous, current client.Object) bool {
	before, ok := previous.(*coordinationv1.Lease)
	after, okAfter := current.(*coordinationv1.Lease)
	if !ok || !okAfter {
		return true
	}
	same := func(a, b *string) bool { return ptr.Deref(a, "") == ptr.Deref(b, "") }
	// A lease becoming valid (its first renewal, its first sequence number)
	// is a change; only later movement of those values is a renewal.
	appeared := func(key string) bool {
		_, was := before.Annotations[key]
		_, is := after.Annotations[key]
		return !was && is
	}
	return (before.Spec.RenewTime == nil && after.Spec.RenewTime != nil) ||
		appeared("galactic.datumapis.com/edge-renew-start") || appeared("galactic.datumapis.com/edge-sequence") ||
		!same(before.Spec.HolderIdentity, after.Spec.HolderIdentity) ||
		!reflect.DeepEqual(before.Spec.AcquireTime, after.Spec.AcquireTime) ||
		!reflect.DeepEqual(before.Spec.LeaseDurationSeconds, after.Spec.LeaseDurationSeconds) ||
		before.Annotations["galactic.datumapis.com/edge-released"] != after.Annotations["galactic.datumapis.com/edge-released"] ||
		before.Annotations["galactic.datumapis.com/edge-pod-uid"] != after.Annotations["galactic.datumapis.com/edge-pod-uid"] ||
		before.Labels[providerLeaseLabel] != after.Labels[providerLeaseLabel] ||
		before.UID != after.UID ||
		(before.DeletionTimestamp == nil) != (after.DeletionTimestamp == nil)
}

// DeliveredSecretLabel is the label the agent's Secret cache selects on.
// Karmada stamps its work's permanent-id on every object it applies to a
// member, the same label the request carries (capacity reflection reads it),
// so delivered certificate Secrets have it and the cluster's other Secrets
// do not.
const DeliveredSecretLabel = "work.karmada.io/permanent-id"

// CellCacheOptions is the agent's cache: the cell namespace, and of the
// Secrets in it only those Karmada delivered, so the agent never lists or
// holds every Secret. The pinned provider, service and listener are cached by
// name, in the namespaces the assignment names, so the Role can grant list
// and watch on exactly those objects (the cache sends a metadata.name field
// selector, which the API server authorizes against resourceNames).
func CellCacheOptions(assignment connect.EndpointAssignment) cache.Options {
	return CellCacheOptionsFor(assignment, "")
}

// CellCacheOptionsFor is CellCacheOptions with the delivered Secrets read from
// secretNamespace instead of the cell namespace when it is not empty.
func CellCacheOptionsFor(assignment connect.EndpointAssignment, secretNamespace string) cache.Options {
	if secretNamespace == "" {
		secretNamespace = CellNamespace
	}
	delivered, err := labels.NewRequirement(DeliveredSecretLabel, selection.Exists, nil)
	if err != nil {
		panic(err) // the key is a constant
	}
	named := func(name string) fields.Selector { return fields.OneTermEqualSelector("metadata.name", name) }
	ref := assignment.ListenerRef
	return cache.Options{
		DefaultNamespaces: map[string]cache.Config{CellNamespace: {}},
		ByObject: map[client.Object]cache.ByObject{
			&corev1.Secret{}: {Namespaces: map[string]cache.Config{secretNamespace: {LabelSelector: labels.NewSelector().Add(*delivered)}}},
			unstructuredOf(galacticKind("EdgeProvider")): {Field: named(assignment.Provider)},
			unstructuredOf(galacticKind("EdgeService")):  {Namespaces: map[string]cache.Config{ref.ServiceRef.Namespace: {FieldSelector: named(ref.ServiceRef.Name)}}},
			unstructuredOf(galacticKind("EdgeListener")): {Namespaces: map[string]cache.Config{ref.Namespace: {FieldSelector: named(ref.Name)}}},
		},
	}
}

func galacticKind(kind string) schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: registrationGVK.Group, Version: registrationGVK.Version, Kind: kind}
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
	for _, watch := range r.watches() {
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
	demandGVK.GroupKind():                         true,
	registrationGVK.GroupKind():                   true,
	edgeInstanceGVK.GroupKind():                   true,
	{Kind: "Secret"}:                              true,
	{Group: "coordination.k8s.io", Kind: "Lease"}: true,
	galacticKind("EdgeProvider").GroupKind():      true,
	galacticKind("EdgeService").GroupKind():       true,
	galacticKind("EdgeListener").GroupKind():      true,
	galacticKind("EdgeAttachment").GroupKind():    true,
}

// cellClient reads cached kinds from the cache and everything else from the
// API server. That is nothing a round reads today, so a read the cache
// cannot serve fails loudly in tests rather than going live. A Secret the cache does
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

// stateChanged reports whether an update changed an object's spec, status or
// identity, ignoring resourceVersion, managed fields and the heartbeat and
// probe times a controller rewrites without a state change.
func stateChanged(previous, current client.Object) bool {
	before, ok := previous.(*unstructured.Unstructured)
	after, okAfter := current.(*unstructured.Unstructured)
	if !ok || !okAfter {
		return true
	}
	return !reflect.DeepEqual(withoutTimestamps(before), withoutTimestamps(after))
}

func withoutTimestamps(object *unstructured.Unstructured) map[string]any {
	copied := object.DeepCopy().Object
	if metadata, ok := copied["metadata"].(map[string]any); ok {
		delete(metadata, "resourceVersion")
		delete(metadata, "managedFields")
	}
	dropHeartbeats(copied)
	return copied
}

// dropHeartbeats removes every field that only records when something was
// last observed, at any depth.
func dropHeartbeats(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			if key == "lastHeartbeatTime" || key == "lastProbeTime" || key == "lastUpdateTime" {
				delete(typed, key)
				continue
			}
			dropHeartbeats(nested)
		}
	case []any:
		for _, nested := range typed {
			dropHeartbeats(nested)
		}
	}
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
