package endpoints

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

const (
	// DefaultWorkers is how many endpoints the controller reconciles at once.
	DefaultWorkers = 6

	// failureBackoffBase and failureBackoffMax bound how soon an endpoint
	// whose last reconcile failed is tried again if no event arrives first.
	failureBackoffBase = time.Second
	failureBackoffMax  = 30 * time.Second
	// minRequeue keeps a wait that is already due from becoming a busy loop.
	minRequeue = 100 * time.Millisecond
)

// wakeupKey carries a wakeup collector in a reconcile's context.
type wakeupKey struct{}

// wakeup collects the waits a reconcile knows the end of, so the endpoint is
// reconciled again at the earliest of them.
type wakeup struct {
	mu    sync.Mutex
	after time.Duration
	// unwatched is set when a step waits on something no watch covers.
	unwatched bool
	// quota is set when a step waits for the project's quota to free up.
	quota bool
}

// markUnwatched records that the reconcile waits on something no watch
// covers, so it is rechecked on a backoff (see unwatchedWaits).
func markUnwatched(ctx context.Context) {
	if wake, _ := ctx.Value(wakeupKey{}).(*wakeup); wake != nil {
		wake.mu.Lock()
		defer wake.mu.Unlock()
		wake.unwatched = true
	}
}

// markQuota records that the reconcile waits for quota, which no watch
// reports, so it is rechecked on the slower quotaRecheck backoff.
func markQuota(ctx context.Context) {
	if wake, _ := ctx.Value(wakeupKey{}).(*wakeup); wake != nil {
		wake.mu.Lock()
		defer wake.mu.Unlock()
		wake.quota = true
	}
}

func (w *wakeup) waitsQuota() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.quota
}

func (w *wakeup) waitsUnwatched() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.unwatched
}

func withWakeup(ctx context.Context) (context.Context, *wakeup) {
	wake := &wakeup{}
	return context.WithValue(ctx, wakeupKey{}, wake), wake
}

// requeueIn asks for the endpoint being reconciled to run again after d. It
// does nothing outside a reconcile, such as in a test calling a step directly,
// and nothing for a wait that is not ahead: a step that is due acts instead.
func requeueIn(ctx context.Context, d time.Duration) {
	wake, _ := ctx.Value(wakeupKey{}).(*wakeup)
	if wake == nil || d <= 0 {
		return
	}
	d = max(d, minRequeue)
	wake.mu.Lock()
	defer wake.mu.Unlock()
	if wake.after == 0 || d < wake.after {
		wake.after = d
	}
}

// WakeAfter asks for the object being reconciled to run again after d, for a
// wait whose end only the caller knows, such as the hold on a private DNS
// resolver or the deadline of a pending key. It reaches the collector of the
// reconcile the context belongs to: the endpoint controller's, or one a
// project reconcile made with CollectWakes. It does nothing outside both.
func WakeAfter(ctx context.Context, d time.Duration) { requeueIn(ctx, d) }

// CollectWakes returns a context in which WakeAfter records the waits of a
// reconcile outside the endpoint controller, and a function that returns the
// earliest of them, or zero for none.
func CollectWakes(ctx context.Context) (context.Context, func() time.Duration) {
	ctx, wake := withWakeup(ctx)
	return ctx, wake.earliest
}

func (w *wakeup) earliest() time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.after
}

// unscheduledSet is the endpoints whose request Karmada scheduled to no
// cluster. Each reconcile records its own endpoint from the hub cache, so the
// gauge is the set's size whatever order the workers finish in.
type unscheduledSet struct {
	mu      sync.Mutex
	members map[string]time.Time
}

func (u *unscheduledSet) set(name string, unscheduled bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if unscheduled {
		if u.members == nil {
			u.members = map[string]time.Time{}
		}
		u.members[name] = time.Now()
	} else {
		delete(u.members, name)
	}
	requestsUnscheduled.Set(float64(len(u.members)))
}

// retain forgets endpoints that no longer exist, given the names a list made
// at listedAt returned. An endpoint recorded after the list was made is newer
// than it and stays.
func (u *unscheduledSet) retain(names map[string]bool, listedAt time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for name, at := range u.members {
		if !names[name] && at.Before(listedAt) {
			delete(u.members, name)
		}
	}
	requestsUnscheduled.Set(float64(len(u.members)))
}

// syncFailures paces the retry of endpoints whose reconcile failed, doubling
// from failureBackoffBase to failureBackoffMax.
type syncFailures struct {
	mu       sync.Mutex
	attempts map[string]int
}

func (f *syncFailures) fail(name string) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attempts == nil {
		f.attempts = map[string]int{}
	}
	attempts := f.attempts[name]
	f.attempts[name] = min(attempts+1, 16)
	return min(failureBackoffBase<<min(attempts, 8), failureBackoffMax)
}

func (f *syncFailures) reset(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.attempts, name)
}

// reconcileCauses tells why an endpoint's reconcile started, for
// connect_endpoint_reconciles_total. It reads state the controller already
// has and adds no timer: a kick notes itself when it is sent, and a reconcile
// that asked to run again at a time notes the time and why. A reconcile that
// starts after that time counts as the timer's cause, and a kick that has not
// been counted counts as a kick; any other counts as an event. The queue merges
// requests for one endpoint, so a change that lands in the same moment as a
// timer or a kick is counted as the timer or the kick.
type reconcileCauses struct {
	mu     sync.Mutex
	kicked map[string]struct{}
	due    map[string]dueWake
}

type dueWake struct {
	at    time.Time
	cause string
}

func (c *reconcileCauses) kick(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.kicked == nil {
		c.kicked = map[string]struct{}{}
	}
	c.kicked[name] = struct{}{}
}

// start returns the cause of a reconcile of name that starts at now and
// forgets what it noted for it.
func (c *reconcileCauses) start(name string, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, kicked := c.kicked[name]
	delete(c.kicked, name)
	due, timed := c.due[name]
	delete(c.due, name)
	switch {
	case timed && !now.Before(due.at):
		return due.cause
	case kicked:
		return reconcileCauseKick
	}
	return reconcileCauseEvent
}

// finish notes that name runs again after d, for cause. Zero d notes nothing.
func (c *reconcileCauses) finish(name string, now time.Time, d time.Duration, cause string) {
	if d <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.due == nil {
		c.due = map[string]dueWake{}
	}
	c.due[name] = dueWake{at: now.Add(d), cause: cause}
}

// keyedMutex is a mutex per key. A key's entry lives only while someone holds
// or waits for it.
type keyedMutex struct {
	mu      sync.Mutex
	entries map[string]*keyedEntry
}

type keyedEntry struct {
	sync.Mutex
	users int
}

func (k *keyedMutex) lock(key string) (unlock func()) {
	k.mu.Lock()
	if k.entries == nil {
		k.entries = map[string]*keyedEntry{}
	}
	entry := k.entries[key]
	if entry == nil {
		entry = &keyedEntry{}
		k.entries[key] = entry
	}
	entry.users++
	k.mu.Unlock()
	entry.Lock()
	return func() {
		entry.Unlock()
		k.mu.Lock()
		defer k.mu.Unlock()
		if entry.users--; entry.users == 0 {
			delete(k.entries, key)
		}
	}
}

const (
	// waitRecheck is how soon an endpoint is first reconciled again when it
	// waits on something no watch reports. Only waits made with
	// waitingUnwatched use it, and each further recheck of the same endpoint
	// waits twice as long, up to waitRecheckMax.
	waitRecheck    = 2 * time.Second
	waitRecheckMax = 5 * time.Minute

	// quotaRecheck is how soon an endpoint refused by the project's quota is
	// first reconciled again, doubling up to waitRecheckMax. Retrying sooner
	// cannot help: someone has to free capacity or raise the limit.
	quotaRecheck = time.Minute
)

// unwatchedWaits spaces the rechecks of endpoints that wait on something no
// watch covers: waitRecheck, doubling to waitRecheckMax, until a reconcile
// finds nothing left to wait for.
type unwatchedWaits struct {
	mu       sync.Mutex
	attempts map[string]int
}

func (u *unwatchedWaits) next(name string, base time.Duration) time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.attempts == nil {
		u.attempts = map[string]int{}
	}
	attempts := u.attempts[name]
	u.attempts[name] = min(attempts+1, 16)
	return min(base<<min(attempts, 16), waitRecheckMax)
}

func (u *unwatchedWaits) reset(name string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.attempts, name)
}

// waitingError is a step that cannot go on until something outside the
// controller finishes. It is not a failure: no failure is counted and no
// backoff applies. The endpoint runs again when a watch reports the change; a
// wait on something no watch covers sets unwatched and is rechecked after
// waitRecheck instead.
type waitingError struct {
	message   string
	unwatched bool
	quota     bool
}

func (w *waitingError) Error() string { return w.message }

// waiting is a wait that a watched object will announce the end of.
func waiting(format string, args ...any) error {
	return &waitingError{message: fmt.Sprintf(format, args...)}
}

// waitingUnwatched is a wait on something the controller has no watch on, so
// it asks to be rechecked. Use it only for teardown steps; a wait on a watched
// object must use waiting.
func waitingUnwatched(format string, args ...any) error {
	return &waitingError{message: fmt.Sprintf(format, args...), unwatched: true}
}

// WaitingQuota is a wait for the project's quota to free up. It is not a
// failure: it is logged quietly and rechecked on a backoff that starts at
// quotaRecheck, since nothing reports the change and only a person can make it.
func WaitingQuota(format string, args ...any) error {
	return &waitingError{message: fmt.Sprintf(format, args...), quota: true}
}

// isWaiting reports whether every error in err is a waitingError.
func isWaiting(err error) bool {
	switch e := err.(type) {
	case nil:
		return false
	case *waitingError:
		return true
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if inner != nil && !isWaiting(inner) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return isWaiting(e.Unwrap())
	}
	return false
}

// waitsQuota reports whether any wait in err is for quota.
func waitsQuota(err error) bool {
	switch e := err.(type) {
	case nil:
		return false
	case *waitingError:
		return e.quota
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if waitsQuota(inner) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return waitsQuota(e.Unwrap())
	}
	return false
}

// waitsUnwatched reports whether any wait in err is on something no watch
// covers.
func waitsUnwatched(err error) bool {
	switch e := err.(type) {
	case nil:
		return false
	case *waitingError:
		return e.unwatched
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if waitsUnwatched(inner) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return waitsUnwatched(e.Unwrap())
	}
	return false
}

// step records the outcome of one reconcile step. A wait is logged and left to
// the watch that ends it, or rechecked on a backoff when nothing watches it; any other
// error is logged, counted and retried with backoff.
func (s *Service) step(ctx context.Context, failed *bool, name string, err error, message string, keysAndValues ...any) {
	switch {
	case err == nil:
	case isWaiting(err):
		log.FromContext(ctx).V(1).Info(message, append(keysAndValues, "reason", err.Error())...)
		if waitsUnwatched(err) {
			markUnwatched(ctx)
		}
		if waitsQuota(err) {
			markQuota(ctx)
		}
	default:
		log.FromContext(ctx).Error(err, message, keysAndValues...)
		endpointSyncFailures.WithLabelValues(name).Inc()
		*failed = true
	}
}

// kickPending holds the wakes the channel had no room for, one per endpoint
// name, until the drain moves them into the channel.
type kickPending struct {
	mu     sync.Mutex
	names  map[string]struct{}
	signal chan struct{}
}

func (p *kickPending) add(name string) {
	p.mu.Lock()
	if p.names == nil {
		p.names = map[string]struct{}{}
		p.signal = make(chan struct{}, 1)
	}
	p.names[name] = struct{}{}
	signal := p.signal
	p.mu.Unlock()
	select {
	case signal <- struct{}{}:
	default:
	}
}

func (p *kickPending) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	names := make([]string, 0, len(p.names))
	for name := range p.names {
		names = append(names, name)
	}
	clear(p.names)
	return names
}

// kick asks the controller to reconcile the named endpoint. It never blocks
// the caller. Nothing else repeats a wake, so one that finds the channel full
// waits in a set, once per name, for the drain that runs with the controller.
func (s *Service) kick(name string) {
	if s.kicks == nil || name == "" {
		return
	}
	s.causes.kick(name)
	wake := s.kickEvent(name)
	select {
	case s.kicks <- wake:
	default:
		s.kickBacklog.add(name)
	}
}

func (s *Service) kickEvent(name string) event.GenericEvent {
	return event.GenericEvent{Object: &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: name}}}
}

// drainKicks moves the wakes that did not fit into the channel as it empties.
// It ends with the controller's context.
func (s *Service) drainKicks(ctx context.Context) {
	s.kickBacklog.add("") // makes the signal channel; the empty name is dropped below
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.kickBacklog.signal:
		}
		for _, name := range s.kickBacklog.take() {
			if name == "" {
				continue
			}
			select {
			case s.kicks <- s.kickEvent(name):
			case <-ctx.Done():
				return
			}
		}
	}
}

// endpointNameLength is the length of a reservation name, "ce-" and 40 hex
// digits (see Name).
var endpointNameLength = len(Name("", "", ""))

// endpointOf returns the reservation a hub or service-project object belongs
// to, from its name. The request and its policy, the certificate request,
// the delivered Secrets, the authorized keys and their policies, and the DNS
// records are all named after the reservation, optionally followed by
// "-" and a suffix.
func endpointOf(name string) (string, bool) {
	if len(name) < endpointNameLength || !strings.HasPrefix(name, "ce-") || (len(name) > endpointNameLength && name[endpointNameLength] != '-') {
		return "", false
	}
	return name[:endpointNameLength], true
}

func (s *Service) request(name string) []reconcile.Request {
	if name, ok := endpointOf(name); ok {
		return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: s.Namespace, Name: name}}}
	}
	return nil
}

// byName maps an object to the endpoint its name carries.
func (s *Service) byName(_ context.Context, obj *metav1.PartialObjectMetadata) []reconcile.Request {
	return s.request(obj.GetName())
}

// byFullName maps a full object, as the service project's cache holds it, to
// the endpoint its name carries.
func (s *Service) byFullName(_ context.Context, obj *unstructured.Unstructured) []reconcile.Request {
	return s.request(obj.GetName())
}

// byPlacementOwner maps a presence NetworkBinding to the endpoint through the
// hub placement that owns it; the placement is named after the endpoint.
func (s *Service) byPlacementOwner(_ context.Context, obj *metav1.PartialObjectMetadata) []reconcile.Request {
	if owner := metav1.GetControllerOf(obj); owner != nil && owner.Kind == placementGVK.Kind {
		return s.request(owner.Name)
	}
	return nil
}

// byResource maps a ResourceBinding to the endpoint through the object it
// binds: the request, its certificate Secrets, or an authorized key.
func (s *Service) byResource(_ context.Context, binding *bindingapi.ResourceBinding) []reconcile.Request {
	return s.request(binding.Spec.Resource.Name)
}

func metadataOf(gvk schema.GroupVersionKind) *metav1.PartialObjectMetadata {
	obj := &metav1.PartialObjectMetadata{}
	obj.SetGroupVersionKind(gvk)
	return obj
}

// Sources are the clusters and caches the endpoint controller watches. The
// project reconcilers share them rather than building their own.
type Sources struct {
	// Project is the service project's cluster-scoped-free cache, restricted
	// to the endpoint namespace.
	Project cache.Cache
	// Hub is the Karmada hub cluster, restricted to the runtime namespace.
	// Nil without demand mode.
	Hub cluster.Cluster
	// Presence holds the gateway presence NetworkBindings of every hub
	// namespace, as metadata. Nil without demand mode.
	Presence cache.Cache
	// Placements holds the gateway presence placements of every hub
	// namespace, as metadata, to learn that a deleted one is gone. Nil
	// without demand mode; without it the controller rechecks a placement it
	// is waiting on to end, on a backoff.
	Placements cache.Cache
	// Projects holds the Milo Projects, as metadata, to learn of a deleted
	// one. Nil leaves a deleted Project unnoticed until another event wakes
	// its endpoints.
	Projects cache.Cache
}

// Sources returns what the controller was set up with.
func (s *Service) Sources() Sources { return s.sources }

const (
	// Field indexes of the service project's endpoint cache.
	indexGatewayUID = "connect.datum.net/gateway-uid"
	indexGatewayKey = "connect.datum.net/gateway-key"
	indexProject    = "connect.datum.net/customer-project"

	kickListTimeout = 2 * time.Second
)

func gatewayKey(project, namespace, name string) string {
	return project + "/" + namespace + "/" + name
}

// indexEndpoints registers the indexes the kicks look endpoints up by.
func (s *Service) indexEndpoints(ctx context.Context, project cache.Cache) error {
	for field, value := range map[string]func(*connect.ConnectEndpoint) string{
		indexGatewayUID: func(e *connect.ConnectEndpoint) string { return e.Spec.GatewayUID },
		indexGatewayKey: func(e *connect.ConnectEndpoint) string {
			return gatewayKey(e.Spec.CustomerProject, e.Spec.GatewayNamespace, e.Spec.GatewayName)
		},
		indexProject: func(e *connect.ConnectEndpoint) string { return e.Spec.CustomerProject },
	} {
		if err := project.IndexField(ctx, &connect.ConnectEndpoint{}, field, func(obj client.Object) []string {
			if v := value(obj.(*connect.ConnectEndpoint)); v != "" {
				return []string{v}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// endpointsWhere lists the endpoints an index holds under value, from the
// project cache.
func (s *Service) endpointsWhere(ctx context.Context, field, value string) []string {
	if s.sources.Project == nil || value == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, kickListTimeout)
	defer cancel()
	var list connect.ConnectEndpointList
	if err := s.sources.Project.List(ctx, &list, client.InNamespace(s.Namespace), client.MatchingFields{field: value}); err != nil {
		log.FromContext(ctx).V(1).Info("could not list endpoints to wake", "reason", err.Error())
		return nil
	}
	names := make([]string, 0, len(list.Items))
	for index := range list.Items {
		names = append(names, list.Items[index].Name)
	}
	return names
}

// GatewayReservations returns the endpoints reserved for the customer gateway
// whose UID is gatewayUID, from the project cache, and false when the cache can't
// answer: it hasn't synced, or there is none. It never waits for a sync.
func (s *Service) GatewayReservations(ctx context.Context, gatewayUID string) ([]connect.ConnectEndpoint, bool) {
	if s.sources.Project == nil || gatewayUID == "" {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, kickListTimeout)
	defer cancel()
	informer, err := s.sources.Project.GetInformer(ctx, &connect.ConnectEndpoint{}, cache.BlockUntilSynced(false))
	if err != nil || !informer.HasSynced() {
		return nil, false
	}
	var list connect.ConnectEndpointList
	if err := s.sources.Project.List(ctx, &list, client.InNamespace(s.Namespace), client.MatchingFields{indexGatewayUID: gatewayUID}); err != nil {
		return nil, false
	}
	return list.Items, true
}

func (s *Service) kickWhere(ctx context.Context, field, value string) {
	for _, name := range s.endpointsWhere(ctx, field, value) {
		s.kick(name)
	}
}

// KickGateway wakes the endpoints of a customer gateway, whatever the outcome
// of reconciling the gateway: a deleted or failing gateway still has to end its
// endpoints, and the controller does not watch the customer project.
func (s *Service) KickGateway(ctx context.Context, project, namespace, name string) {
	s.kickWhere(ctx, indexGatewayKey, gatewayKey(project, namespace, name))
}

// KickProject wakes the endpoints of a customer project.
func (s *Service) KickProject(ctx context.Context, project string) {
	s.kickWhere(ctx, indexProject, project)
}

// byProject maps a Project that is going away to the project's endpoints.
func (s *Service) byProject(ctx context.Context, project *metav1.PartialObjectMetadata) []reconcile.Request {
	var requests []reconcile.Request
	for _, name := range s.endpointsWhere(ctx, indexProject, project.GetName()) {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKey{Namespace: s.Namespace, Name: name}})
	}
	return requests
}

// projectGoing selects the events that end a Project: its deletion starting
// and its removal. Every other change leaves its endpoints alone.
var projectGoing = predicate.TypedFuncs[*metav1.PartialObjectMetadata]{
	CreateFunc:  func(event.TypedCreateEvent[*metav1.PartialObjectMetadata]) bool { return false },
	GenericFunc: func(event.TypedGenericEvent[*metav1.PartialObjectMetadata]) bool { return false },
	UpdateFunc: func(e event.TypedUpdateEvent[*metav1.PartialObjectMetadata]) bool {
		return e.ObjectOld.GetDeletionTimestamp() == nil && e.ObjectNew.GetDeletionTimestamp() != nil
	},
}

var projectGVK = schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}

// lenient starts a source without making the controller wait for it to sync.
// The controller's manager exits when a source fails to sync, such as one
// whose RBAC is missing or whose CRD is not installed yet. The endpoint
// controller depends on clusters other than its own, so a problem with one
// leaves its endpoints waiting (the source retries on its own) rather than
// taking down every other controller in the process.
type lenient struct{ source.Source }

// Start starts the source and, when it can report sync, counts it in
// connect_endpoint_sources_unsynced until it has synced, so a source that
// never syncs (missing RBAC or CRD) is visible to an alert and not only in
// the logs.
func (l lenient) Start(ctx context.Context, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
	if err := l.Source.Start(ctx, queue); err != nil {
		return err
	}
	syncing, ok := l.Source.(source.SyncingSource)
	if !ok {
		return nil
	}
	endpointSourcesUnsynced.Inc()
	go func() {
		if syncing.WaitForSync(ctx) == nil {
			endpointSourcesUnsynced.Dec()
		}
	}()
	return nil
}

// Watches returns what wakes an endpoint. Every source maps the object it
// sees back to the endpoint it belongs to.
func (s *Service) Watches(sources Sources) ([]source.Source, error) {
	if sources.Project == nil {
		return nil, fmt.Errorf("endpoint controller needs the service project cache")
	}
	s.sources = sources
	var out []source.Source
	s.registered = nil
	add := func(name string, src source.Source) {
		s.registered = append(s.registered, name)
		out = append(out, lenient{src})
	}
	named := func(c cache.Cache, gvk schema.GroupVersionKind) {
		add(gvk.Kind+" by name", source.Kind(c, metadataOf(gvk), handler.TypedEnqueueRequestsFromMapFunc(s.byName)))
	}
	// The endpoints, and the objects a reconcile creates in the project and
	// waits on: the certificate request, whose status carries the challenge
	// record and readiness, and the DNS records.
	add("endpoints", source.Kind(sources.Project, &connect.ConnectEndpoint{}, handler.TypedEnqueueRequestsFromMapFunc(func(_ context.Context, e *connect.ConnectEndpoint) []reconcile.Request { return s.request(e.Name) }), endpointWoken))
	// The reconcile reads these two kinds from the same cache. They are
	// watched as full objects, the type the reads use, so one informer both
	// wakes the endpoint and serves its reads, and a read after a wake never
	// sees an older copy than the event announced.
	for _, gvk := range []schema.GroupVersionKind{certificateGVK, recordGVK} {
		add(gvk.Kind+" by full name", source.Kind(sources.Project, object(gvk, "", ""), handler.TypedEnqueueRequestsFromMapFunc(s.byFullName)))
	}
	if sources.Hub != nil {
		hub := sources.Hub.GetCache()
		// The request, its policy and the authorized keys are watched as
		// whole objects, the type the driver's reads use (see hubCachedKinds),
		// so one informer wakes the endpoint and serves its reads, and a read
		// after a wake never sees an older copy than the event announced.
		for _, gvk := range []schema.GroupVersionKind{demandGVK, policyGVK, authorizedKeyGVK} {
			add(gvk.Kind+" by full name", source.Kind(hub, object(gvk, "", ""), handler.TypedEnqueueRequestsFromMapFunc(s.byFullName)))
		}
		add("resource bindings", source.Kind(hub, &bindingapi.ResourceBinding{}, handler.TypedEnqueueRequestsFromMapFunc(s.byResource)))
	}
	if sources.Presence != nil {
		add("presence bindings", source.Kind(sources.Presence, metadataOf(bindingGVK), handler.TypedEnqueueRequestsFromMapFunc(s.byPlacementOwner)))
	}
	if sources.Placements != nil {
		named(sources.Placements, placementGVK)
	}
	if sources.Projects != nil {
		add("projects", source.Kind(sources.Projects, metadataOf(projectGVK), handler.TypedEnqueueRequestsFromMapFunc(s.byProject), projectGoing))
	}
	if s.kicks == nil {
		s.kicks = make(chan event.GenericEvent, 1024)
	}
	s.registered = append(s.registered, "kicks", "start")
	out = append(out, source.Channel(s.kicks, &handler.EnqueueRequestForObject{}), s.enqueueAtStart(sources.Project))
	return out, nil
}

// endpointWoken selects the endpoint changes that wake its reconcile. The
// reconcile writes the endpoint's status itself, and no later step depends on
// seeing that write again, so an update that changes only status,
// resourceVersion or managedFields is dropped. Spec changes bump the
// generation; labels, annotations, finalizers and deletion are checked
// directly because they leave it alone.
var endpointWoken = predicate.TypedFuncs[*connect.ConnectEndpoint]{
	UpdateFunc: func(e event.TypedUpdateEvent[*connect.ConnectEndpoint]) bool {
		old, updated := e.ObjectOld, e.ObjectNew
		return old.Generation != updated.Generation ||
			!maps.Equal(old.Labels, updated.Labels) ||
			!maps.Equal(old.Annotations, updated.Annotations) ||
			!slices.Equal(old.Finalizers, updated.Finalizers) ||
			!old.DeletionTimestamp.Equal(updated.DeletionTimestamp)
	},
}

// enqueueAtStart enqueues every endpoint once when the controller starts, so
// work left over from before the start is picked up whatever the watches
// replay. It runs once and never repeats.
func (s *Service) enqueueAtStart(projects cache.Cache) source.Source {
	return source.Func(func(ctx context.Context, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
		go s.drainKicks(ctx)
		go s.enqueueAll(ctx, projects, queue)
		return nil
	})
}

func (s *Service) enqueueAll(ctx context.Context, projects cache.Cache, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) {
	listedAt := time.Now()
	var list connect.ConnectEndpointList
	if err := projects.List(ctx, &list, client.InNamespace(s.Namespace)); err != nil {
		log.FromContext(ctx).Error(err, "list endpoints to enqueue at start")
		return
	}
	names := map[string]bool{}
	for index := range list.Items {
		names[list.Items[index].Name] = true
		queue.Add(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[index])})
	}
	s.unscheduled.retain(names, listedAt)
}

// SetupWithManager registers the endpoint controller. It runs only on the
// leader, reconciles up to Workers endpoints at once, and never two workers on
// one endpoint.
func (s *Service) SetupWithManager(mgr ctrl.Manager, sources Sources) error {
	watches, err := s.Watches(sources)
	if err != nil {
		return err
	}
	if err := s.indexEndpoints(context.Background(), sources.Project); err != nil {
		return err
	}
	workers := s.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	b := ctrl.NewControllerManagedBy(mgr).Named("connect-endpoints").WithOptions(controller.Options{MaxConcurrentReconciles: workers})
	for _, w := range watches {
		b = b.WatchesRawSource(w)
	}
	return b.Complete(s)
}
