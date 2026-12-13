package endpoints

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

const (
	// DefaultWorkers is how many endpoints the controller reconciles at once.
	DefaultWorkers = 6
	// DefaultResync is how often every endpoint is reconciled even if nothing
	// it watches changed. Watches and timed requeues drive the endpoint
	// lifecycle; the resync repairs what they cannot see, such as a change in
	// the customer project.
	DefaultResync = time.Minute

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
}

func withWakeup(ctx context.Context) (context.Context, *wakeup) {
	wake := &wakeup{}
	return context.WithValue(ctx, wakeupKey{}, wake), wake
}

// requeueIn asks for the endpoint being reconciled to run again after d. It
// does nothing outside a reconcile, such as in a test calling a step directly.
func requeueIn(ctx context.Context, d time.Duration) {
	wake, _ := ctx.Value(wakeupKey{}).(*wakeup)
	if wake == nil {
		return
	}
	d = max(d, minRequeue)
	wake.mu.Lock()
	defer wake.mu.Unlock()
	if wake.after == 0 || d < wake.after {
		wake.after = d
	}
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
	members map[string]bool
}

func (u *unscheduledSet) set(name string, unscheduled bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if unscheduled {
		if u.members == nil {
			u.members = map[string]bool{}
		}
		u.members[name] = true
	} else {
		delete(u.members, name)
	}
	requestsUnscheduled.Set(float64(len(u.members)))
}

// retain forgets endpoints that no longer exist.
func (u *unscheduledSet) retain(names map[string]bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for name := range u.members {
		if !names[name] {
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

// keyedMutex is a mutex per key.
type keyedMutex struct{ locks sync.Map }

func (k *keyedMutex) lock(key string) (unlock func()) {
	mutex, _ := k.locks.LoadOrStore(key, &sync.Mutex{})
	mutex.(*sync.Mutex).Lock()
	return mutex.(*sync.Mutex).Unlock
}

// kick asks the controller to reconcile the named endpoint. It never blocks:
// a full channel already holds a pending wake, and the resync covers a drop.
func (s *Service) kick(name string) {
	if s.kicks == nil || name == "" {
		return
	}
	select {
	case s.kicks <- event.GenericEvent{Object: &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: name}}}:
	default:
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

// Sources are the caches the endpoint controller watches.
type Sources struct {
	// Project is the service project's cache, restricted to its namespace.
	Project cache.Cache
	// Hub is the Karmada hub's cache: the runtime namespace, plus presence
	// NetworkBindings in every namespace. Nil without demand mode.
	Hub cache.Cache
}

// watches returns what wakes an endpoint. Every source maps the object it
// sees back to the endpoint it belongs to.
func (s *Service) watches(sources Sources) ([]source.Source, error) {
	var out []source.Source
	named := func(c cache.Cache, gvk schema.GroupVersionKind) {
		out = append(out, source.Kind(c, metadataOf(gvk), handler.TypedEnqueueRequestsFromMapFunc(s.byName)))
	}
	if sources.Project == nil {
		return nil, fmt.Errorf("endpoint controller needs the service project cache")
	}
	// The endpoints, and the objects a reconcile creates in the project and
	// waits on: the certificate request, whose status carries the challenge
	// record and readiness, and the DNS records.
	named(sources.Project, connect.GroupVersion.WithKind("ConnectEndpoint"))
	named(sources.Project, certificateGVK)
	named(sources.Project, recordGVK)
	if sources.Hub != nil {
		named(sources.Hub, demandGVK)
		named(sources.Hub, policyGVK)
		named(sources.Hub, authorizedKeyGVK)
		out = append(out,
			source.Kind(sources.Hub, &bindingapi.ResourceBinding{}, handler.TypedEnqueueRequestsFromMapFunc(s.byResource)),
			source.Kind(sources.Hub, metadataOf(bindingGVK), handler.TypedEnqueueRequestsFromMapFunc(s.byPlacementOwner)))
	}
	if s.kicks == nil {
		s.kicks = make(chan event.GenericEvent, 1024)
	}
	out = append(out, source.Channel(s.kicks, &handler.EnqueueRequestForObject{}), s.resync(sources.Project))
	return out, nil
}

// resync enqueues every endpoint each ResyncPeriod.
func (s *Service) resync(projects cache.Cache) source.Source {
	return source.Func(func(ctx context.Context, queue workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
		period := s.ResyncPeriod
		if period <= 0 {
			period = DefaultResync
		}
		go func() {
			ticker := time.NewTicker(period)
			defer ticker.Stop()
			for {
				list := &metav1.PartialObjectMetadataList{}
				list.SetGroupVersionKind(connect.GroupVersion.WithKind("ConnectEndpointList"))
				if err := projects.List(ctx, list, client.InNamespace(s.Namespace)); err != nil {
					log.FromContext(ctx).Error(err, "list endpoints to resync")
				} else {
					names := map[string]bool{}
					for index := range list.Items {
						names[list.Items[index].Name] = true
						queue.Add(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[index])})
					}
					s.unscheduled.retain(names)
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
		return nil
	})
}

// SetupWithManager registers the endpoint controller. It runs only on the
// leader, reconciles up to Workers endpoints at once, and never two workers on
// one endpoint.
func (s *Service) SetupWithManager(mgr ctrl.Manager, sources Sources) error {
	watches, err := s.watches(sources)
	if err != nil {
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
