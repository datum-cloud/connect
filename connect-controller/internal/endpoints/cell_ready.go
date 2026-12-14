package endpoints

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
)

const (
	// readyTimeout bounds the work of one readiness probe.
	readyTimeout = 3 * time.Second
)

// ReadyConfig is what a replica needs to know about itself to report ready.
type ReadyConfig struct {
	// Elected is closed once this replica holds the leader Lease.
	Elected <-chan struct{}
	// Caches reports whether the manager's cache has synced every watched kind.
	Caches func(context.Context) error
	// Access reports the latest confirmation of the permissions this replica's
	// identity needs; it must not call the API server.
	Access func() error
}

// ReadyCheck reports readiness. Every replica, leader or standby, is ready
// only when its caches have synced and its permissions are confirmed: the
// caches run on all replicas, and a standby that cannot sync or lacks a
// permission would fail the moment it became leader. The leader must also have
// completed a round, and its latest round must not have been refused,
// panicked or hit a missing CRD. Rounds run when something changes, so how
// long ago the last one ran says nothing about health. A rollout on missing RBAC or
// CRDs therefore stops at its first new replica and the working one stays.
func (r *CellReconciler) ReadyCheck(config ReadyConfig) healthz.Checker {
	return func(request *http.Request) error {
		ctx := context.Background()
		if request != nil {
			ctx = request.Context()
		}
		ctx, cancel := context.WithTimeout(ctx, readyTimeout)
		defer cancel()
		if err := config.Caches(ctx); err != nil {
			return err
		}
		if err := config.Access(); err != nil {
			return err
		}
		select {
		case <-config.Elected:
		default:
			return nil
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		switch {
		case r.lastRound == nil:
			return errors.New("no round has completed")
		case apierrors.IsUnauthorized(r.lastErr):
			// Missing permissions are caught by Access above; a Forbidden
			// round error can also be admission refusing one request, which
			// must not take the whole agent out of service.
			return fmt.Errorf("latest round was not authenticated: %w", r.lastErr)
		case errors.As(r.lastErr, new(roundPanic)):
			return fmt.Errorf("latest round panicked: %w", r.lastErr)
		case isNoMatch(r.lastErr):
			return fmt.Errorf("latest round found a missing CRD: %w", r.lastErr)
		}
		return nil
	}
}

func isNoMatch(err error) bool {
	var kind *meta.NoKindMatchError
	var resource *meta.NoResourceMatchError
	return errors.As(err, &kind) || errors.As(err, &resource)
}

// CachesSynced reports whether the cache has synced an informer for every
// watched kind. It does not wait: a probe asks and gets an answer.
func CachesSynced(ctx context.Context, informers cache.Cache) error {
	for _, watch := range cellWatches() {
		kind := watch.name
		informer, err := informers.GetInformer(ctx, watch.object, cache.BlockUntilSynced(false))
		switch {
		case isNoMatch(err):
			return fmt.Errorf("CRD for %s is not installed: %w", kind, err)
		case err != nil:
			return fmt.Errorf("watch %s: %w", kind, err)
		case !informer.HasSynced():
			return fmt.Errorf("cache for %s has not synced", kind)
		}
	}
	return nil
}

// RequiredAccess lists what a round and leader election ask the API server
// for, traced to their call sites:
//
//   - requests: list and watch (the cache, cell_agent.go reads them through
//     cachedKinds), status update (cell_agent.go serveRequests);
//   - MASQUEEndpoints: list and watch (the cache), create (serveDemand), update
//     (serveDemand, retireDemandEndpoints) and delete (retireDemandEndpoints);
//   - EdgeInstances: list and watch (the cache; providerInstances lists them);
//   - Secrets: list and watch (the cache, held to DeliveredSecretLabel), get
//     (serveDemand, from the cache, live when the cache lacks the Secret);
//   - Leases: list and watch (the cache; providerInstances reads each
//     instance's lease from it), and get for leader election;
//   - EdgeAttachments in the cell namespace: list and watch (the cache;
//     listenerBackends and forwardingStopped read them from it);
//   - the assignment's EdgeProvider (cluster-scoped), its EdgeService and its
//     EdgeListener, each by name: list and watch (the cache, which selects
//     them by metadata.name; KubernetesDriver.listener reads them from it);
//   - with leader election, create on Leases and update on the election Lease.
//
// TestRequiredAccessCoversEveryCallOfARound checks this list against the calls
// a round makes. The Role also grants get on MASQUEEndpoints and events
// create and patch; nothing in a round uses them (reads come from the cache,
// and the election's event recorder is best effort), so they are not required.
// A leaseName of "" leaves out leader election.
func RequiredAccess(assignment connect.EndpointAssignment, leaseName string) []authorizationv1.ResourceAttributes {
	return RequiredAccessFor(assignment, leaseName, "")
}

// RequiredAccessFor is RequiredAccess with the certificate Secrets read from
// secretNamespace instead of the cell namespace when it is not empty.
func RequiredAccessFor(assignment connect.EndpointAssignment, leaseName, secretNamespace string) []authorizationv1.ResourceAttributes {
	if secretNamespace == "" {
		secretNamespace = CellNamespace
	}
	at := func(namespace, verb, group, resource, subresource, name string) authorizationv1.ResourceAttributes {
		return authorizationv1.ResourceAttributes{Namespace: namespace, Verb: verb, Group: group, Resource: resource, Subresource: subresource, Name: name}
	}
	demand, galactic, listener := demandGVK.Group, registrationGVK.Group, assignment.ListenerRef
	required := []authorizationv1.ResourceAttributes{
		at(CellNamespace, "update", demand, "gatewayprovisioningrequests", "status", ""),
		at(secretNamespace, "get", "", "secrets", "", ""),
		at(CellNamespace, "create", galactic, "masqueendpoints", "", ""),
		at(CellNamespace, "update", galactic, "masqueendpoints", "", ""),
		at(CellNamespace, "delete", galactic, "masqueendpoints", "", ""),
		at(CellNamespace, "get", "coordination.k8s.io", "leases", "", ""),
	}
	for _, verb := range []string{"list", "watch"} {
		required = append(required,
			at(CellNamespace, verb, demand, "gatewayprovisioningrequests", "", ""),
			at(CellNamespace, verb, galactic, "masqueendpoints", "", ""),
			at(CellNamespace, verb, galactic, "edgeinstances", "", ""),
			at(secretNamespace, verb, "", "secrets", "", ""),
			at(CellNamespace, verb, "coordination.k8s.io", "leases", "", ""),
			at(CellNamespace, verb, galactic, "edgeattachments", "", ""),
			at("", verb, galactic, "edgeproviders", "", assignment.Provider),
			at(listener.ServiceRef.Namespace, verb, galactic, "edgeservices", "", listener.ServiceRef.Name),
			at(listener.Namespace, verb, galactic, "edgelisteners", "", listener.Name))
	}
	if leaseName != "" {
		required = append(required, at(CellNamespace, "create", "coordination.k8s.io", "leases", "", ""), at(CellNamespace, "update", "coordination.k8s.io", "leases", "", leaseName))
	}
	return required
}

// AccessCheck confirms with SelfSubjectAccessReviews that the replica holds
// every permission in Required. Run does it in the background once at start,
// again when Recheck is called (a round was refused), and while something is
// refused with exponential backoff until it is granted. A confirmed answer is
// never re-confirmed on a timer. Result only reads the latest answer, so a
// readiness probe never waits on the API server. Creating a
// SelfSubjectAccessReview needs no grant of its own: the system:basic-user
// ClusterRole gives it to every authenticated identity.
type AccessCheck struct {
	Client   client.Client
	Required []authorizationv1.ResourceAttributes
	// Backoff is the wait before asking again after the streak'th refusal in a
	// row; it defaults to the rounds' backoff.
	Backoff func(streak int) time.Duration

	mu      sync.Mutex
	result  error
	checked bool
	recheck chan struct{}
}

// Result returns the latest answer, or an error before the first one.
func (a *AccessCheck) Result() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.result == nil && !a.checked {
		return errors.New("permissions not yet confirmed")
	}
	return a.result
}

func (a *AccessCheck) trigger() chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.recheck == nil {
		a.recheck = make(chan struct{}, 1)
	}
	return a.recheck
}

// Recheck asks Run to confirm the permissions again. It never blocks, and
// calls made while a check is already pending count once.
func (a *AccessCheck) Recheck() {
	select {
	case a.trigger() <- struct{}{}:
	default:
	}
}

// Run checks until ctx ends.
func (a *AccessCheck) Run(ctx context.Context) error {
	backoff := a.Backoff
	if backoff == nil {
		backoff = roundRetryDelay
	}
	trigger := a.trigger()
	for streak := 1; ; {
		var retry <-chan time.Time
		if a.refresh(ctx) != nil {
			retry = time.After(backoff(streak))
			streak++
		} else {
			streak = 1
		}
		select {
		case <-ctx.Done():
			return nil
		case <-trigger:
		case <-retry:
		}
	}
}

// refresh asks about every permission once and records the answer.
func (a *AccessCheck) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := a.review(ctx)
	a.mu.Lock()
	a.result, a.checked = err, true
	a.mu.Unlock()
	return err
}

func (a *AccessCheck) review(ctx context.Context) error {
	for index := range a.Required {
		review := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &a.Required[index]}}
		if err := a.Client.Create(ctx, review); err != nil {
			return fmt.Errorf("confirm permissions: %w", err)
		}
		if !review.Status.Allowed {
			attributes := a.Required[index]
			resource := attributes.Resource
			if attributes.Subresource != "" {
				resource += "/" + attributes.Subresource
			}
			if attributes.Name != "" {
				resource += "/" + attributes.Name
			}
			return fmt.Errorf("missing permission: %s %s in %s", attributes.Verb, resource, attributes.Namespace)
		}
	}
	return nil
}
