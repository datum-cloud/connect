package endpoints

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
)

const (
	// accessCacheTTL is how long a confirmed set of permissions is trusted.
	accessCacheTTL = 60 * time.Second
	// readyTimeout bounds the work of one readiness probe.
	readyTimeout = 3 * time.Second
	// staleRounds is how many resync intervals may pass without a completed
	// round before the leader reports itself wedged.
	staleRounds = 3
)

// ReadyConfig is what a replica needs to know about itself to report ready.
type ReadyConfig struct {
	// Elected is closed once this replica holds the leader Lease.
	Elected <-chan struct{}
	// Caches reports whether the manager's cache has synced every watched kind.
	Caches func(context.Context) error
	// Access reports whether this replica's identity holds the permissions it
	// needs.
	Access func(context.Context) error
}

// ReadyCheck reports readiness. Every replica, leader or standby, is ready
// only when its caches have synced and its permissions are confirmed: the
// caches run on all replicas, and a standby that cannot sync or lacks a
// permission would fail the moment it became leader. The leader must also have
// completed a round within staleRounds resync intervals, and that round must
// not have been refused or hit a missing CRD. A rollout on missing RBAC or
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
		if err := config.Access(ctx); err != nil {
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
		case r.now().Sub(*r.lastRound) > staleRounds*r.Resync:
			return fmt.Errorf("no round has completed for %s, over %d resync intervals", r.now().Sub(*r.lastRound).Round(time.Second), staleRounds)
		case apierrors.IsForbidden(r.lastErr) || apierrors.IsUnauthorized(r.lastErr):
			return fmt.Errorf("latest round was denied: %w", r.lastErr)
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
		kind := watch.object.GetObjectKind().GroupVersionKind().Kind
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

// RequiredAccess lists what the agent needs in the cell namespace. A leaseName
// of "" leaves out leader election.
func RequiredAccess(leaseName string) []authorizationv1.ResourceAttributes {
	in := func(verb, group, resource, subresource, name string) authorizationv1.ResourceAttributes {
		return authorizationv1.ResourceAttributes{Namespace: CellNamespace, Verb: verb, Group: group, Resource: resource, Subresource: subresource, Name: name}
	}
	demand, galactic := demandGVK.Group, registrationGVK.Group
	required := []authorizationv1.ResourceAttributes{
		in("get", "", "secrets", "", ""),
		in("update", demand, "gatewayprovisioningrequests", "status", ""),
		in("update", galactic, "masqueendpoints", "", ""),
		in("delete", galactic, "masqueendpoints", "", ""),
	}
	for _, verb := range []string{"list", "watch"} {
		required = append(required,
			in(verb, demand, "gatewayprovisioningrequests", "", ""),
			in(verb, galactic, "masqueendpoints", "", ""),
			in(verb, galactic, "edgeinstances", "", ""))
	}
	if leaseName != "" {
		required = append(required, in("create", "coordination.k8s.io", "leases", "", ""), in("update", "coordination.k8s.io", "leases", "", leaseName))
	}
	return required
}

// AccessCheck confirms with SelfSubjectAccessReviews that the replica holds
// every permission in required, and trusts a confirmation for accessCacheTTL.
// A failure is not kept, so a fixed role is noticed by the next probe. Creating
// a SelfSubjectAccessReview needs no grant of its own: the system:basic-user
// ClusterRole gives it to every authenticated identity.
type AccessCheck struct {
	Client   client.Client
	Required []authorizationv1.ResourceAttributes

	mu        sync.Mutex
	confirmed time.Time
	clock     func() time.Time // tests only
}

// Check returns nil when every permission is held.
func (a *AccessCheck) Check(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now
	if a.clock != nil {
		now = a.clock
	}
	if !a.confirmed.IsZero() && now().Sub(a.confirmed) < accessCacheTTL {
		return nil
	}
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
			return fmt.Errorf("missing permission: %s %s in %s", attributes.Verb, resource, attributes.Namespace)
		}
	}
	a.confirmed = now()
	return nil
}
