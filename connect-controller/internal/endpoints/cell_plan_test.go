package endpoints

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func (f *agentFixture) plan() time.Duration {
	f.t.Helper()
	next, err := reconcileCellPlanned(f.t.Context(), f.cell, f.config, func() time.Time { return f.now }, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return next
}

// serve brings the fixture's request to Serving with a heartbeat at f.now.
func (f *agentFixture) serve() {
	f.t.Helper()
	digest := f.deliver(1, "endpoint.connect.example.test")
	if err := f.round(); err != nil {
		f.t.Fatal(err)
	}
	f.acknowledge(1, digest, "Applied", f.now)
	if err := f.round(); err != nil {
		f.t.Fatal(err)
	}
	f.expectPhase("Serving", "")
}

func TestStatusRefreshIsPlannedForWhenItGoesStale(t *testing.T) {
	f := newAgentFixture(t, false)
	if next := f.plan(); next != statusRefresh {
		t.Fatalf("after writing a status, next round in %s, want %s", next, statusRefresh)
	}
	// The status is fresh and unchanged: no write, and the deadline counts
	// from when it was written.
	f.now = f.now.Add(12 * time.Second)
	if next := f.plan(); next != statusRefresh-12*time.Second {
		t.Fatalf("with a fresh status, next round in %s, want %s", next, statusRefresh-12*time.Second)
	}
}

func TestServingRequestIsRecheckedWhenItsHeartbeatGoesStale(t *testing.T) {
	f := newAgentFixture(t, false)
	f.serve()
	if next := f.plan(); next != heartbeatFreshness+expirySlack {
		t.Fatalf("next round in %s, want just after the heartbeat's %s freshness", next, heartbeatFreshness)
	}
	f.now = f.now.Add(4 * time.Second)
	f.acknowledge(1, f.endpointCertificate(), "Applied", f.now)
	if next := f.plan(); next != heartbeatFreshness+expirySlack {
		t.Fatalf("after a newer heartbeat, next round in %s", next)
	}
}

func TestServingRequestIsRecheckedWhenItsLeaseExpires(t *testing.T) {
	f := newAgentFixture(t, false)
	f.serve()
	lease := &coordinationv1.Lease{}
	if err := f.cell.Get(t.Context(), client.ObjectKey{Namespace: CellNamespace, Name: "ei-pod-a"}, lease); err != nil {
		t.Fatal(err)
	}
	seconds := int32(4)
	lease.Spec.LeaseDurationSeconds = &seconds
	if err := f.cell.Update(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	if next := f.plan(); next != 4*time.Second+expirySlack {
		t.Fatalf("next round in %s, want just after the lease's 4s", next)
	}
}

func (f *agentFixture) endpointCertificate() string {
	digest, _, _ := unstructured.NestedString(f.endpoint().Object, "spec", "certificateRef", "revision")
	return digest
}

func TestMissingCertificateSecretIsRetriedSoon(t *testing.T) {
	f := newAgentFixture(t, false)
	f.point(1, "b0000000000000000000000000000000000000000000000000000000000000ab")
	if next := f.plan(); next != secretRetry {
		t.Fatalf("next round in %s, want %s", next, secretRetry)
	}
}

func TestLostWriteIsRetriedAfterOneSecond(t *testing.T) {
	f := newAgentFixture(t, false)
	conflicting := interceptor.NewClient(f.cell.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return apierrors.NewConflict(schema.GroupResource{Group: "connect.datumapis.com", Resource: "gatewayprovisioningrequests"}, "ce", errors.New("changed"))
		},
	})
	next, err := reconcileCellPlanned(t.Context(), conflicting, f.config, func() time.Time { return f.now }, nil)
	if err == nil || next != time.Second {
		t.Fatalf("next round in %s (err %v), want 1s", next, err)
	}
}

func TestCellClientReadsCachedKindsFromTheCacheAndTheRestLive(t *testing.T) {
	cache := newAgentFixture(t, false)
	live := newAgentFixture(t, false)
	ctx := t.Context()
	// The two stores disagree, so each read shows where it went.
	for _, store := range []struct {
		client client.Client
		who    string
	}{{cache.cell, "cache"}, {live.cell, "live"}} {
		secret := &corev1.Secret{Data: map[string][]byte{"from": []byte(store.who)}}
		secret.Name, secret.Namespace = "shared", CellNamespace
		if err := store.client.Create(ctx, secret); err != nil {
			t.Fatal(err)
		}
	}
	lease := &coordinationv1.Lease{}
	lease.Name, lease.Namespace = "ei-pod-a", CellNamespace
	if err := cache.cell.Delete(ctx, lease); err != nil { // only the live store keeps the lease
		t.Fatal(err)
	}
	if err := cache.cell.Delete(ctx, cache.request); err != nil { // only the live store keeps the request
		t.Fatal(err)
	}
	instance := object(edgeInstanceGVK, CellNamespace, "ei-pod-a")
	if err := live.cell.Delete(ctx, instance); err != nil { // only the cache keeps the instance
		t.Fatal(err)
	}
	c := cellClient{Client: cache.cell, reader: live.cell}

	secret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: CellNamespace, Name: "shared"}, secret); err != nil || string(secret.Data["from"]) != "live" {
		t.Fatalf("Secret came from %q (%v), want live", secret.Data["from"], err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(lease), lease); err != nil {
		t.Fatalf("Lease not read live: %v", err)
	}
	requests := &unstructured.UnstructuredList{}
	requests.SetGroupVersionKind(demandGVK.GroupVersion().WithKind(demandGVK.Kind + "List"))
	if err := c.List(ctx, requests, client.InNamespace(CellNamespace)); err != nil || len(requests.Items) != 0 {
		t.Fatalf("requests listed live (%d items, %v), want the cache's", len(requests.Items), err)
	}
	instances := &unstructured.UnstructuredList{}
	instances.SetGroupVersionKind(edgeInstanceGVK.GroupVersion().WithKind("EdgeInstanceList"))
	if err := c.List(ctx, instances, client.InNamespace(CellNamespace)); err != nil || len(instances.Items) != 1 {
		t.Fatalf("instances listed live (%d items, %v), want the cache's", len(instances.Items), err)
	}
}

// readyFixture builds the pieces of a readiness check around a clock the test
// moves.
type readyFixture struct {
	f          *agentFixture
	now        time.Time
	reconciler *CellReconciler
	cachesErr  error
	denied     *authorizationv1.ResourceAttributes // the review the cell refuses
	reviews    atomic.Int32
	access     *AccessCheck
	elected    chan struct{}
	mu         sync.Mutex
}

func newReadyFixture(t *testing.T, leader bool) *readyFixture {
	t.Helper()
	r := &readyFixture{f: newAgentFixture(t, false), elected: make(chan struct{})}
	r.now = r.f.now
	if leader {
		close(r.elected)
	}
	r.reconciler = &CellReconciler{Client: r.f.cell, Reader: r.f.cell, Config: r.f.config, Resync: time.Minute, clock: func() time.Time { return r.now }}
	reviewer := interceptor.NewClient(r.f.cell.(client.WithWatch), interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			review := obj.(*authorizationv1.SelfSubjectAccessReview)
			r.reviews.Add(1)
			r.mu.Lock()
			defer r.mu.Unlock()
			review.Status.Allowed = r.denied == nil || *r.denied != *review.Spec.ResourceAttributes
			return nil
		},
	})
	r.access = &AccessCheck{Client: reviewer, Required: RequiredAccess(r.f.config.Assignment, leaderElectionTestID)}
	return r
}

func (r *readyFixture) deny(attributes *authorizationv1.ResourceAttributes) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.denied = attributes
}

const leaderElectionTestID = "example-election"

func (r *readyFixture) check() error {
	return r.reconciler.ReadyCheck(ReadyConfig{
		Elected: r.elected,
		Caches:  func(context.Context) error { return r.cachesErr },
		Access:  r.access.Result,
	})(&http.Request{})
}

func TestStandbyWithUnsyncedCachesIsNotReady(t *testing.T) {
	r := newReadyFixture(t, false)
	_ = r.access.refresh(t.Context())
	if err := r.check(); err != nil {
		t.Fatalf("a healthy standby is not ready: %v", err)
	}
	r.cachesErr = errors.New("cache for MASQUEEndpoint has not synced")
	if r.check() == nil {
		t.Fatal("a standby whose caches have not synced is ready")
	}
}

func TestStandbyMissingAnyRequiredPermissionIsNotReady(t *testing.T) {
	required := RequiredAccess(newAgentFixture(t, false).config.Assignment, leaderElectionTestID)
	for index := range required {
		r := newReadyFixture(t, false)
		denied := required[index]
		r.deny(&denied)
		_ = r.access.refresh(t.Context())
		err := r.check()
		if err == nil || !strings.Contains(err.Error(), denied.Verb+" "+denied.Resource) {
			t.Fatalf("a standby denied %+v: %v", denied, err)
		}
	}
}

func TestProbeMakesNoAPICalls(t *testing.T) {
	r := newReadyFixture(t, false)
	if r.check() == nil {
		t.Fatal("ready before permissions were confirmed")
	}
	_ = r.access.refresh(t.Context())
	asked := r.reviews.Load()
	for range 5 {
		if err := r.check(); err != nil {
			t.Fatal(err)
		}
	}
	if r.reviews.Load() != asked {
		t.Fatalf("probes made %d access reviews", r.reviews.Load()-asked)
	}
}

func TestAccessCheckRetriesWhileDeniedAndRecovers(t *testing.T) {
	r := newReadyFixture(t, false)
	if r.access.interval(nil) != time.Minute || r.access.interval(errors.New("denied")) != 10*time.Second {
		t.Fatalf("intervals: ok %s, denied %s", r.access.interval(nil), r.access.interval(errors.New("denied")))
	}
	r.access.OKEvery, r.access.DeniedEvery = 20*time.Millisecond, 20*time.Millisecond
	r.deny(&authorizationv1.ResourceAttributes{Namespace: CellNamespace, Verb: "get", Resource: "secrets"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = r.access.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for r.access.Result() == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r.check() == nil {
		t.Fatal("ready while a permission is refused")
	}
	r.deny(nil)
	for r.check() != nil && time.Now().Before(deadline.Add(2*time.Second)) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := r.check(); err != nil {
		t.Fatalf("not ready after the permission came back: %v", err)
	}
}

func TestLeaderReadinessNeedsARecentAdmittedRound(t *testing.T) {
	r := newReadyFixture(t, true)
	_ = r.access.refresh(t.Context())
	if r.check() == nil {
		t.Fatal("the leader is ready before any round")
	}
	if _, err := r.reconciler.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	if err := r.check(); err != nil {
		t.Fatalf("the leader is not ready after a round: %v", err)
	}
	r.now = r.now.Add(3*time.Minute + time.Second)
	if r.check() == nil {
		t.Fatal("a leader whose last round is over three resync intervals old is ready")
	}
}

func TestLeaderIsNotReadyAfterAnUnauthenticatedOrNoMatchRound(t *testing.T) {
	for name, failure := range map[string]error{
		"unauthenticated": apierrors.NewUnauthorized("expired credentials"),
		"no match":        &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "connect.datumapis.com", Kind: "GatewayProvisioningRequest"}},
	} {
		r := newReadyFixture(t, true)
		r.reconciler.Client = interceptor.NewClient(r.f.cell.(client.WithWatch), interceptor.Funcs{
			List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error { return failure },
		})
		_ = r.access.refresh(t.Context())
		if _, err := r.reconciler.Reconcile(t.Context(), cellKey); err != nil {
			t.Fatal(err)
		}
		if r.check() == nil {
			t.Fatalf("the leader is ready though its round hit a %s error", name)
		}
	}
}

type missingKindCache struct {
	cache.Cache
	err error
}

func (c missingKindCache) GetInformer(context.Context, client.Object, ...cache.InformerGetOption) (cache.Informer, error) {
	return nil, c.err
}

func TestCachesSyncedNamesAMissingCRD(t *testing.T) {
	err := CachesSynced(t.Context(), missingKindCache{err: &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "galactic.datumapis.com", Kind: "MASQUEEndpoint"}}})
	if err == nil || !strings.Contains(err.Error(), "CRD") {
		t.Fatalf("error: %v", err)
	}
}

func TestControllerOptions(t *testing.T) {
	options := cellControllerOptions()
	if options.MaxConcurrentReconciles != 1 || options.RecoverPanic == nil || !*options.RecoverPanic || options.CacheSyncTimeout < time.Hour {
		t.Fatalf("options: %+v", options)
	}
}

// apiCall is one request a round sends to the API server.
type apiCall struct {
	verb, group, resource, subresource, namespace, name string
}

// recordCalls wraps cell so every call a round makes is noted.
func recordCalls(t *testing.T, cell client.Client) (client.Client, func() []apiCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []apiCall
	note := func(verb string, obj runtime.Object, subresource, namespace, name string) {
		gvk, err := apiutil.GVKForObject(obj, cell.Scheme())
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, apiCall{verb, gvk.Group, strings.ToLower(trimList(gvk.Kind)) + "s", subresource, namespace, name})
	}
	wrapped := interceptor.NewClient(cell.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			note("get", obj, "", key.Namespace, key.Name)
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			note("list", list, "", (&client.ListOptions{}).ApplyOptions(opts).Namespace, "")
			return c.List(ctx, list, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			note("create", obj, "", obj.GetNamespace(), obj.GetName())
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			note("update", obj, "", obj.GetNamespace(), obj.GetName())
			return c.Update(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			note("delete", obj, "", obj.GetNamespace(), obj.GetName())
			return c.Delete(ctx, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, subresource string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			note("update", obj, subresource, obj.GetNamespace(), obj.GetName())
			return c.SubResource(subresource).Update(ctx, obj, opts...)
		},
	})
	return wrapped, func() []apiCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]apiCall(nil), calls...)
	}
}

// needs is the permissions one call asks of the agent: a read of a cached
// kind is served by the cache's list and watch, not by a get.
func (c apiCall) needs() []string {
	verbs := []string{c.verb}
	if (c.verb == "get" || c.verb == "list") && cachedKinds[schema.GroupKind{Group: c.group, Kind: kindOf(c.resource)}] {
		verbs = []string{"list", "watch"}
	}
	return verbs
}

func kindOf(resource string) string {
	for kind := range map[string]bool{"GatewayProvisioningRequest": true, "MASQUEEndpoint": true, "EdgeInstance": true} {
		if strings.ToLower(kind)+"s" == resource {
			return kind
		}
	}
	return resource
}

func TestRequiredAccessCoversEveryCallOfARound(t *testing.T) {
	var all []apiCall
	var assignment connect.EndpointAssignment
	// Serve, then withdraw, once with the endpoint deleted by garbage
	// collection and once left for the agent to delete: every kind of call a
	// round makes.
	for _, endpointDeleted := range []bool{true, false} {
		f := newAgentFixture(t, false)
		assignment = f.config.Assignment
		recorded, calls := recordCalls(t, f.cell)
		round := func() {
			if _, err := reconcileCellPlanned(t.Context(), recorded, f.config, func() time.Time { return f.now }, nil); err != nil {
				t.Log(err) // rounds that wait on the provider report it
			}
		}
		digest := f.deliver(1, "endpoint.connect.example.test")
		round()
		f.acknowledge(1, digest, "Applied", f.now)
		round()
		f.expectPhase("Serving", "")
		if err := f.cell.Delete(t.Context(), f.request); err != nil {
			t.Fatal(err)
		}
		if endpointDeleted {
			if err := f.cell.Delete(t.Context(), f.endpoint()); err != nil {
				t.Fatal(err)
			}
		}
		round()
		f.report(2, 2, "Disabled", true)
		round()
		if f.endpoint() != nil {
			t.Fatal("the withdrawal did not run to its end")
		}
		all = append(all, calls()...)
	}

	required := RequiredAccess(assignment, leaderElectionTestID)
	covered := func(call apiCall, verb string) bool {
		for _, r := range required {
			if r.Verb == verb && r.Group == call.group && r.Resource == call.resource && r.Subresource == call.subresource && r.Namespace == call.namespace && (r.Name == "" || r.Name == call.name) {
				return true
			}
		}
		return false
	}
	used := map[int]bool{}
	for _, call := range all {
		for _, verb := range call.needs() {
			if !covered(call, verb) {
				t.Errorf("a round makes %s %s/%s %q in %q (%s) that RequiredAccess does not ask for", verb, call.resource, call.subresource, call.name, call.namespace, call.group)
			}
			for index, r := range required {
				if r.Verb == verb && r.Group == call.group && r.Resource == call.resource && r.Subresource == call.subresource && r.Namespace == call.namespace && (r.Name == "" || r.Name == call.name) {
					used[index] = true
				}
			}
		}
	}
	for index, r := range required {
		if r.Resource == "leases" && (r.Verb == "create" || r.Verb == "update") {
			continue // leader election, not a round
		}
		if !used[index] {
			t.Errorf("RequiredAccess asks for %+v, which no round used", r)
		}
	}
}

// TestForbiddenRoundKeepsTheLeaderReady: admission refusing one request is
// Forbidden too, and must not take the agent out of service. Missing
// permissions are the access check's job.
func TestForbiddenRoundKeepsTheLeaderReady(t *testing.T) {
	r := newReadyFixture(t, true)
	r.reconciler.Client = interceptor.NewClient(r.f.cell.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "gatewayprovisioningrequests"}, "one", errors.New("admission refused"))
		},
	})
	_ = r.access.refresh(t.Context())
	if _, err := r.reconciler.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	if err := r.check(); err != nil {
		t.Fatalf("the leader is not ready after one Forbidden round: %v", err)
	}
}

// TestPanickingRoundRetriesOnTheAgentsSchedule: a panic is the round's error,
// so the next round runs within pendingRetry instead of on the work queue's
// doubling backoff, and readiness sees the round.
func TestPanickingRoundRetriesOnTheAgentsSchedule(t *testing.T) {
	r := newReadyFixture(t, true)
	r.reconciler.Client = interceptor.NewClient(r.f.cell.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			panic("malformed object")
		},
	})
	for range 3 {
		result, err := r.reconciler.Reconcile(t.Context(), cellKey)
		if err != nil {
			t.Fatalf("a panicking round returned %v to the work queue", err)
		}
		if result.RequeueAfter <= 0 || result.RequeueAfter > pendingRetry {
			t.Fatalf("RequeueAfter = %s, want within %s", result.RequeueAfter, pendingRetry)
		}
	}
	r.reconciler.mu.Lock()
	recorded := r.reconciler.lastRound != nil && r.reconciler.lastErr != nil && strings.Contains(r.reconciler.lastErr.Error(), "malformed object")
	r.reconciler.mu.Unlock()
	if !recorded {
		t.Fatal("the panicking round was not recorded")
	}
	_ = r.access.refresh(t.Context())
	if r.check() == nil {
		t.Fatal("the leader is ready though every round panics")
	}
}

// TestMissingSecretRoundBacksOff drives real rounds: a request whose Secret is
// missing is retried every secretRetry, and once the wait outlasts
// secretPatience only at pendingRetry.
func TestMissingSecretRoundBacksOff(t *testing.T) {
	f := newAgentFixture(t, false)
	_, digest := tlsFixture(t, "missing.example.test", f.now)
	request := object(demandGVK, CellNamespace, "ce-c123456789012345678901234567890123456789")
	request.SetUID("missing-request")
	request.SetGeneration(1)
	request.SetCreationTimestamp(metav1.NewTime(f.now.Add(-time.Minute)))
	request.Object["spec"] = map[string]any{"location": f.config.Metro, "hostname": "missing.example.test", "revision": int64(1), "certificateRef": map[string]any{"name": DemandSecretName(request.GetName(), digest), "revision": digest}}
	if err := f.cell.Create(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	waits := newCertificateWaits()
	round := func() time.Duration {
		next, _ := reconcileCellPlanned(t.Context(), f.cell, f.config, func() time.Time { return f.now }, waits)
		return next
	}
	if got := round(); got != secretRetry {
		t.Fatalf("a fresh wait for a missing Secret runs again after %s, want %s", got, secretRetry)
	}
	key := string(request.GetUID()) + "/" + digest
	if _, ok := waits.since[key]; !ok {
		t.Fatalf("the round did not record the wait for %s", key)
	}
	waits.since[key] = f.now.Add(-secretPatience)
	if got := round(); got <= secretRetry {
		t.Fatalf("a wait past the patience runs again after %s, want longer than %s", got, secretRetry)
	}
}

// TestFailedRoundKeepsCertificateWaits: a round that fails may not have
// reached every waiting request, so it must not forget their waits and
// restart the patience.
func TestFailedRoundKeepsCertificateWaits(t *testing.T) {
	f := newAgentFixture(t, false)
	_, digest := tlsFixture(t, "kept.example.test", f.now)
	request := object(demandGVK, CellNamespace, "ce-d123456789012345678901234567890123456789")
	request.SetUID("kept-request")
	request.SetGeneration(1)
	request.SetCreationTimestamp(metav1.NewTime(f.now.Add(-time.Minute)))
	request.Object["spec"] = map[string]any{"location": f.config.Metro, "hostname": "kept.example.test", "revision": int64(1), "certificateRef": map[string]any{"name": DemandSecretName(request.GetName(), digest), "revision": digest}}
	if err := f.cell.Create(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	key := string(request.GetUID()) + "/" + digest
	waits := newCertificateWaits()
	waits.since[key] = f.now.Add(-secretPatience)
	failing := interceptor.NewClient(f.cell.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("list failed")
		},
	})
	if _, err := reconcileCellPlanned(t.Context(), failing, f.config, func() time.Time { return f.now }, waits); err == nil {
		t.Fatal("the round did not fail")
	}
	if _, ok := waits.since[key]; !ok {
		t.Fatal("a failed round forgot a wait it never reached")
	}
	next, _ := reconcileCellPlanned(t.Context(), f.cell, f.config, func() time.Time { return f.now }, waits)
	if next <= secretRetry {
		t.Fatalf("after a failed round the wait restarted: runs again after %s, want longer than %s", next, secretRetry)
	}
}

func TestCertificateWaitsBackOffAndForget(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	waits := newCertificateWaits()
	round := func(at time.Time, revision string) time.Duration {
		waits.begin()
		defer waits.end()
		if revision == "" {
			return 0
		}
		return waits.retry("request", revision, at)
	}
	if got := round(start, "a"); got != secretRetry {
		t.Fatalf("first wait retries after %s, want %s", got, secretRetry)
	}
	if got := round(start.Add(secretPatience-time.Second), "a"); got != secretRetry {
		t.Fatalf("a wait inside the patience retries after %s, want %s", got, secretRetry)
	}
	if got := round(start.Add(secretPatience), "a"); got != pendingRetry {
		t.Fatalf("a wait past the patience retries after %s, want %s", got, pendingRetry)
	}
	if got := round(start.Add(time.Hour), "b"); got != secretRetry {
		t.Fatalf("a new certificate revision retries after %s, want %s", got, secretRetry)
	}
	round(start.Add(time.Hour), "")
	if got := round(start.Add(2*time.Hour), "b"); got != secretRetry {
		t.Fatalf("a wait the agent stopped seeing was not forgotten: retries after %s", got)
	}
	var none *certificateWaits
	if got := none.retry("request", "a", start); got != secretRetry {
		t.Fatalf("without memory the wait retries after %s, want %s", got, secretRetry)
	}
}
