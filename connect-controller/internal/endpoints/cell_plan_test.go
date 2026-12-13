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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// plan runs a round and reports whether it asked to be retried.
func (f *agentFixture) plan() bool {
	f.t.Helper()
	next, err := reconcileCellPlanned(f.t.Context(), f.cell, f.config, func() time.Time { return f.now })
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

// TestUnchangedStatusIsNeverRewritten: the agent publishes status when its
// content changes, not to show it is alive, so time passing alone writes
// nothing and plans no round.
func TestUnchangedStatusIsNeverRewritten(t *testing.T) {
	f := newAgentFixture(t, false)
	if f.plan() {
		t.Fatal("a clean round asked to run again")
	}
	written := object(demandGVK, CellNamespace, f.request.GetName())
	f.get(written)
	for _, age := range []time.Duration{3 * time.Second, 3 * time.Second, 3 * time.Second} {
		f.now = f.now.Add(age)
		if f.plan() {
			t.Fatal("a clean round asked to run again")
		}
		again := object(demandGVK, CellNamespace, f.request.GetName())
		f.get(again)
		if again.GetResourceVersion() != written.GetResourceVersion() {
			t.Fatalf("an unchanged status was written again after %s", age)
		}
	}
}

// TestServingIsJudgedFromReportedStateNotTimestampAge: the cell's control
// plane is trusted, so an old heartbeat neither stops a request serving nor
// plans a round. The lease has to be within its duration: see
// TestLeaseThatStopsRenewingTurnsCapacityUnreadyAtItsDeadline.
func TestServingIsJudgedFromReportedStateNotTimestampAge(t *testing.T) {
	f := newAgentFixture(t, false)
	f.serve()
	f.now = f.now.Add(10 * time.Minute)
	f.renewLease(f.now)
	if f.plan() {
		t.Fatal("serving with an old heartbeat planned a retry")
	}
	f.expectPhase("Serving", "")
	// The report itself still decides: a provider that stops acknowledging the
	// revision withdraws serving.
	f.acknowledge(1, f.endpointCertificate(), "Error", f.now)
	f.plan()
	f.expectPhase("CapacityVerified", ReasonProviderError)
}

func (f *agentFixture) endpointCertificate() string {
	digest, _, _ := unstructured.NestedString(f.endpoint().Object, "spec", "certificateRef", "revision")
	return digest
}

// TestMissingCertificateSecretPlansNoRetry: the Secret is watched, so its
// arrival starts the round that finds it.
func TestMissingCertificateSecretPlansNoRetry(t *testing.T) {
	f := newAgentFixture(t, false)
	f.point(1, "b0000000000000000000000000000000000000000000000000000000000000ab")
	if f.plan() {
		t.Fatal("a missing Secret asked for a retry")
	}
	f.expectPhase("CapacityVerified", ReasonCertificateMissing)
}

func TestLostWriteAsksForARetry(t *testing.T) {
	f := newAgentFixture(t, false)
	conflicting := interceptor.NewClient(f.cell.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return apierrors.NewConflict(schema.GroupResource{Group: "connect.datumapis.com", Resource: "gatewayprovisioningrequests"}, "ce", errors.New("changed"))
		},
	})
	retry, err := reconcileCellPlanned(t.Context(), conflicting, f.config, func() time.Time { return f.now })
	if err == nil || !retry {
		t.Fatalf("retry = %t (err %v), want a retry", retry, err)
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
	unlabelled := &corev1.Secret{Data: map[string][]byte{"from": []byte("live")}}
	unlabelled.Name, unlabelled.Namespace = "only-live", CellNamespace
	if err := live.cell.Create(ctx, unlabelled); err != nil { // the cache's label selector does not hold it
		t.Fatal(err)
	}
	lease := &coordinationv1.Lease{}
	lease.Name, lease.Namespace = "ei-pod-a", CellNamespace
	if err := live.cell.Delete(ctx, lease); err != nil { // only the cache keeps the lease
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
	if err := c.Get(ctx, client.ObjectKey{Namespace: CellNamespace, Name: "shared"}, secret); err != nil || string(secret.Data["from"]) != "cache" {
		t.Fatalf("Secret came from %q (%v), want the cache", secret.Data["from"], err)
	}
	secret = &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: CellNamespace, Name: "only-live"}, secret); err != nil || string(secret.Data["from"]) != "live" {
		t.Fatalf("a Secret missing from the cache was not read live: %q (%v)", secret.Data["from"], err)
	}
	if err := c.Get(ctx, client.ObjectKey{Namespace: CellNamespace, Name: "nowhere"}, &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Fatalf("a Secret in neither store: %v", err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(lease), lease); err != nil {
		t.Fatalf("Lease not read from the cache: %v", err)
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
	r.reconciler = &CellReconciler{Client: r.f.cell, Reader: r.f.cell, Config: r.f.config, clock: func() time.Time { return r.now }}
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
	r.access.Backoff = func(int) time.Duration { return 20 * time.Millisecond }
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

// TestAccessCheckRunsOncePerTriggerNotOnATimer: a confirmed answer is only
// confirmed again when a round was refused.
func TestAccessCheckRunsOncePerTriggerNotOnATimer(t *testing.T) {
	r := newReadyFixture(t, false)
	r.access.Backoff = func(int) time.Duration { return time.Millisecond }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = r.access.Run(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for r.access.Result() != nil && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if err := r.access.Result(); err != nil {
		t.Fatal(err)
	}
	perCheck := int32(len(r.access.Required))
	time.Sleep(300 * time.Millisecond)
	if got := r.reviews.Load(); got != perCheck {
		t.Fatalf("%d reviews with nothing refused, want one check of %d", got, perCheck)
	}
	r.access.Recheck()
	for r.reviews.Load() < 2*perCheck && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := r.reviews.Load(); got != 2*perCheck {
		t.Fatalf("%d reviews after a recheck, want %d", got, 2*perCheck)
	}
}

// TestLeaderReadinessDoesNotDependOnRoundAge: rounds start when something
// changes, so a quiet cell has long gaps between them.
func TestLeaderReadinessNeedsAnAdmittedRound(t *testing.T) {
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
	r.now = r.now.Add(7 * 24 * time.Hour)
	if err := r.check(); err != nil {
		t.Fatalf("a leader whose last round was long ago and fine is not ready: %v", err)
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
		if c.resource == "secrets" || c.resource == "leases" {
			// A Secret missing from the cache is read live before it counts
			// as missing, and leader election gets its Lease.
			verbs = append(verbs, "get")
		}
	}
	return verbs
}

func kindOf(resource string) string {
	for kind := range map[string]bool{"GatewayProvisioningRequest": true, "MASQUEEndpoint": true, "EdgeInstance": true, "Secret": true, "Lease": true, "EdgeProvider": true, "EdgeService": true, "EdgeListener": true, "EdgeAttachment": true} {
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
			if _, err := reconcileCellPlanned(t.Context(), recorded, f.config, func() time.Time { return f.now }); err != nil {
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
// so the next round runs on the agent's own backoff instead of on the work queue's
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
		if result.RequeueAfter <= 0 || result.RequeueAfter > roundRetryCap {
			t.Fatalf("RequeueAfter = %s, want within %s", result.RequeueAfter, roundRetryCap)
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
