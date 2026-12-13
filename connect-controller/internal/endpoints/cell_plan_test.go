package endpoints

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func (f *agentFixture) plan() time.Duration {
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
	next, err := reconcileCellPlanned(t.Context(), conflicting, f.config, func() time.Time { return f.now })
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
	denied     string // "verb resource" the access review refuses
	reviews    int
	access     *AccessCheck
	elected    chan struct{}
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
			attributes := review.Spec.ResourceAttributes
			r.reviews++
			review.Status.Allowed = attributes.Verb+" "+attributes.Resource != r.denied
			return nil
		},
	})
	r.access = &AccessCheck{Client: reviewer, Required: RequiredAccess(leaderElectionTestID), clock: func() time.Time { return r.now }}
	return r
}

const leaderElectionTestID = "example-election"

func (r *readyFixture) check() error {
	return r.reconciler.ReadyCheck(ReadyConfig{
		Elected: r.elected,
		Caches:  func(context.Context) error { return r.cachesErr },
		Access:  r.access.Check,
	})(&http.Request{})
}

func TestStandbyWithUnsyncedCachesIsNotReady(t *testing.T) {
	r := newReadyFixture(t, false)
	if err := r.check(); err != nil {
		t.Fatalf("a healthy standby is not ready: %v", err)
	}
	r.cachesErr = errors.New("cache for MASQUEEndpoint has not synced")
	if r.check() == nil {
		t.Fatal("a standby whose caches have not synced is ready")
	}
}

func TestStandbyMissingAPermissionIsNotReady(t *testing.T) {
	for _, denied := range []string{"update leases", "create leases", "watch edgeinstances", "get secrets", "update gatewayprovisioningrequests", "delete masqueendpoints"} {
		r := newReadyFixture(t, false)
		r.denied = denied
		err := r.check()
		if err == nil || !strings.Contains(err.Error(), strings.Fields(denied)[0]) {
			t.Fatalf("a standby denied %q: %v", denied, err)
		}
	}
}

func TestAccessConfirmationIsCachedForAMinute(t *testing.T) {
	r := newReadyFixture(t, false)
	if err := r.check(); err != nil {
		t.Fatal(err)
	}
	asked := r.reviews
	r.now = r.now.Add(30 * time.Second)
	r.denied = "get secrets"
	if err := r.check(); err != nil || r.reviews != asked {
		t.Fatalf("within the minute the confirmation is reused: %v, %d new reviews", err, r.reviews-asked)
	}
	r.now = r.now.Add(31 * time.Second)
	if r.check() == nil {
		t.Fatal("after the minute a revoked permission is still accepted")
	}
}

func TestLeaderReadinessNeedsARecentAdmittedRound(t *testing.T) {
	r := newReadyFixture(t, true)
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
	r.access.confirmed = time.Time{}
	if r.check() == nil {
		t.Fatal("a leader whose last round is over three resync intervals old is ready")
	}
}

func TestLeaderIsNotReadyAfterADeniedOrNoMatchRound(t *testing.T) {
	for name, failure := range map[string]error{
		"denied":   apierrors.NewForbidden(schema.GroupResource{Resource: "gatewayprovisioningrequests"}, "", errors.New("no list")),
		"no match": &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: "connect.datumapis.com", Kind: "GatewayProvisioningRequest"}},
	} {
		r := newReadyFixture(t, true)
		r.reconciler.Client = interceptor.NewClient(r.f.cell.(client.WithWatch), interceptor.Funcs{
			List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error { return failure },
		})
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
