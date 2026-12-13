package endpoints

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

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
	if err == nil || next != conflictRetry {
		t.Fatalf("next round in %s (err %v), want %s", next, err, conflictRetry)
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

func TestReadinessOfTheLeaderWaitsForAnAdmittedRound(t *testing.T) {
	f := newAgentFixture(t, false)
	reconciler := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config, Resync: time.Minute}
	elected, notElected := make(chan struct{}), make(chan struct{})
	close(elected)
	synced := true
	check := reconciler.ReadyCheck(elected, func() bool { return synced })
	standby := reconciler.ReadyCheck(notElected, func() bool { return false })
	request := &http.Request{}

	if err := standby(request); err != nil {
		t.Fatalf("a replica without the Lease is not ready: %v", err)
	}
	if check(request) == nil {
		t.Fatal("the leader is ready before any round")
	}
	if _, err := reconciler.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	if err := check(request); err != nil {
		t.Fatalf("the leader is not ready after a round: %v", err)
	}
	synced = false
	if check(request) == nil {
		t.Fatal("the leader is ready with unsynced caches")
	}
	synced = true

	denied := &CellReconciler{Config: f.config, Resync: time.Minute, Reader: f.cell, Client: interceptor.NewClient(f.cell.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return apierrors.NewForbidden(schema.GroupResource{Resource: "gatewayprovisioningrequests"}, "", errors.New("no list"))
		},
	})}
	if _, err := denied.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	if denied.ReadyCheck(elected, func() bool { return true })(request) == nil {
		t.Fatal("the leader is ready though its round was denied")
	}
}

func TestControllerOptions(t *testing.T) {
	options := cellControllerOptions()
	if options.MaxConcurrentReconciles != 1 || options.RecoverPanic == nil || !*options.RecoverPanic || options.CacheSyncTimeout < time.Hour {
		t.Fatalf("options: %+v", options)
	}
}
