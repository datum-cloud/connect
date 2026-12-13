package endpoints

import (
	"context"
	"errors"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

func watchPredicate(watches []cellWatch, name string) predicate.Predicate {
	for _, watch := range watches {
		if watch.name == name {
			return watch.predicate()
		}
	}
	panic("no watch " + name)
}

// heartbeatUpdate is an update of the fixture's endpoint that only moves the
// instance's heartbeat to at.
func (f *agentFixture) heartbeatUpdate(at time.Time) event.UpdateEvent {
	f.t.Helper()
	old := f.endpoint()
	updated := old.DeepCopy()
	instances, _, _ := unstructured.NestedSlice(updated.Object, "status", "instances")
	instances[0].(map[string]any)["lastHeartbeatTime"] = at.Format(time.RFC3339)
	_ = unstructured.SetNestedSlice(updated.Object, instances, "status", "instances")
	return event.UpdateEvent{ObjectOld: old, ObjectNew: updated}
}

// roundFor runs a round on a reconciler, so what it waits for is recorded.
func (f *agentFixture) roundFor() *CellReconciler {
	f.t.Helper()
	r := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config}
	if _, err := r.Reconcile(f.t.Context(), cellKey); err != nil {
		f.t.Fatal(err)
	}
	return r
}

// TestHeartbeatThatEndsAnIncarnationWaitWakesARound: an acknowledgment older
// than the instance, its lease or the backend attachment is rejected as
// belonging to an earlier incarnation. The provider's next heartbeat is the
// only thing that changes the answer, and it moves nothing else, so the watch
// must let that one through (and only that one).
func TestHeartbeatThatEndsAnIncarnationWaitWakesARound(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ack      time.Duration // the acknowledgment's age; instance -60s, lease -30s, attachment -20s
		boundary time.Duration // when the evidence must be newer than, relative to now
	}{
		{"before the instance", -2 * time.Minute, -30 * time.Second}, // the later of instance and lease
		{"before the lease", -40 * time.Second, -30 * time.Second},
		{"before the attachment", -25 * time.Second, -20 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAgentFixture(t, false)
			digest := f.deliver(1, "endpoint.connect.example.test")
			f.round() // creates the endpoint
			f.acknowledge(1, digest, "Applied", f.now.Add(tc.ack))
			r := f.roundFor()
			waits, ok := r.waiting.ack["ei-pod-a"]
			if !ok || !waits.Equal(f.now.Add(tc.boundary)) {
				t.Fatalf("the round waits for an acknowledgment after %v (recorded: %t), want after %v", waits, ok, f.now.Add(tc.boundary))
			}
			passes := watchPredicate(r.watches(), "MASQUEEndpoint")
			// Still before the boundary: nothing new to learn.
			if passes.Update(f.heartbeatUpdate(f.now.Add(tc.boundary - time.Second))) {
				t.Fatal("a heartbeat still before the boundary started a round")
			}
			if !passes.Update(f.heartbeatUpdate(f.now.Add(tc.boundary + time.Second))) {
				t.Fatal("the heartbeat that crosses the boundary did not start a round")
			}
			// A reconciler that waits for nothing keeps dropping heartbeats.
			if watchPredicate(cellWatches(), "MASQUEEndpoint").Update(f.heartbeatUpdate(f.now)) {
				t.Fatal("a heartbeat started a round though nothing waits for it")
			}
		})
	}
}

// TestRoundNoLongerWaitsOnceEvidenceIsAccepted: the record is replaced every
// round, so a satisfied wait does not pass heartbeats forever.
func TestRoundNoLongerWaitsOnceEvidenceIsAccepted(t *testing.T) {
	f := newAgentFixture(t, false)
	digest := f.deliver(1, "endpoint.connect.example.test")
	f.round()
	f.acknowledge(1, digest, "Applied", f.now.Add(-2*time.Minute))
	r := f.roundFor()
	if len(r.waiting.ack) == 0 {
		t.Fatal("the round does not wait for a newer acknowledgment")
	}
	f.acknowledge(1, digest, "Applied", f.now)
	if _, err := r.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	if len(r.waiting.ack) != 0 {
		t.Fatalf("the round still waits after the evidence was accepted: %v", r.waiting.ack)
	}
	f.expectPhase("Serving", "")
	if watchPredicate(r.watches(), "MASQUEEndpoint").Update(f.heartbeatUpdate(f.now.Add(time.Second))) {
		t.Fatal("a heartbeat started a round once serving")
	}
}

// TestHeartbeatDuringARoundIsNotLost: a heartbeat that lands while a round
// reads may be newer than what the round read but older than what it records.
func TestHeartbeatDuringARoundIsNotLost(t *testing.T) {
	f := newAgentFixture(t, true)
	r := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config}
	r.waiting.begin()
	if !watchPredicate(r.watches(), "MASQUEEndpoint").Update(f.heartbeatUpdate(f.now)) {
		t.Fatal("a heartbeat during a round was dropped")
	}
	r.waiting.finish(&roundPlan{})
	if watchPredicate(r.watches(), "MASQUEEndpoint").Update(f.heartbeatUpdate(f.now)) {
		t.Fatal("a heartbeat after the round was passed with nothing awaited")
	}
}

// TestLeaseRenewalThatEndsAnIncarnationWaitWakesARound: capacity evidence
// rejects a renewal that is not after its instance was created.
func TestLeaseRenewalThatEndsAnIncarnationWaitWakesARound(t *testing.T) {
	f := newAgentFixture(t, false)
	instance := object(edgeInstanceGVK, CellNamespace, "ei-pod-a")
	f.get(instance)
	instance.SetCreationTimestamp(metav1.NewTime(f.now))
	if err := f.cell.Update(t.Context(), instance); err != nil {
		t.Fatal(err)
	}
	r := f.roundFor()
	after, ok := r.waiting.renew["ei-pod-a"]
	if !ok || !after.Equal(f.now) {
		t.Fatalf("the round waits for a renewal after %v (recorded: %t), want after %v", after, ok, f.now)
	}
	lease := &coordinationv1.Lease{}
	f.get(instance)
	if err := f.cell.Get(t.Context(), client.ObjectKeyFromObject(instance), lease); err != nil {
		t.Fatal(err)
	}
	renewal := func(at time.Time) event.UpdateEvent {
		updated := lease.DeepCopy()
		renewed := metav1.NewMicroTime(at)
		updated.Spec.RenewTime = &renewed
		updated.Annotations["galactic.datumapis.com/edge-sequence"] = "9"
		return event.UpdateEvent{ObjectOld: lease, ObjectNew: updated}
	}
	passes := watchPredicate(r.watches(), "Lease")
	if passes.Update(renewal(f.now.Add(-time.Second))) {
		t.Fatal("a renewal before the boundary started a round")
	}
	if !passes.Update(renewal(f.now.Add(time.Second))) {
		t.Fatal("the renewal that crosses the boundary did not start a round")
	}
	if watchPredicate(cellWatches(), "Lease").Update(renewal(f.now.Add(time.Second))) {
		t.Fatal("a renewal started a round though nothing waits for it")
	}
}

// TestLeaseBecomingValidIsAChange: a lease whose first renewal or sequence
// number appears turns from invalid to valid; only later movement is noise.
func TestLeaseBecomingValidIsAChange(t *testing.T) {
	valid := providerLease("ei-pod-a")
	valid.Annotations["galactic.datumapis.com/edge-renew-start"] = "1"
	fresh := valid.DeepCopy()
	fresh.Spec.RenewTime = nil
	delete(fresh.Annotations, "galactic.datumapis.com/edge-sequence")
	delete(fresh.Annotations, "galactic.datumapis.com/edge-renew-start")
	for name, change := range map[string]func(*coordinationv1.Lease){
		"first renewal": func(l *coordinationv1.Lease) {
			renewed := metav1.NewMicroTime(time.Unix(5, 0))
			l.Spec.RenewTime = &renewed
		},
		"first sequence":    func(l *coordinationv1.Lease) { l.Annotations["galactic.datumapis.com/edge-sequence"] = "1" },
		"first renew start": func(l *coordinationv1.Lease) { l.Annotations["galactic.datumapis.com/edge-renew-start"] = "1" },
	} {
		after := fresh.DeepCopy()
		change(after)
		if !leaseChanged(fresh, after) {
			t.Errorf("%s was dropped", name)
		}
	}
	later := valid.DeepCopy()
	renewed := metav1.NewMicroTime(time.Unix(9000, 0))
	later.Spec.RenewTime = &renewed
	later.Annotations["galactic.datumapis.com/edge-sequence"] = "7"
	later.Annotations["galactic.datumapis.com/edge-renew-start"] = "7"
	if leaseChanged(valid, later) {
		t.Fatal("a later renewal counted")
	}
}

// TestUnreadableSecretAsksForARetry: a timeout or a refusal says nothing
// about the Secret and no watch announces its recovery; a missing one does.
func TestUnreadableSecretAsksForARetry(t *testing.T) {
	for name, failure := range map[string]error{
		"timeout":   apierrors.NewTimeoutError("slow", 1),
		"server":    apierrors.NewInternalError(errors.New("boom")),
		"forbidden": apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "s", errors.New("denied")),
	} {
		f := newAgentFixture(t, false)
		f.deliver(1, "endpoint.connect.example.test")
		failing := interceptor.NewClient(f.cell.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, secret := obj.(*corev1.Secret); secret {
					return failure
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
		retry, err := reconcileCellPlanned(t.Context(), failing, f.config, func() time.Time { return f.now })
		if err != nil || !retry {
			t.Errorf("%s: retry = %t, err = %v; want a retry without a round error", name, retry, err)
		}
		f.expectPhase("CapacityVerified", ReasonCertificateMissing)
	}
	f := newAgentFixture(t, false)
	f.point(1, "b0000000000000000000000000000000000000000000000000000000000000ab")
	if retry, _ := reconcileCellPlanned(t.Context(), f.cell, f.config, func() time.Time { return f.now }); retry {
		t.Fatal("a Secret that is merely missing asked for a retry")
	}
}

// TestNotYetValidCertificateWakesOnceWhenItIs: nothing changes when a
// certificate's NotBefore passes, so the round plans one wake for it, and
// accepts a certificate up to the clock skew early.
func TestNotYetValidCertificateWakesOnceWhenItIs(t *testing.T) {
	f := newAgentFixture(t, false)
	secret, digest := tlsFixture(t, "endpoint.connect.example.test", time.Now().Add(time.Hour+30*time.Second)) // valid from 30s ahead
	f.store(secret, digest, digest)
	f.point(1, digest)
	r := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config}
	result, err := r.Reconcile(t.Context(), cellKey)
	if err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonCertificateInvalid)
	// NotBefore minus the skew, plus a little slack.
	if want := 30*time.Second - providerClockSkew; result.RequeueAfter < want-time.Second || result.RequeueAfter > want+2*time.Second {
		t.Fatalf("RequeueAfter = %s, want about %s", result.RequeueAfter, want)
	}
	if r.failures != 0 {
		t.Fatal("a wake counted as a failure")
	}
	// Valid from a second ahead: within the skew, so accepted at once.
	g := newAgentFixture(t, false)
	near, nearDigest := tlsFixture(t, "endpoint.connect.example.test", time.Now().Add(time.Hour+time.Second))
	g.store(near, nearDigest, nearDigest)
	g.point(1, nearDigest)
	if _, err := (&CellReconciler{Client: g.cell, Reader: g.cell, Config: g.config}).Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	if reason := g.status()["reason"]; reason == ReasonCertificateInvalid {
		t.Fatalf("a certificate valid from within the skew was refused: %v", reason)
	}
}

// TestRequestCreatedAheadOfTheClockWakesOnceWhenItIsNot: a request stamped by
// a clock a little ahead counts within the skew, and one further ahead counts
// when its time comes.
func TestRequestCreatedAheadOfTheClockWakesOnceWhenItIsNot(t *testing.T) {
	for name, tc := range map[string]struct {
		ahead   time.Duration
		counted bool
	}{"within the skew": {time.Second, true}, "further ahead": {20 * time.Second, false}} {
		f := newAgentFixture(t, false)
		f.get(f.request)
		f.request.SetCreationTimestamp(metav1.NewTime(time.Now().Add(tc.ahead).Truncate(time.Second)))
		if err := f.cell.Update(t.Context(), f.request); err != nil {
			t.Fatal(err)
		}
		r := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config}
		result, err := r.Reconcile(t.Context(), cellKey)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.status() != nil; got != tc.counted {
			t.Errorf("%s: served = %t, want %t", name, got, tc.counted)
		}
		if tc.counted {
			expectLeaseWake(t, name, result.RequeueAfter, 0)
		}
		if !tc.counted && (result.RequeueAfter < 15*time.Second || result.RequeueAfter > 20*time.Second) {
			t.Errorf("%s: RequeueAfter = %s, want about %s", name, result.RequeueAfter, tc.ahead-providerClockSkew)
		}
	}
}

// TestLeaseAcquiredAheadOfTheClockWakesOnce: a lease acquired further ahead
// than the clock skew is not established yet, and nothing changes when it is.
func TestLeaseAcquiredAheadOfTheClockWakesOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		ahead time.Duration
		wakes bool
	}{"within the skew": {time.Second, false}, "further ahead": {20 * time.Second, true}} {
		f := newAgentFixture(t, false)
		instance := object(edgeInstanceGVK, CellNamespace, "ei-pod-a")
		lease := &coordinationv1.Lease{}
		if err := f.cell.Get(t.Context(), client.ObjectKeyFromObject(instance), lease); err != nil {
			t.Fatal(err)
		}
		acquired, renewed := metav1.NewMicroTime(f.now.Add(tc.ahead)), metav1.NewMicroTime(f.now.Add(tc.ahead))
		lease.Spec.AcquireTime, lease.Spec.RenewTime = &acquired, &renewed
		if err := f.cell.Update(t.Context(), lease); err != nil {
			t.Fatal(err)
		}
		plan := &roundPlan{}
		_ = reconcileCellWithPlan(t.Context(), f.cell, f.config, func() time.Time { return f.now }, plan)
		want := tc.ahead - providerClockSkew
		if tc.wakes && (plan.wake < want || plan.wake > want+time.Second) {
			t.Errorf("%s: wake = %s, want about %s", name, plan.wake, want)
		}
		if !tc.wakes {
			expectLeaseWake(t, name, plan.wake, tc.ahead)
		}
	}
}

// renewLease moves the fixture's provider lease renewal to at.
func (f *agentFixture) renewLease(at time.Time) {
	f.t.Helper()
	lease := &coordinationv1.Lease{}
	if err := f.cell.Get(f.t.Context(), client.ObjectKeyFromObject(object(edgeInstanceGVK, CellNamespace, "ei-pod-a")), lease); err != nil {
		f.t.Fatal(err)
	}
	renewed := metav1.NewMicroTime(at)
	lease.Spec.RenewTime = &renewed
	if err := f.cell.Update(f.t.Context(), lease); err != nil {
		f.t.Fatal(err)
	}
}

// TestLeaseThatStopsRenewingTurnsCapacityUnreadyAtItsDeadline: nothing changes
// when a lease runs out, so the round plans one wake for it, and the round
// that wake starts finds the provider gone.
func TestLeaseThatStopsRenewingTurnsCapacityUnreadyAtItsDeadline(t *testing.T) {
	f := newAgentFixture(t, false)
	plan := &roundPlan{}
	_ = reconcileCellWithPlan(t.Context(), f.cell, f.config, func() time.Time { return f.now }, plan)
	f.expectPhase("CapacityVerified", "")
	// The 30s lease, plus the skew and a little slack.
	want := 30*time.Second + providerClockSkew
	if plan.wake < want || plan.wake > want+time.Second {
		t.Fatalf("wake = %s, want about %s", plan.wake, want)
	}
	f.now = f.now.Add(plan.wake)
	// The round reports the lost provider as its error; the status is what counts.
	_ = f.round()
	f.expectPhase("Pending", "")
}

// TestRenewalBeforeTheDeadlineKeepsCapacityWithoutAWrite: the wake only reads
// the cache. A lease renewed meanwhile plans the next wake and writes nothing.
func TestRenewalBeforeTheDeadlineKeepsCapacityWithoutAWrite(t *testing.T) {
	f := newAgentFixture(t, false)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", "")
	f.get(f.request)
	before := f.request.GetResourceVersion()
	f.now = f.now.Add(20 * time.Second)
	f.renewLease(f.now)
	f.now = f.now.Add(15 * time.Second) // past the first deadline
	plan := &roundPlan{}
	if err := reconcileCellWithPlan(t.Context(), f.cell, f.config, func() time.Time { return f.now }, plan); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", "")
	f.get(f.request)
	if after := f.request.GetResourceVersion(); after != before {
		t.Fatalf("status was written: resourceVersion %s -> %s", before, after)
	}
	// The next deadline is 20s + 30s + skew after the start, 15s from now.
	want := 15*time.Second + providerClockSkew
	if plan.wake < want || plan.wake > want+time.Second {
		t.Fatalf("wake = %s, want about %s", plan.wake, want)
	}
}

// TestCertificateWakesWhenItExpires: nothing changes when a certificate's
// NotAfter passes, so the round plans one wake for it (judged the skew early,
// like NotBefore), and the round after finds it invalid.
func TestCertificateWakesWhenItExpires(t *testing.T) {
	f := newAgentFixture(t, false)
	secret, digest := tlsFixture(t, "endpoint.connect.example.test", time.Now().Add(-time.Hour+20*time.Second)) // expires in 20s
	f.store(secret, digest, digest)
	f.point(1, digest)
	plan := &roundPlan{}
	_ = reconcileCellWithPlan(t.Context(), f.cell, f.config, func() time.Time { return f.now }, plan)
	want := 20*time.Second - providerClockSkew
	if plan.wake < want-time.Second || plan.wake > want+2*time.Second {
		t.Fatalf("wake = %s, want about %s", plan.wake, want)
	}
	f.now = f.now.Add(plan.wake + time.Second)
	if err := f.round(); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", ReasonCertificateInvalid)
}

// expectLeaseWake checks that the only wake a round planned is the fixture
// lease's deadline: renewed ahead after the clock, 30s duration, the skew and
// a little slack. The clock is real in some callers, so allow a second early.
func expectLeaseWake(t *testing.T, name string, got, ahead time.Duration) {
	t.Helper()
	want := ahead + 30*time.Second + providerClockSkew + wakeSlack
	if got < want-time.Second-wakeSlack || got > want {
		t.Errorf("%s: wake = %s, want the lease deadline, about %s", name, got, want)
	}
}

// TestLeaseRenewedAfterExpiryReturnsCapacityToServing: a provider that was
// only paused renews after its lease ran out. A renewal is noise to the watch,
// so the round that rejected the lease has to say it waits for one.
func TestLeaseRenewedAfterExpiryReturnsCapacityToServing(t *testing.T) {
	f := newAgentFixture(t, false)
	reconciler := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config}
	if _, err := reconciler.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", "")
	// The round reads the real clock: the lease last renewed 40s ago has run out.
	f.expireLease(time.Now().Add(-40 * time.Second))
	_, _ = reconciler.Reconcile(t.Context(), cellKey)
	f.expectPhase("Pending", "")

	lease := &coordinationv1.Lease{}
	if err := f.cell.Get(t.Context(), client.ObjectKeyFromObject(object(edgeInstanceGVK, CellNamespace, "ei-pod-a")), lease); err != nil {
		t.Fatal(err)
	}
	before := lease.DeepCopy()
	f.renewLease(time.Now())
	if err := f.cell.Get(t.Context(), client.ObjectKeyFromObject(lease), lease); err != nil {
		t.Fatal(err)
	}
	// The watch must let the renewal through: nothing but the renewal moved.
	if leaseChanged(before, lease) {
		t.Fatal("test setup: the renewal changed more than renewal times")
	}
	if !reconciler.waiting.leaseRenewal(lease) {
		t.Fatal("the renewal that would end the wait did not pass the watch")
	}
	earlier := before.DeepCopy()
	if reconciler.waiting.leaseRenewal(earlier) {
		t.Fatal("a renewal no newer than the expired one passed the watch")
	}
	if _, err := reconciler.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	f.expectPhase("CapacityVerified", "")
}

// expireLease sets the fixture lease's renewal to at, moving its acquisition
// back so the renewal does not precede it.
func (f *agentFixture) expireLease(at time.Time) {
	f.t.Helper()
	lease := &coordinationv1.Lease{}
	if err := f.cell.Get(f.t.Context(), client.ObjectKeyFromObject(object(edgeInstanceGVK, CellNamespace, "ei-pod-a")), lease); err != nil {
		f.t.Fatal(err)
	}
	renewed, acquired := metav1.NewMicroTime(at), metav1.NewMicroTime(at.Add(-time.Minute))
	lease.Spec.RenewTime, lease.Spec.AcquireTime = &renewed, &acquired
	if err := f.cell.Update(f.t.Context(), lease); err != nil {
		f.t.Fatal(err)
	}
}
