package endpoints

import (
	"context"
	"errors"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// A Sweep that cannot list endpoints keeps the last unscheduled count, so an
// alert on stuck requests does not clear during an API outage.
func TestSweepKeepsUnscheduledCountWhenListFails(t *testing.T) {
	project := fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
		return errors.New("list unavailable")
	}}).Build()
	service := &Service{Demand: &KubernetesDriver{}, Reconciler: &Reconciler{Project: project}}
	requestsUnscheduled.Set(3)
	t.Cleanup(func() { requestsUnscheduled.Set(0) })
	if err := service.Sweep(context.Background()); err == nil {
		t.Fatal("Sweep succeeded with a failing list")
	}
	var metric dto.Metric
	if err := requestsUnscheduled.Write(&metric); err != nil {
		t.Fatal(err)
	}
	if got := metric.GetGauge().GetValue(); got != 3 {
		t.Fatalf("unscheduled requests after a failed list = %v, want 3", got)
	}
}

func roundsStarted(t *testing.T, cause string) float64 {
	t.Helper()
	var metric dto.Metric
	if err := cellAgentRounds.WithLabelValues(cause).Write(&metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetCounter().GetValue()
}

// Each round counts once, under what started it: a change, the deadline wake
// the last round planned, or the retry after a failed round.
func TestCellAgentRoundsAreCountedByCause(t *testing.T) {
	f := newAgentFixture(t, false)
	f.deliver(1, f.request.Object["spec"].(map[string]any)["hostname"].(string))
	now := time.Now()
	failing := interceptor.NewClient(f.cell.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("list failed")
		},
	})
	reconciler := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config, clock: func() time.Time { return now }}
	run := func(want string) reconcile.Result {
		t.Helper()
		before := map[string]float64{}
		for _, cause := range []string{roundCauseEvent, roundCauseWake, roundCauseRetry} {
			before[cause] = roundsStarted(t, cause)
		}
		result, err := reconciler.Reconcile(t.Context(), cellKey)
		if err != nil {
			t.Fatal(err)
		}
		for cause, was := range before {
			if got, wantDelta := roundsStarted(t, cause)-was, map[bool]float64{true: 1, false: 0}[cause == want]; got != wantDelta {
				t.Fatalf("a round started by %q moved %q by %v, want %v", want, cause, got, wantDelta)
			}
		}
		return result
	}

	// The first round, and one that runs before a planned timer is due, are
	// started by a change.
	result := run(roundCauseEvent)
	if result.RequeueAfter == 0 {
		t.Fatal("the round planned no deadline wake")
	}
	run(roundCauseEvent)
	// Once the planned time has passed, the next round is that wake.
	now = now.Add(result.RequeueAfter)
	run(roundCauseWake)
	// A failed round asks for a retry; the round after it is the retry.
	reconciler.Client, reconciler.Reader = failing, failing
	result = run(roundCauseEvent)
	now = now.Add(result.RequeueAfter)
	run(roundCauseRetry)
}

// A change that starts a round before a planned timer is due does not cancel
// the timer: the queue keeps the earlier deadline, and the round it starts
// counts as a wake.
func TestEarlyChangeKeepsThePendingWakeCounted(t *testing.T) {
	f := newAgentFixture(t, false)
	f.deliver(1, f.request.Object["spec"].(map[string]any)["hostname"].(string))
	now := time.Now()
	reconciler := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config, clock: func() time.Time { return now }}
	started := func(cause string) float64 { return roundsStarted(t, cause) }

	first, err := reconciler.Reconcile(t.Context(), cellKey)
	if err != nil || first.RequeueAfter == 0 {
		t.Fatalf("the first round planned no wake: %v, %v", first, err)
	}
	due := now.Add(first.RequeueAfter)
	// A change runs a round a little before the wake is due. It plans a wake
	// that is later than the pending one.
	now = now.Add(first.RequeueAfter / 2)
	events, wakes := started(roundCauseEvent), started(roundCauseWake)
	if _, err := reconciler.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	if started(roundCauseEvent)-events != 1 || started(roundCauseWake) != wakes {
		t.Fatal("the early round did not count as an event")
	}
	if !reconciler.requeueAt.Equal(due) {
		t.Fatalf("pending wake moved to %s, want the earlier %s", reconciler.requeueAt, due)
	}
	// The queue fires at the old time; that round is the wake.
	now = due
	if _, err := reconciler.Reconcile(t.Context(), cellKey); err != nil {
		t.Fatal(err)
	}
	if got := started(roundCauseWake) - wakes; got != 1 {
		t.Fatalf("the round at the old due time moved wake by %v, want 1", got)
	}
}
