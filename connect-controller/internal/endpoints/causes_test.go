package endpoints

import (
	"testing"
	"time"
)

// A reconcile counts as the timer's cause only when it starts once the time
// the last reconcile asked for has passed; a kick that was sent counts as a
// kick; anything else is an event.
func TestReconcileCauses(t *testing.T) {
	now := time.Now()
	var causes reconcileCauses
	if got := causes.start("a", now); got != reconcileCauseEvent {
		t.Fatalf("first reconcile counted as %q, want %q", got, reconcileCauseEvent)
	}
	causes.finish("a", now, time.Minute, reconcileCauseWake)
	if got := causes.start("a", now.Add(time.Second)); got != reconcileCauseEvent {
		t.Fatalf("a reconcile before the deadline counted as %q, want %q", got, reconcileCauseEvent)
	}
	causes.finish("a", now, time.Minute, reconcileCauseRetry)
	if got := causes.start("a", now.Add(time.Minute)); got != reconcileCauseRetry {
		t.Fatalf("a reconcile at the backoff counted as %q, want %q", got, reconcileCauseRetry)
	}
	causes.finish("a", now, time.Minute, reconcileCauseWake)
	if got := causes.start("a", now.Add(2*time.Minute)); got != reconcileCauseWake {
		t.Fatalf("a reconcile after the deadline counted as %q, want %q", got, reconcileCauseWake)
	}
	causes.kick("a")
	causes.kick("a")
	if got := causes.start("a", now); got != reconcileCauseKick {
		t.Fatalf("a kicked reconcile counted as %q, want %q", got, reconcileCauseKick)
	}
	if got := causes.start("a", now); got != reconcileCauseEvent {
		t.Fatalf("a kick counted twice: %q", got)
	}
	causes.finish("b", now, 0, reconcileCauseWake)
	if got := causes.start("b", now.Add(time.Hour)); got != reconcileCauseEvent {
		t.Fatalf("no requested wait counted as %q, want %q", got, reconcileCauseEvent)
	}
}
