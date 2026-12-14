package networkdns

import (
	"net/netip"
	"testing"
	"time"
)

func TestHoldDown(t *testing.T) {
	var hold HoldDown
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	period := time.Minute
	first := &Candidate{netip.MustParsePrefix("fd53::53/128"), "example.internal"}
	if got, _ := hold.Observe("a", nil, start, period); got != nil {
		t.Fatalf("nothing seen yet, got %+v", got)
	}
	if got, _ := hold.Observe("a", first, start, period); got != first {
		t.Fatalf("seen resolver: %+v", got)
	}
	// Missing from start+1s: held until a full period has passed.
	for _, after := range []time.Duration{time.Second, 30 * time.Second, period} {
		if got, _ := hold.Observe("a", nil, start.Add(after), period); got == nil || *got != *first {
			t.Fatalf("at +%s: %+v", after, got)
		}
	}
	// The caller learns how long is left, since nothing else announces the
	// end of a hold.
	if _, left := hold.Observe("a", nil, start.Add(31*time.Second), period); left != period-30*time.Second {
		t.Fatalf("time left of the hold: %s, want %s", left, period-30*time.Second)
	}
	if got, left := hold.Observe("a", nil, start.Add(period+time.Second), period); got != nil || left != 0 {
		t.Fatalf("held past the period: %+v, %s left", got, left)
	}
	if got, _ := hold.Observe("a", nil, start.Add(2*period), period); got != nil {
		t.Fatalf("expired resolver came back: %+v", got)
	}
	// A resolver that returns resets the hold, and one that moves replaces it.
	_, _ = hold.Observe("a", first, start, period)
	_, _ = hold.Observe("a", nil, start.Add(time.Second), period)
	_, _ = hold.Observe("a", first, start.Add(2*time.Second), period)
	if got, _ := hold.Observe("a", nil, start.Add(period+time.Second), period); got == nil {
		t.Fatal("returned resolver did not reset the hold")
	}
	moved := &Candidate{netip.MustParsePrefix("fd53::54/128"), "example.internal"}
	if got, _ := hold.Observe("a", moved, start, period); got != moved {
		t.Fatalf("moved resolver: %+v", got)
	}
	if got, _ := hold.Observe("b", nil, start, period); got != nil {
		t.Fatalf("keys share a hold: %+v", got)
	}
}
