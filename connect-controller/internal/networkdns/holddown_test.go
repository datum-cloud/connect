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
	if got := hold.Observe("a", nil, start, period); got != nil {
		t.Fatalf("nothing seen yet, got %+v", got)
	}
	if got := hold.Observe("a", first, start, period); got != first {
		t.Fatalf("seen resolver: %+v", got)
	}
	// Missing from start+1s: held until a full period has passed.
	for _, after := range []time.Duration{time.Second, 30 * time.Second, period} {
		if got := hold.Observe("a", nil, start.Add(after), period); got == nil || *got != *first {
			t.Fatalf("at +%s: %+v", after, got)
		}
	}
	if got := hold.Observe("a", nil, start.Add(period+time.Second), period); got != nil {
		t.Fatalf("held past the period: %+v", got)
	}
	if got := hold.Observe("a", nil, start.Add(2*period), period); got != nil {
		t.Fatalf("expired resolver came back: %+v", got)
	}
	// A resolver that returns resets the hold, and one that moves replaces it.
	hold.Observe("a", first, start, period)
	hold.Observe("a", nil, start.Add(time.Second), period)
	hold.Observe("a", first, start.Add(2*time.Second), period)
	if got := hold.Observe("a", nil, start.Add(period+time.Second), period); got == nil {
		t.Fatal("returned resolver did not reset the hold")
	}
	moved := &Candidate{netip.MustParsePrefix("fd53::54/128"), "example.internal"}
	if got := hold.Observe("a", moved, start, period); got != moved {
		t.Fatalf("moved resolver: %+v", got)
	}
	if got := hold.Observe("b", nil, start, period); got != nil {
		t.Fatalf("keys share a hold: %+v", got)
	}
}
