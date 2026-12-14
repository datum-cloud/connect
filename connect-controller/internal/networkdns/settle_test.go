package networkdns

import (
	"testing"
	"time"
)

func TestSettleEndsOnePeriodAfterCreation(t *testing.T) {
	var s Settle
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if left := s.Left("k", now, now, 30*time.Second); left != 30*time.Second {
		t.Fatalf("left %s, want 30s", left)
	}
	if left := s.Left("k", now, now.Add(20*time.Second), 30*time.Second); left != 10*time.Second {
		t.Fatalf("left %s, want 10s", left)
	}
	if left := s.Left("k", now, now.Add(31*time.Second), 30*time.Second); left != 0 {
		t.Fatalf("left %s, want 0", left)
	}
}

// A creation time ahead of the clock cannot make the wait longer than one
// period from when it was first counted.
func TestSettleIgnoresACreationTimeInTheFuture(t *testing.T) {
	var s Settle
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	if left := s.Left("k", future, now, 30*time.Second); left != 30*time.Second {
		t.Fatalf("left %s, want 30s", left)
	}
	if left := s.Left("k", future, now.Add(31*time.Second), 30*time.Second); left != 0 {
		t.Fatalf("a future creation time stretched the wait: %s left after 31s", left)
	}
}

func TestSettleStartsAgainForANewObject(t *testing.T) {
	var s Settle
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s.Left("k", now, now, 30*time.Second)
	later := now.Add(time.Hour)
	if left := s.Left("k", later, later, 30*time.Second); left != 30*time.Second {
		t.Fatalf("a recreated object waits %s, want 30s", left)
	}
	s.Done("k")
	if left := s.Left("k", later, later.Add(time.Minute), 30*time.Second); left != 0 {
		t.Fatalf("left %s after the period", left)
	}
}
