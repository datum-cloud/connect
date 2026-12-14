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

// An entry does not outlive its wait, its object or its resolver, so the
// table stays as small as the waits in progress.
func TestSettleKeepsNothingForFinishedWaits(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	period := 30 * time.Second

	var ended Settle
	ended.Left("a", now, now, period)
	if ended.Len() != 1 {
		t.Fatalf("%d entries during the wait, want 1", ended.Len())
	}
	ended.Left("a", now, now.Add(period), period)
	if ended.Len() != 0 {
		t.Fatalf("%d entries after the wait ended, want 0", ended.Len())
	}

	var resolved Settle
	resolved.Left("a", now, now, period)
	resolved.Done("a")
	if resolved.Len() != 0 {
		t.Fatalf("%d entries after the resolver arrived", resolved.Len())
	}

	var deleted Settle
	for _, key := range []string{"ep/net/uid-1", "ep/net/uid-2", "other/net/uid-1"} {
		deleted.Left(key, now, now, period)
	}
	// A network recreated under a new UID drops the old one's entry only.
	deleted.Forget("ep/net/", "ep/net/uid-2")
	if deleted.Len() != 2 {
		t.Fatalf("%d entries after a new network UID, want 2", deleted.Len())
	}
	// An endpoint that ends drops all of its own.
	deleted.Forget("ep/", "")
	if deleted.Len() != 1 {
		t.Fatalf("%d entries after the endpoint ended, want the other endpoint's 1", deleted.Len())
	}
}

// A creation time in the future keeps its entry until that time has passed,
// since the first-seen time is what ended its wait, and then drops it.
func TestSettleDropsAFutureEntryOnceItsTimePasses(t *testing.T) {
	var s Settle
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	period := 30 * time.Second
	future := now.Add(time.Hour)
	s.Left("k", future, now, period)
	if left := s.Left("k", future, now.Add(period), period); left != 0 || s.Len() != 1 {
		t.Fatalf("left %s with %d entries; the wait must end and its entry stay for now", left, s.Len())
	}
	if left := s.Left("k", future, future.Add(period), period); left != 0 || s.Len() != 0 {
		t.Fatalf("left %s with %d entries once the creation time passed", left, s.Len())
	}
}
