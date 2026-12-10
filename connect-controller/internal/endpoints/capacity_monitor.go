package endpoints

import (
	"context"
	"time"

	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// monitorCandidates produces untrusted, process-local diagnostics only. There is
// deliberately no production caller, status writer, or authenticated transport.
func (readers capacityReaders) monitorCandidates(ctx context.Context, key client.ObjectKey, timerClock clock.Clock, changes <-chan struct{}, replace func(*reflectedCapacity)) error {
	var previous placementEpoch
	var since time.Time
	var timer clock.Timer
	var deadline <-chan time.Time
	clear := func() {
		if timer != nil {
			timer.Stop()
			timer = nil
		}
		deadline = nil
		replace(nil)
	}
	defer clear()
	for {
		clear()
		snapshot, err := readers.read(ctx, key)
		if err != nil {
			return err
		}
		now := timerClock.Now()
		if !previous.continues(snapshot.epoch) {
			previous = snapshot.epoch
			since = now
		} else {
			snapshot.selected.CurrentSince = since.Add(time.Nanosecond)
			candidate := verifyReflectedCapacity(snapshot.endpoint, snapshot.source, snapshot.selected, snapshot.reflection, now)
			if candidate != nil && ctx.Err() == nil && candidate.ExpiresAt.After(now) {
				timer = timerClock.NewTimer(candidate.ExpiresAt.Sub(now))
				deadline = timer.C()
				replace(candidate)
			} else {
				since = now
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-changes:
			if !ok {
				return nil
			}
		case <-deadline:
			clear()
			since = timerClock.Now()
		}
	}
}
