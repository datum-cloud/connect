package binding

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrStale reports that Watch withdrew a Plan because it could not re-read
// the binding for too long. Access must not outlive the means to check it.
var ErrStale = errors.New("binding: the ConnectNetworkBinding could not be re-read")

// Event is one change Watch reports. Exactly one of its two states holds:
// a Plan to attach with, or a withdrawal.
type Event struct {
	// Plan is the new Plan. It is the zero Plan when Err is set.
	Plan Plan
	// Err is nil for a new Plan. Otherwise the attachment is withdrawn and
	// Err says why: it is one of Resolve's typed errors, or matches ErrStale
	// when the binding could not be re-read.
	Err error
}

// Withdrawn reports whether the event takes the Plan away.
func (e Event) Withdrawn() bool { return e.Err != nil }

// Watch reads the binding for network now and then every Config.Interval,
// and calls handle with each change until ctx ends. It returns nil then. It
// polls: the control plane is not asked to push changes.
//
// handle is called from Watch's goroutine, first with the state Watch finds
// and afterwards only when that state changes:
//
//   - with a Plan when there was none, or when the Plan's fingerprint differs
//     from the last one reported;
//   - with a withdrawal when the control plane says the Connector may not
//     attach: the binding is gone, is not Ready, is not this Connector's,
//     cannot be used, or the API refuses the daemon's credential. A
//     withdrawal is reported again only when its reason changes.
//
// A failure to reach the API is not a withdrawal at first. Watch keeps the
// last Plan, retries after Interval and doubles the delay up to
// Config.MaxBackoff. Once Config.StaleAfter reads in a row have failed it
// reports a withdrawal that matches ErrStale.
//
// Refresh makes Watch re-read ahead of its interval.
func (r *Resolver) Watch(ctx context.Context, network string, handle func(Event)) error {
	if !validName(network) {
		return errors.New("binding: the network name is not a valid resource name")
	}
	var (
		reported  bool   // handle has been called at least once
		withdrawn bool   // the last event was a withdrawal
		last      string // the last Plan's fingerprint, or the last withdrawal's text
		failures  int
		delay     time.Duration
		lastNudge time.Time
	)
	withdraw := func(err error) {
		if reported && withdrawn && last == err.Error() {
			return
		}
		reported, withdrawn, last = true, true, err.Error()
		handle(Event{Err: err})
	}
	for {
		plan, err := r.Resolve(ctx, network)
		switch {
		case ctx.Err() != nil:
			return nil
		case err == nil:
			failures, delay = 0, r.interval
			if fingerprint := plan.Fingerprint(); !reported || withdrawn || fingerprint != last {
				reported, withdrawn, last = true, false, fingerprint
				handle(Event{Plan: plan})
			}
		case definitive(err):
			failures, delay = 0, r.interval
			withdraw(err)
		default:
			failures++
			if failures == 1 {
				delay = r.interval
			} else {
				delay = min(2*delay, max(r.maxBackoff, r.interval))
			}
			r.log.Warn("could not re-read the ConnectNetworkBinding",
				"network", network, "failures", failures, "retry_in", delay, "err", err)
			// One withdrawal is enough: a Plan already withdrawn stays so.
			if failures >= r.staleAfter && !(reported && withdrawn) {
				withdraw(fmt.Errorf("%w after %d attempts: %w", ErrStale, failures, err))
			}
		}

		timer := time.NewTimer(delay)
		// A nudge does not cut a failure backoff short.
		nudge := r.nudge
		if failures > 0 {
			nudge = nil
		}
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		case <-nudge:
			timer.Stop()
			// Coalesce nudges: at most one early re-read per nudgeGap.
			if wait := r.nudgeGap - time.Since(lastNudge); wait > 0 && !lastNudge.IsZero() {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(wait):
				}
			}
			lastNudge = time.Now()
		}
	}
}

// Refresh asks a running Watch to re-read the binding now instead of at its
// next interval. Call it when the tunnel reports something the binding may
// explain, such as the gateway refusing the Connector key. Early re-reads
// are limited to one every 5 seconds, and Refresh never blocks.
func (r *Resolver) Refresh() {
	select {
	case r.nudge <- struct{}{}:
	default:
	}
}

// definitive reports whether err is the control plane's answer about the
// binding, as opposed to a failure to get an answer.
func definitive(err error) bool {
	var notReady *NotReadyError
	return errors.As(err, &notReady) ||
		errors.Is(err, ErrBindingNotFound) || errors.Is(err, ErrNotOwned) ||
		errors.Is(err, ErrUnsupported) || errors.Is(err, ErrInvalidStatus) ||
		errors.Is(err, ErrRefused)
}
