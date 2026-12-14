package daemon

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// nudgeLocate asks the locator to look at the binding's location. It never
// blocks, and nudges that arrive before the locator reads one are one.
func (a *attachment) nudgeLocate() {
	select {
	case a.relocate <- struct{}{}:
	default:
	}
}

// startLocator starts the locator once, for the gateway the plan names. The
// returned wait group ends with ctx.
func (a *attachment) startLocator(ctx context.Context, gateway string, workers *sync.WaitGroup, started *bool) {
	if *started || a.control == nil || gateway == "" {
		return
	}
	*started = true
	workers.Go(func() {
		// The watch holds one stream open and nudges when a Location of
		// the gateway is Ready. It reconnects with its own capped backoff.
		workers.Go(func() {
			if err := a.control.WatchPlacements(ctx, gateway, a.nudgeLocate); err != nil && ctx.Err() == nil {
				a.log.Warn("the watch on the gateway's locations stopped", "gateway", gateway, "err", err)
			}
		})
		a.locate(ctx)
	})
}

// locate re-chooses the binding's location when an event says it may need
// it, and does nothing between events. The events are a Location of the
// gateway becoming Ready, which the placement watch reports, and the tunnel
// going down.
//
// A nudge that finds nothing to change, or whose attempt failed, holds the
// locator for a wait that doubles from the attachment's initial backoff to
// its maximum, so a gateway that stays unreachable, or a control plane that
// refuses the reads, is asked about at a falling rate. Nothing runs when no
// event arrives, and a session that attaches after being down resets it.
func (a *attachment) locate(ctx context.Context) {
	delay := a.d.backoff.Initial
	wasDown := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.relocate:
		}
		s := a.snapshot()
		// A session that came up after being down starts the wait over.
		switch s.phase {
		case phaseDown:
			wasDown = true
		case phaseAttached:
			if wasDown {
				delay, wasDown = a.d.backoff.Initial, false
			}
		}
		served := ""
		if s.plan != nil {
			served = s.plan.Location
		}
		res, err := a.control.Relocate(ctx, a.network, served, s.phase == phaseDown)
		if ctx.Err() != nil {
			return
		}
		switch {
		case err != nil:
			a.log.Warn("could not re-choose the binding's location", "err", err, "retry_after", delay)
		case res.Moved:
			// The binding changes shortly: have the watch read it now.
			a.resolver.Refresh()
			delay = a.d.backoff.Initial
			a.update(func(s *snapshot) { s.unreachable = "" })
			continue
		case res.ServedUnreachable:
			why := res.Unreachable[served]
			for location, err := range res.Unreachable {
				if served == "" || location == served {
					why = err
					break
				}
			}
			where := "the gateway"
			if served != "" {
				where = "the gateway's " + served + " location"
			}
			a.update(func(s *snapshot) { s.unreachable = fmt.Sprintf("%s cannot be reached from this host: %v", where, why) })
			a.log.Warn("the gateway cannot be reached from this host, and no other location of it is ready and reachable",
				"served", served, "locations", res.Candidates, "err", why, "retry_after", delay)
		case res.Candidates == 0:
			// Nothing was measured: no wait is owed.
			continue
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(2*delay, a.d.backoff.Max)
	}
}
