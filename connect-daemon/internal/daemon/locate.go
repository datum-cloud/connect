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

// nudgePlacement is nudgeLocate for a Location of the gateway becoming
// Ready, which changes what the locator looks at.
func (a *attachment) nudgePlacement() {
	a.placements.Add(1)
	a.nudgeLocate()
}

// lookInputs is what a look at the binding's location depends on that the
// locator can see without making one.
type lookInputs struct {
	// served is the Location the session attached to.
	served string
	// placements is the count of Locations that became Ready.
	placements uint64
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
			if err := a.control.WatchPlacements(ctx, gateway, a.nudgePlacement); err != nil && ctx.Err() == nil {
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
// refuses the reads, is asked about at a falling rate. A nudge that arrives
// when the Location being served and the Locations that became Ready are
// what they were at the last look that found nothing to change is dropped
// without a look: the tunnel failing again during a long outage learns
// nothing new. A preference another client changes is not seen until one of
// those changes, because reading it takes a look. Nothing runs when no event
// arrives. A session that comes up ends the outage: it resets the wait, the
// last look and what the control plane counted, with no look of its own.
func (a *attachment) locate(ctx context.Context) {
	delay := a.d.backoff.Initial
	seen, placements := a.recoveries.Load(), a.placements.Load()
	// quiet holds the inputs of the last look that found nothing to change.
	var quiet *lookInputs
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.relocate:
		}
		s := a.snapshot()
		now := a.placements.Load()
		changed := now != placements
		placements = now
		if gen := a.recoveries.Load(); gen != seen {
			seen = gen
			delay, quiet = a.d.backoff.Initial, nil
			a.control.Recovered(a.network)
			// The nudge that came with the recovery asks for nothing.
			if s.phase == phaseAttached && !changed {
				continue
			}
		}
		served := ""
		if s.plan != nil {
			served = s.plan.Location
		}
		in := lookInputs{served: served, placements: now}
		if quiet != nil && in == *quiet {
			continue
		}
		res, err := a.control.Relocate(ctx, a.network, served, s.phase == phaseDown)
		if ctx.Err() != nil {
			return
		}
		quiet = nil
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
		}
		if err == nil && !res.Pending {
			quiet = &in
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
