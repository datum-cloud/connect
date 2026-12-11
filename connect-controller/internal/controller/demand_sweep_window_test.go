package controller

import (
	"testing"
	"time"
)

// A sweep over many endpoints can take longer than any verification window.
// A serving endpoint's placement must stay Ready across Syncs that run
// between sweeps spaced 12-15s apart.
func TestDemandPlacementStaysReadyAcrossSlowSweeps(t *testing.T) {
	world, _ := servedWorld(t)
	for _, gap := range []time.Duration{12, 15, 13, 14, 12, 15} {
		// The gateway reconcile requeues every 5s and syncs placements each time.
		for range int(gap) / 5 {
			world.clock = world.clock.Add(5 * time.Second)
			if placement, gateway := world.gatewayReady(); !placement || !gateway {
				t.Fatalf("placement/gateway ready = %v/%v between sweeps %ds apart", placement, gateway, gap)
			}
		}
		world.clock = world.clock.Add((gap % 5) * time.Second)
		world.report("Serving", "", nil)
		world.sweep(1)
		world.requireRoutes("slow sweeps")
	}
	world.requireReady(true, "after slow sweeps")
}

// An authenticated report that the endpoint is not serving the current
// revision makes it not Ready at the next sweep.
func TestDemandNotServingReportEndsReady(t *testing.T) {
	world, _ := servedWorld(t)
	world.clock = world.clock.Add(14 * time.Second)
	world.report("CapacityVerified", "ProviderPending", nil)
	world.sweep(1)
	world.requireReady(false, "evidence withdrawn")
}
