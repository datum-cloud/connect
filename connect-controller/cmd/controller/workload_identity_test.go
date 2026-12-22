package main

import (
	"flag"
	"maps"
	"testing"
)

// Every Location is delivered to only when * asks for it: a value that names
// none, as an unset variable leaves, is refused.
func TestWorkloadIdentityLocations(t *testing.T) {
	for value, want := range map[string]struct {
		allowed map[string]bool
		refused bool
	}{
		"location-a":              {allowed: map[string]bool{"location-a": true}},
		" location-a, location-b": {allowed: map[string]bool{"location-a": true, "location-b": true}},
		"*":                       {},
		"":                        {refused: true},
		",":                       {refused: true},
		" , ":                     {refused: true},
		"*,location-a":            {refused: true},
	} {
		got, err := workloadIdentityFlags{Locations: value}.locations()
		if (err != nil) != want.refused || !maps.Equal(got, want.allowed) || (value == "*") != (err == nil && got == nil) {
			t.Errorf("%q: %v (%v)", value, got, err)
		}
	}
}

// The renderer is off by default, and on needs gateway demand.
func TestWorkloadIdentityNeedsGatewayDemand(t *testing.T) {
	var options workloadIdentityFlags
	options.register(flag.NewFlagSet("test", flag.ContinueOnError))
	if renderer, err := options.renderer(endpointFlags{}, nil, nil); err != nil || renderer != nil {
		t.Fatalf("off by default: %v (%v)", renderer, err)
	}
	options.Enabled, options.Locations = true, "*"
	if _, err := options.renderer(endpointFlags{}, nil, nil); err == nil {
		t.Fatal("on without gateway demand")
	}
}
