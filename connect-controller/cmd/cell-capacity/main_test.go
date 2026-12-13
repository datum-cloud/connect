package main

import (
	"testing"
	"time"
)

func TestParseOptions(t *testing.T) {
	defaults, err := parseOptions(nil)
	if err != nil || defaults.qps != defaultQPS || defaults.burst != defaultBurst {
		t.Fatalf("defaults: %+v, %v", defaults, err)
	}
	set, err := parseOptions([]string{"--kube-api-qps=50", "--kube-api-burst=100"})
	if err != nil || set.qps != 50 || set.burst != 100 {
		t.Fatalf("flags: %+v, %v", set, err)
	}
	if defaults.resync != 60*time.Second || !defaults.leaderElect || defaults.probeAddress != ":8081" || defaults.metricsAddress != ":8080" {
		t.Fatalf("defaults: %+v", defaults)
	}
	if set, err := parseOptions([]string{"--resync-interval=2m", "--leader-elect=false", "--metrics-bind-address=0"}); err != nil || set.resync != 2*time.Minute || set.leaderElect || set.metricsAddress != "0" {
		t.Fatalf("flags: %+v, %v", set, err)
	}
	for _, args := range [][]string{{"--resync-interval=0"}, {"--kube-api-qps=0"}, {"--kube-api-burst=-1"}, {"extra"}, {"--unknown"}} {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}
