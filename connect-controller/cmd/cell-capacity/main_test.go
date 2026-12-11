package main

import "testing"

func TestParseOptions(t *testing.T) {
	defaults, err := parseOptions(nil)
	if err != nil || defaults.qps != defaultQPS || defaults.burst != defaultBurst {
		t.Fatalf("defaults: %+v, %v", defaults, err)
	}
	set, err := parseOptions([]string{"--kube-api-qps=50", "--kube-api-burst=100"})
	if err != nil || set.qps != 50 || set.burst != 100 {
		t.Fatalf("flags: %+v, %v", set, err)
	}
	for _, args := range [][]string{{"--kube-api-qps=0"}, {"--kube-api-burst=-1"}, {"extra"}, {"--unknown"}} {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}
