package main

import (
	"testing"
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
	if !defaults.leaderElect || defaults.probeAddress != ":8081" || defaults.metricsAddress != ":8080" {
		t.Fatalf("defaults: %+v", defaults)
	}
	if set, err := parseOptions([]string{"--resync-interval=2m", "--leader-elect=false", "--metrics-bind-address=0"}); err != nil || set.leaderElect || set.metricsAddress != "0" {
		t.Fatalf("flags: %+v, %v", set, err)
	}
	for _, args := range [][]string{{"--kube-api-qps=0"}, {"--kube-api-burst=-1"}, {"extra"}, {"--unknown"}} {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}

func TestParseServingCertificateNamespace(t *testing.T) {
	if unset, err := parseOptions(nil); err != nil || unset.servingNamespace != "" {
		t.Fatalf("default: %+v, %v", unset, err)
	}
	if set, err := parseOptions([]string{"--serving-certificate-namespace=masque-certificates"}); err != nil || set.servingNamespace != "masque-certificates" {
		t.Fatalf("flag: %+v, %v", set, err)
	}
	for _, value := range []string{"masque-system", "Not_A_Name"} {
		if _, err := parseOptions([]string{"--serving-certificate-namespace=" + value}); err == nil {
			t.Fatalf("%q accepted", value)
		}
	}
}
