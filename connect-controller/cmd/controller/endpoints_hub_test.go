package main

import (
	"testing"

	"k8s.io/client-go/rest"
)

// Building the hub's cluster and presence cache makes no request to the hub,
// so a hub that is down, or missing a CRD, at start does not stop the
// controller from starting. Its sources retry on their own once it is back.
func TestHubClustersBuildWithoutTheHub(t *testing.T) {
	config := &rest.Config{Host: "https://127.0.0.1:1"}
	types, err := demandHubScheme()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := demandHubCluster(config, types, "runtime"); err != nil {
		t.Fatalf("hub cluster needs the hub to build: %v", err)
	}
	if _, err := presenceCache(config, types); err != nil {
		t.Fatalf("presence cache needs the hub to build: %v", err)
	}
}
