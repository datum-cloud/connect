package main

import (
	"strings"
	"testing"

	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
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
	if _, err := demandHubCluster(config, types, "runtime", ""); err != nil {
		t.Fatalf("hub cluster needs the hub to build: %v", err)
	}
	if _, err := presenceCache(config, types); err != nil {
		t.Fatalf("presence cache needs the hub to build: %v", err)
	}
}

// With a serving namespace the hub cluster builds as well, and the flag is
// rejected where it has no meaning.
func TestServingNamespaceOption(t *testing.T) {
	config := &rest.Config{Host: "https://127.0.0.1:1"}
	types, err := demandHubScheme()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := demandHubCluster(config, types, "runtime", "serving"); err != nil {
		t.Fatalf("hub cluster with a serving namespace: %v", err)
	}
	// The hub cache holds the serving namespace only when one is set.
	if got := demandHubNamespaces("runtime", ""); len(got) != 1 || !hasKey(got, "runtime") {
		t.Fatalf("hub cache namespaces without the option: %v", got)
	}
	if got := demandHubNamespaces("runtime", "serving"); len(got) != 2 || !hasKey(got, "runtime") || !hasKey(got, "serving") {
		t.Fatalf("hub cache namespaces with the option: %v", got)
	}
	for name, test := range map[string]struct {
		options endpointFlags
		want    string
	}{
		"unset":             {endpointFlags{Demand: true, RuntimeNamespace: "masque-system"}, ""},
		"set":               {endpointFlags{Demand: true, RuntimeNamespace: "masque-system", ServingNamespace: "masque-certificates"}, ""},
		"managed":           {endpointFlags{Enabled: true, RuntimeNamespace: "masque-system", ServingNamespace: "masque-certificates"}, "requires gateway-demand"},
		"same as runtime":   {endpointFlags{Demand: true, RuntimeNamespace: "masque-system", ServingNamespace: "masque-system"}, "must differ"},
		"not a name":        {endpointFlags{Demand: true, RuntimeNamespace: "masque-system", ServingNamespace: "Not_A_Name"}, "not a namespace name"},
		"unset and managed": {endpointFlags{Enabled: true, RuntimeNamespace: "masque-system"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			err := test.options.validateServingNamespace()
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func hasKey(namespaces map[string]cache.Config, name string) bool {
	_, found := namespaces[name]
	return found
}
