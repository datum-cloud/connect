package main

import (
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

func TestCapacityAllowsIndependentListenerNamespace(t *testing.T) {
	for _, scenario := range []string{"valid", "missing-metro", "missing-cell", "missing-listener-uid", "missing-service-namespace"} {
		t.Run(scenario, func(t *testing.T) {
			config := endpoints.Config{
				Capacity: []endpoints.Capacity{{Metro: "metro", Assignment: connect.EndpointAssignment{
					Cell: "cell", Provider: "masque", ProviderUID: "provider-uid", Frontend: "cell.example.com",
					ListenerRef: connect.EndpointListenerReference{Namespace: "galactic-system", Name: "masque-public", UID: "listener-uid",
						ServiceRef: connect.EndpointVPCReference{Namespace: "galactic-system", Name: "masque-ingress", UID: "service-uid"}, TCPBackendPort: 8443, UDPBackendPort: 8443},
					Addresses: connect.EndpointAddresses{IPv4: "192.0.2.10"},
				}}},
				Cells: map[string]endpoints.CellConfig{"cell": {Kubeconfig: "/operator/cell"}},
			}
			switch scenario {
			case "missing-metro":
				config.Capacity[0].Metro = ""
			case "missing-cell":
				delete(config.Cells, "cell")
			case "missing-listener-uid":
				config.Capacity[0].Assignment.ListenerRef.UID = ""
			case "missing-service-namespace":
				config.Capacity[0].Assignment.ListenerRef.ServiceRef.Namespace = ""
			}
			if err := validateCapacity(config); (err == nil) != (scenario == "valid") {
				t.Fatalf("capacity validation = %v", err)
			}
		})
	}
}
