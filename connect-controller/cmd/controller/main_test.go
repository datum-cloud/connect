package main

import (
	"go.datum.net/connect-controller/internal/controller"
	"os"
	"path/filepath"
	"testing"
)

func TestDisabledPlacementRegistersDrainWithHub(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.yaml")
	if err := os.WriteFile(path, []byte(`apiVersion: v1
kind: Config
current-context: hub
contexts: [{name: hub, context: {cluster: hub}}]
clusters: [{name: hub, cluster: {server: https://hub.invalid}}]
`), 0600); err != nil {
		t.Fatal(err)
	}
	registered := false
	err := registerConsumerPlacement(controller.ConsumerPlacement{}, path, func(settings controller.ConsumerPlacement) error {
		registered = !settings.Enabled && settings.Hub != nil
		return nil
	})
	if err != nil || !registered {
		t.Fatalf("cleanup registration=%v err=%v", registered, err)
	}
}

// Without a withdrawal provider, startup proceeds to the ordinary flag checks;
// retirement and reuse are fenced inside the reconciler instead.
func TestManagedEndpointStartupWithoutWithdrawalProvider(t *testing.T) {
	const remainingFlagsError = "managed endpoints require explicit project, certificate, Karmada and configuration flags"
	for _, options := range []endpointFlags{{Enabled: true, OrdinaryDNS01: true}, {Enabled: true, CertificateWriterUID: "writer-uid"}} {
		if _, err := options.setup(nil, nil, nil); err == nil || err.Error() != remainingFlagsError {
			t.Fatalf("ordinary=%v: startup error: %v", options.OrdinaryDNS01, err)
		}
	}
	if _, err := (endpointFlags{}).setup(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestStagingWithdrawalProviderRemainsZoneFenced(t *testing.T) {
	options := endpointFlags{Enabled: true, OrdinaryDNS01: true, WithdrawalProviderKey: "key", WithdrawalReceipt: "/receipt", Domain: "connect.example.test", Zone: "connect.example.test"}
	if _, err := options.setup(nil, nil, nil); err == nil || err.Error() != "staging withdrawal requires the acceptance zone" {
		t.Fatalf("startup error: %v", err)
	}
}

func TestConnectConsumerProviderOptionsScopesEntitledDiscovery(t *testing.T) {
	opts := connectConsumerProviderOptions(nil)
	if len(opts.ServiceNames) != 1 || opts.ServiceNames[0] != connectServiceName {
		t.Fatalf("service names=%v, want only %q", opts.ServiceNames, connectServiceName)
	}
	if len(opts.ClusterOptions) == 0 {
		t.Fatal("consumer clusters must receive the Connect scheme/cache options")
	}
}

func TestConnectConsumerProviderLeavesProvisionedClassRemovalToCatalog(t *testing.T) {
	opts := connectConsumerProviderOptions(nil)
	if len(opts.ManagedResources) != 0 || len(opts.Teardowns) != 0 {
		t.Fatalf("provider cleanup=%v teardowns=%d, want service-catalog to own provisioned ConnectorClass removal", opts.ManagedResources, len(opts.Teardowns))
	}
}
