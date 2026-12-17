package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.datum.net/connect-controller/internal/controller"
	"go.datum.net/connect-controller/internal/endpoints"
	consumer "go.miloapis.com/service-catalog/pkg/multicluster-runtime/consumer"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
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

func TestManagedEndpointStartupRequiresWithdrawalEvidence(t *testing.T) {
	for _, options := range []endpointFlags{{Enabled: true, OrdinaryDNS01: true}, {Enabled: true, CertificateWriterUID: "writer-uid"}} {
		if _, err := options.setup(nil, nil, nil, nil); err == nil || err.Error() != "managed endpoints require an authoritative DNS withdrawal observer; none is configured" {
			t.Fatalf("ordinary=%v: startup error: %v", options.OrdinaryDNS01, err)
		}
	}
	if _, err := (endpointFlags{}).setup(nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestConnectConsumerProviderOptionsScopesEntitledDiscovery(t *testing.T) {
	opts := connectConsumerProviderOptions(nil, nil)
	if len(opts.ServiceNames) != 1 || opts.ServiceNames[0] != controller.ServiceName {
		t.Fatalf("service names=%v, want only %q", opts.ServiceNames, controller.ServiceName)
	}
	if len(opts.ClusterOptions) == 0 {
		t.Fatal("consumer clusters must receive the Connect scheme/cache options")
	}
}

// When a project stops using Connect, the consumer provider deletes its
// gateway Workloads and runs Release on its endpoints. Connect never deletes
// the classes that service-catalog provisions.
func TestConnectConsumerProviderTearsDownReleasedProjects(t *testing.T) {
	workload := schema.GroupVersionKind{Group: "compute.datumapis.com", Version: "v1alpha", Kind: "Workload"}
	writer := writerKubeconfig(t, "service")
	for _, tc := range []struct {
		name  string
		flags endpointFlags
		want  string
	}{
		{"no endpoint flags", endpointFlags{}, "none"},
		{"gateway demand", endpointFlags{Demand: true, ProjectConfig: writer, Namespace: "service"}, "Release namespace=service demand=true writer=true"},
		{"managed endpoints", endpointFlags{Enabled: true, ProjectConfig: writer, Namespace: "service"}, "Release namespace=service demand=false writer=true"},
	} {
		teardowns, err := tc.flags.teardowns()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		opts := connectConsumerProviderOptions(nil, teardowns)
		if !slices.Equal(opts.ManagedResources, []schema.GroupVersionKind{workload}) {
			t.Fatalf("%s: managed resources=%v, want only %v; service-catalog removes the classes it provisions", tc.name, opts.ManagedResources, workload)
		}
		if got := describeTeardowns(opts.Teardowns); got != tc.want {
			t.Fatalf("%s: teardowns %s, want %s", tc.name, got, tc.want)
		}
	}
}

// describeTeardowns names teardowns: "none", or the one Release they hold.
func describeTeardowns(teardowns []consumer.Teardown) string {
	if len(teardowns) == 0 {
		return "none"
	}
	if release, ok := teardowns[0].(*endpoints.Release); ok && len(teardowns) == 1 {
		return fmt.Sprintf("Release namespace=%s demand=%t writer=%t", release.Namespace, release.Demand, release.Project != nil)
	}
	return fmt.Sprintf("%#v", teardowns)
}

// writerKubeconfig writes a service-project writer kubeconfig for namespace,
// with its CA, certificate and key files, and returns its path.
func writerKubeconfig(t *testing.T, namespace string) string {
	t.Helper()
	dir := t.TempDir()
	ca, caKey := writerTestCertificate(t, "writer-ca", 1, nil, nil)
	cert, key := writerTestCertificate(t, "writer", 2, ca, caKey)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		"ca.crt":  {Type: "CERTIFICATE", Bytes: ca.Raw},
		"tls.crt": {Type: "CERTIFICATE", Bytes: cert.Raw},
		"tls.key": {Type: "EC PRIVATE KEY", Bytes: keyDER},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	filename := filepath.Join(dir, "kubeconfig")
	err = clientcmd.WriteToFile(clientapi.Config{
		CurrentContext: "writer",
		Contexts:       map[string]*clientapi.Context{"writer": {Cluster: "project", AuthInfo: "writer", Namespace: namespace}},
		Clusters:       map[string]*clientapi.Cluster{"project": {Server: "https://milo.example.test/apis/resourcemanager.miloapis.com/v1alpha1/projects/service-project/control-plane", CertificateAuthority: filepath.Join(dir, "ca.crt")}},
		AuthInfos:      map[string]*clientapi.AuthInfo{"writer": {ClientCertificate: filepath.Join(dir, "tls.crt"), ClientKey: filepath.Join(dir, "tls.key")}},
	}, filename)
	if err != nil {
		t.Fatal(err)
	}
	return filename
}

func TestGatewayDemandExcludesConsumerPlacement(t *testing.T) {
	if err := exclusiveHubWriters(true, true); err == nil {
		t.Fatal("gateway demand and consumer placement started together")
	}
	for _, flags := range [][2]bool{{true, false}, {false, true}, {false, false}} {
		if err := exclusiveHubWriters(flags[0], flags[1]); err != nil {
			t.Fatalf("demand=%v placement=%v: %v", flags[0], flags[1], err)
		}
	}
}
