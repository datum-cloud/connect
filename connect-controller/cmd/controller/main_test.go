package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	connect "go.datum.net/connect-controller/api/v1alpha1"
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
		if err := options.validate(); err == nil || err.Error() != "managed endpoints require an authoritative DNS withdrawal observer; none is configured" {
			t.Fatalf("ordinary=%v: startup error: %v", options.OrdinaryDNS01, err)
		}
	}
	if writer, err := (endpointFlags{}).projectWriter(); writer != nil || err != nil {
		t.Fatalf("no endpoint flags: writer=%v err=%v, want no writer and no error", writer, err)
	}
}

// The endpoint flags are checked before any step reads a file that they
// name. Without --endpoint-project-kubeconfig, startup fails with the flag's
// own message, not with a failed read of an empty path.
func TestEndpointFlagsAreCheckedBeforeAnyFileRead(t *testing.T) {
	for name, test := range map[string]struct {
		flags endpointFlags
		want  string
	}{
		"gateway demand": {
			endpointFlags{Demand: true, OrdinaryDNS01: true, RuntimeNamespace: endpoints.CellNamespace, Namespace: "service", Domain: "connect.example.test", Zone: "shared", KarmadaConfig: "hub", CertificateConfig: "certificates", CertificateNamespace: "certificate-store"},
			"gateway-demand requires the service Project, namespace, domain, zone, Karmada hub, and certificate store flags",
		},
		"managed endpoints": {
			endpointFlags{Enabled: true, OrdinaryDNS01: true, observeWithdrawal: unusedObserver, Namespace: "service", Domain: "connect.example.test", Zone: "shared", KarmadaConfig: "hub", CertificateConfig: "certificates", CertificateNamespace: "certificate-store", ConfigFile: "config.json"},
			"managed endpoints require explicit project, certificate, Karmada and configuration flags",
		},
	} {
		if writer, err := test.flags.projectWriter(); writer != nil || err == nil || err.Error() != test.want {
			t.Fatalf("%s without the service project kubeconfig: writer=%v err=%v, want %q", name, writer, err, test.want)
		}
	}
}

// unusedObserver is a DNS withdrawal observer for a test that never
// reconciles an endpoint.
func unusedObserver(context.Context, *connect.ConnectEndpoint) (endpoints.WithdrawalObservation, error) {
	panic("startup must not observe a withdrawal")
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
	kubeconfig := writerKubeconfig(t, "service")
	for _, tc := range []struct {
		name  string
		flags endpointFlags
		want  string
	}{
		{"no endpoint flags", endpointFlags{}, "none"},
		{"gateway demand", endpointFlags{Demand: true, OrdinaryDNS01: true, RuntimeNamespace: endpoints.CellNamespace, ProjectConfig: kubeconfig, Namespace: "service", Domain: "connect.example.test", Zone: "shared", KarmadaConfig: "hub", CertificateConfig: "certificates", CertificateNamespace: "certificate-store"}, "Release namespace=service demand=true client=writer"},
		{"managed endpoints", endpointFlags{Enabled: true, OrdinaryDNS01: true, observeWithdrawal: unusedObserver, ProjectConfig: kubeconfig, Namespace: "service", Domain: "connect.example.test", Zone: "shared", KarmadaConfig: "hub", CertificateConfig: "certificates", CertificateNamespace: "certificate-store", ConfigFile: "config.json"}, "Release namespace=service demand=false client=writer"},
	} {
		writer, err := tc.flags.projectWriter()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		opts := connectConsumerProviderOptions(nil, tc.flags.teardowns(writer))
		if !slices.Equal(opts.ManagedResources, []schema.GroupVersionKind{workload}) {
			t.Fatalf("%s: managed resources=%v, want only %v; service-catalog removes the classes it provisions", tc.name, opts.ManagedResources, workload)
		}
		if got := describeTeardowns(opts.Teardowns, writer); got != tc.want {
			t.Fatalf("%s: teardowns %s, want %s", tc.name, got, tc.want)
		}
	}
}

// describeTeardowns names teardowns: "none", or the one Release they hold
// and whether it writes with the endpoint service's client.
func describeTeardowns(teardowns []consumer.Teardown, writer *projectWriter) string {
	if len(teardowns) == 0 {
		return "none"
	}
	if release, ok := teardowns[0].(*endpoints.Release); ok && len(teardowns) == 1 {
		owner := "other"
		if writer != nil && release.Project == writer.client {
			owner = "writer"
		}
		return fmt.Sprintf("Release namespace=%s demand=%t client=%s", release.Namespace, release.Demand, owner)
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
