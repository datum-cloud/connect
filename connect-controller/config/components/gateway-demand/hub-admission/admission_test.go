package admission_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/clientcmd"
	kubeconfig "k8s.io/client-go/tools/clientcmd/api"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

func TestDemandHubAdmission(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI requires envtest assets")
		}
		t.Skip("set KUBEBUILDER_ASSETS")
	}
	server := &envtest.Environment{}
	cfg, err := server.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Stop(); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(t.TempDir(), "kubeconfig")
	err = clientcmd.WriteToFile(kubeconfig.Config{CurrentContext: "test", Contexts: map[string]*kubeconfig.Context{"test": {Cluster: "test", AuthInfo: "test"}}, Clusters: map[string]*kubeconfig.Cluster{"test": {Server: cfg.Host, CertificateAuthorityData: cfg.CAData}}, AuthInfos: map[string]*kubeconfig.AuthInfo{"test": {ClientCertificateData: cfg.CertData, ClientKeyData: cfg.KeyData}}}, path)
	if err != nil {
		t.Fatal(err)
	}
	run := func(input string, args ...string) (string, error) {
		cmd := exec.Command("kubectl", append([]string{"--kubeconfig", path, "--request-timeout=10s"}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(input string, args ...string) string {
		t.Helper()
		out, err := run(input, args...)
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return out
	}
	for _, dir := range []string{"..", "../../../default"} {
		rendered := must("", "kustomize", dir)
		if strings.Contains(rendered, "name: connect-gateway-demand-hub") || strings.Contains(rendered, "name: connect-gateway-demand-presence") {
			t.Fatalf("hub privileges or policy included in %s", dir)
		}
	}
	must("", "create", "namespace", "masque-system")
	must("", "apply", "-f", "testdata/binding-crd.yaml")
	must("", "wait", "--for=condition=Established", "crd/networkbindings.networking.datumapis.com")
	identity := must("", "kustomize", "../hub-identity")
	for _, kind := range []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} {
		if !strings.Contains(identity, "kind: "+kind+"\n") {
			t.Fatalf("identity bundle missing %s", kind)
		}
	}
	must("", "apply", "-k", "../hub-identity")
	const actor = "--as=system:serviceaccount:masque-system:connect-gateway-demand"
	ns := func(name, cluster string) string {
		return fmt.Sprintf(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":%q,"labels":{"meta.datumapis.com/upstream-cluster-name":%q,"meta.datumapis.com/upstream-namespace":"default"}}}`, name, cluster)
	}
	create := func(input string) (string, error) { return run(input, actor, "create", "--dry-run=server", "-f", "-") }
	await := func(check func() (string, error), want string) {
		t.Helper()
		var last string
		err := wait.PollUntilContextTimeout(context.Background(), 100*time.Millisecond, 20*time.Second, true, func(context.Context) (bool, error) {
			out, err := check()
			last = out
			if want == "" {
				return err == nil, nil
			}
			return err != nil && strings.Contains(out, want), nil
		})
		if err != nil {
			t.Fatalf("waiting for %q: %s", want, last)
		}
	}
	good := ns("ns-upstream-uid", "cluster-project")
	await(func() (string, error) { return create(good) }, "Trusted live mapping")
	must(good, "create", "-f", "-")
	binding := func(name, kind string) string {
		return fmt.Sprintf(`{"apiVersion":"networking.datumapis.com/v1alpha","kind":"NetworkBinding","metadata":{"namespace":"ns-upstream-uid","name":%q,"labels":{"connect.datumapis.com/presence-manager":"gateway"},"ownerReferences":[{"apiVersion":"connect.datumapis.com/v1alpha1","kind":%q,"name":"ce-%s","uid":"placement-uid","controller":true}]}}`, name, kind, strings.Repeat("1", 40))
	}
	remove := func(name string, preconditions bool) (string, error) {
		uri := "/apis/networking.datumapis.com/v1alpha/namespaces/ns-upstream-uid/networkbindings/" + name + "?dryRun=All"
		opts := `{"apiVersion":"v1","kind":"DeleteOptions","dryRun":["All"]}`
		if preconditions {
			identity := must("", "get", "networkbindings.networking.datumapis.com", name, "-n", "ns-upstream-uid", "-o", `jsonpath={.metadata.uid}/{.metadata.resourceVersion}`)
			uid, rv, _ := strings.Cut(identity, "/")
			opts = fmt.Sprintf(`{"apiVersion":"v1","kind":"DeleteOptions","dryRun":["All"],"preconditions":{"uid":%q,"resourceVersion":%q}}`, uid, rv)
		}
		return run(opts, actor, "delete", "--raw", uri, "-f", "-")
	}
	must(binding("owned", "ConnectGatewayPlacement"), "create", "-f", "-")
	must(binding("foreign", "Deployment"), "create", "-f", "-")
	await(func() (string, error) { return create(binding("new-binding", "ConnectGatewayPlacement")) }, "Trusted live mapping")
	for _, resource := range []struct{ group, version, kind, plural, namespace string }{
		{"connect.datumapis.com", "v1alpha1", "ConnectGatewayPlacement", "connectgatewayplacements", "ns-upstream-uid"},
		{"connect.datumapis.com", "v1alpha1", "GatewayProvisioningRequest", "gatewayprovisioningrequests", "masque-system"},
		{"policy.karmada.io", "v1alpha1", "PropagationPolicy", "propagationpolicies", "masque-system"},
	} {
		crd := fmt.Sprintf(`{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"%s.%s"},"spec":{"group":%q,"names":{"plural":%q,"kind":%q},"scope":"Namespaced","versions":[{"name":%q,"served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object"}}}]}}`, resource.plural, resource.group, resource.group, resource.plural, resource.kind, resource.version)
		must(crd, "create", "-f", "-")
		must("", "wait", "--for=condition=Established", "crd/"+resource.plural+"."+resource.group)
		manifest := fmt.Sprintf(`{"apiVersion":"%s/%s","kind":%q,"metadata":{"name":"example","namespace":%q}}`, resource.group, resource.version, resource.kind, resource.namespace)
		await(func() (string, error) { return create(manifest) }, "Trusted live mapping")
		must(manifest, "create", "-f", "-")
		await(func() (string, error) { return run(manifest, actor, "delete", "--dry-run=server", "-f", "-") }, "Trusted live mapping")
	}
	await(func() (string, error) { return remove("owned", true) }, "Trusted live mapping")
	// Isolate the structural checks ONLY on this disposable API server.
	must("", "patch", "validatingadmissionpolicy", "connect-gateway-demand-hub", "--type=json", "-p", `[{"op":"test","path":"/spec/validations/2/expression","value":"false"},{"op":"remove","path":"/spec/validations/2"}]`)
	await(func() (string, error) { return create(ns("ns-second", "cluster-project")) }, "")
	await(func() (string, error) { return remove("owned", true) }, "")
	for _, input := range []string{ns("unmapped", "cluster-project"), ns("ns-second", "unrouted")} {
		await(func() (string, error) { return create(input) }, "Namespace must have Milo")
	}
	await(func() (string, error) { return remove("foreign", true) }, "Delete requires")
	await(func() (string, error) { return remove("owned", false) }, "connect-gateway-demand-hub")
}
