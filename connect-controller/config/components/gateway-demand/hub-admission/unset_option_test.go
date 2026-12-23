package admission_test

import (
	"context"
	"encoding/json"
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

// With servingNamespace empty, the shipped policy must admit and deny exactly
// what the policy before the serving namespace option did. testdata/policy-main.yaml
// is that earlier policy. Every request below is sent, as a dry run, under
// each policy by an identity that RBAC lets do anything, so only admission
// decides, and the two sets of answers must be the same.
func TestUnsetServingNamespaceMatchesEarlierPolicy(t *testing.T) {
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
	must := func(input string, args ...string) {
		t.Helper()
		if out, err := run(input, args...); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	encode := func(value object) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	must("", "apply", "-f", "testdata/hub-crds.yaml")
	must("", "apply", "-k", "..")
	must("", "apply", "-f", "../../../base/crd/bases/connect.datumapis.com_connectgatewayplacements.yaml")
	for _, crd := range []string{"masqueauthorizedkeys.galactic.datumapis.com", "networkbindings.networking.datumapis.com", "propagationpolicies.policy.karmada.io", "gatewayprovisioningrequests.connect.datumapis.com", "connectgatewayplacements.connect.datumapis.com"} {
		must("", "wait", "--for=condition=Established", "crd/"+crd)
	}
	const other = "masque-certificates"
	for _, name := range []string{"masque-system", other} {
		must("", "create", "namespace", name)
	}
	must(encode(namespace(mapped, "cluster-project", nil)), "create", "-f", "-")
	must("", "create", "clusterrolebinding", "test-demand-admin", "--clusterrole=cluster-admin", "--user=system:serviceaccount:masque-system:connect-gateway-demand")
	must("", "apply", "-f", "../hub-admission/binding.yaml")

	inNamespace := func(ns string, selector object) object {
		selector["namespace"] = ns
		return selector
	}
	wrongType := secret("masque-system", secretName, "Opaque", revision, "first")
	noRevision := secret("masque-system", secretName, "kubernetes.io/tls", "", "first")
	nine := []object{requestSelector(endpoint)}
	for i := 0; i < 8; i++ {
		nine = append(nine, secretSelector(endpoint+"-"+strings.Repeat(string(rune('a'+i)), 64)))
	}
	policyIn := func(ns, name string, spec object) object {
		return meta("policy.karmada.io/v1alpha1", "PropagationPolicy", ns, name, object{"spec": spec, "annotations": object{nonce: "first"}})
	}
	tamperedPlacement := placement("dfw")
	tamperedPlacement["spreadConstraints"] = []any{object{"spreadByField": "cluster", "minGroups": 1, "maxGroups": 2}}
	type probe struct {
		name     string
		resource resource
		body     object
	}
	var probes []probe
	add := func(name string, r resource, body object) { probes = append(probes, probe{name, r, body}) }
	for _, ns := range []string{"masque-system", other, "kube-system", mapped} {
		add("request in "+ns, requests.in(ns), request(ns, endpoint, requestSpec(hostname), object{"annotations": object{nonce: "first"}}))
		add("TLS Secret in "+ns, secrets.in(ns), secret(ns, secretName, "kubernetes.io/tls", revision, "first"))
		add("Secret with another name in "+ns, secrets.in(ns), secret(ns, "tls", "kubernetes.io/tls", revision, "first"))
		add("request policy in "+ns, policies.in(ns), policyIn(ns, endpoint, policySpec(placement("dfw"), inNamespace(ns, requestSelector(endpoint)))))
		add("request and Secret policy in "+ns, policies.in(ns), policyIn(ns, endpoint, policySpec(placement("dfw"), inNamespace(ns, requestSelector(endpoint)), inNamespace(ns, secretSelector(secretName)))))
		add("Secret-only policy in "+ns, policies.in(ns), policyIn(ns, endpoint, policySpec(placement("dfw"), inNamespace(ns, secretSelector(secretName)))))
		add("policy with no selector in "+ns, policies.in(ns), policyIn(ns, endpoint, policySpec(placement("dfw"))))
		add("policy selecting masque-system from "+ns, policies.in(ns), policyIn(ns, endpoint, policySpec(placement("dfw"), requestSelector(endpoint), secretSelector(secretName))))
		add("policy selecting "+other+" from "+ns, policies.in(ns), policyIn(ns, endpoint, policySpec(placement("dfw"), inNamespace(other, requestSelector(endpoint)))))
		add("policy without selector namespace in "+ns, policies.in(ns), policyIn(ns, endpoint, policySpec(placement("dfw"), object{"apiVersion": "connect.datumapis.com/v1alpha1", "kind": "GatewayProvisioningRequest", "name": endpoint})))
		add("policy with two clusters in "+ns, policies.in(ns), policyIn(ns, endpoint, policySpec(tamperedPlacement, inNamespace(ns, requestSelector(endpoint)))))
		add("authorized key policy in "+ns, policies.in(ns), policyIn(ns, keyName, policySpec(placement("dfw"), inNamespace(ns, keySelector(keyName)))))
		add("authorized key in "+ns, keys.in(ns), meta("galactic.datumapis.com/v1alpha1", "MASQUEAuthorizedKey", ns, keyName, object{"spec": keySpec(), "annotations": object{nonce: "first"}}))
		add("ConfigMap in "+ns, configMaps.in(ns), meta("v1", "ConfigMap", ns, "x", nil))
	}
	add("policy with nine selectors", policies, policyIn("masque-system", endpoint, func() object {
		spec := policySpec(placement("dfw"))
		list := []any{}
		for _, selector := range nine {
			list = append(list, selector)
		}
		spec["resourceSelectors"] = list
		return spec
	}()))
	add("Secret of the wrong type", secrets, wrongType)
	add("Secret without a revision", secrets, noRevision)
	add("request for another host", requests, request("masque-system", endpoint, requestSpec("gw-"+strings.Repeat("c", 40)+".attacker.example"), nil))
	add("mapped namespace", namespaces, namespace("ns-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "cluster-project", nil))
	add("plain namespace", namespaces, meta("v1", "Namespace", "", "other", nil))
	add("placement", placements.in(mapped), gatewayPlacement(object{"annotations": object{nonce: "first"}}))
	add("network binding", bindings.in(mapped), binding(mapped, endpoint, "ConnectGatewayPlacement"))

	// answers sends every probe under the policy now installed and returns
	// whether each was admitted, with a denial's reason.
	answers := func() map[string]string {
		t.Helper()
		result := map[string]string{}
		for _, p := range probes {
			out, err := run(encode(p.body), actor, "create", "--raw", p.resource.uri("", ""), "-f", "-")
			if err == nil {
				result[p.name] = "admitted"
				continue
			}
			reason := out
			if index := strings.Index(out, "denied request: "); index >= 0 {
				reason = out[index:]
			} else if strings.Contains(out, "forbidden") || strings.Contains(out, "Forbidden") {
				reason = "forbidden: " + out
			}
			result[p.name] = "denied: " + strings.TrimSpace(reason)
		}
		return result
	}
	// install replaces the policy and waits until it is the one admission
	// runs: it starts with the domain unset, which the canary request shows.
	install := func(file string) map[string]string {
		t.Helper()
		must("", "apply", "-f", file)
		canary := request("masque-system", endpoint, requestSpec(hostname), object{"annotations": object{nonce: "first"}})
		poll := func(want string) {
			t.Helper()
			var last string
			err := wait.PollUntilContextTimeout(context.Background(), 100*time.Millisecond, 20*time.Second, true, func(context.Context) (bool, error) {
				out, err := run(encode(canary), actor, "create", "--raw", requests.uri("", ""), "-f", "-")
				last = out
				if want == "" {
					return err == nil, nil
				}
				return err != nil && strings.Contains(out, want), nil
			})
			if err != nil {
				t.Fatalf("%s: waiting for %q: %s", file, want, last)
			}
		}
		poll("domain is not configured")
		must("", "patch", "validatingadmissionpolicy", "connect-gateway-demand-hub", "--type=json", "-p",
			`[{"op":"test","path":"/spec/variables/0/name","value":"domain"},{"op":"replace","path":"/spec/variables/0/expression","value":"'`+domain+`'"}]`)
		poll("")
		return answers()
	}
	earlier := install("testdata/policy-main.yaml")
	current := install("policy.yaml")
	admitted := 0
	for _, p := range probes {
		if earlier[p.name] == "admitted" {
			admitted++
		}
		if earlier[p.name] != current[p.name] {
			t.Errorf("%s: earlier policy: %s; shipped policy with the option unset: %s", p.name, earlier[p.name], current[p.name])
		}
	}
	// The table must exercise both answers, or equality proves nothing.
	if admitted == 0 || admitted == len(probes) {
		t.Fatalf("%d of %d probes admitted", admitted, len(probes))
	}
}
