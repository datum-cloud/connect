package admission_test

import (
	"context"
	"encoding/json"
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

type object = map[string]any

type resource struct{ prefix, plural, namespace string }

var (
	namespaces  = resource{"api/v1", "namespaces", ""}
	secrets     = resource{"api/v1", "secrets", "masque-system"}
	configMaps  = resource{"api/v1", "configmaps", "masque-system"}
	requests    = resource{"apis/connect.datumapis.com/v1alpha1", "gatewayprovisioningrequests", "masque-system"}
	policies    = resource{"apis/policy.karmada.io/v1alpha1", "propagationpolicies", "masque-system"}
	placements  = resource{"apis/connect.datumapis.com/v1alpha1", "connectgatewayplacements", mapped}
	bindings    = resource{"apis/networking.datumapis.com/v1alpha", "networkbindings", mapped}
	keys        = resource{"apis/galactic.datumapis.com/v1alpha1", "masqueauthorizedkeys", "masque-system"}
	settings    = resource{"apis/galactic.datumapis.com/v1alpha1", "networkworkloadidentities", "masque-system"}
	settingName = "wi-" + strings.Repeat("0a", 16)
	otherName   = "wi-" + strings.Repeat("0b", 16)
	keyName     = endpoint + "-" + strings.Repeat("f", 32)
	publicKey   = strings.Repeat("0a", 32)
	endpoint    = "ce-" + strings.Repeat("a", 40)
	other       = "ce-" + strings.Repeat("e", 40)
	revision    = strings.Repeat("b", 64)
	secretName  = endpoint + "-" + revision
	hostname    = "gw-" + strings.Repeat("c", 40) + "." + domain
	placementID = "ce-" + strings.Repeat("1", 40)
)

const (
	actor  = "--as=system:serviceaccount:masque-system:connect-gateway-demand"
	domain = "connect.example.test"
	mapped = "ns-11111111-2222-3333-4444-555555555555"
	nonce  = "connect.datumapis.com/create-attempt"
	// serving is the namespace of the serving-namespace component.
	serving = "masque-certificates"
)

func (r resource) in(namespace string) resource { r.namespace = namespace; return r }

func (r resource) uri(name, subresource string) string {
	uri := "/" + r.prefix
	if r.namespace != "" {
		uri += "/namespaces/" + r.namespace
	}
	uri += "/" + r.plural
	if name != "" {
		uri += "/" + name
	}
	if subresource != "" {
		uri += "/" + subresource
	}
	return uri + "?dryRun=All"
}

func meta(apiVersion, kind, namespace, name string, extra object) object {
	metadata := object{"name": name}
	if namespace != "" {
		metadata["namespace"] = namespace
	}
	result := object{"apiVersion": apiVersion, "kind": kind, "metadata": metadata}
	for key, value := range extra {
		if key == "labels" || key == "annotations" || key == "ownerReferences" || key == "finalizers" {
			metadata[key] = value
			continue
		}
		result[key] = value
	}
	return result
}

func request(namespace, name string, spec object, extra object) object {
	if extra == nil {
		extra = object{}
	}
	extra["spec"] = spec
	return meta("connect.datumapis.com/v1alpha1", "GatewayProvisioningRequest", namespace, name, extra)
}

func requestSpec(host string) object { return object{"location": "dfw", "hostname": host} }

// certified adds the certificate contract fields the cell agent PR adds to the request CRD.
func certified(spec object, revision int, name, digest string) object {
	spec["revision"] = revision
	if digest != "" {
		spec["certificateRef"] = object{"name": name + "-" + digest, "revision": digest}
	}
	return spec
}

func requestSelector(name string) object {
	return object{"apiVersion": "connect.datumapis.com/v1alpha1", "kind": "GatewayProvisioningRequest", "namespace": "masque-system", "name": name}
}

func secretSelector(name string) object {
	return object{"apiVersion": "v1", "kind": "Secret", "namespace": "masque-system", "name": name}
}

func placement(location string) object {
	return object{
		"clusterAffinity":   object{"labelSelector": object{"matchLabels": object{"topology.datum.net/location": location, "infra.datum.net/gateways": "enabled"}}},
		"spreadConstraints": []any{object{"spreadByField": "cluster", "minGroups": 1, "maxGroups": 1}},
	}
}

func policySpec(placementSpec object, selectors ...object) object {
	list := []any{}
	for _, selector := range selectors {
		list = append(list, selector)
	}
	return object{"priority": 0, "preemption": "Never", "schedulerName": "default-scheduler", "conflictResolution": "Abort", "resourceSelectors": list, "placement": placementSpec}
}

func policy(spec object) object {
	return meta("policy.karmada.io/v1alpha1", "PropagationPolicy", "masque-system", endpoint, object{"spec": spec, "annotations": object{nonce: "first"}})
}

func secret(namespace, name, kind, rev, attempt string) object {
	annotations := object{"masque.galactic.datumapis.com/certificate-revision": rev}
	if attempt != "" {
		annotations[nonce] = attempt
	}
	return meta("v1", "Secret", namespace, name, object{"type": kind, "annotations": annotations, "data": object{"tls.crt": "Y2VydA==", "tls.key": "a2V5"}})
}

func keySpec() object {
	return object{"endpointRef": object{"name": endpoint}, "publicKey": publicKey, "vpcRef": object{"namespace": mapped, "name": "default-dfw"}, "routes": []any{"fd00:1::/48"}, "enabled": true}
}

func authorizedKey(name string, spec object, extra object) object {
	if extra == nil {
		extra = object{}
	}
	extra["spec"] = spec
	return meta("galactic.datumapis.com/v1alpha1", "MASQUEAuthorizedKey", "masque-system", name, extra)
}

func keySelector(name string) object {
	return object{"apiVersion": "galactic.datumapis.com/v1alpha1", "kind": "MASQUEAuthorizedKey", "namespace": "masque-system", "name": name}
}

func keyPolicy(name string, spec object) object {
	return meta("policy.karmada.io/v1alpha1", "PropagationPolicy", "masque-system", name, object{"spec": spec, "annotations": object{nonce: "first"}})
}

// settingsSpec is one network's workload identity settings at one Location.
func settingsSpec() object {
	allow := object{"rules": []any{object{"name": "allow-private", "action": "Allow", "match": object{"path": "Private"}}}}
	return object{"providerRef": object{"name": "masque"}, "vpcRef": object{"namespace": mapped, "name": "default-location-a"},
		"networkUID":    "6f1c2a8e-0000-4000-8000-000000000001",
		"pool":          object{"prefix": "2001:db8:1:20:1::/80", "clientPool": "2001:db8:1:20:2::/120"},
		"trafficPolicy": object{"ingress": allow, "egress": allow},
		"configuration": `{"audiences":["https://gw.example/projects/p"]}`, "enabled": true}
}

// workloadIdentityNetwork names the network an object delivers.
const workloadIdentityNetwork = "connect.datumapis.com/workload-identity-network"

func networkWorkloadIdentity(name string, spec object, extra object) object {
	if extra == nil {
		extra = object{"annotations": object{workloadIdentityNetwork: "project/default/net/location-a"}}
	}
	extra["spec"] = spec
	return meta("galactic.datumapis.com/v1alpha1", "NetworkWorkloadIdentity", "masque-system", name, extra)
}

func settingsSelector(name string) object {
	return object{"apiVersion": "galactic.datumapis.com/v1alpha1", "kind": "NetworkWorkloadIdentity", "namespace": "masque-system", "name": name}
}

func gatewayPlacement(extra object) object {
	if extra == nil {
		extra = object{}
	}
	extra["spec"] = object{"gatewayRef": "edge", "locationRef": "dfw"}
	return meta("connect.datumapis.com/v1alpha1", "ConnectGatewayPlacement", mapped, endpoint, extra)
}

func binding(namespace, name, ownerKind string) object {
	return meta("networking.datumapis.com/v1alpha", "NetworkBinding", namespace, name, object{
		"labels":          object{"connect.datumapis.com/presence-manager": "gateway", "networking.datumapis.com/location": "dfw", "networking.datumapis.com/network": "vpc"},
		"annotations":     object{"connect.datumapis.com/presence-network-uid": "network-uid"},
		"ownerReferences": []any{object{"apiVersion": "connect.datumapis.com/v1alpha1", "kind": ownerKind, "name": placementID, "uid": "placement-uid", "controller": true}},
		"spec":            object{"network": object{"name": "vpc"}, "location": object{"name": "dfw"}, "consumer": object{"apiGroup": "connect.datumapis.com", "kind": "ConnectGatewayPlacement", "name": placementID}},
	})
}

func namespace(name, cluster string, extra object) object {
	if extra == nil {
		extra = object{}
	}
	extra["labels"] = object{"meta.datumapis.com/upstream-cluster-name": cluster, "meta.datumapis.com/upstream-namespace": "default"}
	return meta("v1", "Namespace", "", name, extra)
}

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
	encode := func(value object) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	type call func() (string, error)
	create := func(r resource, body object) call {
		return func() (string, error) { return run(encode(body), actor, "create", "--raw", r.uri("", ""), "-f", "-") }
	}
	// live reads the stored identity as the cluster admin, as the controller's cache would.
	live := func(r resource, name string) (uid, version string) {
		var stored struct {
			Metadata struct{ UID, ResourceVersion string } `json:"metadata"`
		}
		if err := json.Unmarshal([]byte(must("", "get", "--raw", strings.TrimSuffix(r.uri(name, ""), "?dryRun=All"))), &stored); err != nil {
			t.Fatal(err)
		}
		return stored.Metadata.UID, stored.Metadata.ResourceVersion
	}
	replace := func(r resource, name, subresource string, body object) call {
		return func() (string, error) {
			_, version := live(r, name)
			body["metadata"].(object)["resourceVersion"] = version
			return run(encode(body), actor, "replace", "--raw", r.uri(name, subresource), "-f", "-")
		}
	}
	// precondition selects which delete preconditions remove sends.
	type precondition int
	const (
		unpinned precondition = iota
		uidOnly
		versionOnly
		staleVersion
		matched
	)
	remove := func(r resource, name string, mode precondition) call {
		return func() (string, error) {
			options := object{"apiVersion": "v1", "kind": "DeleteOptions", "dryRun": []any{"All"}}
			uid, version := live(r, name)
			switch mode {
			case uidOnly:
				options["preconditions"] = object{"uid": uid}
			case versionOnly:
				options["preconditions"] = object{"resourceVersion": version}
			case staleVersion:
				options["preconditions"] = object{"uid": uid, "resourceVersion": "1"}
			case matched:
				options["preconditions"] = object{"uid": uid, "resourceVersion": version}
			}
			return run(encode(options), actor, "delete", "--raw", r.uri(name, ""), "-f", "-")
		}
	}
	// await polls because policy, binding and RBAC changes reach admission asynchronously.
	await := func(name string, check call, want string) {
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
			t.Fatalf("%s: waiting for %q: %s", name, want, last)
		}
	}
	allow := func(name string, check call) { t.Helper(); await(name, check, "") }
	deny := func(name string, check call, want string) { t.Helper(); await(name, check, want) }

	for _, dir := range []string{"..", "../../../default"} {
		rendered := must("", "kustomize", dir)
		if strings.Contains(rendered, "name: connect-gateway-demand-hub") || strings.Contains(rendered, "name: connect-gateway-demand-presence") {
			t.Fatalf("hub privileges or policy included in %s", dir)
		}
	}
	identity := must("", "kustomize", "../hub-identity")
	for _, kind := range []string{"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"} {
		if !strings.Contains(identity, "kind: "+kind+"\n") {
			t.Fatalf("identity bundle missing %s", kind)
		}
	}
	must("", "create", "namespace", "masque-system")
	must("", "apply", "-f", "testdata/hub-crds.yaml")
	must("", "apply", "-k", "..")
	must("", "apply", "-f", "../../../base/crd/bases/connect.datumapis.com_connectgatewayplacements.yaml")
	for _, crd := range []string{"masqueauthorizedkeys.galactic.datumapis.com", "networkworkloadidentities.galactic.datumapis.com", "networkbindings.networking.datumapis.com", "propagationpolicies.policy.karmada.io", "gatewayprovisioningrequests.connect.datumapis.com", "connectgatewayplacements.connect.datumapis.com"} {
		must("", "wait", "--for=condition=Established", "crd/"+crd)
	}
	must("", "apply", "-k", "../hub-identity")

	// The shipped policy fails closed until the managed domain is configured.
	goodRequest := request("masque-system", endpoint, requestSpec(hostname), object{"annotations": object{nonce: "first"}})
	deny("unconfigured domain", create(requests, goodRequest), "domain is not configured")
	must("", "patch", "validatingadmissionpolicy", "connect-gateway-demand-hub", "--type=json", "-p",
		`[{"op":"test","path":"/spec/variables/0/name","value":"domain"},{"op":"replace","path":"/spec/variables/0/expression","value":"'`+domain+`'"}]`)

	// Every write demand mode performs succeeds with only the shipped roles.
	allow("create request", create(requests, goodRequest))
	goodPolicy := policy(policySpec(placement("dfw"), requestSelector(endpoint)))
	allow("create policy", create(policies, goodPolicy))
	// Karmada's webhook stamps a UUID permanent-id before validating admission runs.
	stamped := policy(policySpec(placement("dfw"), requestSelector(endpoint)))
	stamped["metadata"].(object)["labels"] = object{"propagationpolicy.karmada.io/permanent-id": "0b6b3c1e-7a52-4f0e-9d7c-3f1e2a4b5c6d"}
	stamped["metadata"].(object)["finalizers"] = []any{"karmada.io/propagation-policy-controller"}
	allow("create policy with Karmada permanent-id and finalizer", create(policies, stamped))
	allow("create policy with TLS Secret", create(policies, policy(policySpec(placement("dfw"), requestSelector(endpoint), secretSelector(secretName)))))
	goodSecret := secret("masque-system", secretName, "kubernetes.io/tls", revision, "first")
	allow("create TLS Secret", create(secrets, goodSecret))
	allow("create mapped namespace", create(namespaces, namespace("ns-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "cluster-project", nil)))
	must(encode(namespace(mapped, "cluster-project", nil)), "create", "-f", "-")
	allow("create placement", create(placements, gatewayPlacement(object{"annotations": object{nonce: "first"}})))
	allow("create binding", create(bindings, binding(mapped, endpoint, "ConnectGatewayPlacement")))
	allow("create authorized key policy", create(policies, keyPolicy(keyName, policySpec(placement("dfw"), keySelector(keyName)))))
	allow("create authorized key", create(keys, authorizedKey(keyName, keySpec(), object{"annotations": object{nonce: "first"}})))

	// The serving namespace is off until the policy names it: the Role alone
	// does not let the identity write there.
	must("", "apply", "-k", "../serving-namespace")
	servingSecrets, servingPolicies := secrets.in(serving), policies.in(serving)
	servingSecretSelector := object{"apiVersion": "v1", "kind": "Secret", "namespace": serving, "name": secretName}
	servingPolicy := func(selectors ...object) object {
		return meta("policy.karmada.io/v1alpha1", "PropagationPolicy", serving, endpoint, object{"spec": policySpec(placement("dfw"), selectors...), "annotations": object{nonce: "first"}})
	}
	deny("serving Secret before it is configured", create(servingSecrets, secret(serving, secretName, "kubernetes.io/tls", revision, "first")), "Runtime objects must live")
	deny("serving policy before it is configured", create(servingPolicies, servingPolicy(servingSecretSelector)), "Runtime objects must live")
	must("", "patch", "validatingadmissionpolicy", "connect-gateway-demand-hub", "--type=json", "-p",
		`[{"op":"test","path":"/spec/variables/2/name","value":"servingNamespace"},{"op":"replace","path":"/spec/variables/2/expression","value":"'`+serving+`'"}]`)
	allow("create TLS Secret in the serving namespace", create(servingSecrets, secret(serving, secretName, "kubernetes.io/tls", revision, "first")))
	allow("create policy for the serving namespace", create(servingPolicies, servingPolicy(servingSecretSelector)))
	deny("serving policy selecting the request", create(servingPolicies, servingPolicy(object{"apiVersion": "connect.datumapis.com/v1alpha1", "kind": "GatewayProvisioningRequest", "namespace": serving, "name": endpoint})), "PropagationPolicy must place")
	deny("serving policy selecting another namespace", create(servingPolicies, servingPolicy(secretSelector(secretName))), "PropagationPolicy must place")
	deny("serving policy with no selector", create(servingPolicies, servingPolicy()), "PropagationPolicy must place")
	deny("authorized key policy in the serving namespace", create(servingPolicies, meta("policy.karmada.io/v1alpha1", "PropagationPolicy", serving, keyName, object{"spec": policySpec(placement("dfw"), object{"apiVersion": "galactic.datumapis.com/v1alpha1", "kind": "MASQUEAuthorizedKey", "namespace": serving, "name": keyName}), "annotations": object{nonce: "first"}})), "PropagationPolicy must place")
	must(encode(secret(serving, secretName, "kubernetes.io/tls", revision, "first")), "create", "-f", "-")
	must(encode(servingPolicy(servingSecretSelector)), "create", "-f", "-")
	allow("pinned serving policy delete", remove(servingPolicies, endpoint, matched))
	allow("pinned serving Secret delete", remove(servingSecrets, secretName, matched))

	must(encode(goodRequest), "create", "-f", "-")
	must(encode(goodPolicy), "create", "-f", "-")
	must(encode(goodSecret), "create", "-f", "-")
	must(encode(gatewayPlacement(nil)), "create", "-f", "-")
	must(encode(binding(mapped, "owned", "ConnectGatewayPlacement")), "create", "-f", "-")
	must(encode(binding(mapped, "foreign", "Deployment")), "create", "-f", "-")
	must(encode(request("masque-system", other, requestSpec(hostname), nil)), "create", "-f", "-")

	allow("update request keeping annotations", replace(requests, endpoint, "", request("masque-system", endpoint, requestSpec(hostname), object{"annotations": object{nonce: "first"}})))
	allow("remove request nonce", replace(requests, endpoint, "", request("masque-system", endpoint, requestSpec(hostname), nil)))
	allow("add TLS Secret to policy", replace(policies, endpoint, "", policy(policySpec(placement("dfw"), requestSelector(endpoint), secretSelector(secretName)))))
	unannotated := policy(policySpec(placement("dfw"), requestSelector(endpoint)))
	delete(unannotated["metadata"].(object), "annotations")
	allow("remove policy nonce", replace(policies, endpoint, "", unannotated))
	must(encode(keyPolicy(keyName, policySpec(placement("dfw"), keySelector(keyName)))), "create", "-f", "-")
	must(encode(authorizedKey(keyName, keySpec(), object{"annotations": object{nonce: "first"}})), "create", "-f", "-")
	rerouted := keySpec()
	rerouted["routes"] = []any{"fd00:1::/48", "fd00:2::/48"}
	allow("update authorized key routes", replace(keys, keyName, "", authorizedKey(keyName, rerouted, object{"annotations": object{nonce: "first"}})))
	disabled := keySpec()
	disabled["enabled"] = false
	allow("disable authorized key", replace(keys, keyName, "", authorizedKey(keyName, disabled, object{"annotations": object{nonce: "first"}})))
	for _, change := range []struct {
		name  string
		field string
		value any
	}{{"public key", "publicKey", strings.Repeat("0b", 32)}, {"endpoint", "endpointRef", object{"name": other}}, {"VPC", "vpcRef", object{"namespace": mapped, "name": "other-dfw"}}} {
		changed := keySpec()
		changed[change.field] = change.value
		want := "Update may not change an authorized key"
		if change.field == "endpointRef" {
			want = "MASQUEAuthorizedKey must authorize"
		}
		deny("authorized key "+change.name+" change", replace(keys, keyName, "", authorizedKey(keyName, changed, object{"annotations": object{nonce: "first"}})), want)
	}
	deny("authorized key annotation added", replace(keys, keyName, "", authorizedKey(keyName, keySpec(), object{"annotations": object{nonce: "first", "work.karmada.io/conflict-resolution": "overwrite"}})), "may not add or change annotations")
	deny("authorized key status", replace(keys, keyName, "status", authorizedKey(keyName, keySpec(), object{"annotations": object{nonce: "first"}, "status": object{"prefix": "fd00::/96"}})), "masqueauthorizedkeys/status")
	deny("authorized key policy update", replace(policies, keyName, "", keyPolicy(keyName, policySpec(placement("dfw"), keySelector(keyName), keySelector(keyName)))), "PropagationPolicy must place")
	retolerated := policySpec(placement("dfw"), keySelector(keyName))
	retolerated["placement"].(object)["clusterTolerations"] = []any{object{"key": "cluster.karmada.io/not-ready", "effect": "NoExecute"}}
	deny("authorized key policy spec change", replace(policies, keyName, "", keyPolicy(keyName, retolerated)), "PropagationPolicy is immutable")
	deny("unpinned authorized key delete", remove(keys, keyName, unpinned), "Deletes must be pinned")
	allow("pinned authorized key delete", remove(keys, keyName, matched))
	allow("pinned authorized key policy delete", remove(policies, keyName, matched))

	// Workload identity settings are delivered beside the keys, in their shape.
	settingsPolicy := func(name string, spec object) object {
		return meta("policy.karmada.io/v1alpha1", "PropagationPolicy", "masque-system", name, object{"spec": spec})
	}
	allow("create workload identity settings policy", create(policies, settingsPolicy(settingName, policySpec(placement("location-a"), settingsSelector(settingName)))))
	allow("create workload identity settings", create(settings, networkWorkloadIdentity(settingName, settingsSpec(), nil)))
	shape := "NetworkWorkloadIdentity must deliver"
	for _, bad := range []struct {
		name  string
		field string
		value any
	}{
		{"a VPC outside a mapped namespace", "vpcRef", object{"namespace": "default", "name": "default-location-a"}},
		{"a network UID that isn't a UID", "networkUID", "net"},
		{"an IPv4 pool", "pool", object{"prefix": "192.0.2.0/24", "clientPool": "198.51.100.0/24"}},
		{"a pool narrower than a /96", "pool", object{"prefix": "2001:db8:1:20:1::/112", "clientPool": "2001:db8:1:20:2::/120"}},
		{"an unmasked pool", "pool", object{"prefix": "2001:db8:1:20:1::1/80", "clientPool": "2001:db8:1:20:2::/120"}},
		{"another traffic rule", "trafficPolicy", object{"ingress": object{"rules": []any{object{"name": "all", "action": "Allow", "match": object{"path": "Public"}}}}}},
		{"a configuration that isn't a string", "configuration", object{"audiences": []any{}}},
		{"an extra field", "routes", []any{"2001:db8:1::/48"}},
	} {
		spec := settingsSpec()
		spec[bad.field] = bad.value
		deny("workload identity settings with "+bad.name, create(settings, networkWorkloadIdentity(otherName, spec, nil)), shape)
	}
	deny("workload identity settings with another name", create(settings, networkWorkloadIdentity("wi-net", settingsSpec(), nil)), shape)
	deny("workload identity settings without their network", create(settings, networkWorkloadIdentity(otherName, settingsSpec(), object{})), shape)
	deny("workload identity settings with another annotation", create(settings, networkWorkloadIdentity(otherName, settingsSpec(),
		object{"annotations": object{workloadIdentityNetwork: "project/default/net/location-a", "team": "x"}})), shape)
	deny("workload identity settings with labels", create(settings, networkWorkloadIdentity(otherName, settingsSpec(),
		object{"annotations": object{workloadIdentityNetwork: "project/default/net/location-a"}, "labels": object{"team": "x"}})), "may not set labels")
	deny("workload identity settings policy selecting a key", create(policies, settingsPolicy(otherName, policySpec(placement("location-a"), keySelector(otherName)))), "PropagationPolicy must place")
	must(encode(settingsPolicy(settingName, policySpec(placement("location-a"), settingsSelector(settingName)))), "create", "-f", "-")
	must(encode(networkWorkloadIdentity(settingName, settingsSpec(), nil)), "create", "-f", "-")
	// Karmada claims the object for its policy: a permanent-id label and its own
	// name and namespace annotations, which every later update carries.
	permanentID := "0b6b3c1e-7a52-4f0e-9d7c-3f1e2a4b5c6d"
	must("", "-n", "masque-system", "annotate", "networkworkloadidentities.galactic.datumapis.com", settingName,
		"propagationpolicy.karmada.io/name="+settingName, "propagationpolicy.karmada.io/namespace=masque-system")
	must("", "-n", "masque-system", "label", "networkworkloadidentities.galactic.datumapis.com", settingName,
		"propagationpolicy.karmada.io/permanent-id="+permanentID)
	claimed := func(spec object, network string) object {
		return networkWorkloadIdentity(settingName, spec, object{
			"annotations": object{workloadIdentityNetwork: network, "propagationpolicy.karmada.io/name": settingName,
				"propagationpolicy.karmada.io/namespace": "masque-system"},
			"labels": object{"propagationpolicy.karmada.io/permanent-id": permanentID}})
	}
	revised := settingsSpec()
	revised["configuration"] = `{"audiences":["https://gw.example/projects/p"],"revision":2}`
	revised["enabled"] = false
	allow("update workload identity settings' configuration and enabled after Karmada claims them", replace(settings, settingName, "", claimed(revised, "project/default/net/location-a")))
	for _, change := range []struct {
		field string
		value any
	}{
		{"vpcRef", object{"namespace": mapped, "name": "other-location-a"}},
		{"networkUID", "6f1c2a8e-0000-4000-8000-000000000002"},
		{"providerRef", object{"name": "other"}},
	} {
		changed := settingsSpec()
		changed[change.field] = change.value
		deny("workload identity settings' "+change.field+" change", replace(settings, settingName, "", claimed(changed, "project/default/net/location-a")),
			"Update may not change workload identity settings")
	}
	deny("workload identity settings' network annotation change", replace(settings, settingName, "", claimed(settingsSpec(), "project/default/net/location-b")),
		"may not add or change annotations")
	retoleratedSettings := policySpec(placement("location-a"), settingsSelector(settingName))
	retoleratedSettings["placement"].(object)["clusterTolerations"] = []any{object{"key": "cluster.karmada.io/not-ready", "effect": "NoExecute"}}
	deny("workload identity settings policy spec change", replace(policies, settingName, "", settingsPolicy(settingName, retoleratedSettings)), "PropagationPolicy is immutable")
	deny("unpinned workload identity settings delete", remove(settings, settingName, unpinned), "Deletes must be pinned")
	allow("pinned workload identity settings delete", remove(settings, settingName, matched))
	// Settings an operator wrote by hand, under a name Connect never gives.
	must(encode(networkWorkloadIdentity("someone-elses", settingsSpec(), object{})), "create", "-f", "-")
	deny("delete of workload identity settings Connect didn't name", remove(settings, "someone-elses", matched), "Delete may only remove workload identity settings")
	allow("pinned workload identity settings policy delete", remove(policies, settingName, matched))
	for _, item := range []struct {
		r    resource
		name string
	}{{requests, endpoint}, {policies, endpoint}, {secrets, secretName}, {placements, endpoint}, {bindings, "owned"}} {
		allow("pinned delete "+item.r.plural, remove(item.r, item.name, matched))
	}

	// Prove the remaining denials come from admission, not from RBAC.
	must("", "create", "clusterrolebinding", "test-demand-admin", "--clusterrole=cluster-admin", "--serviceaccount=masque-system:connect-gateway-demand")
	// The Role lets the identity read these kinds in the serving namespace, not write them; admission must refuse too.
	deny("request in the serving namespace", create(requests.in(serving), request(serving, other, requestSpec(hostname), nil)), "Runtime objects must live")
	deny("workload identity settings outside the runtime namespace", create(settings.in(mapped), meta("galactic.datumapis.com/v1alpha1",
		"NetworkWorkloadIdentity", mapped, otherName, object{"spec": settingsSpec(), "annotations": object{workloadIdentityNetwork: "p/d/n/l"}})), "Runtime objects must live")
	deny("authorized key in the serving namespace", create(keys.in(serving), meta("galactic.datumapis.com/v1alpha1", "MASQUEAuthorizedKey", serving, keyName, object{"spec": keySpec(), "annotations": object{nonce: "first"}})), "Runtime objects must live")
	deny("Secret in another namespace", create(secrets.in("kube-system"), secret("kube-system", secretName, "kubernetes.io/tls", revision, "first")), "Runtime objects must live")
	deny("other resource", create(configMaps, meta("v1", "ConfigMap", "masque-system", "x", nil)), "gateway demand may not CREATE /configmaps")
	deny("namespace delete", remove(namespaces.in(""), mapped, matched), "gateway demand may not DELETE /namespaces")
	deny("Secret update", replace(secrets, secretName, "", secret("masque-system", secretName, "kubernetes.io/tls", revision, "")), "gateway demand may not UPDATE /secrets")
	deny("placement update", replace(placements, endpoint, "", gatewayPlacement(nil)), "gateway demand may not UPDATE")
	deny("request status", replace(requests, endpoint, "status", request("masque-system", endpoint, requestSpec(hostname), object{"status": object{"observedRequestUID": "x", "observedGeneration": 1, "observedAt": "2026-01-01T00:00:00Z", "phase": "Pending"}})), "gatewayprovisioningrequests/status")
	for _, r := range []resource{requests, policies, secrets, placements, bindings} {
		name := endpoint
		switch r.plural {
		case "secrets":
			name = secretName
		case "networkbindings":
			name = "owned"
		}
		deny("unpinned delete "+r.plural, remove(r, name, unpinned), "Deletes must be pinned")
		deny("UID-only delete "+r.plural, remove(r, name, uidOnly), "Deletes must be pinned")
		deny("resourceVersion-only delete "+r.plural, remove(r, name, versionOnly), "Deletes must be pinned")
		// The API server checks preconditions before admission and answers a stale version with a conflict.
		deny("stale resourceVersion delete "+r.plural, remove(r, name, staleVersion), "does not match the ResourceVersion in record")
		allow("pinned delete under admin "+r.plural, remove(r, name, matched))
	}

	deny("request outside runtime namespace", create(requests.in(mapped), request(mapped, endpoint, requestSpec(hostname), nil)), "Runtime objects must live")
	deny("request with foreign hostname", create(requests, request("masque-system", endpoint, requestSpec("gw-"+strings.Repeat("c", 40)+".attacker.example"), nil)), "GatewayProvisioningRequest must name")
	deny("request with nested hostname", create(requests, request("masque-system", endpoint, requestSpec("gw-"+strings.Repeat("c", 40)+".x."+domain), nil)), "GatewayProvisioningRequest must name")
	deny("request with wrong name", create(requests, request("masque-system", "demo", requestSpec(hostname), nil)), "GatewayProvisioningRequest must name")
	deny("request with labels", create(requests, request("masque-system", endpoint, requestSpec(hostname), object{"labels": object{"team": "x"}})), "may not set labels")
	// Karmada acts on annotations, so updates may only drop the create nonce.
	const annotations = "may not add or change annotations"
	karmada := "work.karmada.io/conflict-resolution"
	deny("request annotation added", replace(requests, endpoint, "", request("masque-system", endpoint, requestSpec(hostname), object{"annotations": object{nonce: "first", karmada: "overwrite"}})), annotations)
	deny("request nonce changed", replace(requests, endpoint, "", request("masque-system", endpoint, requestSpec(hostname), object{"annotations": object{nonce: "second"}})), annotations)
	annotatedPolicy := policy(policySpec(placement("dfw"), requestSelector(endpoint)))
	annotatedPolicy["metadata"].(object)["annotations"].(object)[karmada] = "overwrite"
	deny("policy annotation added", replace(policies, endpoint, "", annotatedPolicy), annotations)
	deny("request hostname change with shipped CRD", replace(requests, endpoint, "", request("masque-system", endpoint, requestSpec("gw-"+strings.Repeat("d", 40)+"."+domain), nil)), "immutable")

	// Drop the request CRD's own rules and pruning so admission alone is
	// shown to enforce the certificate contract, whichever CRD is installed.
	must("", "patch", "crd", "gatewayprovisioningrequests.connect.datumapis.com", "--type=json", "-p",
		`[{"op":"replace","path":"/spec/versions/0/schema/openAPIV3Schema","value":{"type":"object","x-kubernetes-preserve-unknown-fields":true}}]`)
	first, second := strings.Repeat("1", 64), strings.Repeat("2", 64)
	must(encode(request("masque-system", other, certified(requestSpec(hostname), 2, other, first), nil)), "replace", "-f", "-")
	allow("set first certificate reference", replace(requests, endpoint, "", request("masque-system", endpoint, certified(requestSpec(hostname), 1, endpoint, first), nil)))
	fresh := "ce-" + strings.Repeat("d", 40)
	allow("create with certificate reference", create(requests, request("masque-system", fresh, certified(requestSpec(hostname), 1, fresh, first), nil)))
	allow("rotate certificate reference", replace(requests, other, "", request("masque-system", other, certified(requestSpec(hostname), 3, other, second), nil)))
	allow("withdraw certificate reference", replace(requests, other, "", request("masque-system", other, certified(requestSpec(hostname), 3, other, ""), nil)))
	allow("bump revision only", replace(requests, other, "", request("masque-system", other, certified(requestSpec(hostname), 3, other, first), nil)))
	const forward = "Update may change only"
	const contract = "certificate reference must name"
	deny("request hostname change", replace(requests, other, "", request("masque-system", other, certified(requestSpec("gw-"+strings.Repeat("d", 40)+"."+domain), 3, other, first), nil)), forward)
	deny("request location change", replace(requests, other, "", request("masque-system", other, certified(object{"location": "ord", "hostname": hostname}, 3, other, first), nil)), forward)
	deny("revision decreased", replace(requests, other, "", request("masque-system", other, certified(requestSpec(hostname), 1, other, first), nil)), forward)
	deny("revision removed", replace(requests, other, "", request("masque-system", other, requestSpec(hostname), nil)), forward)
	deny("rotation without higher revision", replace(requests, other, "", request("masque-system", other, certified(requestSpec(hostname), 2, other, second), nil)), forward)
	deny("withdrawal without higher revision", replace(requests, other, "", request("masque-system", other, certified(requestSpec(hostname), 2, other, ""), nil)), forward)
	unrevised := requestSpec(hostname)
	unrevised["certificateRef"] = object{"name": endpoint + "-" + first, "revision": first}
	deny("reference without revision", replace(requests, endpoint, "", request("masque-system", endpoint, unrevised, nil)), contract)
	deny("reference to another request's Secret", replace(requests, endpoint, "", request("masque-system", endpoint, certified(requestSpec(hostname), 1, other, first), nil)), contract)
	upper := certified(requestSpec(hostname), 1, endpoint, "")
	upper["certificateRef"] = object{"name": endpoint + "-" + strings.ToUpper(strings.Repeat("a", 64)), "revision": strings.ToUpper(strings.Repeat("a", 64))}
	deny("uppercase certificate digest", replace(requests, endpoint, "", request("masque-system", endpoint, upper, nil)), contract)
	deny("zero revision", replace(requests, endpoint, "", request("masque-system", endpoint, certified(requestSpec(hostname), 0, endpoint, ""), nil)), contract)
	extra := certified(requestSpec(hostname), 1, endpoint, first)
	extra["certificateRef"].(object)["namespace"] = "elsewhere"
	deny("reference with extra field", replace(requests, endpoint, "", request("masque-system", endpoint, extra, nil)), contract)
	unknown := requestSpec(hostname)
	unknown["listener"] = "x"
	deny("request with unknown field", create(requests, request("masque-system", endpoint, unknown, nil)), "GatewayProvisioningRequest must name")

	deny("policy selecting a foreign request", create(policies, policy(policySpec(placement("dfw"), requestSelector(other)))), "PropagationPolicy must place")
	deny("policy selecting a second request", create(policies, policy(policySpec(placement("dfw"), requestSelector(endpoint), requestSelector(other)))), "PropagationPolicy must place")
	deny("policy selecting a ConfigMap", create(policies, policy(policySpec(placement("dfw"), requestSelector(endpoint), object{"apiVersion": "v1", "kind": "ConfigMap", "name": "x"}))), "PropagationPolicy must place")
	deny("policy selecting another endpoint's Secret", create(policies, policy(policySpec(placement("dfw"), requestSelector(endpoint), secretSelector(other+"-"+revision)))), "PropagationPolicy must place")
	deny("policy selecting by label", create(policies, policy(policySpec(placement("dfw"), object{"apiVersion": "v1", "kind": "Secret", "labelSelector": object{}, "name": secretName}, requestSelector(endpoint)))), "PropagationPolicy must place")
	pinned := placement("dfw")
	pinned["clusterAffinity"].(object)["clusterNames"] = []any{"cell-a"}
	deny("policy pinned to a cluster name", create(policies, policy(policySpec(pinned, requestSelector(endpoint)))), "PropagationPolicy must place")
	wide := placement("dfw")
	wide["spreadConstraints"] = []any{object{"spreadByField": "cluster", "minGroups": 1, "maxGroups": 2}}
	deny("policy spreading to two clusters", create(policies, policy(policySpec(wide, requestSelector(endpoint)))), "PropagationPolicy must place")
	unspread := placement("dfw")
	delete(unspread, "spreadConstraints")
	deny("policy without a spread limit", create(policies, policy(policySpec(unspread, requestSelector(endpoint)))), "PropagationPolicy must place")
	extraLabel := placement("dfw")
	extraLabel["clusterAffinity"].(object)["labelSelector"].(object)["matchLabels"].(object)["tenant"] = "x"
	deny("policy with extra cluster label", create(policies, policy(policySpec(extraLabel, requestSelector(endpoint)))), "PropagationPolicy must place")
	deps := policySpec(placement("dfw"), requestSelector(endpoint))
	deps["propagateDeps"] = true
	deny("policy propagating dependencies", create(policies, policy(deps)), "PropagationPolicy must place")
	malformed := policy(policySpec(placement("dfw"), requestSelector(endpoint)))
	malformed["metadata"].(object)["labels"] = object{"propagationpolicy.karmada.io/permanent-id": "chosen-by-caller"}
	deny("policy with non-UUID permanent-id", create(policies, malformed), "may not set labels")
	held := policy(policySpec(placement("dfw"), requestSelector(endpoint)))
	held["metadata"].(object)["finalizers"] = []any{"example.com/hold"}
	deny("policy with a foreign finalizer", create(policies, held), "may not set labels")
	both := policy(policySpec(placement("dfw"), requestSelector(endpoint)))
	both["metadata"].(object)["finalizers"] = []any{"karmada.io/propagation-policy-controller", "example.com/hold"}
	deny("policy with an extra finalizer", create(policies, both), "may not set labels")
	finalized := secret("masque-system", secretName, "kubernetes.io/tls", revision, "first")
	finalized["metadata"].(object)["finalizers"] = []any{"karmada.io/propagation-policy-controller"}
	deny("Secret with a finalizer", create(secrets, finalized), "may not set labels")
	deny("policy moved to another Location", replace(policies, endpoint, "", policy(policySpec(placement("ord"), requestSelector(endpoint)))), "Update may not move")

	deny("Secret of another type", create(secrets, secret("masque-system", secretName, "Opaque", revision, "")), "Endpoint Secret must be")
	deny("Secret named for another revision", create(secrets, secret("masque-system", secretName, "kubernetes.io/tls", strings.Repeat("f", 64), "")), "Endpoint Secret must be")
	deny("Secret outside runtime namespace", create(secrets.in(mapped), secret(mapped, secretName, "kubernetes.io/tls", revision, "")), "Runtime objects must live")
	changed := secret("masque-system", secretName, "kubernetes.io/tls", revision, "")
	changed["data"].(object)["tls.key"] = "b3RoZXI="
	deny("Secret content change", replace(secrets, secretName, "", changed), "gateway demand may not UPDATE /secrets")
	unrelated := meta("v1", "Secret", "masque-system", "registry", object{"type": "kubernetes.io/tls", "data": object{"tls.crt": "Y2VydA==", "tls.key": "a2V5"}})
	must(encode(unrelated), "create", "-f", "-")
	deny("delete unrelated TLS Secret", remove(secrets, "registry", matched), "Endpoint Secret must be")

	deny("namespace outside Milo shape", create(namespaces, namespace("ns-upstream-uid", "cluster-project", nil)), "Namespace must have Milo")
	deny("namespace without routing", create(namespaces, namespace("ns-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "unrouted", nil)), "Namespace must have Milo")
	deny("namespace with finalizer", create(namespaces, namespace("ns-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "cluster-project", object{"finalizers": []any{"example.com/hold"}})), "Namespace must have Milo")
	deny("namespace with owner", create(namespaces, namespace("ns-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "cluster-project", object{"ownerReferences": []any{object{"apiVersion": "v1", "kind": "ConfigMap", "name": "x", "uid": "y"}}})), "Namespace must have Milo")
	deny("placement outside mapped namespace", create(placements.in("masque-system"), meta("connect.datumapis.com/v1alpha1", "ConnectGatewayPlacement", "masque-system", endpoint, object{"spec": object{"gatewayRef": "edge", "locationRef": "dfw"}})), "Runtime objects must live")
	deny("placement with owner", create(placements, gatewayPlacement(object{"ownerReferences": []any{object{"apiVersion": "v1", "kind": "ConfigMap", "name": "x", "uid": "y"}}})), "Gateway placement must be")
	deny("binding outside mapped namespace", create(bindings.in("masque-system"), binding("masque-system", endpoint, "ConnectGatewayPlacement")), "Runtime objects must live")
	deny("binding with foreign controller", create(bindings, binding(mapped, endpoint, "Deployment")), "Network binding must be")
	deny("delete foreign binding", remove(bindings, "foreign", matched), "Delete requires a gateway presence")

	const keyContract = "MASQUEAuthorizedKey must authorize"
	deny("authorized key outside runtime namespace", create(keys.in(mapped), meta("galactic.datumapis.com/v1alpha1", "MASQUEAuthorizedKey", mapped, keyName, object{"spec": keySpec()})), "Runtime objects must live")
	deny("authorized key with request name", create(keys, authorizedKey(endpoint, keySpec(), nil)), keyContract)
	foreignEndpoint := keySpec()
	foreignEndpoint["endpointRef"] = object{"name": other}
	deny("authorized key on another endpoint", create(keys, authorizedKey(keyName, foreignEndpoint, nil)), keyContract)
	upperKey := keySpec()
	upperKey["publicKey"] = strings.ToUpper(publicKey)
	deny("uppercase public key", create(keys, authorizedKey(keyName, upperKey, nil)), keyContract)
	shortKey := keySpec()
	shortKey["publicKey"] = publicKey[:62]
	deny("short public key", create(keys, authorizedKey(keyName, shortKey, nil)), keyContract)
	platformVPC := keySpec()
	platformVPC["vpcRef"] = object{"namespace": "galactic-system", "name": "default-dfw"}
	deny("VPC outside a mapped namespace", create(keys, authorizedKey(keyName, platformVPC, nil)), keyContract)
	unknownField := keySpec()
	unknownField["credential"] = "x"
	deny("authorized key with unknown field", create(keys, authorizedKey(keyName, unknownField, nil)), keyContract)
	manyRoutes := keySpec()
	routes := []any{}
	for index := range 65 {
		routes = append(routes, fmt.Sprintf("fd00:%x::/48", index))
	}
	manyRoutes["routes"] = routes
	deny("authorized key with too many routes", create(keys, authorizedKey(keyName, manyRoutes, nil)), keyContract)
	addressed := keySpec()
	addressed["prefix"], addressed["clientPool"] = "fd20:db8:4c::1:0:0/96", "fd20:db8:4c::2:0:0/96"
	allow("authorized key gaining assigned addresses", replace(keys, keyName, "", authorizedKey(keyName, addressed, object{"annotations": object{nonce: "first"}})))
	unmasked := keySpec()
	unmasked["prefix"], unmasked["clientPool"] = "fd20:db8:4c::1:0:1/96", "fd20:db8:4c::2:0:0/96"
	deny("authorized key with an unmasked prefix", create(keys, authorizedKey(keyName, unmasked, nil)), keyContract)
	prefixOnly := keySpec()
	prefixOnly["prefix"] = "fd20:db8:4c::1:0:0/96"
	deny("authorized key with a prefix and no pool", create(keys, authorizedKey(keyName, prefixOnly, nil)), keyContract)
	widePool := keySpec()
	widePool["prefix"], widePool["clientPool"] = "fd20:db8:4c::1:0:0/96", "fd20:db8:4c::/64"
	deny("authorized key with a pool that is not a /96", create(keys, authorizedKey(keyName, widePool, nil)), keyContract)
	samePool := keySpec()
	samePool["prefix"], samePool["clientPool"] = "fd20:db8:4c::1:0:0/96", "fd20:db8:4c::1:0:0/96"
	deny("authorized key whose pool is its prefix", create(keys, authorizedKey(keyName, samePool, nil)), keyContract)
	direction := func(name, action string, match object) object {
		return object{"rules": []any{object{"name": name, "action": action, "match": match}}}
	}
	private := object{"path": "Private"}
	ruled := keySpec()
	ruled["prefix"], ruled["clientPool"] = "fd20:db8:4c::1:0:0/96", "fd20:db8:4c::2:0:0/96"
	ruled["trafficPolicy"] = object{"ingress": direction("allow-private", "Allow", private), "egress": direction("allow-private", "Allow", private)}
	allow("authorized key gaining the private traffic policy", replace(keys, keyName, "", authorizedKey(keyName, ruled, object{"annotations": object{nonce: "first"}})))
	for name, policy := range map[string]object{
		"one direction":      {"egress": direction("allow-private", "Allow", private)},
		"a public path":      {"ingress": direction("allow-private", "Allow", private), "egress": direction("allow-private", "Allow", object{"path": "PublicNAT"})},
		"an unmatched allow": {"ingress": direction("allow-private", "Allow", private), "egress": object{"rules": []any{object{"name": "allow-private", "action": "Allow"}}}},
		"a second rule":      {"ingress": direction("allow-private", "Allow", private), "egress": object{"rules": []any{object{"name": "allow-private", "action": "Allow", "match": private}, object{"name": "more", "action": "Allow", "match": private}}}},
		"a wider match":      {"ingress": direction("allow-private", "Allow", private), "egress": direction("allow-private", "Allow", object{"path": "Private", "protocol": "TCP"})},
		"another direction":  {"ingress": direction("allow-private", "Allow", private), "egress": direction("allow-private", "Allow", private), "other": direction("allow-private", "Allow", private)},
	} {
		spec := keySpec()
		spec["trafficPolicy"] = policy
		deny("authorized key with a traffic policy of "+name, create(keys, authorizedKey(keyName+"0", spec, nil)), keyContract)
	}
	stringEnabled := keySpec()
	stringEnabled["enabled"] = "true"
	deny("authorized key with non-boolean enabled", create(keys, authorizedKey(keyName, stringEnabled, nil)), keyContract)
	deny("authorized key with labels", create(keys, authorizedKey(keyName, keySpec(), object{"labels": object{"team": "x"}})), "may not set labels")
	deny("authorized key with finalizer", create(keys, authorizedKey(keyName, keySpec(), object{"finalizers": []any{"example.com/hold"}})), "may not set labels")
	deny("authorized key with owner", create(keys, authorizedKey(keyName, keySpec(), object{"ownerReferences": []any{object{"apiVersion": "v1", "kind": "ConfigMap", "name": "x", "uid": "y"}}})), "may not set labels")
	deny("authorized key with foreign annotation", create(keys, authorizedKey(keyName, keySpec(), object{"annotations": object{"work.karmada.io/conflict-resolution": "overwrite"}})), "may not set labels")
	const place = "PropagationPolicy must place"
	deny("key policy selecting another key", create(policies, keyPolicy(keyName, policySpec(placement("dfw"), keySelector(endpoint+"-"+strings.Repeat("e", 32))))), place)
	deny("key policy selecting a request", create(policies, keyPolicy(keyName, policySpec(placement("dfw"), requestSelector(endpoint)))), place)
	deny("key policy selecting two objects", create(policies, keyPolicy(keyName, policySpec(placement("dfw"), keySelector(keyName), secretSelector(secretName)))), place)
	deny("request policy selecting a key", create(policies, policy(policySpec(placement("dfw"), requestSelector(endpoint), keySelector(keyName)))), place)
	deny("key policy spreading to two clusters", create(policies, keyPolicy(keyName, policySpec(wide, keySelector(keyName)))), place)
}
