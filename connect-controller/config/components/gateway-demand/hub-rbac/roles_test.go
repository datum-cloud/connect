package hubrbac_test

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	rbac "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

func TestDemandHubRoles(t *testing.T) {
	rule := func(group, resource string, verbs ...string) rbac.PolicyRule {
		return rbac.PolicyRule{APIGroups: []string{group}, Resources: []string{resource}, Verbs: verbs}
	}
	read := func(path string, role any) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.UnmarshalStrict(data, role); err != nil {
			t.Fatal(err)
		}
	}
	var presence rbac.ClusterRole
	read("presence.yaml", &presence)
	if presence.Kind != "ClusterRole" || presence.AggregationRule != nil || !reflect.DeepEqual(presence.Rules, []rbac.PolicyRule{
		rule("", "namespaces", "get", "create"),
		rule("connect.datumapis.com", "connectgatewayplacements", "get", "list", "watch", "create", "delete"),
		rule("networking.datumapis.com", "networkbindings", "list", "watch", "create", "delete"),
	}) {
		t.Fatalf("unexpected mapped presence permissions: %+v", presence)
	}
	var runtime rbac.Role
	read("runtime.yaml", &runtime)
	if runtime.Kind != "Role" || runtime.Namespace != "masque-system" || !reflect.DeepEqual(runtime.Rules, []rbac.PolicyRule{
		rule("connect.datumapis.com", "gatewayprovisioningrequests", "get", "list", "watch", "create", "update", "delete"),
		rule("policy.karmada.io", "propagationpolicies", "get", "list", "watch", "create", "update", "delete"),
		rule("", "secrets", "get", "create", "delete"),
		rule("galactic.datumapis.com", "masqueauthorizedkeys", "get", "list", "watch", "create", "update", "delete"),
		rule("work.karmada.io", "resourcebindings", "list", "watch"),
		rule("galactic.datumapis.com", "networkworkloadidentities", "get", "list", "watch", "create", "update", "delete"),
	}) {
		t.Fatalf("unexpected runtime permissions: %+v", runtime)
	}
	// Works embed every propagated manifest, including private keys, so the
	// demand identity reads member status only from its own bindings.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var manifests []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".yaml") {
			manifests = append(manifests, entry.Name())
		}
	}
	if !slices.Equal(manifests, []string{"kustomization.yaml", "presence.yaml", "runtime.yaml"}) {
		t.Fatalf("unexpected hub roles: %v", manifests)
	}
}
