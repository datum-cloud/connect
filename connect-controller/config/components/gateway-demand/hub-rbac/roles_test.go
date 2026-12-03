package hubrbac_test

import (
	"os"
	"reflect"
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
		rule("connect.datumapis.com", "connectgatewayplacements", "get", "create", "delete"),
		rule("networking.datumapis.com", "networkbindings", "list", "watch", "create", "delete"),
	}) {
		t.Fatalf("unexpected mapped presence permissions: %+v", presence)
	}
	var runtime rbac.Role
	read("runtime.yaml", &runtime)
	if runtime.Kind != "Role" || runtime.Namespace != "masque-system" || !reflect.DeepEqual(runtime.Rules, []rbac.PolicyRule{
		rule("connect.datumapis.com", "gatewayprovisioningrequests", "get", "create", "update", "delete"),
		rule("policy.karmada.io", "propagationpolicies", "get", "create", "update", "delete"),
		rule("", "secrets", "get", "create", "update", "delete"),
	}) {
		t.Fatalf("unexpected runtime permissions: %+v", runtime)
	}
}
