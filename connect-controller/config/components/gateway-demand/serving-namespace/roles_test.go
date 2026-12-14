package servingnamespace_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// The serving namespace's Role holds the only Secret rights the hub identity
// has there: no update, list or watch, which would return every private key.
func TestServingNamespaceManifests(t *testing.T) {
	data, err := os.ReadFile("namespace.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var namespace corev1.Namespace
	if err := yaml.UnmarshalStrict(data, &namespace); err != nil {
		t.Fatal(err)
	}
	if namespace.Labels["namespace.karmada.io/skip-auto-propagation"] != "true" {
		t.Fatalf("the namespace may be propagated to members: %v", namespace.Labels)
	}
	data, err = os.ReadFile("rbac.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var role rbac.Role
	if err := yaml.Unmarshal([]byte(strings.SplitN(string(data), "\n---\n", 2)[0]), &role); err != nil {
		t.Fatal(err)
	}
	if role.Namespace != namespace.Name {
		t.Fatalf("Role is in %q, not the serving namespace %q", role.Namespace, namespace.Name)
	}
	rule := func(group, resource string, verbs ...string) rbac.PolicyRule {
		return rbac.PolicyRule{APIGroups: []string{group}, Resources: []string{resource}, Verbs: verbs}
	}
	if !reflect.DeepEqual(role.Rules, []rbac.PolicyRule{
		rule("", "secrets", "get", "create", "delete"),
		rule("policy.karmada.io", "propagationpolicies", "get", "list", "watch", "create", "update", "delete"),
		rule("connect.datumapis.com", "gatewayprovisioningrequests", "list", "watch"),
		rule("galactic.datumapis.com", "masqueauthorizedkeys", "list", "watch"),
		rule("work.karmada.io", "resourcebindings", "list", "watch"),
	}) {
		t.Fatalf("unexpected serving permissions: %+v", role.Rules)
	}
}
