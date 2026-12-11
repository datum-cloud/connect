package config_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	admission "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

func TestManagedAdmissionDirectAPI(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must provide real envtest assets for managed admission")
		}
		t.Skip("real API requires KUBEBUILDER_ASSETS")
	}
	environment := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("base", "crd", "bases"), filepath.Join("components", "gateway-demand", "gatewayprovisioningrequests.yaml")}}
	config, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	})
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{connect.AddToScheme, corev1.AddToScheme, admission.AddToScheme, rbacv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	admin, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "admission-test-only"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"connect.datumapis.com"}, Resources: []string{"*"}, Verbs: []string{"*"}}}}); err != nil {
		t.Fatal(err)
	}
	if err := admin.Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "admission-test-only"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "admission-test-only"}, Subjects: []rbacv1.Subject{{Kind: "Group", APIGroup: rbacv1.GroupName, Name: "admission-test-only"}}}); err != nil {
		t.Fatal(err)
	}
	for _, namespace := range []string{"service", "other"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}); err != nil {
			t.Fatal(err)
		}
	}
	policy := &admission.ValidatingAdmissionPolicy{}
	binding := &admission.ValidatingAdmissionPolicyBinding{}
	for file, object := range map[string]client.Object{"policy.yaml": policy, "binding.yaml": binding} {
		encoded, err := os.ReadFile(filepath.Join("components", "managed-endpoints", "admission", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(encoded, object); err != nil {
			t.Fatal(err)
		}
		if err := admin.Create(ctx, object); err != nil {
			t.Fatal(err)
		}
	}
	endpoint := func(name, namespace string) *connect.ConnectEndpoint {
		return &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: map[string]string{"iam.miloapis.com/parent-name": "service-project"}}, Spec: connect.ConnectEndpointSpec{CustomerProjectUID: "customer", CustomerProject: "service-project", GatewayUID: "gateway", GatewayNamespace: "default", GatewayName: "gateway", Metro: "central", Hostname: name + ".example.test", Lifecycle: "Active"}}
	}
	extra := func(project string) map[string][]string {
		return map[string][]string{"iam.miloapis.com/parent-type": {"Project"}, "iam.miloapis.com/parent-name": {project}, "iam.miloapis.com/parent-api-group": {"resourcemanager.miloapis.com"}}
	}
	actor := func(username, uid string, context map[string][]string) client.Client {
		copy := rest.CopyConfig(config)
		copy.Impersonate = rest.ImpersonationConfig{UserName: username, UID: uid, Groups: []string{"admission-test-only"}, Extra: context}
		result, err := client.New(copy, client.Options{Scheme: scheme})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	writer := actor("controller@service-project.identity.miloapis.com", "writer-incarnation", extra("service-project"))
	t.Run("cell capacity admission", func(t *testing.T) {
		testCellCapacityAdmission(t, admin, func(username string) client.Client { return actor(username, "", nil) })
	})
	t.Run("policy label admission", func(t *testing.T) {
		testPolicyLabelAdmission(t, admin, func(username, group string) client.Client {
			copy := rest.CopyConfig(config)
			copy.Impersonate = rest.ImpersonationConfig{UserName: username, Groups: []string{group}}
			result, err := client.New(copy, client.Options{Scheme: scheme})
			if err != nil {
				t.Fatal(err)
			}
			return result
		})
	})
	denied := func(err error) bool {
		return err != nil && (apierrors.IsForbidden(err) || apierrors.IsInvalid(err)) && strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'connect-managed-service-scope'")
	}
	await := func(check func() bool) {
		t.Helper()
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 15*time.Second, true, func(context.Context) (bool, error) { return check(), nil }); err != nil {
			t.Fatal("admission did not converge", err)
		}
	}
	await(func() bool {
		err := writer.Create(ctx, endpoint("default-denied", "service"), client.DryRunAll)
		if !denied(err) {
			t.Logf("default-deny admission pending: %v", err)
		}
		return denied(err)
	})
	if err := admin.Get(ctx, client.ObjectKeyFromObject(policy), policy); err != nil {
		t.Fatal(err)
	}
	for index, variable := range policy.Spec.Variables {
		switch variable.Name {
		case "serviceProject":
			policy.Spec.Variables[index].Expression = "'service-project'"
		case "serviceNamespace":
			policy.Spec.Variables[index].Expression = "'service'"
		case "writer":
			policy.Spec.Variables[index].Expression = "'controller@service-project.identity.miloapis.com'"
		case "writerUID":
			policy.Spec.Variables[index].Expression = "'writer-incarnation'"
		}
	}
	if err := admin.Update(ctx, policy); err != nil {
		t.Fatal(err)
	}
	await(func() bool {
		err := writer.Create(ctx, endpoint("allowed-dry-run", "service"), client.DryRunAll)
		if err != nil {
			t.Logf("authorized admission pending: %v", err)
		}
		return err == nil
	})
	reservation := endpoint("reservation", "service")
	if err := writer.Create(ctx, reservation); err != nil {
		t.Fatal(err)
	}
	grant := &connect.ConnectGrant{ObjectMeta: metav1.ObjectMeta{Name: "grant", Namespace: "service"}, Spec: connect.ConnectGrantSpec{NetworkName: "network", NetworkUID: "network", VPC: connect.EndpointVPCReference{Namespace: "vpcs", Name: "network", UID: "vpc"}, EndpointName: reservation.Name, EndpointUID: string(reservation.UID), BindingName: "binding", BindingUID: "binding", PolicyRevision: "policy", ConnectorID: "connector", Cell: "central"}}
	if err := writer.Create(ctx, grant); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"customer-writer", "recreated-writer", "missing-uid", "other-project", "missing-context", "ambiguous-project", "ambiguous-kind", "wrong-kind", "missing-group", "wrong-group", "ambiguous-group", "wrong-namespace"} {
		t.Run(scenario, func(t *testing.T) {
			username, uid, namespace, values := "controller@service-project.identity.miloapis.com", "writer-incarnation", "service", extra("service-project")
			switch scenario {
			case "customer-writer":
				username = "customer"
			case "recreated-writer":
				uid = "replacement-incarnation"
			case "missing-uid":
				uid = ""
			case "other-project":
				values = extra("customer-project")
			case "missing-context":
				values = nil
			case "ambiguous-project":
				values["iam.miloapis.com/parent-name"] = []string{"service-project", "customer-project"}
			case "ambiguous-kind":
				values["iam.miloapis.com/parent-type"] = []string{"Project", "Project"}
			case "wrong-kind":
				values["iam.miloapis.com/parent-type"] = []string{"Organization"}
			case "missing-group":
				delete(values, "iam.miloapis.com/parent-api-group")
			case "wrong-group":
				values["iam.miloapis.com/parent-api-group"] = []string{"other.example"}
			case "ambiguous-group":
				values["iam.miloapis.com/parent-api-group"] = []string{"resourcemanager.miloapis.com", "other.example"}
			case "wrong-namespace":
				namespace = "other"
			}
			requester := actor(username, uid, values)
			for _, options := range [][]client.CreateOption{nil, {client.DryRunAll}} {
				if err := requester.Create(ctx, endpoint("spoofed", namespace), options...); !denied(err) {
					t.Fatalf("unauthorized create: %v", err)
				}
				copy := grant.DeepCopy()
				copy.Name = "spoofed"
				copy.Namespace = namespace
				copy.ResourceVersion = ""
				copy.UID = ""
				if err := requester.Create(ctx, copy, options...); !denied(err) {
					t.Fatalf("unauthorized grant create: %v", err)
				}
			}
			if scenario != "wrong-namespace" {
				copy := reservation.DeepCopy()
				copy.Spec.Lifecycle = "Deleting"
				if err := requester.Update(ctx, copy); !denied(err) {
					t.Fatalf("unauthorized update: %v", err)
				}
				if err := requester.Status().Update(ctx, copy); !denied(err) {
					t.Fatalf("unauthorized status: %v", err)
				}
				if err := requester.Status().Update(ctx, grant.DeepCopy()); !denied(err) {
					t.Fatalf("unauthorized grant status: %v", err)
				}
				if err := requester.Update(ctx, grant.DeepCopy(), client.DryRunAll); !denied(err) {
					t.Fatalf("unauthorized grant update dry-run: %v", err)
				}
				for _, object := range []client.Object{reservation.DeepCopy(), grant.DeepCopy()} {
					if err := requester.Patch(ctx, object, client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"iam.miloapis.com/parent-name":"service-project"}}}`))); !denied(err) {
						t.Fatalf("unauthorized patch: %v", err)
					}
					if err := requester.Status().Update(ctx, object, client.DryRunAll); !denied(err) {
						t.Fatalf("unauthorized status dry-run: %v", err)
					}
				}
			}
		})
	}
	reservation.Spec.Lifecycle = "Deleting"
	if err := writer.Update(ctx, reservation); err != nil {
		t.Fatal(err)
	}
	reservation.Status.CleanupStep = "Done"
	if err := writer.Status().Update(ctx, reservation); err != nil {
		t.Fatal(err)
	}
	reservation.Spec.Lifecycle = "Retired"
	if err := writer.Update(ctx, reservation); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"Active", "Retiring", "Retired"} {
		grant.Status.State = state
		if err := writer.Status().Update(ctx, grant); err != nil {
			t.Fatal(err)
		}
	}
	for _, object := range []client.Object{reservation, grant} {
		if err := writer.Delete(ctx, object); !denied(err) {
			t.Fatalf("tombstone delete accepted: %v", err)
		}
		if err := writer.DeleteAllOf(ctx, object, client.InNamespace("service")); !denied(err) {
			t.Fatalf("collection delete accepted: %v", err)
		}
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(policy), policy); err != nil {
		t.Fatal(err)
	}
	policy.Spec.Variables[2].Expression = "request.userInfo.extra['unavailable-guard-configuration'][0]"
	if err := admin.Update(ctx, policy); err != nil {
		t.Fatal(err)
	}
	await(func() bool {
		return denied(writer.Create(ctx, endpoint("guard-failed", "service"), client.DryRunAll))
	})
}

// testPolicyLabelAdmission checks that update on a ConnectGateway or Connector
// does not reach its policy.connect.datum.net/* labels: adding, changing or
// removing one needs updatepolicylabels on the object.
func testPolicyLabelAdmission(t *testing.T, admin client.Client, actor func(username, group string) client.Client) {
	ctx := t.Context()
	encoded, err := os.ReadFile(filepath.Join("components", "policy-labels", "admission.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, manifest := range strings.Split(string(encoded), "\n---\n") {
		resource := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(manifest), &resource.Object); err != nil {
			t.Fatal(err)
		}
		if err := admin.Create(ctx, resource); err != nil {
			t.Fatal(err)
		}
	}
	for group, extra := range map[string][]string{"policy-label-editor": nil, "policy-label-admin": {"updatepolicylabels"}} {
		verbs := append([]string{"get", "list", "create", "update", "patch"}, extra...)
		role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: group}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{"connect.datumapis.com"}, Resources: []string{"connectgateways", "connectors"}, Verbs: verbs}}}
		if err := admin.Create(ctx, role); err != nil {
			t.Fatal(err)
		}
		binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: group}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: group}, Subjects: []rbacv1.Subject{{Kind: "Group", APIGroup: rbacv1.GroupName, Name: group}}}
		if err := admin.Create(ctx, binding); err != nil {
			t.Fatal(err)
		}
	}
	editor := actor("device", "policy-label-editor")
	administrator := actor("administrator", "policy-label-admin")
	denied := func(err error) bool {
		return (apierrors.IsForbidden(err) || apierrors.IsInvalid(err)) && strings.Contains(err.Error(), "connect-policy-labels")
	}
	const policyLabel = "policy.connect.datum.net/default-gateway"
	objects := map[string]client.Object{
		"gateway":   &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: "labelled", Namespace: "other", Labels: map[string]string{"team": "network"}}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1", NetworkRef: "network", Placement: &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "central"}}}}},
		"connector": &connect.Connector{ObjectMeta: metav1.ObjectMeta{Name: "labelled", Namespace: "other", Labels: map[string]string{"team": "network"}}, Spec: connect.ConnectorSpec{ClassRef: "class", PublicKey: strings.Repeat("a", 64)}},
	}
	for kind, object := range objects {
		t.Run(kind, func(t *testing.T) {
			labelled := object.DeepCopyObject().(client.Object)
			labelled.SetLabels(map[string]string{policyLabel: "true"})
			if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 15*time.Second, true, func(context.Context) (bool, error) {
				return denied(editor.Create(ctx, labelled.DeepCopyObject().(client.Object), client.DryRunAll)), nil
			}); err != nil {
				t.Fatal("editor create with a policy label was not refused", err)
			}
			if err := administrator.Create(ctx, labelled.DeepCopyObject().(client.Object), client.DryRunAll); err != nil {
				t.Fatalf("administrator create with a policy label: %v", err)
			}
			if err := editor.Create(ctx, object); err != nil {
				t.Fatalf("editor create without a policy label: %v", err)
			}
			patch := func(requester client.Client, labels string) error {
				return requester.Patch(ctx, object.DeepCopyObject().(client.Object), client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":`+labels+`}}`)))
			}
			steps := []struct {
				name      string
				requester client.Client
				labels    string
				refused   bool
			}{
				{"editor adds a policy label", editor, `{"` + policyLabel + `":"true"}`, true},
				{"editor changes another label", editor, `{"team":"edge"}`, false},
				{"administrator adds a policy label", administrator, `{"` + policyLabel + `":"true"}`, false},
				{"editor resends an unchanged policy label", editor, `{"` + policyLabel + `":"true","team":"edge"}`, false},
				{"editor changes a policy label", editor, `{"` + policyLabel + `":"false"}`, true},
				{"editor removes a policy label", editor, `{"` + policyLabel + `":null}`, true},
				{"editor changes another label beside a policy label", editor, `{"team":"core"}`, false},
				{"administrator removes a policy label", administrator, `{"` + policyLabel + `":null}`, false},
			}
			for _, step := range steps {
				err := patch(step.requester, step.labels)
				if step.refused && !denied(err) {
					t.Fatalf("%s: want refusal from connect-policy-labels, got %v", step.name, err)
				}
				if !step.refused && err != nil {
					t.Fatalf("%s: %v", step.name, err)
				}
			}
		})
	}
}

func testCellCapacityAdmission(t *testing.T, admin client.Client, actor func(string) client.Client) {
	ctx := t.Context()
	encoded, err := os.ReadFile(filepath.Join("components", "cell-capacity", "admission.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, manifest := range strings.Split(string(encoded), "\n---\n") {
		resource := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(manifest), &resource.Object); err != nil {
			t.Fatal(err)
		}
		if err := admin.Create(ctx, resource); err != nil {
			t.Fatal(err)
		}
	}
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "masque-system"}}
	if err := admin.Create(ctx, namespace); err != nil {
		t.Fatal(err)
	}
	request := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "connect.datumapis.com/v1alpha1", "kind": "GatewayProvisioningRequest", "metadata": map[string]any{"name": "sample", "namespace": namespace.Name}, "spec": map[string]any{"location": "central", "hostname": "test.example"}}}
	cleanup := actor("system:serviceaccount:kube-system:namespace-controller")
	delivery := actor("system:serviceaccount:karmada-agent-system:karmada-agent")
	observer := actor("system:serviceaccount:masque-system:connect-cell-capacity")
	operator := actor("drain-operator")
	denied := func(err error) bool {
		return apierrors.IsInvalid(err) && strings.Contains(err.Error(), "connect-cell-demand") || apierrors.IsForbidden(err) && strings.Contains(err.Error(), "connect-cell-demand")
	}
	if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 15*time.Second, true, func(context.Context) (bool, error) {
		return denied(cleanup.Create(ctx, request.DeepCopy(), client.DryRunAll)), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := delivery.Create(ctx, request); err != nil {
		t.Fatal(err)
	}
	request.SetLabels(map[string]string{"test": "changed"})
	request.Object["status"] = map[string]any{"phase": "Pending", "observedRequestUID": string(request.GetUID()), "observedGeneration": int64(1), "observedAt": time.Now().UTC().Format(time.RFC3339)}
	for _, identity := range []client.Client{cleanup, operator, observer} {
		if err := identity.Delete(ctx, request, client.DryRunAll); !denied(err) {
			t.Fatalf("active delete: %v", err)
		}
		if err := identity.Update(ctx, request.DeepCopy(), client.DryRunAll); !denied(err) {
			t.Fatalf("main resource update: %v", err)
		}
	}
	for _, identity := range []client.Client{cleanup, operator, delivery} {
		if err := identity.Status().Update(ctx, request.DeepCopy(), client.DryRunAll); !denied(err) {
			t.Fatalf("status update: %v", err)
		}
	}
	if err := observer.Status().Update(ctx, request.DeepCopy(), client.DryRunAll); err != nil {
		t.Fatal(err)
	}
	if err := delivery.Delete(ctx, request, client.DryRunAll); err != nil {
		t.Fatal(err)
	}
	if err := admin.Delete(ctx, namespace); err != nil {
		t.Fatal(err)
	}
	if err := operator.Delete(ctx, request, client.DryRunAll); !denied(err) {
		t.Fatalf("operator during termination: %v", err)
	}
	if err := cleanup.Delete(ctx, request, client.DryRunAll); err != nil {
		t.Fatal(err)
	}
	if err := cleanup.DeleteAllOf(ctx, request, client.InNamespace(namespace.Name)); err != nil {
		t.Fatal(err)
	}
	if err := admin.Get(ctx, client.ObjectKeyFromObject(request), request); !apierrors.IsNotFound(err) {
		t.Fatalf("collection cleanup: %v", err)
	}
}
