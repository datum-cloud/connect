package v1alpha1

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

func TestEndpointCRDSchema(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("set KUBEBUILDER_ASSETS to run real API schema validation")
	}
	environment := &envtest.Environment{}
	for _, plural := range []string{"connectendpoints", "connectgrants", "connectgateways", "connectnetworkbindings"} {
		encoded, err := os.ReadFile(filepath.Join("..", "..", "config", "base", "crd", "bases", "connect.datumapis.com_"+plural+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		crd := &apiextensionsv1.CustomResourceDefinition{}
		if err := yaml.Unmarshal(encoded, crd); err != nil {
			t.Fatal(err)
		}
		environment.CRDs = append(environment.CRDs, crd)
	}
	encoded, err := os.ReadFile(filepath.Join("..", "..", "config", "components", "gateway-demand", "gatewayprovisioningrequests.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var requestCRD apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(encoded, &requestCRD); err != nil {
		t.Fatal(err)
	}
	environment.CRDs = append(environment.CRDs, &requestCRD)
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
	_ = corev1.AddToScheme(scheme)
	_ = AddToScheme(scheme)
	project, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := project.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "service"}}); err != nil {
		t.Fatal(err)
	}
	request := &unstructured.Unstructured{Object: map[string]interface{}{"apiVersion": GroupVersion.String(), "kind": "GatewayProvisioningRequest", "metadata": map[string]interface{}{"namespace": "service", "name": "opaque"}, "spec": map[string]interface{}{"location": "east", "hostname": "opaque.example.test"}}}
	if err := project.Create(ctx, request); err != nil {
		t.Fatal(err)
	}
	status := map[string]interface{}{"observedGeneration": int64(1), "observedRequestUID": string(request.GetUID()), "observedAt": "2026-12-02T12:00:00Z", "phase": "Pending"}
	request.Object["status"] = status
	if err := project.Status().Update(ctx, request); err != nil {
		t.Fatal(err)
	}
	request.Object["status"].(map[string]interface{})["phase"] = "CapacityVerified"
	if err := project.Status().Update(ctx, request); !apierrors.IsInvalid(err) {
		t.Fatal("accepted capacity without evidence", err)
	}
	verifyServingContract(ctx, t, project, request)
	gateway := &ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: "shared"}, Spec: ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{}}}}
	if err := project.Create(ctx, gateway); err != nil {
		t.Fatal("network-independent gateway rejected", err)
	}
	legacy := &ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: "legacy"}, Spec: ConnectGatewaySpec{ContractVersion: "legacy-v1", GatewayClassRef: "class", LocationRef: "location", Routes: []string{"fd00::/48"}}}
	if err := project.Create(ctx, legacy); !apierrors.IsInvalid(err) {
		t.Fatal("legacy gateway lost required network scope", err)
	}
	// A hand-written managed gateway that leaves out contractVersion is
	// defaulted to legacy-v1. The refusal has to name the value it needs.
	unversioned := &ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: "unversioned"}, Spec: ConnectGatewaySpec{NetworkRef: "one", Placement: &ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{}}}}
	err = project.Create(ctx, unversioned)
	if !apierrors.IsInvalid(err) {
		t.Fatal("gateway without a contract version or legacy fields accepted", err)
	}
	for _, want := range []string{"the default when contractVersion is left out", "sets contractVersion to managed-network-v1 with placement instead"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal does not say %q: %v", want, err)
		}
	}
	binding := &ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: "one"}, Spec: ConnectNetworkBindingSpec{GatewayRef: "shared", ConnectorRef: "laptop", NetworkRef: "one"}}
	if err := project.Create(ctx, binding); err != nil {
		t.Fatal(err)
	}
	intent := &ConnectResolverIntent{Project: "project", Network: "one", Binding: binding.Name, PolicyRevision: "revision", VPCSelector: "namespace/vpc", Authority: "gateway.example", Host: "fd53::53/128", Suffix: "example.internal"}
	binding.Status.NetworkPlan = &ConnectNetworkPlanSummary{ResolverIntent: intent}
	if err := project.Status().Update(ctx, binding); err != nil {
		t.Fatal(err)
	}
	var stored ConnectNetworkBinding
	if err := project.Get(ctx, client.ObjectKeyFromObject(binding), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.NetworkPlan == nil {
		t.Fatal("missing network plan after schema round trip")
	}
	if got := stored.Status.NetworkPlan.ResolverIntent; !equality.Semantic.DeepEqual(got, intent) {
		t.Fatalf("resolver intent schema round trip: got %+v, want %+v", got, intent)
	}
	binding.Spec.NetworkRef = "two"
	if err := project.Update(ctx, binding); !apierrors.IsInvalid(err) {
		t.Fatal("binding silently changed network scope", err)
	}
	endpoint := &ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: "reservation"}, Spec: ConnectEndpointSpec{CustomerProjectUID: "project-uid", GatewayUID: "gateway-uid", Metro: "dfw", Hostname: "reservation.example.test", CustomerProject: "customer", GatewayNamespace: "default", GatewayName: "gateway", Lifecycle: "Active"}}
	if err := project.Create(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	endpoint.Status = ConnectEndpointStatus{Phase: "Active", Ready: true, DeliveredSecrets: []string{"old-secret"}, DeliveryReceipts: []EndpointDeliveryReceipt{{APIVersion: "v1", Kind: "Secret", Namespace: "masque", Name: "old-secret", UID: "secret-uid", ContentDigest: "digest"}}}
	if err := project.Status().Update(ctx, endpoint); err != nil {
		t.Fatal("legacy migration state pruned or rejected", err)
	}
	if err := project.Get(ctx, client.ObjectKeyFromObject(endpoint), endpoint); err != nil || len(endpoint.Status.DeliveredSecrets) != 1 || endpoint.Status.DeliveryReceipts[0].UID != "secret-uid" {
		t.Fatal("schema lost durable legacy receipt", err)
	}
	endpoint.Status.Phase, endpoint.Status.Ready = "", false
	endpoint.Status.DeliveredSecrets = nil
	endpoint.Status.DeliveryReceipts[0].State = "Created"
	endpoint.Status.DeliveryReceipts = append(endpoint.Status.DeliveryReceipts, EndpointDeliveryReceipt{State: "Planned", APIVersion: "connect.datumapis.com/v1alpha1", Kind: "GatewayProvisioningRequest", Namespace: "runtime", Name: "request", ContentDigest: "digest", AttemptNonce: "test-attempt"})
	endpoint.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: "MigrationPending", Message: "verification required", LastTransitionTime: metav1.Now(), ObservedGeneration: endpoint.Generation}}
	if err := project.Status().Update(ctx, endpoint); err != nil {
		t.Fatal("condition/inventory migration rejected", err)
	}
	if err := project.Get(ctx, client.ObjectKeyFromObject(endpoint), endpoint); err != nil || len(endpoint.Status.DeliveryReceipts) != 2 || endpoint.Status.DeliveryReceipts[1].AttemptNonce != "test-attempt" {
		t.Fatal("schema lost planned attempt nonce", err)
	}
	grant := &ConnectGrant{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: "grant"}, Spec: ConnectGrantSpec{NetworkName: "network", NetworkUID: "network-uid", VPC: EndpointVPCReference{Namespace: "vpcs", Name: "network", UID: "vpc-uid"}, EndpointName: endpoint.Name, EndpointUID: string(endpoint.UID), BindingName: "one", BindingUID: "binding-uid", PolicyRevision: "policy", ConnectorID: "connector", Cell: "cell"}}
	if err := project.Create(ctx, grant); err != nil {
		t.Fatal(err)
	}
	grant.Status.Retiring = true
	if err := project.Status().Update(ctx, grant); err != nil {
		t.Fatal(err)
	}
	grant.Status = ConnectGrantStatus{State: "Retiring"}
	if err := project.Status().Update(ctx, grant); err != nil {
		t.Fatal("legacy revocation conversion rejected", err)
	}
	invalid := grant.DeepCopy()
	invalid.Status.State = "Active"
	if err := project.Status().Update(ctx, invalid); !apierrors.IsInvalid(err) {
		t.Fatal("retiring grant reactivated", err)
	}
	grant.Status.State = "Retired"
	if err := project.Status().Update(ctx, grant); err != nil {
		t.Fatal(err)
	}
	invalid = grant.DeepCopy()
	invalid.Status.State = "Retiring"
	if err := project.Status().Update(ctx, invalid); !apierrors.IsInvalid(err) {
		t.Fatal("retired grant tombstone reset", err)
	}
	invalid = grant.DeepCopy()
	invalid.Status = ConnectGrantStatus{}
	if err := project.Status().Update(ctx, invalid); !apierrors.IsInvalid(err) {
		t.Fatal("retired grant state erased", err)
	}
	endpoint.Spec.Assignment = EndpointAssignment{Cell: "cell", Provider: "provider", Frontend: "cell.example.test"}
	if err := project.Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ConnectEndpoint){"identity": func(value *ConnectEndpoint) { value.Spec.GatewayUID = "other" }, "cell": func(value *ConnectEndpoint) { value.Spec.Assignment.Cell = "other" }, "hostname": func(value *ConnectEndpoint) { value.Spec.Hostname = "other.example.test" }, "listener-migration": func(value *ConnectEndpoint) { value.Spec.Assignment.ListenerRef.UID = "listener-uid" }, "provider-incarnation": func(value *ConnectEndpoint) { value.Spec.Assignment.ProviderUID = "provider-uid" }, "vip": func(value *ConnectEndpoint) { value.Spec.Assignment.Addresses.IPv4 = "192.0.2.10" }} {
		t.Run(name, func(t *testing.T) {
			modified := endpoint.DeepCopy()
			mutate(modified)
			if err := project.Update(ctx, modified); !apierrors.IsInvalid(err) {
				t.Fatal("immutable identity accepted", err)
			}
		})
	}
	// A stale assignment is replaced by clearing it, then setting the new one.
	assigned := endpoint.Spec.Assignment
	endpoint.Spec.Assignment = EndpointAssignment{}
	if err := project.Update(ctx, endpoint); err != nil {
		t.Fatal("clearing a stale assignment rejected", err)
	}
	assigned.Cell = "other"
	endpoint.Spec.Assignment = assigned
	if err := project.Update(ctx, endpoint); err != nil {
		t.Fatal("reassignment after clearing rejected", err)
	}
	endpoint.Spec.Lifecycle = "Deleting"
	if err := project.Update(ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	endpoint.Spec.Lifecycle = "Active"
	if err := project.Update(ctx, endpoint); !apierrors.IsInvalid(err) {
		t.Fatal("resurrection accepted", err)
	}
}

func verifyServingContract(ctx context.Context, t *testing.T, project client.Client, request *unstructured.Unstructured) {
	t.Helper()
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := project.Get(ctx, client.ObjectKeyFromObject(request), request); err != nil {
		t.Fatal(err)
	}
	update := func(mutate func(spec map[string]any)) error {
		t.Helper()
		candidate := request.DeepCopy()
		mutate(candidate.Object["spec"].(map[string]any))
		return project.Update(ctx, candidate, client.DryRunAll)
	}
	reference := func(revision string) map[string]any {
		return map[string]any{"name": request.GetName() + "-" + revision, "revision": revision}
	}
	for name, mutate := range map[string]func(map[string]any){
		"reference without revision": func(spec map[string]any) { spec["certificateRef"] = reference(first) },
		"foreign Secret name": func(spec map[string]any) {
			spec["revision"] = int64(1)
			spec["certificateRef"] = map[string]any{"name": "shared", "revision": first}
		},
		"uppercase digest": func(spec map[string]any) {
			spec["revision"] = int64(1)
			spec["certificateRef"] = reference(strings.ToUpper(first))
		},
		"hostname changed": func(spec map[string]any) { spec["hostname"] = "other.example.test" },
	} {
		if err := update(mutate); !apierrors.IsInvalid(err) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	if err := update(func(spec map[string]any) { spec["revision"] = int64(1); spec["certificateRef"] = reference(first) }); err != nil {
		t.Fatal("valid certificate reference rejected", err)
	}
	request.Object["spec"].(map[string]any)["revision"] = int64(1)
	request.Object["spec"].(map[string]any)["certificateRef"] = reference(first)
	if err := project.Update(ctx, request); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"rotation without revision":   func(spec map[string]any) { spec["certificateRef"] = reference(second) },
		"withdrawal without revision": func(spec map[string]any) { delete(spec, "certificateRef") },
		"revision decreased":          func(spec map[string]any) { delete(spec, "certificateRef"); delete(spec, "revision") },
	} {
		if err := update(mutate); !apierrors.IsInvalid(err) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	if err := update(func(spec map[string]any) { spec["revision"] = int64(2); spec["certificateRef"] = reference(second) }); err != nil {
		t.Fatal("rotation with a higher revision rejected", err)
	}
	if err := update(func(spec map[string]any) { spec["revision"] = int64(2); delete(spec, "certificateRef") }); err != nil {
		t.Fatal("withdrawal with a higher revision rejected", err)
	}
	if err := project.Get(ctx, client.ObjectKeyFromObject(request), request); err != nil {
		t.Fatal(err)
	}
	capacity := map[string]any{"listenerGeneration": int64(1), "listenerResourceVersion": "1", "assignment": map[string]any{"cell": "cell", "provider": "masque", "providerUID": "p", "frontend": "f", "addresses": map[string]any{"ipv4": "192.0.2.1"}, "listenerRef": map[string]any{"namespace": "galactic-system", "name": "l", "uid": "l", "tcpBackendPort": int64(1), "udpBackendPort": int64(1), "serviceRef": map[string]any{"namespace": "galactic-system", "name": "s", "uid": "s"}}}}
	serving := map[string]any{"revision": int64(1), "certificateRevision": first}
	base := func(phase string) map[string]any {
		return map[string]any{"observedGeneration": request.GetGeneration(), "observedRequestUID": string(request.GetUID()), "observedAt": "2026-12-02T12:00:00Z", "phase": phase}
	}
	for name, tc := range map[string]struct {
		status map[string]any
		valid  bool
	}{
		"serving":                {merge(base("Serving"), map[string]any{"capacity": capacity, "serving": serving}), true},
		"blocked with reason":    {merge(base("CapacityVerified"), map[string]any{"capacity": capacity, "reason": "ProviderPending"}), true},
		"provider error message": {merge(base("CapacityVerified"), map[string]any{"capacity": capacity, "reason": "ProviderError", "message": "certificate rejected"}), true},
		"message without reason": {merge(base("Serving"), map[string]any{"capacity": capacity, "serving": serving, "message": "stale"}), false},
		"message too long":       {merge(base("CapacityVerified"), map[string]any{"capacity": capacity, "reason": "ProviderPending", "message": strings.Repeat("x", 1025)}), false},
		"serving without proof":  {merge(base("Serving"), map[string]any{"capacity": capacity}), false},
		"serving with reason":    {merge(base("Serving"), map[string]any{"capacity": capacity, "serving": serving, "reason": "ProviderPending"}), false},
		"serving no capacity":    {merge(base("Serving"), map[string]any{"serving": serving}), false},
		"proof while verifying":  {merge(base("CapacityVerified"), map[string]any{"capacity": capacity, "serving": serving}), false},
		"unknown reason":         {merge(base("Pending"), map[string]any{"reason": "Other"}), false},
	} {
		candidate := request.DeepCopy()
		candidate.Object["status"] = tc.status
		err := project.Status().Update(ctx, candidate, client.DryRunAll)
		if tc.valid && err != nil || !tc.valid && !apierrors.IsInvalid(err) {
			t.Fatalf("%s: valid=%t, got %v", name, tc.valid, err)
		}
	}
}

func merge(base, extra map[string]any) map[string]any {
	for key, value := range extra {
		base[key] = value
	}
	return base
}
