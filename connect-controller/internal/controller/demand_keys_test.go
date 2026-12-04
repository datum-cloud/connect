package controller

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	workapi "github.com/karmada-io/api/work/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	lua "github.com/yuin/gopher-lua"
	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

var (
	demandKeyGVK  = schema.GroupVersionKind{Group: "galactic.datumapis.com", Version: "v1alpha1", Kind: "MASQUEAuthorizedKey"}
	demandKeyName = regexp.MustCompile(`^ce-[0-9a-f]{40}-[0-9a-f]{32}$`)
)

const (
	mappedNamespaceUID = "11111111-2222-3333-4444-555555555555"
	networkPrefixValue = "fd20:1::/48"
	keyPrefix          = "fd20:1::1:0:0/96"
)

// checkKey mirrors hub admission for authorized keys.
func (world *demandWorld) checkKey(key *unstructured.Unstructured) {
	spec := key.Object["spec"].(map[string]any)
	endpoint, _, _ := unstructured.NestedString(key.Object, "spec", "endpointRef", "name")
	vpcNamespace, _, _ := unstructured.NestedString(key.Object, "spec", "vpcRef", "namespace")
	publicKey, _ := spec["publicKey"].(string)
	if !demandKeyName.MatchString(key.GetName()) || !strings.HasPrefix(key.GetName(), endpoint+"-") || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(publicKey) || vpcNamespace != "ns-"+mappedNamespaceUID || len(key.GetLabels()) != 0 || len(key.GetFinalizers()) != 0 || len(key.GetOwnerReferences()) != 0 || spec["enabled"] != true {
		world.t.Errorf("authorized key outside the admitted shape: %v %v", key.GetName(), key.Object)
	}
}

// keyLua runs the shipped status hook, as Karmada's interpreter would.
type keyLua struct {
	t  *testing.T
	vm *lua.LState
}

func newKeyLua(t *testing.T) *keyLua {
	raw, err := os.ReadFile("../../config/components/capacity-reflection/authorized-keys.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var resource struct {
		Spec struct {
			Target         struct{ APIVersion, Kind string }
			Customizations struct{ StatusReflection struct{ LuaScript string } }
		}
	}
	if err := yaml.Unmarshal(raw, &resource); err != nil {
		t.Fatal(err)
	}
	if resource.Spec.Target.APIVersion != demandKeyGVK.GroupVersion().String() || resource.Spec.Target.Kind != demandKeyGVK.Kind {
		t.Fatalf("reflector targets %+v", resource.Spec.Target)
	}
	vm := lua.NewState()
	t.Cleanup(vm.Close)
	if err := vm.DoString(resource.Spec.Customizations.StatusReflection.LuaScript); err != nil {
		t.Fatal(err)
	}
	return &keyLua{t: t, vm: vm}
}

func toLua(vm *lua.LState, value any) lua.LValue {
	switch typed := value.(type) {
	case map[string]any:
		table := vm.NewTable()
		for key, item := range typed {
			table.RawSetString(key, toLua(vm, item))
		}
		return table
	case []any:
		table := vm.NewTable()
		for _, item := range typed {
			table.Append(toLua(vm, item))
		}
		return table
	case string:
		return lua.LString(typed)
	case bool:
		return lua.LBool(typed)
	case int64:
		return lua.LNumber(typed)
	case float64:
		return lua.LNumber(typed)
	case nil:
		return lua.LNil
	}
	panic(value)
}

func fromLua(value lua.LValue) any {
	switch typed := value.(type) {
	case *lua.LTable:
		if typed.Len() > 0 {
			var list []any
			for index := 1; index <= typed.Len(); index++ {
				list = append(list, fromLua(typed.RawGetInt(index)))
			}
			return list
		}
		result := map[string]any{}
		typed.ForEach(func(key, item lua.LValue) { result[key.String()] = fromLua(item) })
		return result
	case lua.LNumber:
		return float64(typed)
	case lua.LBool:
		return bool(typed)
	default:
		return typed.String()
	}
}

func (hook *keyLua) reflect(member *unstructured.Unstructured) []byte {
	hook.t.Helper()
	encoded, err := json.Marshal(member.Object)
	if err != nil {
		hook.t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(encoded, &generic); err != nil {
		hook.t.Fatal(err)
	}
	if err := hook.vm.CallByParam(lua.P{Fn: hook.vm.GetGlobal("ReflectStatus"), NRet: 1, Protect: true}, toLua(hook.vm, generic)); err != nil {
		hook.t.Fatal(err)
	}
	result := hook.vm.Get(-1)
	hook.vm.Pop(1)
	raw, err := json.Marshal(fromLua(result))
	if err != nil {
		hook.t.Fatal(err)
	}
	return raw
}

// keyWorld adds a customer Network, Connector, policy and bindings to a
// serving demand gateway, and simulates Karmada and Galactic for keys.
type keyWorld struct {
	*demandWorld
	hook *keyLua
}

func newKeyWorld(t *testing.T) *keyWorld {
	world := &keyWorld{demandWorld: newDemandWorld(t), hook: newKeyLua(t)}
	world.service.AuthorizedKeys = func(ctx context.Context, customer client.Client, endpoint *connectv1alpha1.ConnectEndpoint) ([]endpoints.AuthorizedKey, error) {
		return DemandAuthorizedKeys(ctx, customer, world.service, endpoint)
	}
	world.serve()
	world.sweep(1)
	world.observe("Serving", "", nil)
	world.sweep(1)
	world.requireReady(true, "gateway serving")

	network := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"}, "default", "default")
	network.SetUID("network-uid")
	network.Object["status"] = map[string]any{"ipam": map[string]any{"ipv6Prefix": networkPrefixValue}}
	for _, obj := range []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: mappedNamespaceUID}},
		network,
		&connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "laptop", Labels: map[string]string{"policy.connect.datum.net/team": "eng"}}, Spec: connectv1alpha1.ConnectorSpec{ClassRef: "masque", PublicKey: strings.Repeat("AB", 32)}},
		world.connectionPolicy(),
	} {
		if err := world.customer.Create(world.ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	world.setConnectorReady(true)
	world.bind("laptop-default")
	return world
}

func (world *keyWorld) connectionPolicy() *connectv1alpha1.ConnectConnectionPolicy {
	return &connectv1alpha1.ConnectConnectionPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "eng"}, Spec: connectv1alpha1.ConnectConnectionPolicySpec{GatewayRef: &connectv1alpha1.LocalObjectReference{Name: "gw"}, NetworkRefs: []connectv1alpha1.LocalObjectReference{{Name: "default"}}, ConnectorSelector: metav1.LabelSelector{MatchLabels: map[string]string{"policy.connect.datum.net/team": "eng"}}, Access: connectv1alpha1.ConnectPolicyAccess{Permission: "Network"}}}
}

func (world *keyWorld) setConnectorReady(ready bool) {
	world.t.Helper()
	connector := &connectv1alpha1.Connector{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: "laptop"}, connector); err != nil {
		world.t.Fatal(err)
	}
	status := metav1.ConditionFalse
	if ready {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&connector.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: "Test"})
	if err := world.customer.Status().Update(world.ctx, connector); err != nil {
		world.t.Fatal(err)
	}
}

func (world *keyWorld) bind(name string) {
	world.t.Helper()
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: "gw", ConnectorRef: "laptop", NetworkRef: "default"}}
	if err := world.customer.Create(world.ctx, binding); err != nil {
		world.t.Fatal(err)
	}
}

// reconcile runs the binding controller once and returns the binding.
func (world *keyWorld) reconcile(name string) *connectv1alpha1.ConnectNetworkBinding {
	world.t.Helper()
	binding := &connectv1alpha1.ConnectNetworkBinding{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: name}, binding); err != nil {
		world.t.Fatal(err)
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		world.t.Fatal(err)
	}
	if err := reconcileManagedNetworkBinding(world.ctx, world.customer, binding, gateway, world.service); err != nil {
		world.t.Fatal(err)
	}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(binding), binding); err != nil {
		world.t.Fatal(err)
	}
	return binding
}

func (world *keyWorld) hubKeys() []*unstructured.Unstructured {
	world.t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(demandKeyGVK.GroupVersion().WithKind("MASQUEAuthorizedKeyList"))
	if err := world.hubRaw.List(world.ctx, list, client.InNamespace(endpoints.CellNamespace)); err != nil {
		world.t.Fatal(err)
	}
	var keys []*unstructured.Unstructured
	for index := range list.Items {
		keys = append(keys, &list.Items[index])
	}
	return keys
}

// place simulates Karmada scheduling the key to cluster and Galactic
// reporting status on the member copy, reflected into the key's Work.
func (world *keyWorld) placeKey(key *unstructured.Unstructured, cluster string, status map[string]any) {
	t := world.t
	t.Helper()
	bindingName := key.GetName() + "-masqueauthorizedkey"
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: bindingName}}
	if err := world.hubGet(binding); err == nil {
		if err := world.hubRaw.Delete(world.ctx, binding); err != nil {
			t.Fatal(err)
		}
	}
	binding = &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: bindingName, Labels: map[string]string{bindingapi.ResourceBindingPermanentIDLabel: "kb-" + key.GetName()[len(key.GetName())-8:]}, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(key, demandKeyGVK)}}}
	binding.Spec.Resource = bindingapi.ObjectReference{APIVersion: key.GetAPIVersion(), Kind: key.GetKind(), Namespace: key.GetNamespace(), Name: key.GetName(), UID: key.GetUID()}
	binding.Spec.Clusters = []bindingapi.TargetCluster{{Name: cluster}}
	if err := world.hubRaw.Create(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
	member := key.DeepCopy()
	member.SetUID("member-" + key.GetUID())
	member.SetGeneration(4)
	member.SetAnnotations(map[string]string{bindingapi.ResourceTemplateUIDAnnotation: string(key.GetUID())})
	if status != nil {
		member.Object["status"] = status
	}
	work := &workapi.Work{ObjectMeta: metav1.ObjectMeta{Namespace: "karmada-es-" + cluster, Name: key.GetName()}}
	if err := world.hubGet(work); err == nil {
		if err := world.hubRaw.Delete(world.ctx, work); err != nil {
			t.Fatal(err)
		}
	}
	for _, other := range []string{"cell-a", "cell-b"} {
		stale := &workapi.Work{ObjectMeta: metav1.ObjectMeta{Namespace: "karmada-es-" + other, Name: key.GetName()}}
		if err := world.hubRaw.Delete(world.ctx, stale); err != nil && !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
	}
	work = &workapi.Work{ObjectMeta: metav1.ObjectMeta{Namespace: "karmada-es-" + cluster, Name: key.GetName(), Labels: map[string]string{bindingapi.ResourceBindingPermanentIDLabel: binding.Labels[bindingapi.ResourceBindingPermanentIDLabel]}}}
	if err := world.hubRaw.Create(world.ctx, work); err != nil {
		t.Fatal(err)
	}
	work.Status.ManifestStatuses = []workapi.ManifestStatus{{Identifier: workapi.ResourceIdentifier{Group: demandKeyGVK.Group, Version: demandKeyGVK.Version, Kind: demandKeyGVK.Kind, Namespace: key.GetNamespace(), Name: key.GetName()}, Status: &runtime.RawExtension{Raw: world.hook.reflect(member)}}}
	if err := world.hubRaw.Status().Update(world.ctx, work); err != nil {
		t.Fatal(err)
	}
}

func galacticStatus(ready bool, reason string, generation int64) map[string]any {
	status := "False"
	if ready {
		status = "True"
	}
	result := map[string]any{"observedGeneration": generation, "conditions": []any{map[string]any{"type": "Ready", "status": status, "reason": reason, "message": "from galactic", "observedGeneration": generation, "lastTransitionTime": "2026-12-01T12:00:00Z"}}}
	if ready {
		result["prefix"] = keyPrefix
	}
	return result
}

func readyCondition(binding *connectv1alpha1.ConnectNetworkBinding) *metav1.Condition {
	return meta.FindStatusCondition(binding.Status.Conditions, "Ready")
}

func TestDemandAuthorizedKeyLifecycle(t *testing.T) {
	world := newKeyWorld(t)

	// No hub key yet: the binding waits and publishes nothing.
	binding := world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != endpoints.ReasonAuthorizationPending || binding.Status.Transport != nil || binding.Status.NetworkPlan != nil {
		t.Fatalf("binding before delivery: %+v", binding.Status)
	}

	// The sweep pushes one key, with its own single-cluster policy.
	world.sweep(1)
	keys := world.hubKeys()
	if len(keys) != 1 {
		t.Fatalf("hub keys: %d", len(keys))
	}
	key := keys[0]
	vpc := "ns-" + mappedNamespaceUID
	wantSpec := map[string]any{"endpointRef": map[string]any{"name": world.name}, "publicKey": strings.Repeat("ab", 32), "vpcRef": map[string]any{"namespace": vpc, "name": "default-dfw"}, "routes": []any{networkPrefixValue}, "enabled": true}
	if !equalJSON(key.Object["spec"], wantSpec) || key.GetName() != endpoints.AuthorizedKeyName(world.name, endpoints.AuthorizedKey{PublicKey: strings.Repeat("ab", 32), VPC: endpoints.VPCRef{Namespace: vpc, Name: "default-dfw"}}) {
		t.Fatalf("hub key %s: %v", key.GetName(), key.Object["spec"])
	}
	policy := unstructuredObject(demandPolicyGVK, endpoints.CellNamespace, key.GetName())
	if err := world.hubGet(policy); err != nil {
		t.Fatal("key policy missing", err)
	}
	request := unstructuredObject(demandPolicyGVK, endpoints.CellNamespace, world.name)
	if err := world.hubGet(request); err != nil {
		t.Fatal(err)
	}
	if !equalJSON(policy.Object["spec"].(map[string]any)["placement"], request.Object["spec"].(map[string]any)["placement"]) {
		t.Fatalf("key placement differs from its request's: %v", policy.Object["spec"])
	}
	world.requireReady(true, "keys do not disturb the request's placement epoch")

	// Placed but not yet reported, reported for an old generation, placed on
	// another cell, or refused by Galactic: never Ready.
	for _, step := range []struct {
		cluster string
		status  map[string]any
		reason  string
	}{
		{"cell-a", nil, endpoints.ReasonAuthorizationPending},
		{"cell-a", galacticStatus(true, "Authorized", 3), endpoints.ReasonAuthorizationPending},
		{"cell-b", galacticStatus(true, "Authorized", 4), endpoints.ReasonPlacementMismatch},
		{"cell-a", galacticStatus(false, "VPCNotFound", 4), "VPCNotFound"},
		{"cell-a", galacticStatus(false, "KeyConflict", 4), "KeyConflict"},
	} {
		world.placeKey(key, step.cluster, step.status)
		binding = world.reconcile("laptop-default")
		if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != step.reason || binding.Status.Transport != nil {
			t.Fatalf("%s: binding %+v", step.reason, binding.Status)
		}
	}

	// Reflected Ready for the current generation publishes the descriptor.
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	binding = world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || condition.ObservedGeneration != binding.Generation {
		t.Fatalf("binding not Ready: %+v", binding.Status)
	}
	published, err := json.Marshal(struct {
		Policy      string                                     `json:"effectivePolicyRevision"`
		NetworkPlan *connectv1alpha1.ConnectNetworkPlanSummary `json:"networkPlan"`
		Transport   *connectv1alpha1.ConnectTransportSummary   `json:"transport"`
	}{binding.Status.EffectivePolicyRevision, binding.Status.NetworkPlan, binding.Status.Transport})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("published status: %s", published)
	want := &connectv1alpha1.ConnectTransportSummary{Type: "masque.connect.datum.net/v1", Authority: world.hostname, VPCSelector: vpc + "/default-dfw", Transports: []string{"h3", "h2"}}
	if !equalJSON(binding.Status.Transport, want) || binding.Status.NetworkPlan.ExpectedPrefix != keyPrefix || !slices.Equal(binding.Status.NetworkPlan.DestinationPrefixes, []string{networkPrefixValue}) || binding.Status.NetworkPlan.MTU != 1280 || binding.Status.EffectivePolicyRevision == "" || binding.Status.SelectedPlacementRef != world.placement.Name {
		t.Fatalf("published status: %s", published)
	}

	// A second binding for the same Connector and Network shares the key.
	world.bind("laptop-default-2")
	world.sweep(2)
	if keys := world.hubKeys(); len(keys) != 1 || keys[0].GetUID() != key.GetUID() {
		t.Fatalf("second binding created a conflicting key: %d", len(keys))
	}
	if condition := readyCondition(world.reconcile("laptop-default-2")); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("second binding not Ready: %+v", condition)
	}

	// Deleting one of two bindings keeps the key; deleting both revokes it.
	world.deleteBinding("laptop-default-2")
	world.sweep(2)
	if len(world.hubKeys()) != 1 {
		t.Fatal("key revoked while a binding still needs it")
	}
	world.deleteBinding("laptop-default")
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(key, "binding deleted")

	// A rotated Connector key is a delete and a create.
	world.bind("laptop-default")
	world.sweep(2)
	key = world.onlyKey()
	connector := &connectv1alpha1.Connector{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: "laptop"}, connector); err != nil {
		t.Fatal(err)
	}
	connector.Spec.PublicKey = strings.Repeat("cd", 32)
	if err := world.customer.Update(world.ctx, connector); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(key, "key rotated")
	rotated := world.onlyKey()
	if publicKey, _, _ := unstructured.NestedString(rotated.Object, "spec", "publicKey"); publicKey != strings.Repeat("cd", 32) || rotated.GetName() == key.GetName() {
		t.Fatalf("rotated key not pushed: %v", rotated.Object["spec"])
	}

	// A Connector that is no longer Ready loses its key.
	world.setConnectorReady(false)
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(rotated, "connector not Ready")
	if condition := readyCondition(world.reconcile("laptop-default")); condition == nil || condition.Reason != "ConnectorNotReady" {
		t.Fatalf("binding condition: %+v", condition)
	}
	world.setConnectorReady(true)

	// Removing the policy revokes the key and clears the binding.
	world.sweep(2)
	key = world.onlyKey()
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	if condition := readyCondition(world.reconcile("laptop-default")); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("binding not Ready again: %+v", condition)
	}
	if err := world.customer.Delete(world.ctx, world.connectionPolicy()); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(key, "policy removed")
	binding = world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Reason != "PolicyDenied" || binding.Status.Transport != nil || binding.Status.NetworkPlan != nil || binding.Status.EffectivePolicyRevision != "" {
		t.Fatalf("binding after policy removal: %+v", binding.Status)
	}

	// Deleting the gateway revokes its keys before the endpoint drains.
	if err := world.customer.Create(world.ctx, world.connectionPolicy()); err != nil {
		t.Fatal(err)
	}
	world.sweep(2)
	key = world.onlyKey()
	if err := world.customer.Delete(world.ctx, world.gateway); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(key, "gateway deleted")
	if request := world.request(); request.GetDeletionTimestamp() != nil {
		t.Fatal("request removed before keys")
	}
}

func (world *keyWorld) deleteBinding(name string) {
	world.t.Helper()
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}}
	if err := world.customer.Delete(world.ctx, binding); err != nil {
		world.t.Fatal(err)
	}
}

func (world *keyWorld) onlyKey() *unstructured.Unstructured {
	world.t.Helper()
	keys := world.hubKeys()
	if len(keys) != 1 {
		world.t.Fatalf("expected one hub key, found %d", len(keys))
	}
	return keys[0]
}

// requireRevoked checks the key and then its policy were deleted with
// preconditions (the admission interceptor rejects unguarded deletes) and
// that the endpoint no longer records them.
func (world *keyWorld) requireRevoked(key *unstructured.Unstructured, context string) {
	world.t.Helper()
	gone := unstructuredObject(demandKeyGVK, endpoints.CellNamespace, key.GetName())
	if err := world.hubGet(gone); !apierrors.IsNotFound(err) {
		world.t.Fatalf("%s: key %s still on the hub (%v)", context, key.GetName(), err)
	}
	if err := world.hubGet(unstructuredObject(demandPolicyGVK, endpoints.CellNamespace, key.GetName())); !apierrors.IsNotFound(err) {
		world.t.Fatalf("%s: key policy still on the hub (%v)", context, err)
	}
	keyIndex := slices.Index(world.deletions, "hub/MASQUEAuthorizedKey/"+key.GetName())
	policyIndex := slices.Index(world.deletions, "hub/PropagationPolicy/"+key.GetName())
	if keyIndex < 0 || policyIndex < keyIndex {
		world.t.Fatalf("%s: deletions %v", context, world.deletions)
	}
	for _, receipt := range world.endpoint().Status.DeliveryReceipts {
		if receipt.Name == key.GetName() {
			world.t.Fatalf("%s: receipt kept for %s", context, receipt.Kind)
		}
	}
}

func equalJSON(left, right any) bool {
	a, errA := json.Marshal(left)
	b, errB := json.Marshal(right)
	return errA == nil && errB == nil && string(a) == string(b)
}
