package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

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
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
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
	_, isBool := spec["enabled"].(bool)
	if !demandKeyName.MatchString(key.GetName()) || !strings.HasPrefix(key.GetName(), endpoint+"-") || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(publicKey) || vpcNamespace != "ns-"+mappedNamespaceUID || len(key.GetLabels()) != 0 || len(key.GetFinalizers()) != 0 || len(key.GetOwnerReferences()) != 0 || !isBool {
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

// keyWorld adds a customer Network and Connectors to a serving demand
// gateway on that Network, and simulates Karmada and Galactic for keys. It
// creates no ConnectNetworkBinding and no ConnectConnectionPolicy.
type keyWorld struct {
	*demandWorld
	hook *keyLua
	vpc  endpoints.VPCRef
	// mutateMember alters the cell's copy of a key before its status is
	// reflected, to model a report about something other than the hub key.
	mutateMember func(*unstructured.Unstructured)
	// locations lists the Locations addLocation gave the gateway beyond dfw.
	locations []string
}

var (
	laptopKey = strings.Repeat("ab", 32)
	phoneKey  = strings.Repeat("ef", 32)
)

func newKeyWorld(t *testing.T) *keyWorld {
	world := &keyWorld{demandWorld: newDemandWorld(t), hook: newKeyLua(t), vpc: endpoints.VPCRef{Namespace: "ns-" + mappedNamespaceUID, Name: "default-dfw"}}
	world.service.AuthorizedKeys = func(ctx context.Context, customer client.Client, endpoint *connectv1alpha1.ConnectEndpoint) (endpoints.DesiredKeys, error) {
		return DemandAuthorizedKeys(ctx, customer, world.service, endpoint)
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		t.Fatal(err)
	}
	gateway.Spec.NetworkRef = "default"
	if err := world.customer.Update(world.ctx, gateway); err != nil {
		t.Fatal(err)
	}
	world.serve()
	world.sweep(2)
	world.observe("Serving", "", nil)
	world.sweep(1)
	world.requireReady(true, "gateway serving")

	network := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"}, "default", "default")
	network.SetUID("network-uid")
	network.Object["status"] = map[string]any{"ipam": map[string]any{"ipv6Prefix": networkPrefixValue}}
	for _, obj := range []client.Object{&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: mappedNamespaceUID}}, network} {
		if err := world.customer.Create(world.ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	world.addConnector("laptop", strings.ToUpper(laptopKey), true)
	world.addConnector("phone", phoneKey, true)
	return world
}

func (world *keyWorld) addConnector(name, publicKey string, ready bool) {
	world.t.Helper()
	connector := &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}, Spec: connectv1alpha1.ConnectorSpec{ClassRef: "masque", PublicKey: publicKey}}
	if err := world.customer.Create(world.ctx, connector); err != nil {
		world.t.Fatal(err)
	}
	world.setConnectorReady(name, ready)
}

func (world *keyWorld) setConnectorReady(name string, ready bool) {
	world.t.Helper()
	connector := &connectv1alpha1.Connector{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: name}, connector); err != nil {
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

func (world *keyWorld) bind(name, connector string) {
	world.t.Helper()
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: "gw", ConnectorRef: connector, NetworkRef: "default"}}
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

// keyNamed returns the hub key for a Connector public key, or nil.
func (world *keyWorld) keyNamed(publicKey string) *unstructured.Unstructured {
	world.t.Helper()
	key := unstructuredObject(demandKeyGVK, endpoints.CellNamespace, endpoints.AuthorizedKeyName(world.name, endpoints.AuthorizedKey{PublicKey: publicKey, VPC: world.vpc}))
	if err := world.hubGet(key); apierrors.IsNotFound(err) {
		return nil
	} else if err != nil {
		world.t.Fatal(err)
	}
	return key
}

func (world *keyWorld) publicKeys() []string {
	world.t.Helper()
	var result []string
	for _, key := range world.hubKeys() {
		publicKey, _, _ := unstructured.NestedString(key.Object, "spec", "publicKey")
		result = append(result, publicKey)
	}
	slices.Sort(result)
	return result
}

// placeKey simulates Karmada scheduling the key to cluster and Galactic
// reporting status on the member copy, reflected by the shipped hook and
// aggregated onto the key's binding.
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
	binding = &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: bindingName, Generation: 1, Labels: map[string]string{bindingapi.ResourceBindingPermanentIDLabel: "kb-" + key.GetName()[len(key.GetName())-8:]}, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(key, demandKeyGVK)}}}
	binding.Spec.Resource = bindingapi.ObjectReference{APIVersion: key.GetAPIVersion(), Kind: key.GetKind(), Namespace: key.GetNamespace(), Name: key.GetName(), UID: key.GetUID()}
	binding.Spec.Clusters = []bindingapi.TargetCluster{{Name: cluster}}
	binding.Status.SchedulerObservedGeneration = 1
	binding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionTrue}}
	member := key.DeepCopy()
	member.SetUID("member-" + key.GetUID())
	member.SetGeneration(4)
	member.SetAnnotations(map[string]string{bindingapi.ResourceTemplateUIDAnnotation: string(key.GetUID())})
	if status != nil {
		// A cell that reports the key Ready reports the /96 it was assigned.
		if assigned, _, _ := unstructured.NestedString(key.Object, "spec", "prefix"); status["prefix"] == keyPrefix && assigned != "" {
			status["prefix"] = assigned
		}
		member.Object["status"] = status
	}
	if world.mutateMember != nil {
		world.mutateMember(member)
	}
	binding.Status.AggregatedStatus = []bindingapi.AggregatedStatusItem{{ClusterName: cluster, Applied: true, Status: &runtime.RawExtension{Raw: world.hook.reflect(member)}}}
	if err := world.hubRaw.Create(world.ctx, binding); err != nil {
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

// claims lists the gateway's IPAM claims in the customer project.
func (world *keyWorld) claims(gateway *connectv1alpha1.ConnectGateway) []unstructured.Unstructured {
	world.t.Helper()
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(ipClaimGVK.GroupVersion().WithKind("IPClaimList"))
	if err := world.customer.List(world.ctx, list, client.InNamespace(gateway.Namespace), client.MatchingLabels{demandAddressGatewayLabel: string(gateway.UID)}); err != nil {
		world.t.Fatal(err)
	}
	return list.Items
}

// claimed returns the ranges the IPAM service bound for publicKey on gateway.
func (world *keyWorld) claimed(gateway *connectv1alpha1.ConnectGateway, publicKey string) (string, string) {
	world.t.Helper()
	ranges := map[string]string{}
	for _, role := range []string{demandAddressClient, demandAddressPool} {
		claim := unstructuredObject(ipClaimGVK, gateway.Namespace, demandAddressClaimName(gateway, publicKey, "default", "dfw", role))
		if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(claim), claim); err != nil {
			world.t.Fatalf("%s claim of %s: %v", role, publicKey, err)
		}
		allocated, _, _ := unstructured.NestedString(claim.Object, "status", "allocatedCIDR")
		ranges[role] = netip.MustParsePrefix(allocated).String()
	}
	if ranges[demandAddressClient] == "" || ranges[demandAddressClient] == ranges[demandAddressPool] {
		world.t.Fatalf("claimed ranges of %s: %v", publicKey, ranges)
	}
	return ranges[demandAddressClient], ranges[demandAddressPool]
}

func readyCondition(binding *connectv1alpha1.ConnectNetworkBinding) *metav1.Condition {
	return meta.FindStatusCondition(binding.Status.Conditions, "Ready")
}

// A Ready Connector with a valid key gets a key on the gateway only while it
// has a binding to the gateway's Network. Connection policies are not
// consulted in demand mode.
func TestDemandKeysFollowBindings(t *testing.T) {
	world := newKeyWorld(t)
	world.addConnector("tablet", strings.Repeat("12", 32), false)
	world.addConnector("broken", "not-a-key", true)
	world.addConnector("unbound", strings.Repeat("34", 32), true)
	world.addConnector("elsewhere", strings.Repeat("56", 32), true)
	stranger := &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "stranger"}, Spec: connectv1alpha1.ConnectorSpec{ClassRef: "masque", PublicKey: strings.Repeat("99", 32)}}
	meta.SetStatusCondition(&stranger.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Test"})
	world.projects = map[string]client.Client{"other": fake.NewClientBuilder().WithScheme(world.hubRaw.Scheme()).WithObjects(stranger).WithStatusSubresource(stranger).Build()}

	// With no binding at all, no Connector gets a key.
	world.sweep(1)
	if got := world.publicKeys(); len(got) != 0 {
		t.Fatalf("hub keys without bindings: %v", got)
	}
	for _, name := range []string{"laptop", "phone", "tablet", "broken"} {
		world.bind(name+"-default", name)
	}
	// A binding to another gateway or another Network does not count.
	for _, ref := range []struct{ gateway, network string }{{"gw", "other"}, {"other", "default"}} {
		binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Name: "elsewhere-" + ref.gateway, Namespace: "default"}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: ref.gateway, NetworkRef: ref.network, ConnectorRef: "elsewhere"}}
		if err := world.customer.Create(world.ctx, binding); err != nil {
			t.Fatal(err)
		}
	}

	world.sweep(1)
	if got := world.publicKeys(); !slices.Equal(got, []string{laptopKey, phoneKey}) {
		t.Fatalf("hub keys: %v", got)
	}
	laptop := world.keyNamed(laptopKey)
	wantSpec := map[string]any{"endpointRef": map[string]any{"name": world.name}, "publicKey": laptopKey, "vpcRef": map[string]any{"namespace": world.vpc.Namespace, "name": world.vpc.Name}, "routes": []any{networkPrefixValue}, "enabled": true}
	wantSpec["prefix"], wantSpec["clientPool"] = world.claimed(world.gateway, laptopKey)
	private := map[string]any{"rules": []any{map[string]any{"name": "allow-private", "action": "Allow", "match": map[string]any{"path": "Private"}}}}
	wantSpec["trafficPolicy"] = map[string]any{"ingress": private, "egress": private}
	if laptop == nil || !equalJSON(laptop.Object["spec"], wantSpec) {
		t.Fatalf("laptop key: %v", laptop)
	}
	policy := unstructuredObject(demandPolicyGVK, endpoints.CellNamespace, laptop.GetName())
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

	// Unchanged inputs write nothing.
	uids := map[string]types.UID{}
	for _, key := range world.hubKeys() {
		uids[key.GetName()] = key.GetUID()
	}
	world.keyUpdates = 0
	receipts := len(world.endpoint().Status.DeliveryReceipts)
	world.sweep(3)
	for _, key := range world.hubKeys() {
		if uids[key.GetName()] != key.GetUID() {
			t.Fatalf("key %s recreated without a change", key.GetName())
		}
	}
	if world.keyUpdates != 0 || len(world.endpoint().Status.DeliveryReceipts) != receipts {
		t.Fatalf("steady sweeps rewrote keys: %d updates", world.keyUpdates)
	}

	// A new Connector gets a key once it binds to the existing gateway.
	desktopKey := strings.Repeat("cd", 32)
	world.addConnector("desktop", desktopKey, true)
	world.sweep(1)
	if got := world.publicKeys(); !slices.Equal(got, []string{laptopKey, phoneKey}) {
		t.Fatalf("hub keys after an unbound Connector: %v", got)
	}
	world.bind("desktop-default", "desktop")
	world.sweep(1)
	if got := world.publicKeys(); !slices.Equal(got, []string{laptopKey, desktopKey, phoneKey}) {
		t.Fatalf("hub keys after a new binding: %v", got)
	}

	// Removing a binding revokes its Connector's key, and only that key.
	desktop := world.keyNamed(desktopKey)
	if err := world.customer.Delete(world.ctx, &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "desktop-default"}}); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(desktop, "binding removed")
	if key := world.keyNamed(laptopKey); key == nil || key.GetUID() != laptop.GetUID() {
		t.Fatal("another Connector's key was touched")
	}
	world.bind("desktop-default", "desktop")
	world.sweep(1)

	// A Connector that stops being Ready, or is deleted, loses only its key.
	phone := world.keyNamed(phoneKey)
	world.setConnectorReady("phone", false)
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(phone, "connector not Ready")
	desktop = world.keyNamed(desktopKey)
	if err := world.customer.Delete(world.ctx, &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "desktop"}}); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(desktop, "connector deleted")
	if key := world.keyNamed(laptopKey); key == nil || key.GetUID() != laptop.GetUID() {
		t.Fatal("another Connector's key was touched")
	}

	// A rotated Connector key is a delete and a create.
	connector := &connectv1alpha1.Connector{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: "laptop"}, connector); err != nil {
		t.Fatal(err)
	}
	rotatedKey := strings.Repeat("0f", 32)
	connector.Spec.PublicKey = rotatedKey
	if err := world.customer.Update(world.ctx, connector); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(laptop, "key rotated")
	if got := world.publicKeys(); !slices.Equal(got, []string{rotatedKey}) {
		t.Fatalf("hub keys after rotation: %v", got)
	}

	// Deleting the gateway revokes its keys before the endpoint drains.
	rotated := world.keyNamed(rotatedKey)
	if err := world.customer.Delete(world.ctx, world.gateway); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(rotated, "gateway deleted")
	if request := world.request(); request.GetDeletionTimestamp() != nil {
		t.Fatal("request removed before keys")
	}
}

// A binding is only where its Connector's connection details are published:
// it becomes Ready once that key is reflected Ready, with no policy.
func TestDemandResolverProjection(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	obj := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkContext"}, "default", world.vpc.Name)
	obj.SetGeneration(2)
	obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network-uid"})
	dns := map[string]any{"nameservers": []any{"fd53::53"}, "contextRef": map[string]any{"name": "dns"}, "accessBindingRef": map[string]any{"name": "access"}, "searches": []any{"example.internal"}}
	obj.Object["spec"] = map[string]any{"network": map[string]any{"name": "default"}, "location": map[string]any{"name": "dfw"}, "dns": dns}
	condition := map[string]any{"type": "DNSReady", "status": "Unknown", "observedGeneration": int64(2)}
	obj.Object["status"] = map[string]any{"conditions": []any{condition}}
	if err := world.customer.Create(world.ctx, obj); err != nil {
		t.Fatal(err)
	}
	assertRoutes := func(key string, want ...string) {
		t.Helper()
		got, _, err := unstructured.NestedStringSlice(world.keyNamed(key).Object, "spec", "routes")
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s routes %v, want %v: %v", key, got, want, err)
		}
	}
	world.sweep(1)
	if got := world.publicKeys(); len(got) != 0 {
		t.Fatalf("keys without a binding: %v", got)
	}
	world.bind("laptop-default", "laptop")
	for _, ref := range []struct{ gateway, network string }{{"gw", "other"}, {"other", "default"}} {
		invalid := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Name: "phone-" + ref.gateway, Namespace: "default"}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: ref.gateway, NetworkRef: ref.network, ConnectorRef: "phone"}}
		if err := world.customer.Create(world.ctx, invalid); err != nil {
			t.Fatal(err)
		}
	}
	world.sweep(1)
	if world.keyNamed(phoneKey) != nil {
		t.Fatal("a binding to another gateway or Network granted a key")
	}
	key := world.keyNamed(laptopKey)
	routes, _, _ := unstructured.NestedStringSlice(key.Object, "spec", "routes")
	if !slices.Equal(routes, []string{networkPrefixValue, "fd53::53/128"}) {
		t.Fatalf("key routes: %v", routes)
	}
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	binding := world.reconcile("laptop-default")
	plan := binding.Status.NetworkPlan
	want := map[string]any{"project": "customer", "network": "default", "binding": binding.Name, "policyRevision": binding.Status.EffectivePolicyRevision, "vpcSelector": world.vpc.Selector(), "authority": world.hostname, "host": "fd53::53/128", "suffix": "example.internal"}
	var wire map[string]any
	if plan != nil {
		data, err := json.Marshal(plan.ResolverIntent)
		if err != nil || json.Unmarshal(data, &wire) != nil {
			t.Fatal("cannot serialize intent")
		}
	}
	if plan == nil || !equalJSON(wire, want) || !slices.Equal(plan.DestinationPrefixes, routes) {
		t.Fatalf("client plan: %+v want %v", plan, want)
	}
	for _, status := range []string{"True", "Unknown", "True"} {
		condition["status"] = status
		obj.Object["status"] = map[string]any{"conditions": []any{condition}}
		if err := world.customer.Update(world.ctx, obj); err != nil {
			t.Fatal(err)
		}
		world.sweep(1)
		assertRoutes(laptopKey, networkPrefixValue, "fd53::53/128")
		if next := world.reconcile(binding.Name); !equalJSON(next.Status.NetworkPlan, plan) || next.Status.EffectivePolicyRevision != binding.Status.EffectivePolicyRevision {
			t.Fatalf("%s changed plan: %+v", status, next.Status)
		}
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		t.Fatal(err)
	}
	for _, failure := range []error{apierrors.NewTimeoutError("timed out", 1), apierrors.NewServiceUnavailable("retry later"), apierrors.NewForbidden(schema.GroupResource{Group: "networking.datumapis.com", Resource: "networkcontexts"}, obj.GetName(), errors.New("denied"))} {
		failing := resolverReadFailure{Client: world.customer, failure: failure}
		if keys, err := DemandAuthorizedKeys(world.ctx, failing, world.service, world.endpoint()); keys.Keys != nil || keys.Held != nil || !errors.Is(err, failure) {
			t.Fatalf("failed resolver read produced keys %v, error %v; want %v", keys, err, failure)
		}
		if grant, _, _, err := resolveDemandBinding(world.ctx, failing, world.service, binding, gateway); grant != nil || !errors.Is(err, failure) {
			t.Fatalf("failed resolver read produced grant %v, error %v; want %v", grant, err, failure)
		}
	}
	world.clock = world.clock.Add(24 * time.Hour)
	if world.reconcile(binding.Name).Status.NetworkPlan.ResolverIntent == nil {
		t.Fatal("DNS expired without withdrawal")
	}
	world.addConnector("second-laptop", laptopKey, true)
	if stale := world.reconcile(binding.Name).Status.NetworkPlan; stale != nil {
		t.Fatalf("shared key reused the previously accepted DNS plan: %+v", stale)
	}
	world.sweep(1)
	assertRoutes(laptopKey, networkPrefixValue)
	world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	if shared := world.reconcile(binding.Name).Status.NetworkPlan; shared == nil || shared.ResolverIntent != nil || !slices.Equal(shared.DestinationPrefixes, []string{networkPrefixValue}) {
		t.Fatalf("shared key did not receive a baseline-only plan: %+v", shared)
	}
	if err := world.customer.Delete(world.ctx, &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Name: "second-laptop", Namespace: binding.Namespace}}); err != nil {
		t.Fatal(err)
	}
	world.sweep(1)
	assertRoutes(laptopKey, networkPrefixValue, "fd53::53/128")
	binding = world.reconcile(binding.Name)
	binding.Finalizers = []string{"test.example/hold"}
	if err := world.customer.Update(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
	if err := world.customer.Delete(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
	// The key reached cell-a, so it is disabled and kept until that cell
	// reports it disabled.
	world.sweep(1)
	if world.keyEnabled(laptopKey) {
		t.Fatal("a deleting binding's key is still enabled")
	}
	world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(false, "Disabled", 4))
	world.sweep(3)
	if world.keyNamed(laptopKey) != nil {
		t.Fatal("a deleting binding kept its key after the cell disabled it")
	}
	if next := world.reconcile(binding.Name); next.Status.NetworkPlan != nil {
		t.Fatalf("deleting binding retained plan: %+v", next.Status)
	}
	world.bind("replacement", "laptop")
	world.sweep(1)
	assertRoutes(laptopKey, networkPrefixValue, "fd53::53/128")
	world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	served := world.reconcile("replacement")
	if ready := readyCondition(served); ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("replacement not served: %+v", served.Status)
	}
	unstructured.RemoveNestedField(obj.Object, "spec", "dns")
	if err := world.customer.Update(world.ctx, obj); err != nil {
		t.Fatal(err)
	}
	// The hold-down keeps the resolver route, and so the session, while
	// the NetworkContext is missing its resolver for less than the period.
	// Each sweep advances the clock by a second.
	world.sweep(1)
	world.clock = world.clock.Add(demandResolverHoldDown - 3*time.Second)
	world.sweep(1)
	assertRoutes(laptopKey, networkPrefixValue, "fd53::53/128")
	if held := world.reconcile("replacement"); !equalJSON(held.Status, served.Status) {
		t.Fatalf("held resolver changed the binding: %+v", held.Status)
	}
	world.clock = world.clock.Add(time.Second)
	world.sweep(1)
	assertRoutes(laptopKey, networkPrefixValue)
	// Until the cell reports the new key, the binding says why its client
	// is about to reconnect.
	changing := world.reconcile("replacement")
	if ready := readyCondition(changing); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != reasonRoutesChanging || changing.Status.NetworkPlan != nil {
		t.Fatalf("route change not reported: %+v", changing.Status)
	}
	if again := readyCondition(world.reconcile("replacement")); again == nil || again.Reason != reasonRoutesChanging {
		t.Fatalf("route change report not kept: %+v", again)
	}
	key = world.keyNamed(laptopKey)
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	plan = world.reconcile("replacement").Status.NetworkPlan
	if plan == nil || plan.ResolverIntent != nil || !slices.Equal(plan.DestinationPrefixes, []string{networkPrefixValue}) {
		t.Fatalf("withdrawn plan: %+v", plan)
	}
}

// A resolver that is missing briefly and comes back changes no key; one that
// moves takes effect without waiting for the hold-down.
func TestDemandResolverHoldDown(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	obj := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkContext"}, "default", world.vpc.Name)
	obj.SetGeneration(2)
	obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network-uid"})
	dns := map[string]any{"nameservers": []any{"fd53::53"}, "contextRef": map[string]any{"name": "dns"}, "accessBindingRef": map[string]any{"name": "access"}, "searches": []any{"example.internal"}}
	obj.Object["spec"] = map[string]any{"network": map[string]any{"name": "default"}, "location": map[string]any{"name": "dfw"}, "dns": dns}
	if err := world.customer.Create(world.ctx, obj); err != nil {
		t.Fatal(err)
	}
	world.bind("laptop-default", "laptop")
	routes := func() []string {
		t.Helper()
		got, _, err := unstructured.NestedStringSlice(world.keyNamed(laptopKey).Object, "spec", "routes")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	setDNS := func(value any) {
		t.Helper()
		if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Fatal(err)
		}
		if value == nil {
			unstructured.RemoveNestedField(obj.Object, "spec", "dns")
		} else if err := unstructured.SetNestedField(obj.Object, value, "spec", "dns"); err != nil {
			t.Fatal(err)
		}
		if err := world.customer.Update(world.ctx, obj); err != nil {
			t.Fatal(err)
		}
	}
	world.sweep(1)
	withResolver := []string{networkPrefixValue, "fd53::53/128"}
	if got := routes(); !slices.Equal(got, withResolver) {
		t.Fatalf("routes %v, want %v", got, withResolver)
	}
	world.keyUpdates = 0
	for range 2 {
		setDNS(nil)
		world.sweep(1)
		world.clock = world.clock.Add(demandResolverHoldDown / 2)
		world.sweep(1)
		if got := routes(); !slices.Equal(got, withResolver) {
			t.Fatalf("routes changed within the hold-down: %v", got)
		}
		setDNS(dns)
		world.sweep(1)
		world.clock = world.clock.Add(demandResolverHoldDown)
	}
	if world.keyUpdates != 0 {
		t.Fatalf("a flapping resolver rewrote the key %d times", world.keyUpdates)
	}
	moved := map[string]any{"nameservers": []any{"fd53::54"}, "contextRef": map[string]any{"name": "dns"}, "accessBindingRef": map[string]any{"name": "access"}, "searches": []any{"example.internal"}}
	setDNS(moved)
	world.sweep(1)
	if got := routes(); !slices.Equal(got, []string{networkPrefixValue, "fd53::54/128"}) {
		t.Fatalf("moved resolver not granted at once: %v", got)
	}

	// While a lost resolver is held, whoever reads it is told when the hold
	// ends: no object records that, so nothing else wakes them.
	setDNS(nil)
	ctx, wake := endpoints.CollectWakes(world.ctx)
	if _, _, conflict, err := demandResolver(ctx, world.customer, world.service, world.endpoint(), "default", networkPrefixValue, world.vpc); err != nil || conflict != "" {
		t.Fatalf("resolver while held: %q, %v", conflict, err)
	}
	if left := wake(); left <= 0 || left > demandResolverHoldDown {
		t.Fatalf("a held resolver asked to be looked at again after %s, want the end of the %s hold", left, demandResolverHoldDown)
	}
}

// The network services operator writes spec.dns after it creates the
// NetworkContext. A key granted in between would be rewritten with the
// resolver route, which ends the session of a client that attached first, so
// the first grant waits for the resolver and carries every route.
func TestDemandKeyWaitsForResolverOfNewContext(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	obj := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkContext"}, "default", world.vpc.Name)
	obj.SetGeneration(1)
	obj.SetCreationTimestamp(metav1.NewTime(world.clock))
	obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network-uid"})
	obj.Object["spec"] = map[string]any{"network": map[string]any{"name": "default"}, "location": map[string]any{"name": "dfw"}}
	if err := world.customer.Create(world.ctx, obj); err != nil {
		t.Fatal(err)
	}
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	if world.keyNamed(laptopKey) != nil || world.keyUpdates != 0 {
		t.Fatal("a key was granted before the context had its resolver")
	}
	binding := world.reconcile("laptop-default")
	if ready := meta.FindStatusCondition(binding.Status.Conditions, "Ready"); ready == nil || ready.Reason != "ResolverPending" {
		t.Fatalf("binding while the resolver is pending: %+v", binding.Status.Conditions)
	}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
	dns := map[string]any{"nameservers": []any{"fd53::53"}, "contextRef": map[string]any{"name": "dns"}, "accessBindingRef": map[string]any{"name": "access"}, "searches": []any{"example.internal"}}
	if err := unstructured.SetNestedField(obj.Object, dns, "spec", "dns"); err != nil {
		t.Fatal(err)
	}
	if err := world.customer.Update(world.ctx, obj); err != nil {
		t.Fatal(err)
	}
	world.sweep(1)
	got, _, err := unstructured.NestedStringSlice(world.keyNamed(laptopKey).Object, "spec", "routes")
	if want := []string{networkPrefixValue, "fd53::53/128"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("first grant routes %v, want %v: %v", got, want, err)
	}
	if world.keyUpdates != 0 {
		t.Fatalf("the first grant was rewritten %d times", world.keyUpdates)
	}
}

// A context that never gets a resolver must not hold keys back for good.
func TestDemandKeyGrantsBaselineAfterResolverSettles(t *testing.T) {
	world := newKeyWorld(t)
	world.service.PrivateDNS = true
	obj := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkContext"}, "default", world.vpc.Name)
	obj.SetGeneration(1)
	obj.SetCreationTimestamp(metav1.NewTime(world.clock))
	obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network-uid"})
	obj.Object["spec"] = map[string]any{"network": map[string]any{"name": "default"}, "location": map[string]any{"name": "dfw"}}
	if err := world.customer.Create(world.ctx, obj); err != nil {
		t.Fatal(err)
	}
	ctx, wake := endpoints.CollectWakes(world.ctx)
	if _, pending, _, err := demandResolver(ctx, world.customer, world.service, world.endpoint(), "default", networkPrefixValue, world.vpc); err != nil || pending == "" {
		t.Fatalf("new context without a resolver: pending %q, %v", pending, err)
	}
	if left := wake(); left <= 0 || left > demandResolverSettle {
		t.Fatalf("pending resolver asked to be looked at after %s, want the end of the %s settle", left, demandResolverSettle)
	}
	world.bind("laptop-default", "laptop")
	world.clock = world.clock.Add(demandResolverSettle + time.Second)
	world.sweep(1)
	got, _, err := unstructured.NestedStringSlice(world.keyNamed(laptopKey).Object, "spec", "routes")
	if want := []string{networkPrefixValue}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("baseline routes %v, want %v: %v", got, want, err)
	}
}

func TestDemandResolverRouteConflict(t *testing.T) {
	const host = "fd20:1::53"
	for _, test := range []struct {
		name, baseline string
		nameservers    []string
	}{
		{"contained", networkPrefixValue, []string{host}},
		{"equal", host + "/128", []string{host}},
	} {
		t.Run(test.name, func(t *testing.T) {
			world := newKeyWorld(t)
			world.service.PrivateDNS = true
			// The endpoint is older than the wait for a context to appear.
			world.clock = world.clock.Add(time.Hour)
			network := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"}, "default", "default")
			if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(network), network); err != nil {
				t.Fatal(err)
			}
			if err := unstructured.SetNestedField(network.Object, test.baseline, "status", "ipam", "ipv6Prefix"); err != nil {
				t.Fatal(err)
			}
			if err := world.customer.Update(world.ctx, network); err != nil {
				t.Fatal(err)
			}
			world.bind("laptop-default", "laptop")
			world.bind("phone-default", "phone")
			world.sweep(1)
			coversHost := func(key string) bool {
				t.Helper()
				obj := world.keyNamed(key)
				if obj == nil {
					return false
				}
				routes, _, err := unstructured.NestedStringSlice(obj.Object, "spec", "routes")
				if err != nil {
					t.Fatal(err)
				}
				return slices.ContainsFunc(routes, func(route string) bool { return netip.MustParsePrefix(route).Contains(netip.MustParseAddr(host)) })
			}
			if !coversHost(laptopKey) || !coversHost(phoneKey) {
				t.Fatal("fixture did not establish baseline coverage")
			}
			obj := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkContext"}, "default", world.vpc.Name)
			obj.SetGeneration(1)
			obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network-uid"})
			obj.Object["spec"] = map[string]any{"network": map[string]any{"name": "default"}, "location": map[string]any{"name": "dfw"}, "dns": map[string]any{"contextRef": map[string]any{"name": "dns"}, "accessBindingRef": map[string]any{"name": "access"}, "searches": []any{"example.internal"}}}
			if err := unstructured.SetNestedStringSlice(obj.Object, test.nameservers, "spec", "dns", "nameservers"); err != nil {
				t.Fatal(err)
			}
			if err := world.customer.Create(world.ctx, obj); err != nil {
				t.Fatal(err)
			}
			binding := world.reconcile("laptop-default")
			ready := meta.FindStatusCondition(binding.Status.Conditions, "Ready")
			if binding.Status.NetworkPlan != nil || ready == nil || ready.Reason != "ResolverRouteConflict" || ready.Status != metav1.ConditionFalse {
				t.Fatalf("binding writer accepted conflicting route: %+v", binding.Status)
			}
			world.sweep(1)
			if coversHost(laptopKey) || coversHost(phoneKey) {
				t.Fatal("endpoint retained a route covering the resolver")
			}
			if err := world.customer.Delete(world.ctx, binding); err != nil {
				t.Fatal(err)
			}
			world.sweep(1)
			if world.keyNamed(laptopKey) != nil {
				t.Fatal("binding deletion kept its Connector's key")
			}
			if coversHost(phoneKey) {
				t.Fatal("binding deletion restored resolver coverage")
			}
			if err := unstructured.SetNestedStringSlice(obj.Object, []string{"fd53::53"}, "spec", "dns", "nameservers"); err != nil {
				t.Fatal(err)
			}
			if err := world.customer.Update(world.ctx, obj); err != nil {
				t.Fatal(err)
			}
			world.bind("laptop-default", "laptop")
			world.sweep(1)
			if !coversHost(laptopKey) || !coversHost(phoneKey) {
				t.Fatal("baseline coverage did not recover after resolver moved")
			}
		})
	}
}

// A NetworkContext that grants no resolver route must not withdraw keys, even
// when a nameserver it names lies inside the baseline prefix.
func TestDemandResolverConflictNeedsAGrantedResolver(t *testing.T) {
	const host = "fd20:1::53"
	for _, test := range []struct {
		name, network, location string
		nameservers             []string
	}{
		{"another network", "other", "dfw", []string{host}},
		{"another location", "default", "ams", []string{host}},
		{"two nameservers", "default", "dfw", []string{"fd53::53", host}},
		{"zoned nameserver", "default", "dfw", []string{host + "%eth0"}},
		{"unparseable nameserver", "default", "dfw", []string{"not-an-ip"}},
		{"IPv4 nameserver", "default", "dfw", []string{"10.0.0.53"}},
		{"no nameserver", "default", "dfw", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			world := newKeyWorld(t)
			world.service.PrivateDNS = true
			world.clock = world.clock.Add(time.Hour)
			world.bind("laptop-default", "laptop")
			world.bind("phone-default", "phone")
			obj := unstructuredObject(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkContext"}, "default", world.vpc.Name)
			obj.SetGeneration(1)
			obj.SetCreationTimestamp(metav1.NewTime(world.clock.Add(-time.Hour)))
			obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network-uid"})
			obj.Object["spec"] = map[string]any{"network": map[string]any{"name": test.network}, "location": map[string]any{"name": test.location}, "dns": map[string]any{"contextRef": map[string]any{"name": "dns"}, "accessBindingRef": map[string]any{"name": "access"}, "searches": []any{"example.internal"}}}
			if err := unstructured.SetNestedStringSlice(obj.Object, test.nameservers, "spec", "dns", "nameservers"); err != nil {
				t.Fatal(err)
			}
			if err := world.customer.Create(world.ctx, obj); err != nil {
				t.Fatal(err)
			}
			binding := world.reconcile("laptop-default")
			if ready := meta.FindStatusCondition(binding.Status.Conditions, "Ready"); ready != nil && ready.Reason == "ResolverRouteConflict" {
				t.Fatalf("binding reported a conflict with no granted resolver: %+v", ready)
			}
			world.sweep(1)
			if world.keyNamed(laptopKey) == nil || world.keyNamed(phoneKey) == nil {
				t.Fatal("keys were withdrawn with no granted resolver")
			}
		})
	}
}

type resolverReadFailure struct {
	client.Client
	failure error
}

func (reader resolverReadFailure) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if obj.GetObjectKind().GroupVersionKind().Kind == "NetworkContext" {
		return reader.failure
	}
	return reader.Client.Get(ctx, key, obj, opts...)
}

func TestDemandBindingPublishesWithoutPolicy(t *testing.T) {
	world := newKeyWorld(t)
	laptop := &connectv1alpha1.Connector{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: "laptop"}, laptop); err != nil {
		t.Fatal(err)
	}
	meta.SetStatusCondition(&laptop.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "AgentOffline"})
	if err := world.customer.Status().Update(world.ctx, laptop); err != nil {
		t.Fatal(err)
	}
	class := &connectv1alpha1.ConnectorClass{ObjectMeta: metav1.ObjectMeta{Name: laptop.Spec.ClassRef}, Spec: connectv1alpha1.ConnectorClassSpec{Transports: []string{"masque-v1"}}}
	if err := reconcileConnector(world.ctx, world.customer, testClient(t, class).Build(), laptop); err != nil {
		t.Fatal(err)
	}
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	binding := world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != endpoints.ReasonAuthorizationPending || binding.Status.Transport != nil || binding.Status.NetworkPlan != nil {
		t.Fatalf("binding before placement: %+v", binding.Status)
	}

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

	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	binding = world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || condition.ObservedGeneration != binding.Generation {
		t.Fatalf("binding not Ready: %+v", binding.Status)
	}
	assignedPrefix, _ := world.claimed(world.gateway, laptopKey)
	want := &connectv1alpha1.ConnectTransportSummary{Type: "masque.connect.datum.net/v1", Authority: world.hostname, VPCSelector: world.vpc.Selector(), Transports: []string{"h3", "h2"}}
	if !equalJSON(binding.Status.Transport, want) || binding.Status.NetworkPlan.ExpectedPrefix != assignedPrefix || !slices.Equal(binding.Status.NetworkPlan.DestinationPrefixes, []string{networkPrefixValue}) || binding.Status.NetworkPlan.MTU != 1280 || binding.Status.EffectivePolicyRevision == "" || binding.Status.SelectedPlacementRef != world.placement.Name {
		t.Fatalf("published status: %+v", binding.Status)
	}
	if again := world.reconcile("laptop-default"); again.ResourceVersion != binding.ResourceVersion {
		t.Fatal("unchanged binding status rewritten")
	}

	// The binding follows its Connector, not a policy.
	world.setConnectorReady("laptop", false)
	binding = world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Reason != "ConnectorNotReady" || binding.Status.Transport != nil || binding.Status.NetworkPlan != nil {
		t.Fatalf("binding after Connector not Ready: %+v", binding.Status)
	}
}

// A key Karmada schedules away from its request is deleted with its policy
// and created again after a capped backoff, rather than staying stuck.
func TestDemandKeyPlacementSelfHeals(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	for attempt, backoff := range []int{5, 10} {
		key := world.keyNamed(laptopKey)
		world.placeKey(key, "cell-b", galacticStatus(true, "Authorized", 4))
		world.deletions = nil
		world.sweep(1)
		world.requireRevoked(key, "misplaced key")
		condition := readyCondition(world.reconcile("laptop-default"))
		if condition == nil || condition.Reason != endpoints.ReasonPlacementMismatch || !strings.Contains(condition.Message, fmt.Sprintf("re-delivery %d", attempt+1)) {
			t.Fatalf("attempt %d: binding %+v", attempt, condition)
		}
		world.sweep(backoff - 1)
		if world.keyNamed(laptopKey) != nil {
			t.Fatalf("attempt %d: key re-delivered before its %ds backoff", attempt, backoff)
		}
		world.sweep(1)
		if recreated := world.keyNamed(laptopKey); recreated == nil || recreated.GetUID() == key.GetUID() {
			t.Fatalf("attempt %d: key not re-delivered", attempt)
		}
	}
	key := world.keyNamed(laptopKey)
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	world.sweep(2)
	if current := world.keyNamed(laptopKey); current == nil || current.GetUID() != key.GetUID() {
		t.Fatal("correctly placed key re-delivered")
	}
	if condition := readyCondition(world.reconcile("laptop-default")); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("binding after self-heal: %+v", condition)
	}
}

// Two gateways of a project on the same Network and cell each get the key of
// every Connector bound to them: Galactic keeps one grant per key and
// endpoint, so a second gateway neither revokes the first one's keys nor is
// refused.
func TestDemandKeysOnEveryGateway(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.bind("phone-default", "phone")
	world.sweep(1)
	laptop := world.keyNamed(laptopKey)
	first := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw0", UID: "gw0-uid"}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: "managed-network-v1", NetworkRef: "default", Placement: world.gateway.Spec.Placement}}
	if err := world.customer.Create(world.ctx, first); err != nil {
		t.Fatal(err)
	}
	ours := world.endpoint()
	earlier := &connectv1alpha1.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: endpoints.Name("customer-uid", "gw0-uid", "dfw"), Annotations: ours.Annotations, CreationTimestamp: metav1.NewTime(ours.CreationTimestamp.Add(-time.Hour))}, Spec: ours.Spec}
	earlier.Spec.GatewayUID, earlier.Spec.GatewayName, earlier.Spec.Hostname = "gw0-uid", "gw0", "gw0.connect.example.test"
	if err := world.store.Create(world.ctx, earlier); err != nil {
		t.Fatal(err)
	}
	for _, connector := range []string{"laptop", "phone"} {
		binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: connector + "-gw0"}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: "gw0", ConnectorRef: connector, NetworkRef: "default"}}
		if err := world.customer.Create(world.ctx, binding); err != nil {
			t.Fatal(err)
		}
	}
	world.deletions = nil
	world.sweep(3)
	onHub := map[string]types.UID{}
	for _, key := range world.hubKeys() {
		onHub[key.GetName()] = key.GetUID()
	}
	if len(onHub) != 4 {
		t.Fatalf("hub keys with two gateways: %v, want both Connector keys for each", onHub)
	}
	for _, endpoint := range []*connectv1alpha1.ConnectEndpoint{ours, earlier} {
		for _, publicKey := range []string{laptopKey, phoneKey} {
			name := endpoints.AuthorizedKeyName(endpoint.Name, endpoints.AuthorizedKey{PublicKey: publicKey, VPC: world.vpc})
			if _, ok := onHub[name]; !ok {
				t.Fatalf("gateway %s has no hub key %s", endpoint.Spec.GatewayName, name)
			}
		}
	}
	if onHub[laptop.GetName()] != laptop.GetUID() {
		t.Fatal("a second gateway on the Network revoked the first one's key")
	}
	if len(world.deletions) != 0 {
		t.Fatalf("a second gateway caused deletions: %v", world.deletions)
	}
	if condition := readyCondition(world.reconcile("laptop-default")); condition != nil && condition.Reason == "KeyConflict" {
		t.Fatalf("binding with a second gateway on the Network: %+v", condition)
	}
	world.sweep(2)
	for _, key := range world.hubKeys() {
		if onHub[key.GetName()] != key.GetUID() {
			t.Fatalf("hub key %s was re-delivered on a later sweep", key.GetName())
		}
	}
	if len(world.hubKeys()) != 4 || len(world.deletions) != 0 {
		t.Fatalf("after later sweeps: %d hub keys, deletions %v", len(world.hubKeys()), world.deletions)
	}
}

// requireRevoked checks the key and then its policy were deleted with
// preconditions (the admission interceptor rejects unguarded deletes) and
// that the endpoint no longer records them.
func (world *keyWorld) requireRevoked(key *unstructured.Unstructured, context string) {
	world.t.Helper()
	if key == nil {
		world.t.Fatalf("%s: no key to revoke", context)
	}
	gone := unstructuredObject(demandKeyGVK, endpoints.CellNamespace, key.GetName())
	if err := world.hubGet(gone); !apierrors.IsNotFound(err) && gone.GetUID() == key.GetUID() {
		world.t.Fatalf("%s: key %s still on the hub (%v)", context, key.GetName(), err)
	}
	keyIndex := slices.Index(world.deletions, "hub/MASQUEAuthorizedKey/"+key.GetName())
	policyIndex := slices.Index(world.deletions, "hub/PropagationPolicy/"+key.GetName())
	if keyIndex < 0 || policyIndex < keyIndex {
		world.t.Fatalf("%s: deletions %v", context, world.deletions)
	}
	for _, receipt := range world.endpoint().Status.DeliveryReceipts {
		if receipt.Name == key.GetName() && receipt.UID == string(key.GetUID()) {
			world.t.Fatalf("%s: receipt kept for %s", context, receipt.Kind)
		}
	}
}

func equalJSON(left, right any) bool {
	a, errA := json.Marshal(left)
	b, errB := json.Marshal(right)
	return errA == nil && errB == nil && string(a) == string(b)
}

// A cell report that describes a different key than the one on the hub is
// never trusted: a stale source UID, public key, endpoint, VPC, routes or
// enabled flag, or a prefix that is not a canonical /96, keeps the binding
// not Ready.
func TestDemandKeyRejectsStaleCellReports(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	spec := func(member *unstructured.Unstructured) map[string]any { return member.Object["spec"].(map[string]any) }
	withPrefix := func(prefix string) func(*unstructured.Unstructured) {
		return func(member *unstructured.Unstructured) { member.Object["status"].(map[string]any)["prefix"] = prefix }
	}
	for name, mutate := range map[string]func(*unstructured.Unstructured){
		"source UID": func(member *unstructured.Unstructured) {
			member.SetAnnotations(map[string]string{bindingapi.ResourceTemplateUIDAnnotation: "an-earlier-key"})
		},
		"public key": func(member *unstructured.Unstructured) { spec(member)["publicKey"] = phoneKey },
		"endpoint": func(member *unstructured.Unstructured) {
			spec(member)["endpointRef"] = map[string]any{"name": "another-endpoint"}
		},
		"VPC namespace": func(member *unstructured.Unstructured) {
			spec(member)["vpcRef"] = map[string]any{"namespace": "ns-other", "name": world.vpc.Name}
		},
		"VPC name": func(member *unstructured.Unstructured) {
			spec(member)["vpcRef"] = map[string]any{"namespace": world.vpc.Namespace, "name": "other-dfw"}
		},
		"routes":         func(member *unstructured.Unstructured) { spec(member)["routes"] = []any{"fd00:dead::/48"} },
		"enabled":        func(member *unstructured.Unstructured) { spec(member)["enabled"] = false },
		"no prefix":      withPrefix(""),
		"IPv4 prefix":    withPrefix("10.0.0.0/8"),
		"wide prefix":    withPrefix("fd20:db8:4c::/64"),
		"unmasked /96":   withPrefix("fd20:db8:4c:0:ff00:1:0:1/96"),
		"garbage prefix": withPrefix("not-a-prefix"),
	} {
		world.mutateMember = mutate
		world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
		binding := world.reconcile("laptop-default")
		if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != endpoints.ReasonAuthorizationPending || binding.Status.Transport != nil || binding.Status.NetworkPlan != nil {
			t.Fatalf("stale %s accepted: %+v", name, binding.Status)
		}
	}
	// A cell whose key API predates assigned ranges allocates its own /96.
	world.mutateMember = withPrefix("fd20:db8:4c:0:ff00:1::/96")
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	if condition := readyCondition(world.reconcile("laptop-default")); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != "AddressMismatch" {
		t.Fatalf("a /96 the IPAM service did not assign was accepted: %+v", condition)
	}
	world.mutateMember = nil
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	if condition := readyCondition(world.reconcile("laptop-default")); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("matching report not accepted: %+v", condition)
	}
}

// A Connector's addresses on a gateway come from the IPAM service: two /96
// claims in the gateway's namespace, owned by the gateway. A key waits for
// its claims to bind, keeps them while its Connector is offline, and loses
// them only when no Connector holds the key.
func TestDemandAddressesComeFromIPAM(t *testing.T) {
	world := newKeyWorld(t)
	world.ipamStalled = true
	world.bind("laptop-default", "laptop")
	world.bind("phone-default", "phone")
	world.sweep(2)
	if got := world.hubKeys(); len(got) != 0 {
		t.Fatalf("keys delivered before their addresses were bound: %d", len(got))
	}
	if condition := readyCondition(world.reconcile("laptop-default")); condition == nil || condition.Reason != "AddressPending" {
		t.Fatalf("binding before its addresses were bound: %+v", condition)
	}
	claims := world.claims(world.gateway)
	if len(claims) != 4 {
		t.Fatalf("claims for two Connectors: %d, want a client and a gateway range each", len(claims))
	}
	for index := range claims {
		claim := &claims[index]
		wantSpec := map[string]any{
			"className": demandAddressClass, "ipFamily": "IPv6", "reclaimPolicy": "Delete",
			"ownerRef": map[string]any{"apiGroup": "connect.datumapis.com", "kind": "ConnectGateway", "name": "gw"},
			"scope": map[string]any{
				"location": map[string]any{"apiGroup": "networking.datumapis.com", "kind": "Location", "name": "dfw"},
				"network":  map[string]any{"apiGroup": "networking.datumapis.com", "kind": "Network", "name": "default"},
			},
		}
		owners := claim.GetOwnerReferences()
		if !equalJSON(claim.Object["spec"], wantSpec) || len(owners) != 1 || owners[0].UID != world.gateway.UID || owners[0].Kind != "ConnectGateway" {
			t.Fatalf("claim %s: spec %v, owners %v", claim.GetName(), claim.Object["spec"], owners)
		}
		// The IPAM service binds the claim.
		world.ipamBlocks++
		claim.Object["status"] = map[string]any{"phase": "Bound", "allocatedCIDR": fmt.Sprintf("fd20:db8:4c:0:0:%x::/96", world.ipamBlocks)}
		if err := world.customer.Update(world.ctx, claim); err != nil {
			t.Fatal(err)
		}
	}
	world.ipamStalled = false
	world.sweep(2)
	if got := world.publicKeys(); !slices.Equal(got, []string{laptopKey, phoneKey}) {
		t.Fatalf("keys once their addresses were bound: %v", got)
	}
	seen := map[string]bool{}
	for _, key := range world.hubKeys() {
		for _, field := range []string{"prefix", "clientPool"} {
			value, _, _ := unstructured.NestedString(key.Object, "spec", field)
			if value == "" || seen[value] {
				t.Fatalf("key %s has %s %q, want a range no other key holds", key.GetName(), field, value)
			}
			seen[value] = true
		}
	}
	prefix, pool := world.claimed(world.gateway, laptopKey)

	// An ineligible Connector loses its key and keeps its addresses.
	connector := &connectv1alpha1.Connector{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: "laptop"}, connector); err != nil {
		t.Fatal(err)
	}
	ready := connector.Status.DeepCopy()
	meta.SetStatusCondition(&connector.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "NotReady"})
	if err := world.customer.Status().Update(world.ctx, connector); err != nil {
		t.Fatal(err)
	}
	world.sweep(2)
	if got := world.publicKeys(); !slices.Equal(got, []string{phoneKey}) || len(world.claims(world.gateway)) != 4 {
		t.Fatalf("ineligible Connector: keys %v, %d claims", got, len(world.claims(world.gateway)))
	}
	connector.Status = *ready
	if err := world.customer.Status().Update(world.ctx, connector); err != nil {
		t.Fatal(err)
	}
	world.sweep(2)
	if again, againPool := world.claimed(world.gateway, laptopKey); again != prefix || againPool != pool {
		t.Fatalf("a returning Connector moved from %s, %s to %s, %s", prefix, pool, again, againPool)
	}

	// Deleting the Connector releases its addresses and no one else's.
	if err := world.customer.Delete(world.ctx, connector); err != nil {
		t.Fatal(err)
	}
	world.sweep(2)
	remaining := world.claims(world.gateway)
	if len(remaining) != 2 {
		t.Fatalf("claims after deleting a Connector: %d", len(remaining))
	}
	for index := range remaining {
		if remaining[index].GetLabels()[demandAddressKeyLabel] != demandAddressKey(phoneKey) {
			t.Fatalf("claim %s survived its Connector", remaining[index].GetName())
		}
	}
}

// Claims the gateway no longer needs are released: those of a Network it no
// longer uses, of a Location it has no active endpoint at, and of a
// Connector that is being deleted. A claim the IPAM service bound to
// something unusable, or that belongs to something else, is reported.
func TestDemandAddressesReleasedAndRefused(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.bind("phone-default", "phone")
	world.sweep(2)
	stray := func(name, key, network, location string) *unstructured.Unstructured {
		claim := unstructuredObject(ipClaimGVK, "default", name)
		claim.SetLabels(map[string]string{demandAddressGatewayLabel: string(world.gateway.UID), demandAddressKeyLabel: demandAddressKey(key), demandAddressNetworkLabel: network, demandAddressLocationLabel: location})
		if err := world.customer.Create(world.ctx, claim); err != nil {
			t.Fatal(err)
		}
		return claim
	}
	stray("old-network", laptopKey, "other", "dfw")
	stray("old-location", laptopKey, "default", "ord")
	stray("no-connector", strings.Repeat("0a", 32), "default", "dfw")
	world.sweep(1)
	claims := world.claims(world.gateway)
	if len(claims) != 4 {
		names := []string{}
		for index := range claims {
			names = append(names, claims[index].GetName())
		}
		t.Fatalf("claims after releasing strays: %v", names)
	}
	world.claimed(world.gateway, laptopKey)
	world.claimed(world.gateway, phoneKey)

	// A Connector held by a finalizer while it is deleted holds no claim.
	connector := &connectv1alpha1.Connector{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: "phone"}, connector); err != nil {
		t.Fatal(err)
	}
	connector.Finalizers = []string{"example.com/hold"}
	if err := world.customer.Update(world.ctx, connector); err != nil {
		t.Fatal(err)
	}
	if err := world.customer.Delete(world.ctx, connector); err != nil {
		t.Fatal(err)
	}
	world.sweep(2)
	for _, claim := range world.claims(world.gateway) {
		if claim.GetLabels()[demandAddressKeyLabel] != demandAddressKey(laptopKey) {
			t.Fatalf("claim %s outlived its deleting Connector", claim.GetName())
		}
	}

	rebind := func(role string, status map[string]any, labels map[string]string) {
		t.Helper()
		claim := unstructuredObject(ipClaimGVK, "default", demandAddressClaimName(world.gateway, laptopKey, "default", "dfw", role))
		if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(claim), claim); err != nil {
			t.Fatal(err)
		}
		if status != nil {
			claim.Object["status"] = status
		}
		if labels != nil {
			claim.SetLabels(labels)
		}
		if err := world.customer.Update(world.ctx, claim); err != nil {
			t.Fatal(err)
		}
	}
	prefix, pool := world.claimed(world.gateway, laptopKey)
	wantReason := func(context, reason string) {
		t.Helper()
		if condition := readyCondition(world.reconcile("laptop-default")); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != reason {
			t.Fatalf("%s: binding %+v, want %s", context, condition, reason)
		}
	}
	bound := func(cidr string) map[string]any { return map[string]any{"phase": "Bound", "allocatedCIDR": cidr} }
	rebind(demandAddressPool, bound("fd20:db8:4c::/64"), nil)
	wantReason("a pool that is not a /96", "AddressInvalid")
	rebind(demandAddressPool, bound(prefix), nil)
	wantReason("a pool equal to the prefix", "AddressInvalid")
	rebind(demandAddressPool, map[string]any{"phase": "Pending"}, nil)
	wantReason("an unbound pool", "AddressPending")
	rebind(demandAddressPool, bound(pool), map[string]string{demandAddressGatewayLabel: "another-gateway"})
	wantReason("a claim of another gateway", "AddressConflict")

	// The gateway's label alone does not make a claim the gateway's: its
	// controller reference and the spec Connect sets must match too.
	rebind(demandAddressPool, bound(pool), demandAddressLabels(world.gateway, laptopKey, "default", "dfw"))
	if condition := readyCondition(world.reconcile("laptop-default")); condition != nil && condition.Reason == "AddressConflict" {
		t.Fatalf("restored claim still conflicts: %+v", condition)
	}
	tamper := func(context string, mutate func(*unstructured.Unstructured)) {
		t.Helper()
		claim := unstructuredObject(ipClaimGVK, "default", demandAddressClaimName(world.gateway, laptopKey, "default", "dfw", demandAddressPool))
		if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(claim), claim); err != nil {
			t.Fatal(err)
		}
		original := claim.DeepCopy()
		mutate(claim)
		if err := world.customer.Update(world.ctx, claim); err != nil {
			t.Fatal(err)
		}
		wantReason(context, "AddressConflict")
		if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(claim), claim); err != nil {
			t.Fatal(err)
		}
		original.SetResourceVersion(claim.GetResourceVersion())
		if err := world.customer.Update(world.ctx, original); err != nil {
			t.Fatal(err)
		}
	}
	tamper("a claim without an owner", func(claim *unstructured.Unstructured) { claim.SetOwnerReferences(nil) })
	tamper("a claim another gateway controls", func(claim *unstructured.Unstructured) {
		owners := claim.GetOwnerReferences()
		owners[0].UID = "another-gateway"
		claim.SetOwnerReferences(owners)
	})
	tamper("a claim of another class", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "another-class", "spec", "className")
	})
	tamper("a claim for another network", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "other", "spec", "scope", "network", "name")
	})
	tamper("a claim for another key", func(claim *unstructured.Unstructured) {
		labels := claim.GetLabels()
		labels[demandAddressKeyLabel] = demandAddressKey(phoneKey)
		claim.SetLabels(labels)
	})
	// A planted claim that matches everything Connect checks but adds a
	// field of its own cannot steer the block or widen the claim.
	tamper("a claim pinning an address", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "fd00:dead::/96", "spec", "address")
	})
	tamper("a claim choosing its prefix length", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, int64(64), "spec", "prefixLength")
	})
	tamper("a claim of another target", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "ScopeRange", "spec", "target")
	})
	tamper("a claim of an unknown field", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "x", "spec", "futureField")
	})
	tamper("a claim for another location", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "other", "spec", "scope", "location", "name")
	})
	tamper("a claim with an extra scope role", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedMap(claim.Object, map[string]interface{}{"apiGroup": "networking.datumapis.com", "kind": "Subnet", "name": "other"}, "spec", "scope", "subnet")
	})
	tamper("a claim with an extra scope field", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "x", "spec", "scope", "network", "uid")
	})
	tamper("a claim of another family", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "IPv4", "spec", "ipFamily")
	})
	tamper("a claim another policy reclaims", func(claim *unstructured.Unstructured) {
		_ = unstructured.SetNestedField(claim.Object, "Retain", "spec", "reclaimPolicy")
	})
	// The fields the IPAM service writes into every claim on create do not
	// make a conflict: addressScope from the class, ownerRef replaced by the
	// requesting project, and the default target.
	claim := unstructuredObject(ipClaimGVK, "default", demandAddressClaimName(world.gateway, laptopKey, "default", "dfw", demandAddressPool))
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(claim), claim); err != nil {
		t.Fatal(err)
	}
	_ = unstructured.SetNestedField(claim.Object, "Private", "spec", "addressScope")
	_ = unstructured.SetNestedField(claim.Object, "Block", "spec", "target")
	_ = unstructured.SetNestedMap(claim.Object, map[string]interface{}{"apiGroup": "resourcemanager.miloapis.com", "kind": "Project", "name": "customer"}, "spec", "ownerRef")
	if err := world.customer.Update(world.ctx, claim); err != nil {
		t.Fatal(err)
	}
	if condition := readyCondition(world.reconcile("laptop-default")); condition != nil && condition.Reason == "AddressConflict" {
		t.Fatalf("defaulted spec field conflicts: %+v", condition)
	}
}
