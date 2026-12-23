package workloadidentity

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	galacticwi "go.datum.net/galactic/pkg/workloadidentity"
)

const hubNamespace = "masque-system"

// hubFixture is a fake hub that knows the two kinds the writer writes, and a
// clock the tests move.
type hubFixture struct {
	t   *testing.T
	hub client.Client
	now time.Time
	w   *Writer
}

func newHubFixture(t *testing.T) *hubFixture {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, gvk := range []schema.GroupVersionKind{NetworkWorkloadIdentityGVK, propagationPolicyGVK, resourceBindingGVK} {
		scheme.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
		scheme.AddKnownTypeWithName(gvk.GroupVersion().WithKind(gvk.Kind+"List"), &unstructured.UnstructuredList{})
	}
	bindings, settings := &unstructured.Unstructured{}, &unstructured.Unstructured{}
	bindings.SetGroupVersionKind(resourceBindingGVK)
	settings.SetGroupVersionKind(NetworkWorkloadIdentityGVK)
	byName := func(o client.Object) []string { return []string{o.GetName()} }
	f := &hubFixture{t: t, hub: fake.NewClientBuilder().WithScheme(scheme).WithIndex(bindings, "metadata.name", byName).
		WithIndex(settings, "metadata.name", byName).Build(), now: testRenderedAt}
	f.w = &Writer{Hub: f.hub, Namespace: hubNamespace, Provider: "masque", Now: func() time.Time { return f.now }}
	return f
}

func testTarget(t *testing.T, issuers ...string) Target {
	t.Helper()
	target := Target{Project: "project-a", Network: testNetwork, VPCNamespace: "ns-1", VPCName: "net-location-a", NetworkUID: "network-uid",
		Pool: Pool{Prefix: "2001:db8:1:20:1::/80", ClientPool: "2001:db8:1:20:2::/120"}}
	if len(issuers) > 0 {
		target.Issuers = usableIssuers(t, issuers...)
	}
	return target
}

func (f *hubFixture) write(target Target) Result {
	f.t.Helper()
	result, err := f.w.Write(context.Background(), target)
	if err != nil {
		f.t.Fatal(err)
	}
	return result
}

// delivered returns the hub's object for target and its configuration's stamp.
func (f *hubFixture) delivered(name string) (*unstructured.Unstructured, int64, string) {
	f.t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(NetworkWorkloadIdentityGVK)
	if err := f.hub.Get(context.Background(), client.ObjectKey{Namespace: hubNamespace, Name: name}, u); err != nil {
		f.t.Fatal(err)
	}
	configuration, _, _ := unstructured.NestedString(u.Object, "spec", "configuration")
	var stamp struct {
		Revision   int64  `json:"revision"`
		RenderedAt string `json:"renderedAt"`
	}
	if err := json.Unmarshal([]byte(configuration), &stamp); err != nil {
		f.t.Fatal(err)
	}
	return u, stamp.Revision, stamp.RenderedAt
}

func TestWriteDeliversTheObjectAndItsPolicy(t *testing.T) {
	f := newHubFixture(t)
	result := f.write(testTarget(t, "first"))
	if !result.Written || result.Revision != 1 || result.Name != ObjectName("project-a", "default", "net", "location-a") {
		t.Fatalf("result %+v", result)
	}
	u, _, _ := f.delivered(result.Name)
	spec, _ := u.Object["spec"].(map[string]any)
	if spec["networkUID"] != "network-uid" || spec["enabled"] != true ||
		!covers(spec["vpcRef"], map[string]any{"namespace": "ns-1", "name": "net-location-a"}) ||
		!covers(spec["providerRef"], map[string]any{"name": "masque"}) {
		t.Fatalf("spec %v", spec)
	}
	configuration, _ := spec["configuration"].(string)
	if _, err := galacticwi.CheckConfiguration([]byte(configuration)); err != nil {
		t.Fatalf("the delivered configuration: %v", err)
	}
	policy := &unstructured.Unstructured{}
	policy.SetGroupVersionKind(propagationPolicyGVK)
	if err := f.hub.Get(context.Background(), client.ObjectKey{Namespace: hubNamespace, Name: result.Name}, policy); err != nil {
		t.Fatal(err)
	}
	selectors, _, _ := unstructured.NestedSlice(policy.Object, "spec", "resourceSelectors")
	labels, _, _ := unstructured.NestedStringMap(policy.Object, "spec", "placement", "clusterAffinity", "labelSelector",
		"matchLabels")
	spread, _, _ := unstructured.NestedSlice(policy.Object, "spec", "placement", "spreadConstraints")
	if len(selectors) != 1 || selectors[0].(map[string]any)["name"] != result.Name ||
		labels["topology.datum.net/location"] != "location-a" || labels["infra.datum.net/gateways"] != "enabled" ||
		len(spread) != 1 || spread[0].(map[string]any)["maxGroups"] != int64(1) {
		t.Fatalf("policy %v", policy.Object["spec"])
	}
}

func TestWriteRaisesTheRevisionOnlyOnAChange(t *testing.T) {
	f := newHubFixture(t)
	name := f.write(testTarget(t, "first")).Name
	before, _, stamp := f.delivered(name)

	f.now = testRenderedAt.Add(RefreshAfter - time.Minute)
	if result := f.write(testTarget(t, "first")); result.Written || result.Revision != 1 {
		t.Fatalf("nothing changed, yet %+v", result)
	}
	after, _, _ := f.delivered(name)
	if after.GetResourceVersion() != before.GetResourceVersion() {
		t.Fatal("an unchanged configuration was rewritten")
	}

	f.now = testRenderedAt.Add(RefreshAfter)
	if result := f.write(testTarget(t, "first")); !result.Written || result.Revision != 1 {
		t.Fatalf("a stale stamp: %+v", result)
	}
	if _, revision, restamped := f.delivered(name); revision != 1 || restamped == stamp {
		t.Fatalf("revision %d stamp %s, want revision 1 and a new stamp", revision, restamped)
	}

	f.now = f.now.Add(time.Minute)
	if result := f.write(testTarget(t, "first", "second")); !result.Written || result.Revision != 2 {
		t.Fatalf("a new issuer: %+v", result)
	}
	if result := f.write(testTarget(t)); !result.Written || result.Revision != 3 {
		t.Fatalf("no issuer left: %+v", result)
	}
}

func TestWriteRevokesAReCreatedNetworksObject(t *testing.T) {
	f := newHubFixture(t)
	name := f.write(testTarget(t, "first")).Name
	recreated := testTarget(t, "first")
	recreated.NetworkUID = "network-uid-2"
	if result := f.write(recreated); !result.Revoking || result.Written {
		t.Fatalf("result %+v, want the old object revoked first", result)
	}
	u, _, _ := f.delivered(name)
	if enabled, _, _ := unstructured.NestedBool(u.Object, "spec", "enabled"); enabled {
		t.Fatal("the re-created network's predecessor is still enabled")
	}
	if uid, _, _ := unstructured.NestedString(u.Object, "spec", "networkUID"); uid != "network-uid" {
		t.Fatalf("the object was rewritten in place for network UID %s", uid)
	}
}

// Every project's objects share the runtime namespace: an object under the
// target's name that delivers another network is never revoked or rewritten
// for it, even when its network UID differs.
func TestWriteNeverRevokesAnotherNetworksObject(t *testing.T) {
	f := newHubFixture(t)
	name := f.write(testTarget(t, "first")).Name
	u, _, _ := f.delivered(name)
	u.SetAnnotations(map[string]string{AnnotationNetwork: "project-b/default/net/location-a"})
	if err := f.hub.Update(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	other := testTarget(t, "first")
	other.NetworkUID = "network-uid-2"
	if _, err := f.w.Write(context.Background(), other); err == nil {
		t.Fatal("Write took over an object that delivers another project's network")
	}
	after, _, _ := f.delivered(name)
	if enabled, _, _ := unstructured.NestedBool(after.Object, "spec", "enabled"); !enabled ||
		after.GetResourceVersion() != u.GetResourceVersion() {
		t.Fatal("another project's object was changed")
	}
}

func TestWriteLeavesTheHubsDefaultsAlone(t *testing.T) {
	f := newHubFixture(t)
	name := f.write(testTarget(t, "first")).Name
	policy := &unstructured.Unstructured{}
	policy.SetGroupVersionKind(propagationPolicyGVK)
	key := client.ObjectKey{Namespace: hubNamespace, Name: name}
	if err := f.hub.Get(context.Background(), key, policy); err != nil {
		t.Fatal(err)
	}
	// A field Karmada's webhook defaults, which the writer never sets.
	if err := unstructured.SetNestedField(policy.Object, false, "spec", "propagateDeps"); err != nil {
		t.Fatal(err)
	}
	if err := f.hub.Update(context.Background(), policy); err != nil {
		t.Fatal(err)
	}
	version := policy.GetResourceVersion()
	f.write(testTarget(t, "first"))
	if err := f.hub.Get(context.Background(), key, policy); err != nil {
		t.Fatal(err)
	}
	if policy.GetResourceVersion() != version {
		t.Fatal("the policy was rewritten for a field the hub defaulted")
	}
}

func TestCovers(t *testing.T) {
	have := map[string]any{"a": int64(1), "b": []any{map[string]any{"c": "d", "e": true}}, "f": "g"}
	for _, want := range []any{map[string]any{"a": int64(1)}, map[string]any{"b": []any{map[string]any{"c": "d"}}}} {
		if !covers(have, want) {
			t.Errorf("%v doesn't cover %v", have, want)
		}
	}
	for _, want := range []any{map[string]any{"a": int64(2)}, map[string]any{"b": []any{}},
		map[string]any{"h": "i"}, map[string]any{"b": []any{map[string]any{"c": "x"}}}} {
		if covers(have, want) {
			t.Errorf("%v covers %v", have, want)
		}
	}
}

// A withdrawal is delivered even when the additions that come with it don't
// all fit: what the settings already list is kept first, then additions while
// they fit, and the rest are left out and named.
func TestWriteDeliversAWithdrawalBesideAdditionsThatDontFit(t *testing.T) {
	f := newHubFixture(t)
	all := usableIssuers(t, "first", "second", "third", "fourth")
	limitTo(t, all)
	named := map[string]Issuer{}
	for _, issuer := range all {
		named[issuer.Name] = issuer
	}
	third, fourth := named["third"], named["fourth"]
	fourth.created = testRenderedAt
	target := testTarget(t)
	target.Issuers = []Issuer{named["first"], named["second"]}
	name := f.write(target).Name
	target.Issuers = []Issuer{named["first"], third, fourth}
	result := f.write(target)
	if !result.Written || result.Revision != 2 || !slices.Equal(result.LeftOut, []string{named["fourth"].Rule}) {
		t.Fatalf("result %+v, want revision 2 with %s left out", result, named["fourth"].Rule)
	}
	u, _, _ := f.delivered(name)
	configuration, _, _ := unstructured.NestedString(u.Object, "spec", "configuration")
	for _, issuer := range all {
		want := issuer.Name == "first" || issuer.Name == "third"
		if listed := strings.Contains(configuration, `"`+issuer.URL+`"`); listed != want {
			t.Errorf("issuer %s listed %t, want %t", issuer.Name, listed, want)
		}
	}
}
