package workloadidentity

import (
	"context"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// bind writes the object's ResourceBinding as Karmada keeps it: scheduled to
// cell-a, with that cell's Ready reason reflected.
func (f *hubFixture) bind(name, reason string) {
	f.t.Helper()
	binding := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"clusters": []any{map[string]any{"name": "cell-a"}}},
		"status": map[string]any{"aggregatedStatus": []any{map[string]any{"clusterName": "cell-a", "applied": true,
			"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "False",
				"reason": reason}}}}}},
	}}
	binding.SetGroupVersionKind(resourceBindingGVK)
	binding.SetNamespace(hubNamespace)
	binding.SetName(name + "-networkworkloadidentity")
	existing := binding.DeepCopy()
	if err := f.hub.Get(context.Background(), client.ObjectKeyFromObject(binding), existing); err == nil {
		binding.SetResourceVersion(existing.GetResourceVersion())
		if err := f.hub.Update(context.Background(), binding); err != nil {
			f.t.Fatal(err)
		}
		return
	}
	if err := f.hub.Create(context.Background(), binding); err != nil {
		f.t.Fatal(err)
	}
}

func (f *hubFixture) revoke(name string) bool {
	f.t.Helper()
	done, err := f.w.Revoke(context.Background(), name, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return done
}

func (f *hubFixture) gone(name string) bool {
	f.t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(NetworkWorkloadIdentityGVK)
	objectErr := f.hub.Get(context.Background(), client.ObjectKey{Namespace: hubNamespace, Name: name}, u)
	p := &unstructured.Unstructured{}
	p.SetGroupVersionKind(propagationPolicyGVK)
	policyErr := f.hub.Get(context.Background(), client.ObjectKey{Namespace: hubNamespace, Name: name}, p)
	return apierrors.IsNotFound(objectErr) && apierrors.IsNotFound(policyErr)
}

func TestRevokeWaitsForEveryCellToReportDisabled(t *testing.T) {
	f := newHubFixture(t)
	name := f.write(testTarget(t, "first")).Name
	f.bind(name, "Applied")
	if f.revoke(name) {
		t.Fatal("revoked before the cell was told")
	}
	u, _, _ := f.delivered(name)
	if enabled, _, _ := unstructured.NestedBool(u.Object, "spec", "enabled"); enabled {
		t.Fatal("still enabled after the first revoke")
	}
	if f.revoke(name) || f.gone(name) {
		t.Fatal("deleted while the cell still reports Applied")
	}
	f.bind(name, "Disabled")
	if !f.revoke(name) || !f.gone(name) {
		t.Fatal("the object and its policy remain after every cell reported Disabled")
	}
}

func TestRevokeDeletesAnObjectPlacedNowhere(t *testing.T) {
	f := newHubFixture(t)
	name := f.write(testTarget(t, "first")).Name
	if f.revoke(name) {
		t.Fatal("deleted without being disabled first")
	}
	if !f.revoke(name) || !f.gone(name) {
		t.Fatal("an object no cluster holds was kept")
	}
}

func TestRevokeOfAnAbsentObjectIsDone(t *testing.T) {
	f := newHubFixture(t)
	if !f.revoke("wi-absent") {
		t.Fatal("revoking nothing isn't done")
	}
}

// A cell applies an object's settings once it reports Ready at their revision.
func TestApplied(t *testing.T) {
	f := newHubFixture(t)
	name := f.write(testTarget(t, "a")).Name
	report := func(cells ...map[string]any) {
		clusters, statuses := []any{}, []any{}
		for i, status := range cells {
			cluster := string(rune('a' + i))
			clusters = append(clusters, map[string]any{"name": cluster})
			if status != nil {
				statuses = append(statuses, map[string]any{"clusterName": cluster, "status": status})
			}
		}
		f.bind(name, "")
		binding := &unstructured.Unstructured{}
		binding.SetGroupVersionKind(resourceBindingGVK)
		if err := f.hub.Get(context.Background(), client.ObjectKey{Namespace: hubNamespace, Name: name + "-networkworkloadidentity"}, binding); err != nil {
			t.Fatal(err)
		}
		mustSet(binding, clusters, "spec", "clusters")
		mustSet(binding, statuses, "status", "aggregatedStatus")
		if err := f.hub.Update(context.Background(), binding); err != nil {
			t.Fatal(err)
		}
	}
	says := func(status, reason string, revision int64) map[string]any {
		return map[string]any{"revision": revision, "conditions": []any{map[string]any{"type": "Ready", "status": status,
			"reason": reason}}}
	}
	check := func(when string, want bool) {
		t.Helper()
		applied, why, err := f.w.Applied(context.Background(), name, 2)
		if err != nil || applied != want || (why == "") != want {
			t.Errorf("%s: applied %t, %q (%v), want %t", when, applied, why, err, want)
		}
	}
	check("with no binding", false)
	report()
	check("scheduled nowhere", false)
	report(nil)
	check("with nothing reported", false)
	report(says("True", "Applied", 1))
	check("at an earlier revision", false)
	report(says("False", "NotServed", 2))
	check("refused", false)
	if _, why, _ := f.w.Applied(context.Background(), name, 2); !strings.Contains(why, "NotServed") {
		t.Errorf("refused: %q doesn't say why", why)
	}
	report(says("True", "Applied", 2))
	check("applied", true)
	report(says("True", "Applied", 2), nil)
	check("applied by one cell of two", false)
}
