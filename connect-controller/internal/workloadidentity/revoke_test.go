package workloadidentity

import (
	"context"
	"strings"
	"testing"
	"time"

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

// A binding shows that the settings are withdrawn only when it is the object's
// own, schedules it somewhere and evicts it from nowhere. Otherwise a cell that
// can't be reached may still use them, so the object is kept, and its network's
// addresses with it, until no session can be left.
func TestRevokeWaitsOutWhatNoCellConfirms(t *testing.T) {
	change := func(value any, fields ...string) func(binding *unstructured.Unstructured) {
		return func(binding *unstructured.Unstructured) { mustSet(binding, value, fields...) }
	}
	for name, tc := range map[string]struct {
		bound  bool
		reason string
		change func(binding *unstructured.Unstructured)
		// waits says the object is kept until its settings are old enough, not
		// only until sessions have ended, and held that it is kept even then.
		waits, held bool
	}{
		"disabled in its cell":                     {true, "Disabled", nil, false, false},
		"never bound":                              {false, "", nil, true, false},
		"scheduled nowhere":                        {true, "Disabled", change([]any{}, "spec", "clusters"), true, false},
		"being evicted from another cell":          {true, "Disabled", change([]any{map[string]any{"fromCluster": "cell-b"}}, "spec", "gracefulEvictionTasks"), true, false},
		"another object's binding":                 {true, "Disabled", change("earlier-uid", "spec", "resource", "uid"), true, false},
		"applied in its cell":                      {true, "Applied", nil, true, true},
		"applied in its cell, evicted from others": {true, "Applied", change([]any{map[string]any{"fromCluster": "cell-b"}}, "spec", "gracefulEvictionTasks"), true, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newHubFixture(t)
			object := f.write(testTarget(t, "first")).Name
			if tc.bound {
				f.bind(object, tc.reason)
			}
			if tc.change != nil {
				binding := &unstructured.Unstructured{}
				binding.SetGroupVersionKind(resourceBindingGVK)
				key := client.ObjectKey{Namespace: hubNamespace, Name: object + "-networkworkloadidentity"}
				if err := f.hub.Get(context.Background(), key, binding); err != nil {
					t.Fatal(err)
				}
				tc.change(binding)
				if err := f.hub.Update(context.Background(), binding); err != nil {
					t.Fatal(err)
				}
			}
			released := 0
			revoke := func() bool {
				done, err := f.w.Revoke(context.Background(), object, func(context.Context) error { released++; return nil })
				if err != nil {
					t.Fatal(err)
				}
				return done
			}
			if revoke() {
				t.Fatal("deleted without being disabled first")
			}
			revoke()
			f.now = f.now.Add(ReleaseAfter - time.Second)
			if revoke() || released != 0 || f.gone(object) {
				t.Fatalf("released %d times while sessions may still be ending", released)
			}
			f.now = f.now.Add(time.Second)
			if done := revoke(); done == tc.waits || (released == 1) == tc.waits || f.gone(object) == tc.waits {
				t.Fatalf("once sessions ended: done %t, released %d times; want it to wait: %t", done, released, tc.waits)
			}
			f.now = testRenderedAt.Add(SettledAfter - time.Second)
			if done := revoke(); done == tc.waits || f.gone(object) == tc.waits {
				t.Fatalf("a second early: done %t; want it to wait: %t", done, tc.waits)
			}
			f.now = f.now.Add(time.Second)
			if done := revoke(); done == tc.held || f.gone(object) == tc.held || (released == 1) == tc.held {
				t.Fatalf("once settled: done %t, released %d times; want it held: %t", done, released, tc.held)
			}
		})
	}
}

// The wait for sessions to end starts when a cell is first seen to have removed
// the settings, whatever its report was before. It starts over when the cell
// reports otherwise, for another object, and after a restart.
func TestRevokeCountsFromWhatItSaw(t *testing.T) {
	for name, tc := range map[string]struct {
		between func(f *hubFixture, name string)
		again   bool
	}{
		"nothing between": {func(*hubFixture, string) {}, false},
		"not disabled between": {func(f *hubFixture, name string) {
			f.bind(name, "ConfigurationRefused")
			f.revoke(name)
			f.bind(name, "Disabled")
		}, true},
		"another object since": {func(f *hubFixture, name string) {
			u, _, _ := f.delivered(name)
			u.SetUID("uid-2")
			if err := f.hub.Update(context.Background(), u); err != nil {
				f.t.Fatal(err)
			}
			binding := &unstructured.Unstructured{}
			binding.SetGroupVersionKind(resourceBindingGVK)
			key := client.ObjectKey{Namespace: hubNamespace, Name: name + "-networkworkloadidentity"}
			if err := f.hub.Get(context.Background(), key, binding); err != nil {
				f.t.Fatal(err)
			}
			mustSet(binding, "uid-2", "spec", "resource", "uid")
			if err := f.hub.Update(context.Background(), binding); err != nil {
				f.t.Fatal(err)
			}
		}, true},
		"a restart between": {func(f *hubFixture, _ string) {
			f.w = &Writer{Hub: f.hub, Namespace: hubNamespace, Provider: "masque", Now: func() time.Time { return f.now }}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newHubFixture(t)
			object := f.write(testTarget(t, "first")).Name
			f.bind(object, "ConfigurationRefused")
			revoke := func() bool {
				done, err := f.w.Revoke(context.Background(), object, func(context.Context) error { return nil })
				if err != nil {
					t.Fatal(err)
				}
				return done
			}
			revoke()
			// Longer than ReleaseAfter with the pool still in the cell.
			f.now = f.now.Add(2 * ReleaseAfter)
			f.bind(object, "Disabled")
			if revoke() {
				t.Fatal("released as soon as the cell removed the settings")
			}
			f.now = f.now.Add(ReleaseAfter - time.Second)
			tc.between(f, object)
			revoke()
			f.now = f.now.Add(time.Second)
			if done := revoke(); done == tc.again {
				t.Fatalf("done %t, want the wait to start over: %t", done, tc.again)
			}
			f.now = f.now.Add(ReleaseAfter)
			if !tc.again {
				return
			}
			if !revoke() {
				t.Fatal("never released")
			}
		})
	}
}

// A revocation that has begun is finished before the network is delivered again,
// under a new object. Enabled again, the old one would keep its cell's earlier
// Disabled report, and pass for withdrawn the next time it is disabled.
func TestWriteFinishesARevocationFirst(t *testing.T) {
	f := newHubFixture(t)
	target := testTarget(t, "first")
	name := f.write(target).Name
	f.bind(name, "Applied")
	f.revoke(name)
	for range 2 {
		if result := f.write(target); !result.Revoking || result.Written {
			t.Fatalf("result %+v while the cell still applies the settings", result)
		}
		u, _, _ := f.delivered(name)
		if enabled, _, _ := unstructured.NestedBool(u.Object, "spec", "enabled"); enabled {
			t.Fatal("enabled again before its revocation ended")
		}
	}
	f.bind(name, "Disabled")
	if result := f.write(target); !result.Revoking || !f.gone(name) {
		t.Fatalf("result %+v; want the old object gone once its cell is done with it", result)
	}
	if result := f.write(target); !result.Written || result.Revoking || result.Revision != 1 {
		t.Fatalf("result %+v; want the network delivered anew", result)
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
