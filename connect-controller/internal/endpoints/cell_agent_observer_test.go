package endpoints

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"strings"
	"testing"
	"time"
)

func TestInvalidateOnlyLocalIncarnation(t *testing.T) {
	request := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"location": "dfw", "hostname": "one.example.com"}, "status": map[string]any{"phase": "CapacityVerified", "capacity": map[string]any{}, "observedRequestUID": "old"}}}
	request.SetGroupVersionKind(demandGVK)
	request.SetNamespace(CellNamespace)
	request.SetName("ce-" + strings.Repeat("a", 40))
	request.SetCreationTimestamp(metav1.NewTime(time.Now().Add(-time.Minute)))
	request.SetGeneration(1)
	request.SetUID("current")
	remote := request.DeepCopy()
	remote.SetName("ce-" + strings.Repeat("b", 40))
	remote.Object["spec"].(map[string]any)["location"] = "sea"
	cell := fake.NewClientBuilder().WithStatusSubresource(request).WithObjects(request, remote).Build()
	if err := ReconcileCell(t.Context(), cell, Capacity{Metro: "dfw"}); err == nil {
		t.Fatal("expected unavailable capacity")
	}
	for _, item := range []*unstructured.Unstructured{request, remote} {
		if err := cell.Get(t.Context(), client.ObjectKeyFromObject(item), item); err != nil {
			t.Fatal(err)
		}
	}
	status := request.Object["status"].(map[string]any)
	if status["phase"] != "Pending" || status["capacity"] != nil || status["observedRequestUID"] != "current" || status["observedGeneration"] != int64(1) {
		t.Fatalf("status: %v", status)
	}
	if remote.Object["status"].(map[string]any)["observedRequestUID"] != "old" {
		t.Fatal("foreign location updated")
	}
	version := request.GetResourceVersion()
	if err := ReconcileCell(t.Context(), cell, Capacity{Metro: "dfw"}); err == nil {
		t.Fatal("expected unavailable capacity")
	}
	if err := cell.Get(t.Context(), client.ObjectKeyFromObject(request), request); err != nil {
		t.Fatal(err)
	}
	if request.GetResourceVersion() != version {
		t.Fatal("unchanged fresh pending status rewritten")
	}
}

func TestUnchangedStatusIgnoresWhenItWasObserved(t *testing.T) {
	now := time.Now().UTC()
	request := &unstructured.Unstructured{Object: map[string]any{}}
	desired := map[string]any{"observedRequestUID": "member", "observedGeneration": int64(2), "observedAt": now.Format(time.RFC3339Nano), "phase": "CapacityVerified", "capacity": map[string]any{"listenerResourceVersion": "abc"}}
	for _, tc := range []struct {
		name        string
		age         time.Duration
		key         string
		replacement any
		skip        bool
	}{
		{"just written", 0, "", nil, true}, {"old", 24 * time.Hour, "", nil, true}, {"incarnation", 0, "observedRequestUID", "old", false}, {"generation", 0, "observedGeneration", int64(1), false}, {"listener", 0, "capacity", map[string]any{"listenerResourceVersion": "old"}, false}, {"phase", 0, "phase", "Pending", false}, {"extra field", 0, "reason", "CertificateMissing", false}, {"no observedAt", 0, "observedAt", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := map[string]any{}
			for key, value := range desired {
				prior[key] = value
			}
			prior["observedAt"] = now.Add(-tc.age).Format(time.RFC3339Nano)
			if tc.key == "observedAt" {
				delete(prior, "observedAt")
				prior["other"] = "x"
			} else if tc.key != "" {
				prior[tc.key] = tc.replacement
			}
			request.Object["status"] = prior
			if got := statusUnchanged(request, desired); got != tc.skip {
				t.Fatalf("skip=%t", got)
			}
		})
	}
	delete(request.Object, "status")
	if statusUnchanged(request, desired) {
		t.Fatal("a request without status counted as unchanged")
	}
}
