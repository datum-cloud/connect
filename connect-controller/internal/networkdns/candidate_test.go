package networkdns

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestDerive(t *testing.T) {
	contextRef := map[string]any{"name": "resolver"}
	bindingRef := map[string]any{"name": "access"}
	names := []any{"fd53::53"}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"spec":   map[string]any{"location": map[string]any{"name": "cell"}, "dns": map[string]any{"contextRef": contextRef, "accessBindingRef": bindingRef, "nameservers": names, "searches": []any{"project.internal"}}},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "DNSReady", "status": "True", "observedGeneration": int64(2)}}, "dnsAccess": map[string]any{"contextRef": contextRef, "accessBindingRef": bindingRef, "nameservers": names, "serviceDestination": "fd88::1"}},
	}}
	obj.SetGeneration(2)
	obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network"})
	got := Derive(obj, "network", "cell")
	if got == nil || got.Resolver.String() != "fd53::53/128" || got.Suffix != "project.internal" {
		t.Fatalf("resolver: %+v", got)
	}
	if Derive(obj, "other", "cell") != nil || Derive(obj, "network", "other") != nil {
		t.Fatal("wrong NetworkContext")
	}
	project := obj.DeepCopy()
	unstructured.RemoveNestedField(project.Object, "status", "dnsAccess")
	if candidate := Derive(project, "network", "cell"); candidate == nil || *candidate != *got {
		t.Fatalf("project resolver: %+v", candidate)
	}
	for name, mutate := range map[string]func(*unstructured.Unstructured){
		"stale condition": func(copy *unstructured.Unstructured) { copy.SetGeneration(3) },
		"ambiguous suffix": func(copy *unstructured.Unstructured) {
			_ = unstructured.SetNestedStringSlice(copy.Object, []string{"first.internal", "second.internal"}, "spec", "dns", "searches")
		},
		"withdrawn with settings retained": func(copy *unstructured.Unstructured) {
			unstructured.RemoveNestedField(copy.Object, "status", "dnsAccess")
			_ = unstructured.SetNestedSlice(copy.Object, []any{map[string]any{"type": "DNSReady", "status": "Unknown", "observedGeneration": int64(2)}}, "status", "conditions")
		},
		"unverified frontend": func(copy *unstructured.Unstructured) {
			unstructured.RemoveNestedField(copy.Object, "status", "dnsAccess", "nameservers")
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy := obj.DeepCopy()
			mutate(copy)
			if Derive(copy, "network", "cell") != nil {
				t.Fatal("candidate survived")
			}
		})
	}
}
