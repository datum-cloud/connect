package resolverproof

import (
	"slices"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestDerive(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	deadline := now.Add(time.Minute)
	expected := Identity{"network", "cell", "consumer"}
	contextRef := map[string]any{"name": "resolver"}
	bindingRef := map[string]any{"name": "access"}
	names := []any{"fd53::53"}
	obj := &unstructured.Unstructured{Object: map[string]any{
		"spec":   map[string]any{"location": map[string]any{"name": "cell"}, "dns": map[string]any{"contextRef": contextRef, "accessBindingRef": bindingRef, "nameservers": names, "searches": []any{"project.internal"}}},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "DNSReady", "status": "True", "observedGeneration": int64(2)}}, "dnsAccess": map[string]any{"contextRef": contextRef, "accessBindingRef": bindingRef, "nameservers": names, "serviceDestination": "fd88::1", "proof": map[string]any{"networkUID": "network", "locationName": "cell", "consumerVPCUID": "consumer", "sourceRevision": "revision", "validUntil": deadline.Format(time.RFC3339)}}},
	}}
	obj.SetGeneration(2)
	obj.SetLabels(map[string]string{"networking.datumapis.com/network-uid": "network"})
	obj.SetAnnotations(map[string]string{"networking.datumapis.com/internal-dns-source-revision": "revision", "networking.datumapis.com/internal-dns-suffix": "project.internal"})
	got := Derive(true, obj, expected, now)
	if got == nil || got.Identity != expected || got.SourceRevision != "revision" || got.Resolver.String() != "fd53::53/128" || !got.ValidUntil.Equal(deadline) || !slices.Equal(got.Suffixes, []string{"project.internal"}) {
		t.Fatalf("candidate: %+v", got)
	}
	for _, wrong := range []Identity{{"other", "cell", "consumer"}, {"network", "other", "consumer"}, {"network", "cell", "other"}} {
		if Derive(true, obj, wrong, now) != nil {
			t.Fatal(wrong)
		}
	}
	if Derive(false, obj, expected, now) != nil || Derive(true, obj, expected, deadline) != nil {
		t.Fatal("disabled or expired proof accepted")
	}
	for name, mutate := range map[string]func(*unstructured.Unstructured){
		"stale condition": func(copy *unstructured.Unstructured) { copy.SetGeneration(3) },
		"source replaced": func(copy *unstructured.Unstructured) { copy.SetAnnotations(nil) },
		"unverified suffix": func(copy *unstructured.Unstructured) {
			if err := unstructured.SetNestedStringSlice(copy.Object, []string{"other.internal"}, "spec", "dns", "searches"); err != nil {
				t.Fatal(err)
			}
		},
		"legacy": func(copy *unstructured.Unstructured) {
			unstructured.RemoveNestedField(copy.Object, "status", "dnsAccess", "proof")
		},
		"withdrawn with settings retained": func(copy *unstructured.Unstructured) {
			unstructured.RemoveNestedField(copy.Object, "status", "dnsAccess")
		},
		"unverified frontend": func(copy *unstructured.Unstructured) {
			unstructured.RemoveNestedField(copy.Object, "status", "dnsAccess", "nameservers")
		},
	} {
		t.Run(name, func(t *testing.T) {
			copy := obj.DeepCopy()
			mutate(copy)
			if Derive(true, copy, expected, now) != nil {
				t.Fatal("candidate survived")
			}
		})
	}
}
