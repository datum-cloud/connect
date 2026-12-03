package endpoints

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"testing"
	"time"
)

func TestCellCapacityWithoutRegistration(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	endpoint := endpointFixture()
	cell, registration := membershipFixture(t, endpoint, now)
	if err := cell.Delete(t.Context(), registration); err != nil {
		t.Fatal(err)
	}
	observe := func(at time.Time) (ListenerObservation, error) {
		return ObserveCellCapacity(t.Context(), cell, registration.GetNamespace(), endpoint.Spec.Assignment, func() time.Time { return at })
	}
	got, err := observe(now)
	if err != nil || got.UID != endpoint.Spec.Assignment.ListenerRef.UID || got.Generation != 1 || got.ResourceVersion == "" {
		t.Fatalf("observation: %+v, %v", got, err)
	}
	if _, err := observe(now.Add(time.Hour)); err == nil {
		t.Fatal("expired lease accepted")
	}
	listener := galacticObject("EdgeListener", endpoint.Spec.Assignment.ListenerRef.Namespace, endpoint.Spec.Assignment.ListenerRef.Name)
	if err := cell.Get(t.Context(), client.ObjectKeyFromObject(listener), listener); err != nil {
		t.Fatal(err)
	}
	if err := unstructured.SetNestedSlice(listener.Object, []any{}, "status", "backends"); err != nil {
		t.Fatal(err)
	}
	if err := cell.Update(t.Context(), listener); err != nil {
		t.Fatal(err)
	}
	if _, err := observe(now); err == nil {
		t.Fatal("empty backends accepted")
	}
}
