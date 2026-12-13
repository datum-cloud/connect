package endpoints

import (
	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"testing"
	"time"
)

func TestCapacityLeaseEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name                  string
		instanceAge, renewAge time.Duration
		stale                 bool
	}{
		{"fresh", 120 * time.Second, 45 * time.Second, false},
		{"old renewal is not judged by age", 120 * time.Second, 90 * time.Second, false},
		{"renewed at creation", 30 * time.Second, 30 * time.Second, true},
		{"renewed before creation", 30 * time.Second, 31 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := endpointFixture()
			cell, registration := membershipFixture(t, endpoint, now.Add(-3*time.Minute))
			instance := galacticObject("EdgeInstance", registration.GetNamespace(), "ei-pod-a")
			key := client.ObjectKeyFromObject(instance)
			if err := cell.Get(t.Context(), key, instance); err != nil {
				t.Fatal(err)
			}
			instance.SetCreationTimestamp(metav1.NewTime(now.Add(-tc.instanceAge)))
			if err := cell.Update(t.Context(), instance); err != nil {
				t.Fatal(err)
			}
			lease := &coordinationv1.Lease{}
			if err := cell.Get(t.Context(), key, lease); err != nil {
				t.Fatal(err)
			}
			*lease.Spec.LeaseDurationSeconds = 300
			*lease.Spec.RenewTime = metav1.NewMicroTime(now.Add(-tc.renewAge))
			if err := cell.Update(t.Context(), lease); err != nil {
				t.Fatal(err)
			}
			_, err := ObserveCellCapacity(t.Context(), cell, registration.GetNamespace(), endpoint.Spec.Assignment, func() time.Time { return now })
			if tc.stale && (err == nil || err.Error() != "capacity lease predates its instance") || !tc.stale && err != nil {
				t.Fatalf("stale=%v, got %v", tc.stale, err)
			}
		})
	}
}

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
	if _, err := observe(now.Add(10 * time.Second)); err != nil {
		t.Fatalf("a lease inside its duration was refused: %v", err)
	}
	if _, err := observe(now.Add(time.Hour)); err == nil {
		t.Fatal("a lease past its duration still counted")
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
