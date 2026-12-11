package endpoints

import (
	"context"
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// An endpoint whose request no longer serves its persisted assignment, because
// Karmada moved the request to another cell or the cell recreated its
// listener, withdraws DNS and is reassigned under a new revision.
func TestDemandStaleAssignmentReassigns(t *testing.T) {
	for _, scenario := range []string{"cell moved", "listener recreated"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			now := time.Now().UTC().Truncate(time.Second)
			fixture := newPlacementFixture(t, now)
			assigned := fixture.assignment
			fixture.endpoint.Spec.Assignment = assigned
			reported := assigned
			switch scenario {
			case "cell moved":
				reported.Cell = "cell-b"
				fixture.binding.Spec.Clusters = []bindingapi.TargetCluster{{Name: reported.Cell}}
			case "listener recreated":
				reported.ListenerRef.UID = "listener-replacement"
				reported.Addresses.IPv4 = "192.0.2.20"
			}
			fixture.binding.Status.AggregatedStatus = []bindingapi.AggregatedStatusItem{{ClusterName: reported.Cell, Applied: true, Status: &runtime.RawExtension{Raw: reflectionFixture(t, fixture.endpoint, fixture.source, reported, "wid", now)}}}
			readers := fixture.readers(t)
			store := readers.reservations.(client.Client)
			endpoint := &connect.ConnectEndpoint{}
			if err := store.Get(ctx, client.ObjectKeyFromObject(fixture.endpoint), endpoint); err != nil {
				t.Fatal(err)
			}
			for _, suffix := range []string{"-route-a", "-route-aaaa"} {
				record := object(recordGVK, endpoint.Namespace, endpoint.Name+suffix)
				record.SetLabels(map[string]string{OwnerLabel: string(endpoint.UID)})
				if err := store.Create(ctx, record); err != nil {
					t.Fatal(err)
				}
			}
			clock := now
			svc := &Service{
				Demand:     &KubernetesDriver{Project: store, Karmada: readers.hub.(client.Client), RuntimeNamespace: CellNamespace},
				Reconciler: &Reconciler{Project: store, Now: func() time.Time { return clock }},
				Customer:   func(context.Context, string) (client.Client, error) { return readers.locations.(client.Client), nil },
			}

			// The first sweep only starts the placement epoch.
			if state, cell := svc.observeDemand(ctx, endpoint); state != nil || cell != "" {
				t.Fatalf("new placement epoch counted: %v %q", state, cell)
			}
			clock = now.Add(2 * time.Second)
			state, cell := svc.observeDemand(ctx, endpoint)
			want := map[string]string{"cell moved": "CellChanged", "listener recreated": "ListenerChanged"}[scenario]
			if reason := staleAssignment(endpoint.Spec.Assignment, cell, state); reason != want {
				t.Fatalf("stale assignment %q, want %q (cell %q, state %+v)", reason, want, cell, state)
			}
			if staleAssignment(connect.EndpointAssignment{}, cell, state) != "" {
				t.Fatal("unassigned endpoint reported stale")
			}
			// Record deletion is confirmed on the next round, so the
			// assignment holds until DNS no longer names the old addresses.
			if err := svc.reassignDemand(ctx, endpoint, want); err == nil {
				t.Fatal("reassigned before DNS withdrawal was confirmed")
			}
			if endpoint.Spec.Assignment != assigned || endpoint.Status.Revision != 0 {
				t.Fatal("assignment released before DNS withdrawal")
			}
			if err := svc.reassignDemand(ctx, endpoint, want); err != nil {
				t.Fatal(err)
			}

			stored := &connect.ConnectEndpoint{}
			if err := store.Get(ctx, client.ObjectKeyFromObject(endpoint), stored); err != nil {
				t.Fatal(err)
			}
			for _, suffix := range []string{"-route-a", "-route-aaaa"} {
				if err := store.Get(ctx, client.ObjectKey{Namespace: endpoint.Namespace, Name: endpoint.Name + suffix}, object(recordGVK, endpoint.Namespace, endpoint.Name+suffix)); !apierrors.IsNotFound(err) {
					t.Fatalf("%s record kept the old addresses: %v", suffix, err)
				}
			}
			if stored.Spec.Assignment != (connect.EndpointAssignment{}) {
				t.Fatalf("stale assignment kept: %+v", stored.Spec.Assignment)
			}
			if stored.Status.Revision != 1 {
				t.Fatalf("revision %d, want 1", stored.Status.Revision)
			}
			if condition := meta.FindStatusCondition(stored.Status.Conditions, "Ready"); condition == nil || condition.Status != "False" || condition.Reason != "Reassigning" {
				t.Fatalf("Ready condition %+v", condition)
			}

			// Cleared, the endpoint takes the reported assignment from the next
			// authentic report.
			next := &reflectedState{Capacity: &reflectedCapacity{Assignment: reported}}
			if staleAssignment(stored.Spec.Assignment, reported.Cell, next) != "" {
				t.Fatal("cleared assignment reported stale")
			}
		})
	}
}
