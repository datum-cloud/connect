package endpoints

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type placementFixture struct {
	endpoint                 *connect.ConnectEndpoint
	source, policy, location *unstructured.Unstructured
	binding                  *bindingapi.ResourceBinding
	assignment               connect.EndpointAssignment
	now                      time.Time
	extra                    []client.Object
}

func newPlacementFixture(t *testing.T, now time.Time) placementFixture {
	t.Helper()
	endpoint := endpointFixture()
	assignment := endpoint.Spec.Assignment
	endpoint.Spec.Assignment = connect.EndpointAssignment{}
	endpoint.Name = Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro)
	endpoint.Annotations[allocationScopeAnnotation] = demandScope
	source, policy := demandChildren(endpoint, "masque-system")
	source.SetUID("source")
	policy.SetUID("policy")
	source.SetCreationTimestamp(metav1.NewTime(now.Add(-3 * time.Minute)))
	for _, child := range []*unstructured.Unstructured{source, policy} {
		digest, err := deliveryDigest(child)
		if err != nil {
			t.Fatal(err)
		}
		endpoint.Status.DeliveryReceipts = append(endpoint.Status.DeliveryReceipts, connect.EndpointDeliveryReceipt{State: "Created", UID: string(child.GetUID()), Kind: child.GetKind(), APIVersion: child.GetAPIVersion(), Name: child.GetName(), Namespace: child.GetNamespace(), ContentDigest: digest})
	}
	labels := map[string]string{policyapi.PropagationPolicyPermanentIDLabel: "pid"}
	claim := map[string]string{policyapi.PropagationPolicyNameAnnotation: policy.GetName(), policyapi.PropagationPolicyNamespaceAnnotation: policy.GetNamespace()}
	source.SetLabels(labels)
	source.SetAnnotations(claim)
	policy.SetLabels(labels)
	binding := &bindingapi.ResourceBinding{}
	binding.Name = "binding"
	binding.Namespace = source.GetNamespace()
	binding.UID = "binding-uid"
	binding.Generation = 1
	binding.Labels = map[string]string{policyapi.PropagationPolicyPermanentIDLabel: "pid", bindingapi.ResourceBindingPermanentIDLabel: "bid"}
	binding.Annotations = claim
	binding.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(source, demandGVK)}
	binding.Spec.Resource = bindingapi.ObjectReference{Kind: source.GetKind(), APIVersion: source.GetAPIVersion(), Name: source.GetName(), Namespace: source.GetNamespace(), UID: source.GetUID()}
	binding.Spec.Clusters = []bindingapi.TargetCluster{{Name: assignment.Cell}}
	var spec policyapi.PropagationSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(policy.Object["spec"].(map[string]any), &spec); err != nil {
		t.Fatal(err)
	}
	binding.Spec.Placement = &spec.Placement
	binding.Status.SchedulerObservedGeneration = 1
	binding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionTrue}}
	location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", endpoint.Spec.Metro)
	location.SetUID("loc-uid")
	binding.Status.AggregatedStatus = []bindingapi.AggregatedStatusItem{{ClusterName: assignment.Cell, Applied: true, Status: &runtime.RawExtension{Raw: reflectionFixture(t, endpoint, source, assignment, "wid", now)}}}
	return placementFixture{endpoint: endpoint, source: source, policy: policy, location: location, binding: binding, assignment: assignment, now: now}
}

// reflectionFixture is the member status as the capacity reflection hook
// projects it and Karmada aggregates it onto the request's binding.
func reflectionFixture(t *testing.T, endpoint *connect.ConnectEndpoint, source *unstructured.Unstructured, assignment connect.EndpointAssignment, workID string, now time.Time) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"phase": "CapacityVerified", "memberUID": "member", "memberGeneration": 1, "memberCreated": now.Add(-time.Minute), "sourceUID": "source", "bindingID": "bid", "workID": workID, "name": source.GetName(), "namespace": source.GetNamespace(), "location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname, "observedAt": now.Add(time.Second), "capacity": reflectedCapacity{Assignment: assignment, ListenerGeneration: 1, ListenerResourceVersion: "123"}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (fixture placementFixture) readers(t *testing.T) capacityReaders {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{bindingapi.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	// The hub serves only what the demand identity may read: no Works or
	// Clusters are registered, so any such read fails.
	hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(append([]client.Object{fixture.source, fixture.policy, fixture.binding}, fixture.extra...)...).Build()
	locations := resourceClient(t, fixture.location)
	return capacityReaders{hub: hub, reservations: resourceClient(t, fixture.endpoint), locations: func(context.Context) (client.Reader, error) { return locations, nil }}
}

func TestCapacityPlacementRejects(t *testing.T) {
	for name, change := range map[string]func(*placementFixture){
		"source replaced":      func(f *placementFixture) { f.source.SetUID("other") },
		"inactive reservation": func(f *placementFixture) { f.endpoint.Spec.Lifecycle = "Deleting" },
		"policy withdrawn":     func(f *placementFixture) { f.endpoint.Status.DeliveryReceipts[1].State = "Removed" },
		"duplicate binding": func(f *placementFixture) {
			other := f.binding.DeepCopy()
			other.Name = "other"
			f.extra = []client.Object{other}
		},
		"two cells": func(f *placementFixture) {
			f.binding.Spec.Clusters = append(f.binding.Spec.Clusters, bindingapi.TargetCluster{Name: "other"})
		},
		"scheduler behind":    func(f *placementFixture) { f.binding.Generation++ },
		"no reflected status": func(f *placementFixture) { f.binding.Status.AggregatedStatus = nil },
		"status from another cluster": func(f *placementFixture) {
			f.binding.Status.AggregatedStatus[0].ClusterName = "other"
		},
		"two reflected statuses": func(f *placementFixture) {
			other := f.binding.Status.AggregatedStatus[0]
			other.ClusterName = "other"
			f.binding.Status.AggregatedStatus = append(f.binding.Status.AggregatedStatus, other)
		},
		"not applied": func(f *placementFixture) { f.binding.Status.AggregatedStatus[0].Applied = false },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newPlacementFixture(t, time.Now())
			change(&fixture)
			if _, err := fixture.readers(t).read(t.Context(), client.ObjectKeyFromObject(fixture.endpoint)); err == nil {
				t.Fatal("accepted invalid placement")
			}
		})
	}
}

// A draining reservation resolves without the customer project, and the
// reservation's metro names its Location. An active one still needs the
// customer project for its Location.
func TestCapacityPlacementDrainReadsNoLocation(t *testing.T) {
	released := func(context.Context) (client.Reader, error) { return nil, errors.New("customer project not engaged") }
	fixture := newPlacementFixture(t, time.Now())
	fixture.endpoint.Spec.Lifecycle = "Deleting"
	readers := fixture.readers(t)
	readers.deleting, readers.locations = true, released
	snapshot, err := readers.read(t.Context(), client.ObjectKeyFromObject(fixture.endpoint))
	if err != nil || snapshot.selected.Location != fixture.endpoint.Spec.Metro || snapshot.selected.Cell != fixture.assignment.Cell {
		t.Fatalf("draining reservation: %v, %+v", err, snapshot)
	}
	fixture.endpoint.Spec.Lifecycle = "Active"
	readers = fixture.readers(t)
	readers.locations = released
	if _, err := readers.read(t.Context(), client.ObjectKeyFromObject(fixture.endpoint)); err == nil {
		t.Fatal("active reservation resolved without its Location")
	}
}

func TestMonitorCandidateLifecycle(t *testing.T) {
	for _, scenario := range []string{"silence", "read failure", "withdrawn", "foreign cluster", "duplicate status", "work incarnation"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fixture := newPlacementFixture(t, time.Now())
				readers := fixture.readers(t)
				hub := readers.hub.(client.Client)
				changes := make(chan struct{})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var current atomic.Pointer[reflectedCapacity]
				done := make(chan error, 1)
				go func() {
					done <- readers.monitorCandidates(ctx, client.ObjectKeyFromObject(fixture.endpoint), clock.RealClock{}, changes, current.Store)
				}()
				synctest.Wait()
				time.Sleep(time.Second)
				changes <- struct{}{}
				synctest.Wait()
				if current.Load() == nil {
					t.Fatal("expected fresh candidate")
				}
				switch scenario {
				case "silence":
					time.Sleep(time.Minute - time.Nanosecond)
					synctest.Wait()
					if current.Load() == nil {
						t.Fatal("expired early")
					}
					time.Sleep(time.Nanosecond)
				case "read failure":
					if err := hub.Delete(ctx, fixture.source); err != nil {
						t.Fatal(err)
					}
					changes <- struct{}{}
				default:
					binding := new(bindingapi.ResourceBinding)
					if err := hub.Get(ctx, client.ObjectKeyFromObject(fixture.binding), binding); err != nil {
						t.Fatal(err)
					}
					switch scenario {
					case "withdrawn":
						binding.Status.AggregatedStatus = nil
					case "foreign cluster":
						binding.Status.AggregatedStatus[0].ClusterName = "other"
					case "duplicate status":
						binding.Status.AggregatedStatus = append(binding.Status.AggregatedStatus, binding.Status.AggregatedStatus[0])
					case "work incarnation":
						// A new Work (or member object) restarts the epoch, so
						// its first report, observed before that, never counts.
						binding.Status.AggregatedStatus[0].Status.Raw = reflectionFixture(t, fixture.endpoint, fixture.source, fixture.assignment, "other-wid", fixture.now)
					}
					if err := hub.Update(ctx, binding); err != nil {
						t.Fatal(err)
					}
					changes <- struct{}{}
					if scenario == "work incarnation" {
						synctest.Wait()
						changes <- struct{}{}
					}
				}
				synctest.Wait()
				if current.Load() != nil {
					t.Fatal("retained stale capacity")
				}
				cancel()
				<-done
			})
		})
	}
}

func TestPlacementEpochContinues(t *testing.T) {
	base := placementEpoch{binding: "b", bindingGeneration: 1, cluster: "cell-a"}
	with := func(epoch placementEpoch, incarnation string) placementEpoch {
		epoch.incarnation = incarnation
		return epoch
	}
	tracked := base
	if !tracked.continues(with(base, "w/m")) || tracked.incarnation != "w/m" {
		t.Fatal("first reported incarnation not adopted")
	}
	if !tracked.continues(base) || tracked.incarnation != "w/m" {
		t.Fatal("a Pending gap must keep the tracked incarnation")
	}
	if tracked.continues(with(base, "w/other")) {
		t.Fatal("a new member object continued the epoch")
	}
	moved := base
	moved.cluster = "cell-b"
	if tracked.continues(with(moved, "w/m")) {
		t.Fatal("a new cluster continued the epoch")
	}
}
