package endpoints

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	clusterapi "github.com/karmada-io/api/cluster/v1alpha1"
	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	workapi "github.com/karmada-io/api/work/v1alpha1"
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
	cluster                  *clusterapi.Cluster
	work                     *workapi.Work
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
	cluster := new(clusterapi.Cluster)
	cluster.Name = assignment.Cell
	cluster.UID = "cluster-uid"
	cluster.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
	cluster.Labels = map[string]string{"infra.datum.net/gateways": "enabled", "topology.datum.net/location": endpoint.Spec.Metro}
	cluster.Status.Conditions = []metav1.Condition{{Type: clusterapi.ClusterConditionReady, Status: metav1.ConditionTrue}}
	location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", endpoint.Spec.Metro)
	location.SetUID("loc-uid")
	work := new(workapi.Work)
	work.Name = "work"
	work.Namespace = "karmada-es-" + cluster.Name
	work.Generation = 1
	work.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Minute))
	work.UID = "work-uid"
	work.Labels = map[string]string{bindingapi.WorkPermanentIDLabel: "wid", bindingapi.ResourceBindingPermanentIDLabel: "bid"}
	work.Annotations = map[string]string{bindingapi.ResourceBindingNameAnnotationKey: binding.Name, bindingapi.ResourceBindingNamespaceAnnotationKey: binding.Namespace}
	manifest := source.DeepCopy()
	manifest.SetAnnotations(map[string]string{bindingapi.ResourceTemplateUIDAnnotation: "source"})
	manifest.SetLabels(map[string]string{bindingapi.ResourceBindingPermanentIDLabel: "bid"})
	raw, err := manifest.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	work.Spec.Workload.Manifests = []workapi.Manifest{{RawExtension: runtime.RawExtension{Raw: raw}}}
	work.Status.Conditions = []metav1.Condition{{Type: workapi.WorkApplied, Status: metav1.ConditionTrue}}
	raw, err = json.Marshal(map[string]any{"phase": "CapacityVerified", "memberUID": "member", "memberGeneration": 1, "memberCreated": now.Add(-time.Minute), "sourceUID": "source", "bindingID": "bid", "workID": "wid", "name": source.GetName(), "namespace": source.GetNamespace(), "location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname, "observedAt": now.Add(time.Second), "capacity": reflectedCapacity{Assignment: assignment, ListenerGeneration: 1, ListenerResourceVersion: "123"}})
	if err != nil {
		t.Fatal(err)
	}
	work.Status.ManifestStatuses = []workapi.ManifestStatus{{Identifier: workapi.ResourceIdentifier{Group: demandGVK.Group, Version: demandGVK.Version, Kind: demandGVK.Kind, Name: source.GetName(), Namespace: source.GetNamespace()}, Status: &runtime.RawExtension{Raw: raw}}}
	return placementFixture{endpoint: endpoint, source: source, policy: policy, location: location, binding: binding, cluster: cluster, work: work}
}

func (fixture placementFixture) readers(t *testing.T) capacityReaders {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clusterapi.AddToScheme, bindingapi.AddToScheme, workapi.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	hub := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&workapi.Work{}).WithObjects(append([]client.Object{fixture.source, fixture.policy, fixture.binding, fixture.cluster, fixture.work}, fixture.extra...)...).Build()
	return capacityReaders{hub: hub, reservations: resourceClient(t, fixture.endpoint), locations: resourceClient(t, fixture.location)}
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
		"scheduler behind": func(f *placementFixture) { f.binding.Generation++ },
		"wrong location":   func(f *placementFixture) { f.cluster.Labels["topology.datum.net/location"] = "other" },
		"cluster replaced": func(f *placementFixture) { f.cluster.CreationTimestamp = f.work.CreationTimestamp },
		"extra work": func(f *placementFixture) {
			other := f.work.DeepCopy()
			other.Name = "other"
			f.extra = []client.Object{other}
		},
		"wrong execution namespace": func(f *placementFixture) { f.work.Namespace = "karmada-es-other" },
		"wrong manifest": func(f *placementFixture) {
			f.work.Spec.Workload.Manifests[0].Raw = []byte(`{"apiVersion":"v1","kind":"Secret"}`)
		},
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

func TestMonitorCandidateLifecycle(t *testing.T) {
	for _, scenario := range []string{"silence", "read failure", "withdrawn", "wrong identifier", "duplicate status", "cluster incarnation"} {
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
				case "cluster incarnation":
					if err := hub.Delete(ctx, fixture.cluster); err != nil {
						t.Fatal(err)
					}
					other := fixture.cluster.DeepCopy()
					other.UID = "new-uid"
					other.ResourceVersion = ""
					if err := hub.Create(ctx, other); err != nil {
						t.Fatal(err)
					}
					changes <- struct{}{}
					synctest.Wait()
					changes <- struct{}{}
				default:
					work := new(workapi.Work)
					if err := hub.Get(ctx, client.ObjectKeyFromObject(fixture.work), work); err != nil {
						t.Fatal(err)
					}
					switch scenario {
					case "withdrawn":
						work.Status.ManifestStatuses = nil
					case "wrong identifier":
						work.Status.ManifestStatuses[0].Identifier.Ordinal = 1
					case "duplicate status":
						work.Status.ManifestStatuses = append(work.Status.ManifestStatuses, work.Status.ManifestStatuses[0])
					}
					if err := hub.Status().Update(ctx, work); err != nil {
						t.Fatal(err)
					}
					changes <- struct{}{}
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
