package endpoints

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	clusterapi "github.com/karmada-io/api/cluster/v1alpha1"
	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	workapi "github.com/karmada-io/api/work/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type capacityReaders struct {
	reservations, locations, hub client.Reader
	// deleting also resolves reservations that are draining, so cleanup can
	// read the member's report on the disabled revision.
	deleting bool
}

type placementEpoch struct {
	reservation, source, policy, binding, cluster, location, work types.UID
	bindingGeneration, workGeneration                             int64
	reservationGeneration, sourceGeneration, policyGeneration     int64
	clusterVersion, locationVersion, policyID, bindingID, workID  string
}

type placementSnapshot struct {
	epoch      placementEpoch
	endpoint   *connect.ConnectEndpoint
	source     *unstructured.Unstructured
	selected   capacityPlacement
	reflection json.RawMessage
}

func uniqueTrueCondition(conditions []metav1.Condition, conditionType string) bool {
	found := false
	for _, condition := range conditions {
		if condition.Type != conditionType {
			continue
		}
		if found || condition.Status != metav1.ConditionTrue {
			return false
		}
		found = true
	}
	return found
}

func (readers capacityReaders) read(ctx context.Context, key client.ObjectKey) (*placementSnapshot, error) {
	endpoint := new(connect.ConnectEndpoint)
	if err := readers.reservations.Get(ctx, key, endpoint); err != nil {
		return nil, err
	}
	active := endpoint.Spec.Lifecycle == "Active" || (readers.deleting && endpoint.Spec.Lifecycle == "Deleting")
	if endpoint.UID == "" || endpoint.DeletionTimestamp != nil || !active || endpoint.Annotations[allocationScopeAnnotation] != demandScope || endpoint.Name != Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro) {
		return nil, fmt.Errorf("inactive demand reservation")
	}
	source, policy := demandChildren(endpoint, CellNamespace)
	for _, child := range []*unstructured.Unstructured{source, policy} {
		desired := child.DeepCopy()
		if err := readers.hub.Get(ctx, client.ObjectKeyFromObject(desired), child); err != nil {
			return nil, err
		}
		receipt := deliveryReceipt(endpoint, child)
		digest, err := deliveryDigest(child)
		if err != nil || receipt == nil || receipt.State != "Created" || receipt.UID == "" || receipt.UID != string(child.GetUID()) || receipt.ContentDigest != digest || child.GetDeletionTimestamp() != nil || !reflect.DeepEqual(child.Object["spec"], desired.Object["spec"]) {
			return nil, fmt.Errorf("unverified %s", child.GetKind())
		}
	}
	policyID := policy.GetLabels()[policyapi.PropagationPolicyPermanentIDLabel]
	claimed := func(obj metav1.Object) bool {
		return policyID != "" && obj.GetLabels()[policyapi.PropagationPolicyPermanentIDLabel] == policyID && obj.GetAnnotations()[policyapi.PropagationPolicyNameAnnotation] == policy.GetName() && obj.GetAnnotations()[policyapi.PropagationPolicyNamespaceAnnotation] == policy.GetNamespace() && obj.GetLabels()[policyapi.ClusterPropagationPolicyPermanentIDLabel] == ""
	}
	if !claimed(source) {
		return nil, fmt.Errorf("source policy claim mismatch")
	}
	bindings := new(bindingapi.ResourceBindingList)
	if err := readers.hub.List(ctx, bindings, client.InNamespace(source.GetNamespace())); err != nil {
		return nil, err
	}
	var binding *bindingapi.ResourceBinding
	for index := range bindings.Items {
		item := &bindings.Items[index]
		ref := item.Spec.Resource
		if ref.APIVersion != source.GetAPIVersion() || ref.Kind != source.GetKind() || ref.Namespace != source.GetNamespace() || ref.Name != source.GetName() {
			continue
		}
		if binding != nil || ref.UID != source.GetUID() || !metav1.IsControlledBy(item, source) {
			return nil, fmt.Errorf("ambiguous or replaced source binding")
		}
		binding = item
	}
	if binding == nil || !claimed(binding) || binding.UID == "" || binding.DeletionTimestamp != nil || binding.Generation <= 0 || binding.Status.SchedulerObservedGeneration != binding.Generation || !uniqueTrueCondition(binding.Status.Conditions, bindingapi.Scheduled) || len(binding.Spec.Clusters) != 1 || len(binding.Spec.RequiredBy) != 0 || len(binding.Spec.GracefulEvictionTasks) != 0 || binding.Spec.Suspension != nil {
		return nil, fmt.Errorf("binding has no single current placement")
	}
	cell := binding.Spec.Clusters[0].Name
	var authorized policyapi.PropagationSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(policy.Object["spec"].(map[string]any), &authorized); err != nil || !reflect.DeepEqual(binding.Spec.Placement, &authorized.Placement) {
		return nil, fmt.Errorf("binding placement differs from authorized policy")
	}
	bindingID := binding.Labels[bindingapi.ResourceBindingPermanentIDLabel]
	if cell == "" || bindingID == "" {
		return nil, fmt.Errorf("missing binding identity")
	}
	cluster := new(clusterapi.Cluster)
	if err := readers.hub.Get(ctx, client.ObjectKey{Name: cell}, cluster); err != nil {
		return nil, err
	}
	if cluster.UID == "" || cluster.ResourceVersion == "" || cluster.DeletionTimestamp != nil || len(cluster.Spec.Taints) != 0 || !uniqueTrueCondition(cluster.Status.Conditions, clusterapi.ClusterConditionReady) || cluster.Labels["infra.datum.net/gateways"] != "enabled" || cluster.Labels["topology.datum.net/location"] != endpoint.Spec.Metro {
		return nil, fmt.Errorf("selected Cluster ineligible")
	}
	location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", endpoint.Spec.Metro)
	if err := readers.locations.Get(ctx, client.ObjectKeyFromObject(location), location); err != nil {
		return nil, err
	}
	if location.GetUID() == "" || location.GetResourceVersion() == "" || location.GetDeletionTimestamp() != nil {
		return nil, fmt.Errorf("inactive Location")
	}
	works := new(workapi.WorkList)
	if err := readers.hub.List(ctx, works, client.MatchingLabels{bindingapi.ResourceBindingPermanentIDLabel: bindingID}); err != nil {
		return nil, err
	}
	if len(works.Items) != 1 {
		return nil, fmt.Errorf("expected exactly one bound Work")
	}
	work := &works.Items[0]
	if cluster.CreationTimestamp.IsZero() || !work.CreationTimestamp.After(cluster.CreationTimestamp.Time) {
		return nil, fmt.Errorf("Work predates the selected Cluster incarnation")
	}
	workID := work.Labels[bindingapi.WorkPermanentIDLabel]
	if workID == "" || work.UID == "" || work.Generation <= 0 || work.Namespace != "karmada-es-"+cell || work.Annotations[bindingapi.ResourceBindingNameAnnotationKey] != binding.Name || work.Annotations[bindingapi.ResourceBindingNamespaceAnnotationKey] != binding.Namespace || work.DeletionTimestamp != nil || work.Spec.SuspendDispatching != nil && *work.Spec.SuspendDispatching || len(work.Spec.Workload.Manifests) != 1 || !uniqueTrueCondition(work.Status.Conditions, workapi.WorkApplied) {
		return nil, fmt.Errorf("inactive or mismatched Work")
	}
	manifest := new(unstructured.Unstructured)
	if err := manifest.UnmarshalJSON(work.Spec.Workload.Manifests[0].Raw); err != nil {
		return nil, err
	}
	if manifest.GroupVersionKind() != demandGVK || client.ObjectKeyFromObject(manifest) != client.ObjectKeyFromObject(source) || manifest.GetAnnotations()[bindingapi.ResourceTemplateUIDAnnotation] != string(source.GetUID()) || manifest.GetLabels()[bindingapi.ResourceBindingPermanentIDLabel] != bindingID || !reflect.DeepEqual(manifest.Object["spec"], source.Object["spec"]) {
		return nil, fmt.Errorf("Work manifest does not match source")
	}
	snapshot := &placementSnapshot{
		epoch: placementEpoch{
			reservation: endpoint.UID, source: source.GetUID(), policy: policy.GetUID(),
			binding: binding.UID, cluster: cluster.UID, location: location.GetUID(), work: work.UID,
			reservationGeneration: endpoint.Generation, sourceGeneration: source.GetGeneration(), policyGeneration: policy.GetGeneration(),
			bindingGeneration: binding.Generation, workGeneration: work.Generation,
			clusterVersion: cluster.ResourceVersion, locationVersion: location.GetResourceVersion(),
			policyID: policyID, bindingID: bindingID, workID: workID,
		},
		endpoint: endpoint, source: source,
		selected: capacityPlacement{Cell: cell, Location: location.GetName(), BindingID: bindingID, WorkID: workID},
	}
	statuses := work.Status.ManifestStatuses
	expected := workapi.ResourceIdentifier{Group: demandGVK.Group, Version: demandGVK.Version, Kind: demandGVK.Kind, Namespace: source.GetNamespace(), Name: source.GetName()}
	if len(statuses) == 1 && statuses[0].Identifier == expected && statuses[0].Status != nil {
		snapshot.reflection = statuses[0].Status.Raw
	}
	return snapshot, nil
}
