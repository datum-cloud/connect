package endpoints

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type capacityReaders struct {
	reservations, hub client.Reader
	// locations gets the reader of the customer project's Locations. Only an
	// active reservation calls it, so a drain never needs the customer
	// project.
	locations func(context.Context) (client.Reader, error)
	// deleting also resolves reservations that are draining, so cleanup can
	// read the member's report on the disabled revision.
	deleting bool
	// bindings lists the hub's ResourceBindings; nil lists them from hub.
	bindings func(context.Context) ([]bindingapi.ResourceBinding, error)
}

// evidenceReadError is a read of the evidence that failed. It does not say
// that there is none, and no watch announces that the read works again.
type evidenceReadError struct{ error }

func (e *evidenceReadError) Unwrap() error { return e.error }

// readFailure marks err as a failed read, unless the object does not exist.
func readFailure(err error) error {
	if apierrors.IsNotFound(err) {
		return err
	}
	return &evidenceReadError{err}
}

type placementEpoch struct {
	reservation, source, policy, binding, location                               types.UID
	reservationGeneration, sourceGeneration, policyGeneration, bindingGeneration int64
	cluster, locationVersion, policyID, bindingID                                string
	// incarnation is the Work and member object identity. Without Work access
	// it is known only from the reflected evidence itself, which the bare
	// Pending reflection does not carry.
	incarnation string
}

func incarnation(work, member string) string {
	if work == "" || member == "" {
		return ""
	}
	return work + "/" + member
}

// continues reports whether current is the epoch tracked so far. A tracked
// epoch without a known incarnation adopts the first one reported, and a
// Pending gap keeps the tracked one; any other change, including a new Work
// or member object, starts a new epoch.
func (tracked *placementEpoch) continues(current placementEpoch) bool {
	known := tracked.incarnation
	if known == "" {
		known = current.incarnation
	}
	if current.incarnation != "" && current.incarnation != known {
		return false
	}
	left, right := *tracked, current
	left.incarnation, right.incarnation = "", ""
	if left != right {
		return false
	}
	tracked.incarnation = known
	return true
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
		return nil, readFailure(err)
	}
	draining := readers.deleting && endpoint.Spec.Lifecycle == "Deleting"
	active := endpoint.Spec.Lifecycle == "Active" || draining
	if endpoint.UID == "" || endpoint.DeletionTimestamp != nil || !active || endpoint.Annotations[allocationScopeAnnotation] != demandScope || endpoint.Name != Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro) {
		return nil, fmt.Errorf("inactive demand reservation")
	}
	source, policy := demandChildren(endpoint, CellNamespace)
	for _, child := range []*unstructured.Unstructured{source, policy} {
		desired := child.DeepCopy()
		if err := readers.hub.Get(ctx, client.ObjectKeyFromObject(desired), child); err != nil {
			return nil, readFailure(err)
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
	var bindings []bindingapi.ResourceBinding
	if readers.bindings != nil {
		var err error
		if bindings, err = readers.bindings(ctx); err != nil {
			return nil, readFailure(err)
		}
	} else {
		list := new(bindingapi.ResourceBindingList)
		if err := readers.hub.List(ctx, list, client.InNamespace(source.GetNamespace())); err != nil {
			return nil, readFailure(err)
		}
		bindings = list.Items
	}
	var binding *bindingapi.ResourceBinding
	for index := range bindings {
		item := &bindings[index]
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
	locationUID, locationVersion, err := readers.location(ctx, endpoint, draining)
	if err != nil {
		return nil, err
	}
	// Karmada's binding status controller copies each live Work's reflected
	// manifest status (the interpreter's ReflectStatus output) into
	// aggregatedStatus, naming the cluster from the Work's execution namespace.
	// Reading it here keeps the demand identity away from Works, which embed
	// every propagated manifest, private keys included.
	if len(binding.Status.AggregatedStatus) != 1 {
		return nil, fmt.Errorf("expected exactly one reflected cluster status")
	}
	item := binding.Status.AggregatedStatus[0]
	if item.ClusterName != cell || !item.Applied {
		return nil, fmt.Errorf("status not applied on the selected cluster")
	}
	var reflection json.RawMessage
	var identity struct{ MemberUID, WorkID string }
	if item.Status != nil && json.Unmarshal(item.Status.Raw, &identity) == nil {
		reflection = item.Status.Raw
	}
	snapshot := &placementSnapshot{
		epoch: placementEpoch{
			reservation: endpoint.UID, source: source.GetUID(), policy: policy.GetUID(), binding: binding.UID, location: locationUID,
			reservationGeneration: endpoint.Generation, sourceGeneration: source.GetGeneration(), policyGeneration: policy.GetGeneration(), bindingGeneration: binding.Generation,
			cluster: cell, locationVersion: locationVersion, policyID: policyID, bindingID: bindingID,
			incarnation: incarnation(identity.WorkID, identity.MemberUID),
		},
		endpoint: endpoint, source: source, reflection: reflection,
		selected: capacityPlacement{Cell: cell, Location: endpoint.Spec.Metro, BindingID: bindingID, WorkID: identity.WorkID},
	}
	return snapshot, nil
}

// location returns the UID and resourceVersion of the reservation's active
// Location. A draining reservation reads nothing from the customer project
// and gets neither. The consumer provider can release the project, or the
// Location can go, before the drain ends. The reservation's metro names the
// Location, and the report must name the same one (verifyReflectedState).
func (readers capacityReaders) location(ctx context.Context, endpoint *connect.ConnectEndpoint, draining bool) (types.UID, string, error) {
	if draining {
		return "", "", nil
	}
	reader, err := readers.locations(ctx)
	if err != nil {
		return "", "", readFailure(err)
	}
	location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", endpoint.Spec.Metro)
	if err := reader.Get(ctx, client.ObjectKeyFromObject(location), location); err != nil {
		return "", "", readFailure(err)
	}
	if location.GetUID() == "" || location.GetResourceVersion() == "" || location.GetDeletionTimestamp() != nil {
		return "", "", fmt.Errorf("inactive Location")
	}
	return location.GetUID(), location.GetResourceVersion(), nil
}
