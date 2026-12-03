package endpoints

import (
	"encoding/json"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type capacityPlacement struct {
	Cell, Location, BindingID, WorkID string
	CurrentSince                      time.Time
}

type reflectedCapacity struct {
	ExpiresAt               time.Time                  `json:"-"`
	Assignment              connect.EndpointAssignment `json:"assignment"`
	ListenerGeneration      int64                      `json:"listenerGeneration"`
	ListenerResourceVersion string                     `json:"listenerResourceVersion"`
}

func verifyReflectedCapacity(endpoint *connect.ConnectEndpoint, source *unstructured.Unstructured, selected capacityPlacement, reflection json.RawMessage, now time.Time) *reflectedCapacity {
	var evidence struct {
		Phase, MemberUID, SourceUID, BindingID, WorkID, Namespace, Name, Location, Hostname string
		MemberGeneration                                                                    int64
		MemberCreated, ObservedAt                                                           time.Time
		Capacity                                                                            *reflectedCapacity
	}
	if endpoint == nil || source == nil || source.GroupVersionKind() != demandGVK || source.GetDeletionTimestamp() != nil || endpoint.DeletionTimestamp != nil || endpoint.Spec.Lifecycle != "Active" || endpoint.UID == "" || endpoint.Annotations[allocationScopeAnnotation] != demandScope || endpoint.Spec.Assignment.Cell != "" || endpoint.Name != Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro) || source.GetName() != endpoint.Name || source.GetNamespace() != "masque-system" {
		return nil
	}
	receipt := deliveryReceipt(endpoint, source)
	if receipt == nil || receipt.State != "Created" || receipt.UID == "" || receipt.UID != string(source.GetUID()) {
		return nil
	}
	if json.Unmarshal(reflection, &evidence) != nil || evidence.Phase != "CapacityVerified" || evidence.Capacity == nil || evidence.MemberUID == "" || evidence.MemberGeneration <= 0 || evidence.SourceUID != receipt.UID || evidence.Name != source.GetName() || evidence.Namespace != source.GetNamespace() {
		return nil
	}
	location, _, _ := unstructured.NestedString(source.Object, "spec", "location")
	hostname, _, _ := unstructured.NestedString(source.Object, "spec", "hostname")
	if location == "" || location != endpoint.Spec.Metro || location != selected.Location || location != evidence.Location || hostname == "" || hostname != endpoint.Spec.Hostname || hostname != evidence.Hostname {
		return nil
	}
	if selected.WorkID == "" || evidence.WorkID != selected.WorkID || selected.BindingID == "" || evidence.BindingID != selected.BindingID || selected.Cell != evidence.Capacity.Assignment.Cell {
		return nil
	}
	created := source.GetCreationTimestamp()
	if created.IsZero() || !evidence.MemberCreated.After(created.Time) || selected.CurrentSince.IsZero() || evidence.ObservedAt.Before(selected.CurrentSince) || evidence.ObservedAt.Before(evidence.MemberCreated) || evidence.ObservedAt.After(now) || now.Sub(evidence.ObservedAt) >= time.Minute {
		return nil
	}
	if evidence.Capacity.ListenerGeneration <= 0 || evidence.Capacity.ListenerResourceVersion == "" || ValidateAssignment(evidence.Capacity.Assignment) != nil {
		return nil
	}
	evidence.Capacity.ExpiresAt = evidence.ObservedAt.Add(time.Minute)
	return evidence.Capacity
}
