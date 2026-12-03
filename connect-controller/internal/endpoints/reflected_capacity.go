package endpoints

import (
	"encoding/json"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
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

// reflectedServing is member evidence that the selected cell's provider
// applied the source request's current revision and certificate.
type reflectedServing struct {
	ExpiresAt           time.Time `json:"-"`
	Revision            int64     `json:"revision"`
	CertificateRevision string    `json:"certificateRevision"`
}

func verifyReflectedCapacity(endpoint *connect.ConnectEndpoint, source *unstructured.Unstructured, selected capacityPlacement, reflection json.RawMessage, now time.Time) *reflectedCapacity {
	capacity, _ := verifyReflection(endpoint, source, selected, reflection, now)
	return capacity
}

// verifyReflectedServing returns serving evidence only when the reflected
// member spec and served revisions equal the current hub source spec.
func verifyReflectedServing(endpoint *connect.ConnectEndpoint, source *unstructured.Unstructured, selected capacityPlacement, reflection json.RawMessage, now time.Time) *reflectedServing {
	_, serving := verifyReflection(endpoint, source, selected, reflection, now)
	return serving
}

func verifyReflection(endpoint *connect.ConnectEndpoint, source *unstructured.Unstructured, selected capacityPlacement, reflection json.RawMessage, now time.Time) (*reflectedCapacity, *reflectedServing) {
	var evidence struct {
		Phase, MemberUID, SourceUID, BindingID, WorkID, Namespace, Name, Location, Hostname string
		MemberGeneration, Revision                                                          int64
		MemberCreated, ObservedAt                                                           time.Time
		CertificateRef                                                                      *DemandCertificateRef
		Capacity                                                                            *reflectedCapacity
		Serving                                                                             *reflectedServing
	}
	if endpoint == nil || source == nil || source.GroupVersionKind() != demandGVK || source.GetDeletionTimestamp() != nil || endpoint.DeletionTimestamp != nil || endpoint.Spec.Lifecycle != "Active" || endpoint.UID == "" || endpoint.Annotations[allocationScopeAnnotation] != demandScope || endpoint.Spec.Assignment.Cell != "" || endpoint.Name != Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro) || source.GetName() != endpoint.Name || source.GetNamespace() != "masque-system" {
		return nil, nil
	}
	receipt := deliveryReceipt(endpoint, source)
	if receipt == nil || receipt.State != "Created" || receipt.UID == "" || receipt.UID != string(source.GetUID()) {
		return nil, nil
	}
	if json.Unmarshal(reflection, &evidence) != nil || (evidence.Phase != "CapacityVerified" && evidence.Phase != "Serving") || evidence.Capacity == nil || evidence.MemberUID == "" || evidence.MemberGeneration <= 0 || evidence.SourceUID != receipt.UID || evidence.Name != source.GetName() || evidence.Namespace != source.GetNamespace() {
		return nil, nil
	}
	location, _, _ := unstructured.NestedString(source.Object, "spec", "location")
	hostname, _, _ := unstructured.NestedString(source.Object, "spec", "hostname")
	if location == "" || location != endpoint.Spec.Metro || location != selected.Location || location != evidence.Location || hostname == "" || hostname != endpoint.Spec.Hostname || hostname != evidence.Hostname {
		return nil, nil
	}
	if selected.WorkID == "" || evidence.WorkID != selected.WorkID || selected.BindingID == "" || evidence.BindingID != selected.BindingID || selected.Cell != evidence.Capacity.Assignment.Cell {
		return nil, nil
	}
	created := source.GetCreationTimestamp()
	if created.IsZero() || !evidence.MemberCreated.After(created.Time) || selected.CurrentSince.IsZero() || evidence.ObservedAt.Before(selected.CurrentSince) || evidence.ObservedAt.Before(evidence.MemberCreated) || evidence.ObservedAt.After(now) || now.Sub(evidence.ObservedAt) >= time.Minute {
		return nil, nil
	}
	if evidence.Capacity.ListenerGeneration <= 0 || evidence.Capacity.ListenerResourceVersion == "" || ValidateAssignment(evidence.Capacity.Assignment) != nil {
		return nil, nil
	}
	evidence.Capacity.ExpiresAt = evidence.ObservedAt.Add(time.Minute)
	spec := DemandSpec{}
	if evidence.Phase != "Serving" || evidence.Serving == nil || runtime.DefaultUnstructuredConverter.FromUnstructured(nestedMap(source.Object, "spec"), &spec) != nil || spec.CertificateRef == nil || evidence.CertificateRef == nil {
		return evidence.Capacity, nil
	}
	if spec.Revision <= 0 || spec.Revision != evidence.Revision || spec.Revision != evidence.Serving.Revision || *spec.CertificateRef != *evidence.CertificateRef || spec.CertificateRef.Revision != evidence.Serving.CertificateRevision {
		return evidence.Capacity, nil
	}
	evidence.Serving.ExpiresAt = evidence.Capacity.ExpiresAt
	return evidence.Capacity, evidence.Serving
}
