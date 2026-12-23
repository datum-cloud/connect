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
	// IdentityOnly accepts a report whatever its age: identity is the
	// freshness rule. It skips both the check against when the placement was
	// first seen and the one-minute age limit, so a cell that refreshes its
	// report on a heartbeat and one that writes it only when it changes are
	// treated alike.
	IdentityOnly bool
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
	if endpoint == nil || endpoint.Spec.Lifecycle != "Active" {
		return nil, nil
	}
	state := verifyReflectedState(endpoint, source, selected, reflection, now)
	if state == nil || state.Capacity == nil {
		return nil, nil
	}
	return state.Capacity, state.Serving
}

// reflectedState is authenticated, fresh member status for the current hub
// source: the member revision and certificate it saw, its phase and reason,
// and capacity or serving proof when the phase carries them.
type reflectedState struct {
	Phase, Reason string
	// Message is the provider's explanation of Reason, when it gave one.
	Message        string
	Revision       int64
	CertificateRef *DemandCertificateRef
	ExpiresAt      time.Time
	Capacity       *reflectedCapacity
	Serving        *reflectedServing
}

// verifyReflectedState authenticates a reflection against the hub source and
// the selected placement. It accepts Active and Deleting reservations so that
// cleanup can observe the member's report on the disabled revision; an
// endpoint that already persisted an assignment must still be on that cell.
// The bare Pending reflection carries no identity and is never authentic.
func verifyReflectedState(endpoint *connect.ConnectEndpoint, source *unstructured.Unstructured, selected capacityPlacement, reflection json.RawMessage, now time.Time) *reflectedState {
	var evidence struct {
		Phase, Reason, Message, MemberUID, SourceUID, BindingID, WorkID, Namespace, Name, Location, Hostname string
		MemberGeneration, Revision                                                                           int64
		MemberCreated, ObservedAt                                                                            time.Time
		CertificateRef                                                                                       *DemandCertificateRef
		Capacity                                                                                             *reflectedCapacity
		Serving                                                                                              *reflectedServing
	}
	if endpoint == nil || source == nil || source.GroupVersionKind() != demandGVK || source.GetDeletionTimestamp() != nil || endpoint.DeletionTimestamp != nil || (endpoint.Spec.Lifecycle != "Active" && endpoint.Spec.Lifecycle != "Deleting") || endpoint.UID == "" || endpoint.Annotations[allocationScopeAnnotation] != demandScope || (endpoint.Spec.Assignment.Cell != "" && endpoint.Spec.Assignment.Cell != selected.Cell) || endpoint.Name != Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro) || source.GetName() != endpoint.Name || source.GetNamespace() != CellNamespace {
		return nil
	}
	receipt := deliveryReceipt(endpoint, source)
	if receipt == nil || receipt.State != "Created" || receipt.UID == "" || receipt.UID != string(source.GetUID()) {
		return nil
	}
	if json.Unmarshal(reflection, &evidence) != nil || (evidence.Phase != "CapacityVerified" && evidence.Phase != "Serving") || evidence.Capacity == nil || evidence.MemberUID == "" || evidence.MemberGeneration <= 0 || evidence.SourceUID != receipt.UID || evidence.Name != source.GetName() || evidence.Namespace != source.GetNamespace() {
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
	if created.IsZero() || evidence.MemberCreated.Before(created.Time) || (!selected.IdentityOnly && (selected.CurrentSince.IsZero() || evidence.ObservedAt.Before(selected.CurrentSince))) || evidence.ObservedAt.Before(evidence.MemberCreated) || (!selected.IdentityOnly && evidence.ObservedAt.After(now)) || (!selected.IdentityOnly && now.Sub(evidence.ObservedAt) >= time.Minute) {
		return nil
	}
	if evidence.Capacity.ListenerGeneration <= 0 || evidence.Capacity.ListenerResourceVersion == "" || ValidateAssignment(evidence.Capacity.Assignment) != nil {
		return nil
	}
	evidence.Capacity.ExpiresAt = evidence.ObservedAt.Add(time.Minute)
	state := &reflectedState{Phase: evidence.Phase, Reason: evidence.Reason, Message: evidence.Message, Revision: evidence.Revision, CertificateRef: evidence.CertificateRef, ExpiresAt: evidence.Capacity.ExpiresAt, Capacity: evidence.Capacity}
	spec := DemandSpec{}
	if evidence.Phase != "Serving" || evidence.Serving == nil || runtime.DefaultUnstructuredConverter.FromUnstructured(nestedMap(source.Object, "spec"), &spec) != nil || spec.CertificateRef == nil || evidence.CertificateRef == nil {
		return state
	}
	if spec.Revision <= 0 || spec.Revision != evidence.Revision || spec.Revision != evidence.Serving.Revision || *spec.CertificateRef != *evidence.CertificateRef || spec.CertificateRef.Revision != evidence.Serving.CertificateRevision {
		return state
	}
	evidence.Serving.ExpiresAt = evidence.Capacity.ExpiresAt
	state.Serving = evidence.Serving
	return state
}
