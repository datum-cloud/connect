package endpoints

import (
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var stepClock = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// stepEndpoint is a demand endpoint with the given Ready reason and message.
// An empty reason leaves it without a Ready condition, as a new one is.
func stepEndpoint(reason, message string, change func(*connect.ConnectEndpoint)) *connect.ConnectEndpoint {
	endpoint := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: Name("project-uid", "gateway-uid", "location-a"), UID: "endpoint-uid", Generation: 2, Annotations: map[string]string{allocationScopeAnnotation: demandScope}}, Spec: connect.ConnectEndpointSpec{Lifecycle: "Active"}}
	if reason != "" {
		setReadyMessage(endpoint, reason == "Serving", reason, message)
	}
	if change != nil {
		change(endpoint)
	}
	return endpoint
}

// stepAssigned gives the endpoint a cell and both address families.
func stepAssigned(endpoint *connect.ConnectEndpoint) {
	endpoint.Spec.Assignment = connect.EndpointAssignment{Cell: "cell-a", Addresses: connect.EndpointAddresses{IPv4: "192.0.2.10", IPv6: "2001:db8::10"}}
}

// stepDelivered gives the endpoint a delivered certificate that is far from
// its expiry.
func stepDelivered(endpoint *connect.ConnectEndpoint) {
	stepAssigned(endpoint)
	notAfter := metav1.NewTime(stepClock.Add(30 * 24 * time.Hour))
	endpoint.Status.Revision, endpoint.Status.CertificateRevision, endpoint.Status.NotAfter = 1, "revision-a", &notAfter
}

// stepObject is an object of the service project at generation 3 with the
// given conditions, each written for that generation unless it says
// otherwise.
func stepObject(gvk schema.GroupVersionKind, conditions ...map[string]any) *unstructured.Unstructured {
	obj := object(gvk, "service", "object")
	obj.SetGeneration(3)
	items := make([]any, 0, len(conditions))
	for _, condition := range conditions {
		if _, set := condition["observedGeneration"]; !set {
			condition["observedGeneration"] = int64(3)
		}
		items = append(items, condition)
	}
	obj.Object["status"] = map[string]any{"conditions": items}
	return obj
}

func stepCondition(kind, status, reason, message string) map[string]any {
	return map[string]any{"type": kind, "status": status, "reason": reason, "message": message}
}

func stepRoutes(a, aaaa *unstructured.Unstructured) map[string]*unstructured.Unstructured {
	routes := map[string]*unstructured.Unstructured{}
	if a != nil {
		routes["route-a"] = a
	}
	if aaaa != nil {
		routes["route-aaaa"] = aaaa
	}
	return routes
}

func requireStep(t *testing.T, got step, status metav1.ConditionStatus, reason string, contains ...string) {
	t.Helper()
	if got.status != status || got.reason != reason {
		t.Fatalf("step = %s/%s (%q), want %s/%s", got.status, got.reason, got.message, status, reason)
	}
	if got.message == "" {
		t.Fatalf("step %s/%s has no message", got.status, got.reason)
	}
	for _, want := range contains {
		if !strings.Contains(got.message, want) {
			t.Fatalf("step message %q does not contain %q", got.message, want)
		}
	}
}

// The certificate step follows the certificate request until a certificate
// is delivered, and says why the certificates service has not issued.
func TestCertificateStep(t *testing.T) {
	programmed := stepCondition("Ready", "True", "Ready", "")
	for _, test := range []struct {
		name     string
		endpoint *connect.ConnectEndpoint
		sources  stepSources
		status   metav1.ConditionStatus
		reason   string
		contains []string
	}{
		{name: "not requested", endpoint: stepEndpoint("", "", nil), status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"not requested"}},
		{name: "request unread", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil), sources: stepSources{unread: true}, status: metav1.ConditionUnknown, reason: StepReasonUnknown},
		{name: "requested, no conditions", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil), sources: stepSources{certificate: stepObject(certificateGVK)}, status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"not issued yet"}},
		{
			name: "issuance failing", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil),
			sources: stepSources{certificate: stepObject(certificateGVK, stepCondition("Accepted", "True", "Accepted", ""), stepCondition("Issuing", "False", "IssuanceFailed", "the challenge did not validate"), stepCondition("Ready", "False", "Pending", "waiting for issuance"))},
			status:  metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"IssuanceFailed: the challenge did not validate", "Pending: waiting for issuance"},
		},
		{
			name: "refused", endpoint: stepEndpoint("CertificateRefused", "CertificateRefused", nil),
			sources: stepSources{certificate: stepObject(certificateGVK, stepCondition("Accepted", "False", "InvalidSpec", "the name is not allowed"))},
			status:  metav1.ConditionFalse, reason: StepReasonRefused, contains: []string{"InvalidSpec", "the name is not allowed"},
		},
		{
			name: "a transient refusal is pending", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil),
			sources: stepSources{certificate: stepObject(certificateGVK, stepCondition("Accepted", "False", "ManagedAuthorizationUnavailable", "the access review is unavailable"))},
			status:  metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"ManagedAuthorizationUnavailable"},
		},
		{
			name: "a condition of an older generation is not read", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil),
			sources: stepSources{certificate: stepObject(certificateGVK, map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(2)})},
			status:  metav1.ConditionFalse, reason: StepReasonPending,
		},
		{name: "issued, not delivered", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil), sources: stepSources{certificate: stepObject(certificateGVK, programmed)}, status: metav1.ConditionTrue, reason: "Issued"},
		{name: "delivered", endpoint: stepEndpoint("ServingPending", "ServingPending", stepDelivered), status: metav1.ConditionTrue, reason: "Issued"},
		{name: "delivered, renewal refused", endpoint: stepEndpoint("Serving", "Serving", stepDelivered), sources: stepSources{certificate: stepObject(certificateGVK, stepCondition("Accepted", "False", "InvalidSpec", "refused"))}, status: metav1.ConditionTrue, reason: "Issued"},
		{name: "expiring", endpoint: stepEndpoint("CertificateExpiring", "CertificateExpiring", stepDelivered), status: metav1.ConditionFalse, reason: "CertificateExpiring"},
	} {
		t.Run(test.name, func(t *testing.T) {
			requireStep(t, certificateStep(test.endpoint, test.sources), test.status, test.reason, test.contains...)
		})
	}
}

// The DNS step needs one programmed record for each address family the
// Location reported, and repeats what the DNS service says of one that is
// not.
func TestDNSStep(t *testing.T) {
	programmed := func() *unstructured.Unstructured {
		return stepObject(recordGVK, stepCondition("Programmed", "True", "Programmed", ""))
	}
	for _, test := range []struct {
		name     string
		endpoint *connect.ConnectEndpoint
		sources  stepSources
		status   metav1.ConditionStatus
		reason   string
		contains []string
	}{
		{name: "no assignment", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil), status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"addresses"}},
		{name: "no record yet", endpoint: stepEndpoint("CertificatePending", "CertificatePending", stepAssigned), status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"A record is not created"}},
		{name: "held back while the certificate is refused", endpoint: stepEndpoint("CertificateRefused", "CertificateRefused", stepAssigned), status: metav1.ConditionFalse, reason: StepReasonWithdrawn, contains: []string{"held back"}},
		{name: "records unread", endpoint: stepEndpoint("CertificatePending", "CertificatePending", stepAssigned), sources: stepSources{unread: true}, status: metav1.ConditionUnknown, reason: StepReasonUnknown},
		{name: "one family missing", endpoint: stepEndpoint("CertificatePending", "CertificatePending", stepAssigned), sources: stepSources{routes: stepRoutes(programmed(), nil)}, status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"AAAA record is not created"}},
		{name: "not programmed", endpoint: stepEndpoint("CertificatePending", "CertificatePending", stepAssigned), sources: stepSources{routes: stepRoutes(stepObject(recordGVK), programmed())}, status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"A record is not programmed"}},
		{
			name: "the DNS service refuses the record", endpoint: stepEndpoint("CertificatePending", "CertificatePending", stepAssigned),
			sources: stepSources{routes: stepRoutes(programmed(), stepObject(recordGVK, stepCondition("Accepted", "False", "Conflict", "another record set owns the name"), stepCondition("Programmed", "False", "NotAccepted", "the record set is not accepted")))},
			status:  metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"AAAA record is not programmed", "Conflict: another record set owns the name", "NotAccepted"},
		},
		{
			name: "programmed for an older generation", endpoint: stepEndpoint("CertificatePending", "CertificatePending", stepAssigned),
			sources: stepSources{routes: stepRoutes(stepObject(recordGVK, map[string]any{"type": "Programmed", "status": "True", "observedGeneration": int64(2)}), programmed())},
			status:  metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"A record is not programmed"},
		},
		{name: "published before the certificate", endpoint: stepEndpoint("CertificatePending", "CertificatePending", stepAssigned), sources: stepSources{routes: stepRoutes(programmed(), programmed())}, status: metav1.ConditionTrue, reason: "Published"},
		{
			name: "one address family", endpoint: stepEndpoint("Serving", "Serving", func(endpoint *connect.ConnectEndpoint) {
				stepDelivered(endpoint)
				endpoint.Spec.Assignment.Addresses.IPv4 = ""
			}),
			sources: stepSources{routes: stepRoutes(nil, programmed())}, status: metav1.ConditionTrue, reason: "Published",
		},
		{
			name: "withdrawn", endpoint: stepEndpoint("NotServing", "NotServing", func(endpoint *connect.ConnectEndpoint) {
				stepDelivered(endpoint)
				meta.SetStatusCondition(&endpoint.Status.Conditions, metav1.Condition{Type: ConditionDNSWithdrawn, Status: metav1.ConditionTrue, Reason: "NotServing"})
			}),
			sources: stepSources{routes: stepRoutes(programmed(), programmed())}, status: metav1.ConditionFalse, reason: StepReasonWithdrawn,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			requireStep(t, dnsStep(test.endpoint, test.sources), test.status, test.reason, test.contains...)
		})
	}
}

// Delivery is done once the request points at a certificate placed with it.
func TestDeliveryStep(t *testing.T) {
	issued := stepSources{certificate: stepObject(certificateGVK, stepCondition("Ready", "True", "Ready", ""))}
	for _, test := range []struct {
		name     string
		endpoint *connect.ConnectEndpoint
		sources  stepSources
		status   metav1.ConditionStatus
		reason   string
		contains []string
	}{
		{name: "waiting for the certificate", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil), status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"waiting for the certificate"}},
		{name: "issued, being placed", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil), sources: issued, status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"being placed"}},
		{name: "no gateway cluster", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil), sources: stepSources{unscheduled: true}, status: metav1.ConditionFalse, reason: ReasonLocationNotServed, contains: []string{locationNotServedMessage}},
		{name: "the endpoint reports no gateway cluster", endpoint: stepEndpoint(ReasonLocationNotServed, locationNotServedMessage, nil), status: metav1.ConditionFalse, reason: ReasonLocationNotServed},
		{name: "delivered", endpoint: stepEndpoint("ServingPending", "ServingPending", stepDelivered), status: metav1.ConditionTrue, reason: "Delivered"},
		{name: "secret placed elsewhere", endpoint: stepEndpoint("CertificatePlacementPending", "CertificatePlacementPending", stepDelivered), status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"placed at the Location again"}},
		{name: "moving cells", endpoint: stepEndpoint("Reassigning", "Reassigning", stepDelivered), status: metav1.ConditionFalse, reason: "Reassigning"},
	} {
		t.Run(test.name, func(t *testing.T) {
			requireStep(t, deliveryStep(test.endpoint, test.sources), test.status, test.reason, test.contains...)
		})
	}
}

// Serving follows the endpoint's readiness. A Location that reports it is not
// serving gives its reason, without the provider's message, which names the
// Location's own instances.
func TestServingStep(t *testing.T) {
	for _, test := range []struct {
		name     string
		endpoint *connect.ConnectEndpoint
		status   metav1.ConditionStatus
		reason   string
		contains []string
		excludes string
	}{
		{name: "nothing delivered", endpoint: stepEndpoint("CertificatePending", "CertificatePending", nil), status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"certificate to be delivered"}},
		{name: "delivered, no report", endpoint: stepEndpoint("ServingEvidencePending", "ServingEvidencePending", stepDelivered), status: metav1.ConditionFalse, reason: StepReasonPending, contains: []string{"report that it serves"}},
		{name: "not serving, with the cell's reason", endpoint: stepEndpoint("NotServing", notServingMessage("NotServing", &reflectedState{Reason: "ProviderError", Message: "instance pod-a: certificate rejected"}), stepDelivered), status: metav1.ConditionFalse, reason: "NotServing", contains: []string{"ProviderError"}, excludes: "pod-a"},
		{name: "not serving, reason without a message", endpoint: stepEndpoint("NotServing", notServingMessage("NotServing", &reflectedState{Reason: "ProviderPending"}), stepDelivered), status: metav1.ConditionFalse, reason: "NotServing", contains: []string{"ProviderPending"}},
		{name: "not serving, no reason", endpoint: stepEndpoint("NotServing", "NotServing", stepDelivered), status: metav1.ConditionFalse, reason: "NotServing"},
		{name: "expiring", endpoint: stepEndpoint("CertificateExpiring", "CertificateExpiring", stepDelivered), status: metav1.ConditionFalse, reason: "CertificateExpiring"},
		{name: "serving", endpoint: stepEndpoint("Serving", "Serving", stepDelivered), status: metav1.ConditionTrue, reason: "Serving"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := servingStep(test.endpoint, stepClock, 5*time.Minute)
			requireStep(t, got, test.status, test.reason, test.contains...)
			if test.excludes != "" && strings.Contains(got.message, test.excludes) {
				t.Fatalf("step message %q repeats the provider's message", got.message)
			}
		})
	}
}

// Text another service wrote is cut wherever a step repeats it.
func TestStepMessagesFromOtherServicesAreBounded(t *testing.T) {
	long := strings.Repeat("x", 4*maxStepDetail)
	refused := certificateStep(stepEndpoint("CertificateRefused", "CertificateRefused", nil), stepSources{certificate: stepObject(certificateGVK, stepCondition("Accepted", "False", "InvalidSpec", long))})
	requireStep(t, refused, metav1.ConditionFalse, StepReasonRefused, "InvalidSpec")
	if len(refused.message) > maxStepDetail {
		t.Fatalf("refusal message is %d bytes, want at most %d", len(refused.message), maxStepDetail)
	}
	notServing := servingStep(stepEndpoint("NotServing", notServingPrefix+long, stepDelivered), stepClock, 5*time.Minute)
	requireStep(t, notServing, metav1.ConditionFalse, "NotServing")
	if len(notServing.message) > 2*maxStepDetail {
		t.Fatalf("not-serving message is %d bytes", len(notServing.message))
	}
}

// A placement carries the four steps in the documented order, each stamped
// with the placement's generation.
func TestPlacementStepsOrderAndGeneration(t *testing.T) {
	steps := placementSteps(stepEndpoint("CertificatePending", "CertificatePending", nil), stepSources{}, stepClock, 5*time.Minute, 7)
	if len(steps) != len(connect.GatewayStepConditions) {
		t.Fatalf("steps = %d, want %d", len(steps), len(connect.GatewayStepConditions))
	}
	for index, kind := range connect.GatewayStepConditions {
		if steps[index].Type != kind || steps[index].ObservedGeneration != 7 || steps[index].Status != metav1.ConditionFalse || steps[index].Reason == "" || steps[index].Message == "" {
			t.Fatalf("step %d = %+v, want %s at generation 7, not done", index, steps[index], kind)
		}
	}
}

// A long message from another service is cut, and never mid-rune.
func TestFalseDetailIsBounded(t *testing.T) {
	obj := stepObject(recordGVK, stepCondition("Programmed", "False", "Failed", strings.Repeat("é", maxStepDetail)))
	detail := falseDetail(obj, "Programmed")
	if len(detail) > maxStepDetail || !strings.HasPrefix(detail, "Failed: é") || strings.ToValidUTF8(detail, "") != detail {
		t.Fatalf("detail is %d bytes, or not valid text", len(detail))
	}
	if got := falseDetail(stepObject(recordGVK, stepCondition("Programmed", "True", "Programmed", "")), "Programmed"); got != "" {
		t.Fatalf("detail of a True condition = %q", got)
	}
}

func stepDurations(t *testing.T, kind string) (uint64, float64) {
	t.Helper()
	var metric dto.Metric
	if err := gatewayStepDuration.WithLabelValues(kind).(interface{ Write(*dto.Metric) error }).Write(&metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetHistogram().GetSampleCount(), metric.GetHistogram().GetSampleSum()
}

// A step keeps the time it last changed, so the four times show where a
// start spent its time, and a step that completes is timed from when it was
// first reported not done. A step the placement never reported is not timed.
func TestPlacementStepsKeepTransitionTimesAndAreTimed(t *testing.T) {
	placement := &connect.ConnectGatewayPlacement{}
	pending := stepEndpoint("CertificatePending", "CertificatePending", nil)
	setPlacementSteps(placement, placementSteps(pending, stepSources{}, stepClock, 5*time.Minute, 1), stepClock)
	first := placement.Status.DeepCopy()
	observeStepDurations(nil, placement.Status.Conditions)

	// Nothing changed a minute later: the times stay.
	setPlacementSteps(placement, placementSteps(pending, stepSources{}, stepClock.Add(time.Minute), 5*time.Minute, 1), stepClock.Add(time.Minute))
	for _, kind := range connect.GatewayStepConditions {
		if got := meta.FindStatusCondition(placement.Status.Conditions, kind); got == nil || !got.LastTransitionTime.Time.Equal(stepClock) {
			t.Fatalf("%s moved its transition time without changing: %+v", kind, got)
		}
	}

	// The certificate is issued 90 seconds after the placement first
	// reported it pending.
	countBefore, sumBefore := stepDurations(t, connect.ConditionCertificateIssued)
	servingBefore, _ := stepDurations(t, connect.ConditionServing)
	issued := stepSources{certificate: stepObject(certificateGVK, stepCondition("Ready", "True", "Ready", ""))}
	at := stepClock.Add(90 * time.Second)
	setPlacementSteps(placement, placementSteps(pending, issued, at, 5*time.Minute, 1), at)
	observeStepDurations(first.Conditions, placement.Status.Conditions)
	certificate := meta.FindStatusCondition(placement.Status.Conditions, connect.ConditionCertificateIssued)
	if certificate == nil || certificate.Status != metav1.ConditionTrue || !certificate.LastTransitionTime.Time.Equal(at) {
		t.Fatalf("certificate step = %+v, want True at %s", certificate, at)
	}
	if count, sum := stepDurations(t, connect.ConditionCertificateIssued); count != countBefore+1 || sum != sumBefore+90 {
		t.Fatalf("certificate step timed %d times for %v seconds more, want once for 90", count-countBefore, sum-sumBefore)
	}
	if count, _ := stepDurations(t, connect.ConditionServing); count != servingBefore {
		t.Fatal("a step that is not done was timed")
	}

	// A placement with no endpoint reports no steps.
	setPlacementSteps(placement, nil, at)
	if len(placement.Status.Conditions) != 0 {
		t.Fatalf("steps left on a placement with no endpoint: %+v", placement.Status.Conditions)
	}
}
