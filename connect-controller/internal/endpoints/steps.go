package endpoints

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// Reasons of the step conditions a placement reports; see
// connect.GatewayStepConditions. A step also reports the endpoint's own
// reasons NotServing, CertificateExpiring, Reassigning and LocationNotServed.
const (
	// StepReasonPending is a step that waits for something to finish.
	StepReasonPending = "Pending"
	// StepReasonRefused is a certificate the certificates service will not
	// issue until the request or its surroundings change.
	StepReasonRefused = "Refused"
	// StepReasonWithdrawn is address records withdrawn because the Location
	// stopped serving the gateway.
	StepReasonWithdrawn = "Withdrawn"
	// StepReasonUnknown is a step whose certificate request or records could
	// not be read.
	StepReasonUnknown = "Unknown"
)

// gatewayStepDuration times each step of a placement. A step is timed from
// when it was first reported not done, so the four overlap: the certificate
// and the address records proceed together, and delivery and serving wait for
// the certificate. The step that finishes last is the one the start waited on.
var gatewayStepDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "connect_gateway_step_duration_seconds",
	Help:    "Seconds a gateway placement's step stayed not done before it completed, by step (CertificateIssued, DNSPublished, Delivered or Serving). Steps overlap, so the largest is the step the placement waited on.",
	Buckets: []float64{1, 2, 5, 10, 20, 30, 45, 60, 90, 120, 180, 240, 300, 600, 1200},
}, []string{"step"})

func init() {
	metrics.Registry.MustRegister(gatewayStepDuration)
	for _, step := range connect.GatewayStepConditions {
		gatewayStepDuration.WithLabelValues(step)
	}
}

// StepKinds are the service project kinds a placement's step conditions are
// read from, besides the endpoint: the certificate request and the DNS
// records. The gateway controller watches them, so a step follows a change to
// either without a timer.
func StepKinds() []schema.GroupVersionKind {
	return []schema.GroupVersionKind{certificateGVK, recordGVK}
}

// stepSources is what a placement's steps are derived from, besides the
// endpoint itself.
type stepSources struct {
	// certificate is the endpoint's certificate request, nil while there is
	// none.
	certificate *unstructured.Unstructured
	// routes holds the hostname's address records by name suffix ("route-a",
	// "route-aaaa"); a record that does not exist is absent.
	routes map[string]*unstructured.Unstructured
	// unread is set when the certificate request or a record could not be
	// read, so their steps are not known.
	unread bool
	// unscheduled is set when Karmada found no gateway cluster for the
	// Location's request.
	unscheduled bool
}

// routeFamilies are the address records of a hostname, by name suffix.
var routeFamilies = []struct{ suffix, kind string }{{"route-a", "A"}, {"route-aaaa", "AAAA"}}

// readStepSources reads the endpoint's certificate request and address
// records from where the driver reads them: the controller's cache when one
// is set. A failed read is not an error of the caller: the steps it feeds
// report Unknown.
func (d *KubernetesDriver) readStepSources(ctx context.Context, endpoint *connect.ConnectEndpoint) stepSources {
	sources := stepSources{routes: map[string]*unstructured.Unstructured{}}
	reader := d.projectReader()
	read := func(gvk schema.GroupVersionKind, name string) *unstructured.Unstructured {
		found := object(gvk, endpoint.Namespace, name)
		if err := reader.Get(ctx, client.ObjectKeyFromObject(found), found); err != nil {
			if !apierrors.IsNotFound(err) {
				sources.unread = true
				log.FromContext(ctx).V(1).Info("could not read a gateway step's source", "kind", gvk.Kind, "name", name, "reason", err.Error())
			}
			return nil
		}
		if !owned(endpoint, found) || !found.GetDeletionTimestamp().IsZero() {
			return nil
		}
		return found
	}
	if name := endpoint.Status.CertificateRef.Name; name != "" {
		sources.certificate = read(certificateGVK, name)
	}
	for _, family := range routeFamilies {
		if record := read(recordGVK, endpoint.Name+"-"+family.suffix); record != nil {
			sources.routes[family.suffix] = record
		}
	}
	return sources
}

// step is one step condition before it is stamped with a generation.
type step struct {
	status          metav1.ConditionStatus
	reason, message string
}

func done(reason, message string) step {
	return step{status: metav1.ConditionTrue, reason: reason, message: message}
}

func notDone(reason, message string) step {
	return step{status: metav1.ConditionFalse, reason: reason, message: message}
}

var stepUnread = step{status: metav1.ConditionUnknown, reason: StepReasonUnknown, message: "the state of this step could not be read"}

// maxStepDetail bounds the part of a step message taken from another
// service's condition.
const maxStepDetail = 512

// sameGeneration reports whether a condition of an unstructured object was
// written for the object's current generation. A condition that records no
// generation is taken as current.
func sameGeneration(condition map[string]interface{}, generation int64) bool {
	switch observed := condition["observedGeneration"].(type) {
	case nil:
		return true
	case int64:
		return observed == generation
	case int:
		return int64(observed) == generation
	case float64:
		return int64(observed) == generation
	}
	return false
}

// currentCondition returns the object's condition of the given type when it
// was written for the object's current generation.
func currentCondition(obj *unstructured.Unstructured, kind string) map[string]interface{} {
	conditions, _, _ := unstructured.NestedSlice(obj.Object, "status", "conditions")
	for _, item := range conditions {
		condition, ok := item.(map[string]interface{})
		if ok && condition["type"] == kind && sameGeneration(condition, obj.GetGeneration()) {
			return condition
		}
	}
	return nil
}

func conditionTrue(obj *unstructured.Unstructured, kind string) bool {
	condition := currentCondition(obj, kind)
	return condition != nil && condition["status"] == "True"
}

// falseDetail gives the reason and message of each of the object's named
// conditions that is False, as "Reason: message" joined by "; ". It is how a
// step says why the service it waits on has not finished. It returns "" when
// none is False.
func falseDetail(obj *unstructured.Unstructured, kinds ...string) string {
	var details []string
	for _, kind := range kinds {
		condition := currentCondition(obj, kind)
		if condition == nil || condition["status"] != "False" {
			continue
		}
		reason, _ := condition["reason"].(string)
		message, _ := condition["message"].(string)
		switch {
		case reason != "" && message != "":
			details = append(details, reason+": "+message)
		case reason != "" || message != "":
			details = append(details, reason+message)
		}
	}
	return capDetail(strings.Join(details, "; "))
}

// capDetail cuts text taken from another service to maxStepDetail bytes,
// never mid-rune.
func capDetail(detail string) string {
	if len(detail) > maxStepDetail {
		detail = strings.ToValidUTF8(detail[:maxStepDetail], "")
	}
	return detail
}

func withDetail(message, detail string) string {
	if detail == "" {
		return message
	}
	return message + ": " + detail
}

func readyReason(endpoint *connect.ConnectEndpoint) string {
	if condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready"); condition != nil {
		return condition.Reason
	}
	return ""
}

// certificateIssued reports whether the certificate request is Ready for its
// current generation.
func certificateIssued(request *unstructured.Unstructured) bool {
	return request != nil && certificateRefusal(request) == nil && conditionTrue(request, "Ready")
}

// certificateStep derives CertificateIssued from the endpoint and its
// certificate request. A delivered certificate was issued, whatever the
// request says about its renewal.
func certificateStep(endpoint *connect.ConnectEndpoint, sources stepSources) step {
	if endpoint.Status.CertificateRevision != "" {
		if readyReason(endpoint) == "CertificateExpiring" {
			return notDone("CertificateExpiring", "the certificate is close to its expiry and its renewal is not delivered yet")
		}
		return done("Issued", "the certificate is issued")
	}
	request := sources.certificate
	switch {
	case request == nil && sources.unread:
		return stepUnread
	case request == nil && readyReason(endpoint) == ReasonCapacityPending:
		return notDone(StepReasonPending, capacityPendingMessage)
	case request == nil:
		return notDone(StepReasonPending, "the certificate is not requested yet")
	}
	if refused := certificateRefusal(request); refused != nil {
		return notDone(StepReasonRefused, capDetail(refused.Error()))
	}
	if certificateIssued(request) {
		return done("Issued", "the certificate is issued")
	}
	return notDone(StepReasonPending, withDetail("the certificate is not issued yet", falseDetail(request, "Accepted", "Issuing", "Ready")))
}

// dnsStep derives DNSPublished from the hostname's address records: one for
// each address family the Location reported, programmed by the DNS service at
// its current generation.
func dnsStep(endpoint *connect.ConnectEndpoint, sources stepSources) step {
	if meta.IsStatusConditionTrue(endpoint.Status.Conditions, ConditionDNSWithdrawn) {
		return notDone(StepReasonWithdrawn, "the hostname's records were withdrawn because the Location stopped serving the gateway; they return when it serves again")
	}
	addresses := map[string]string{"route-a": endpoint.Spec.Assignment.Addresses.IPv4, "route-aaaa": endpoint.Spec.Assignment.Addresses.IPv6}
	if endpoint.Spec.Assignment.Cell == "" || (addresses["route-a"] == "" && addresses["route-aaaa"] == "") {
		return notDone(StepReasonPending, "waiting for the Location to report the gateway's addresses")
	}
	for _, family := range routeFamilies {
		if addresses[family.suffix] == "" {
			continue
		}
		record := sources.routes[family.suffix]
		switch {
		case record == nil && sources.unread:
			return stepUnread
		case record == nil && (readyReason(endpoint) == "CertificateRefused" || readyReason(endpoint) == ReasonLocationNotServed):
			// The records are held back on purpose; the step that says
			// why is the certificate's or the delivery's.
			return notDone(StepReasonWithdrawn, "the hostname's records are held back until the certificate can be issued and the Location can serve the gateway")
		case record == nil:
			return notDone(StepReasonPending, fmt.Sprintf("the hostname's %s record is not created yet", family.kind))
		case !conditionTrue(record, "Programmed"):
			return notDone(StepReasonPending, withDetail(fmt.Sprintf("the hostname's %s record is not programmed yet", family.kind), falseDetail(record, "Accepted", "Programmed")))
		}
	}
	return done("Published", "the hostname's records are published")
}

// deliveryStep derives Delivered: the Location's gateway request is scheduled
// to a gateway cluster and points at a certificate Secret placed with it.
func deliveryStep(endpoint *connect.ConnectEndpoint, sources stepSources) step {
	reason := readyReason(endpoint)
	switch {
	case sources.unscheduled || reason == ReasonLocationNotServed:
		return notDone(ReasonLocationNotServed, locationNotServedMessage)
	case reason == "Reassigning":
		return notDone("Reassigning", "the gateway is moving to another gateway cluster of the Location")
	case reason == "CertificatePlacementPending":
		return notDone(StepReasonPending, "the certificate is being placed at the Location again")
	case endpoint.Status.CertificateRevision != "":
		return done("Delivered", "the gateway request and its certificate are placed at the Location")
	case certificateIssued(sources.certificate):
		return notDone(StepReasonPending, "the issued certificate is being placed at the Location")
	}
	return notDone(StepReasonPending, "waiting for the certificate, which is delivered once it is issued")
}

// notServingPrefix starts the Ready message of an endpoint whose cell reports
// that it is not serving; the cell's reason follows it.
const notServingPrefix = "the cell reports "

// cellReason returns the reason the cell gave for not serving, from the
// endpoint's Ready message. The provider's message after it names the cell's
// own instances, so a placement does not repeat it.
func cellReason(endpoint *connect.ConnectEndpoint) string {
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	if condition == nil || !strings.HasPrefix(condition.Message, notServingPrefix) {
		return ""
	}
	reason, _, _ := strings.Cut(strings.TrimPrefix(condition.Message, notServingPrefix), ":")
	return capDetail(reason)
}

// servingStep derives Serving from the endpoint's readiness, which follows
// the Location's own report.
func servingStep(endpoint *connect.ConnectEndpoint, now time.Time, margin time.Duration) step {
	if ServingReady(endpoint, now, margin) {
		return done("Serving", "the Location serves the gateway")
	}
	switch reason := readyReason(endpoint); {
	case reason == "NotServing":
		if cell := cellReason(endpoint); cell != "" {
			return notDone("NotServing", fmt.Sprintf("the Location reports that it does not serve the gateway: %s", cell))
		}
		return notDone("NotServing", "the Location reports that it does not serve the gateway")
	case reason == "CertificateExpiring":
		return notDone("CertificateExpiring", "the certificate is close to its expiry and its renewal is not delivered yet")
	case endpoint.Status.CertificateRevision == "":
		return notDone(StepReasonPending, "waiting for the certificate to be delivered to the Location")
	}
	return notDone(StepReasonPending, "waiting for the Location to report that it serves the gateway")
}

// placementSteps derives the four step conditions of a placement from its
// endpoint and the objects the endpoint's steps create, in the order of
// connect.GatewayStepConditions.
func placementSteps(endpoint *connect.ConnectEndpoint, sources stepSources, now time.Time, margin time.Duration, generation int64) []metav1.Condition {
	steps := map[string]step{
		connect.ConditionCertificateIssued: certificateStep(endpoint, sources),
		connect.ConditionDNSPublished:      dnsStep(endpoint, sources),
		connect.ConditionDelivered:         deliveryStep(endpoint, sources),
		connect.ConditionServing:           servingStep(endpoint, now, margin),
	}
	conditions := make([]metav1.Condition, 0, len(steps))
	for _, kind := range connect.GatewayStepConditions {
		conditions = append(conditions, metav1.Condition{Type: kind, Status: steps[kind].status, Reason: steps[kind].reason, Message: steps[kind].message, ObservedGeneration: generation})
	}
	return conditions
}

// setPlacementSteps writes the step conditions into the placement's status,
// stamping a changed step with now, or removes them when there are none: a
// placement with no endpoint, or a mode that does not report steps.
func setPlacementSteps(placement *connect.ConnectGatewayPlacement, steps []metav1.Condition, now time.Time) {
	if len(steps) == 0 {
		for _, kind := range connect.GatewayStepConditions {
			meta.RemoveStatusCondition(&placement.Status.Conditions, kind)
		}
		return
	}
	for _, condition := range steps {
		condition.LastTransitionTime = metav1.NewTime(now)
		meta.SetStatusCondition(&placement.Status.Conditions, condition)
	}
}

// observeStepDurations records, for each step that turned True in a status
// write, how long it had been reported not done. A step the placement did not
// report before is not timed: nothing says when it started.
func observeStepDurations(before, after []metav1.Condition) {
	for _, kind := range connect.GatewayStepConditions {
		old, current := meta.FindStatusCondition(before, kind), meta.FindStatusCondition(after, kind)
		if old == nil || current == nil || old.Status == metav1.ConditionTrue || current.Status != metav1.ConditionTrue {
			continue
		}
		if took := current.LastTransitionTime.Sub(old.LastTransitionTime.Time); took >= 0 {
			gatewayStepDuration.WithLabelValues(kind).Observe(took.Seconds())
		}
	}
}
