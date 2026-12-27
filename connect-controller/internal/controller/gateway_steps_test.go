package controller

import (
	"strings"
	"testing"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
)

// stepPlacement is a placement in a Location with the given step conditions.
func stepPlacement(location string, conditions ...metav1.Condition) connectv1alpha1.ConnectGatewayPlacement {
	return connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: "gw-" + location, Generation: 1}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: location}, Status: connectv1alpha1.ConnectGatewayPlacementStatus{Conditions: conditions}}
}

func stepDone(kind string) metav1.Condition {
	return metav1.Condition{Type: kind, Status: metav1.ConditionTrue, Reason: "Done", Message: "the step is done"}
}

func stepWaiting(kind, reason, message string) metav1.Condition {
	return metav1.Condition{Type: kind, Status: metav1.ConditionFalse, Reason: reason, Message: message}
}

// A gateway's step is done once every placement has done it. Until then it
// names the first Location, by name, that has not, with that placement's
// reason and message.
func TestGatewayStepsSumPlacements(t *testing.T) {
	certificate, serving := connectv1alpha1.ConditionCertificateIssued, connectv1alpha1.ConditionServing
	unserved := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: endpoints.ReasonLocationNotServed, ObservedGeneration: 1}
	find := func(steps []metav1.Condition, kind string) *metav1.Condition {
		return meta.FindStatusCondition(steps, kind)
	}

	t.Run("one placement is repeated as it is", func(t *testing.T) {
		steps := gatewaySteps([]connectv1alpha1.ConnectGatewayPlacement{stepPlacement("location-a", stepDone(certificate), stepWaiting(serving, "NotServing", "the Location reports that it does not serve the gateway: ProviderError"))}, 4)
		if len(steps) != 2 || steps[0].Type != certificate || steps[1].Type != serving {
			t.Fatalf("steps = %+v, want the certificate step then the serving step", steps)
		}
		if got := steps[0]; got.Status != metav1.ConditionTrue || got.Reason != "Done" || got.Message != "the step is done" || got.ObservedGeneration != 4 {
			t.Fatalf("certificate step = %+v", got)
		}
		if got := steps[1]; got.Status != metav1.ConditionFalse || got.Reason != "NotServing" || got.Message != "the Location reports that it does not serve the gateway: ProviderError" || got.ObservedGeneration != 4 {
			t.Fatalf("serving step = %+v", got)
		}
	})

	t.Run("the first Location that waits is named", func(t *testing.T) {
		steps := gatewaySteps([]connectv1alpha1.ConnectGatewayPlacement{
			stepPlacement("location-c", stepWaiting(certificate, "Refused", "the certificate request is not accepted")),
			stepPlacement("location-a", stepDone(certificate)),
			stepPlacement("location-b", stepWaiting(certificate, "Pending", "the certificate is not issued yet")),
		}, 1)
		got := find(steps, certificate)
		if got == nil || got.Status != metav1.ConditionFalse || got.Reason != "Pending" || got.Message != "done in 1 of 3 Locations; location-b: the certificate is not issued yet" {
			t.Fatalf("certificate step = %+v", got)
		}
	})

	t.Run("every Location done", func(t *testing.T) {
		steps := gatewaySteps([]connectv1alpha1.ConnectGatewayPlacement{stepPlacement("location-a", stepDone(serving)), stepPlacement("location-b", stepDone(serving))}, 1)
		got := find(steps, serving)
		if got == nil || got.Status != metav1.ConditionTrue || got.Reason != "Done" || got.Message != "done in 2 of 2 Locations" {
			t.Fatalf("serving step = %+v", got)
		}
	})

	t.Run("a Location no cluster serves is left out while another progresses", func(t *testing.T) {
		delivered := connectv1alpha1.ConditionDelivered
		steps := gatewaySteps([]connectv1alpha1.ConnectGatewayPlacement{
			stepPlacement("location-a", unserved, stepWaiting(delivered, endpoints.ReasonLocationNotServed, "no eligible gateway cluster")),
			stepPlacement("location-b", stepDone(delivered)),
		}, 1)
		if got := find(steps, delivered); got == nil || got.Status != metav1.ConditionTrue || got.Message != "the step is done" {
			t.Fatalf("delivered step = %+v, want the served Location's alone", got)
		}
		alone := gatewaySteps([]connectv1alpha1.ConnectGatewayPlacement{stepPlacement("location-a", unserved, stepWaiting(delivered, endpoints.ReasonLocationNotServed, "no eligible gateway cluster"))}, 1)
		if got := find(alone, delivered); got == nil || got.Status != metav1.ConditionFalse || got.Reason != endpoints.ReasonLocationNotServed {
			t.Fatalf("delivered step = %+v, want the unserved Location's when it is the only one", got)
		}
	})

	t.Run("a placement that has not reported is not counted as done", func(t *testing.T) {
		steps := gatewaySteps([]connectv1alpha1.ConnectGatewayPlacement{stepPlacement("location-a", stepDone(serving)), stepPlacement("location-b")}, 1)
		got := find(steps, serving)
		if got == nil || got.Status != metav1.ConditionUnknown || got.Reason != endpoints.StepReasonUnknown || !strings.HasPrefix(got.Message, "done in 1 of 2 Locations; location-b: ") {
			t.Fatalf("serving step = %+v", got)
		}
	})

	t.Run("no placement reports steps", func(t *testing.T) {
		if steps := gatewaySteps([]connectv1alpha1.ConnectGatewayPlacement{stepPlacement("location-a"), stepPlacement("location-b")}, 1); len(steps) != 0 {
			t.Fatalf("steps = %+v, want none", steps)
		}
	})
}

// A placement with a retired hostname reports no steps, so the gateway's steps
// come from its other placements alone.
func TestGatewayStepsLeaveOutARetiredHostname(t *testing.T) {
	delivered := connectv1alpha1.ConditionDelivered
	retired := stepPlacement("location-a", metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: endpoints.ReasonHostnameRetired, ObservedGeneration: 1})
	unserved := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: endpoints.ReasonLocationNotServed, ObservedGeneration: 1}
	for name, test := range map[string]struct {
		other connectv1alpha1.ConnectGatewayPlacement
		want  string
	}{
		"other done":       {stepPlacement("location-b", stepDone(delivered)), "Done"},
		"other not served": {stepPlacement("location-b", unserved, stepWaiting(delivered, endpoints.ReasonLocationNotServed, "no eligible gateway cluster")), endpoints.ReasonLocationNotServed},
	} {
		steps := gatewaySteps([]connectv1alpha1.ConnectGatewayPlacement{retired, test.other}, 1)
		if len(steps) != 1 || steps[0].Type != delivered || steps[0].Reason != test.want {
			t.Errorf("%s: steps = %+v, want %s/%s alone", name, steps, delivered, test.want)
		}
	}
}

// steps runs the gateway controller's placement and status steps and returns
// the step conditions of the gateway and of its placement.
func (world *demandWorld) steps() (map[string]metav1.Condition, map[string]metav1.Condition) {
	world.t.Helper()
	world.gatewayReady()
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		world.t.Fatal(err)
	}
	placement := &connectv1alpha1.ConnectGatewayPlacement{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.placement), placement); err != nil {
		world.t.Fatal(err)
	}
	collect := func(conditions []metav1.Condition) map[string]metav1.Condition {
		found := map[string]metav1.Condition{}
		for _, kind := range connectv1alpha1.GatewayStepConditions {
			if condition := meta.FindStatusCondition(conditions, kind); condition != nil {
				found[kind] = *condition
			}
		}
		return found
	}
	return collect(gateway.Status.Conditions), collect(placement.Status.Conditions)
}

// requireSteps checks the status of the four steps, in the documented order,
// on the gateway and on its placement, and returns the gateway's.
func (world *demandWorld) requireSteps(context string, want ...metav1.ConditionStatus) map[string]metav1.Condition {
	world.t.Helper()
	gateway, placement := world.steps()
	for index, kind := range connectv1alpha1.GatewayStepConditions {
		for name, steps := range map[string]map[string]metav1.Condition{"gateway": gateway, "placement": placement} {
			got, found := steps[kind]
			if !found || got.Status != want[index] || got.Reason == "" || got.Message == "" {
				world.t.Fatalf("%s: %s %s = %+v (reported: %v), want %s with a reason and a message", context, name, kind, got, found, want[index])
			}
		}
		if gateway[kind].Reason != placement[kind].Reason || gateway[kind].Message != placement[kind].Message {
			world.t.Fatalf("%s: gateway %s = %+v, want its only placement's %+v", context, kind, gateway[kind], placement[kind])
		}
	}
	return gateway
}

// programRecords marks the hostname's address records programmed, as the DNS
// service does.
func (world *demandWorld) programRecords() {
	world.t.Helper()
	for _, suffix := range []string{"route-a", "route-aaaa"} {
		record := unstructuredObject(demandRecordGVK, "service", world.name+"-"+suffix)
		if err := world.store.Get(world.ctx, client.ObjectKeyFromObject(record), record); err != nil {
			world.t.Fatal(err)
		}
		record.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Programmed", "status": "True", "reason": "Programmed", "observedGeneration": record.GetGeneration()}}}
		if err := world.store.Update(world.ctx, record); err != nil {
			world.t.Fatal(err)
		}
	}
}

// stepSamples returns how many times a step's duration was recorded.
func stepSamples(t *testing.T, step string) uint64 {
	t.Helper()
	families, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != "connect_gateway_step_duration_seconds" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "step" && label.GetValue() == step {
					return metric.GetHistogram().GetSampleCount()
				}
			}
		}
	}
	t.Fatalf("no duration is recorded for step %s", step)
	return 0
}

// A new gateway says which step it is on from its first reconcile to Ready:
// the certificate, the address records, delivery to the Location, then
// serving. A step that another service holds up repeats that service's
// reason, and each step that completes is timed.
func TestDemandGatewayReportsItsStep(t *testing.T) {
	world := newDemandWorld(t)
	no, yes := metav1.ConditionFalse, metav1.ConditionTrue
	certificate, dns, delivered, serving := connectv1alpha1.ConditionCertificateIssued, connectv1alpha1.ConditionDNSPublished, connectv1alpha1.ConditionDelivered, connectv1alpha1.ConditionServing
	samples := map[string]uint64{}
	for _, kind := range connectv1alpha1.GatewayStepConditions {
		samples[kind] = stepSamples(t, kind)
	}

	steps := world.requireSteps("reserved", no, no, no, no)
	if !strings.Contains(steps[certificate].Message, "not requested") {
		t.Fatalf("certificate step before the request = %+v", steps[certificate])
	}

	// No certificate is requested until the Location reports that it can
	// serve, and the step says that is what it waits for.
	world.sweep(2)
	world.hostname = world.endpoint().Spec.Hostname
	world.sweep(2)
	steps = world.requireSteps("Location not reported", no, no, no, no)
	if steps[certificate].Reason != endpoints.StepReasonPending || !strings.Contains(steps[certificate].Message, "waiting for the Location to report") {
		t.Fatalf("certificate step before the Location reports = %+v", steps[certificate])
	}

	// The endpoint requests its certificate; the certificates service has
	// not issued it and says why.
	world.observe("CapacityVerified", "ProviderPending", nil)
	steps = world.requireSteps("certificate requested", no, no, no, no)
	if steps[certificate].Reason != endpoints.StepReasonPending || !strings.Contains(steps[certificate].Message, "not issued yet") {
		t.Fatalf("certificate step while it is requested = %+v", steps[certificate])
	}
	world.certificateConditions(
		map[string]any{"type": "Accepted", "status": "True", "reason": "Accepted"},
		map[string]any{"type": "Issuing", "status": "False", "reason": "IssuanceFailed", "message": "the challenge did not validate"},
	)
	steps = world.requireSteps("issuance failing", no, no, no, no)
	if !strings.Contains(steps[certificate].Message, "IssuanceFailed: the challenge did not validate") {
		t.Fatalf("certificate step does not say why issuance fails: %+v", steps[certificate])
	}

	// Issued, then placed at the Location with the request.
	world.issue()
	steps = world.requireSteps("certificate issued", yes, no, no, no)
	if !strings.Contains(steps[delivered].Message, "being placed") {
		t.Fatalf("delivery step with an issued certificate = %+v", steps[delivered])
	}
	world.sweep(2)
	world.requireSteps("certificate delivered", yes, no, yes, no)

	// The Location reports its addresses and that it does not serve yet. The
	// records exist, and the DNS step waits for the DNS service to program
	// them.
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.sweep(2)
	steps = world.requireSteps("addresses reported", yes, no, yes, no)
	if !strings.Contains(steps[dns].Message, "not programmed") {
		t.Fatalf("DNS step with unprogrammed records = %+v", steps[dns])
	}
	world.programRecords()
	world.requireSteps("records programmed", yes, yes, yes, no)

	// The Location serves: every step is done and the gateway is Ready.
	world.observe("Serving", "", nil)
	world.sweep(1)
	world.requireSteps("serving", yes, yes, yes, yes)
	world.requireReady(true, "serving")

	// Each step turned True once and was timed once. The placement's
	// transition times put the certificate before serving.
	for _, kind := range connectv1alpha1.GatewayStepConditions {
		if got := stepSamples(t, kind); got != samples[kind]+1 {
			t.Fatalf("step %s was timed %d times, want once", kind, got-samples[kind])
		}
	}
	_, placement := world.steps()
	issuedAt, servingAt := placement[certificate].LastTransitionTime, placement[serving].LastTransitionTime
	if !issuedAt.Before(&servingAt) {
		t.Fatalf("certificate step turned True at %s and serving at %s, want the certificate first", issuedAt, servingAt)
	}

	// A reconcile that finds every step as it was writes nothing.
	before := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), before); err != nil {
		t.Fatal(err)
	}
	world.steps()
	after := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), after); err != nil {
		t.Fatal(err)
	}
	if before.ResourceVersion != after.ResourceVersion {
		t.Fatal("the gateway status was written again with no step changed")
	}
}

// A certificate request or DNS record of an endpoint wakes the endpoint's
// gateway when the certificates or DNS service writes a condition, and for
// nothing else, so a step follows its source without a timer.
func TestStepSourceChangesWakeTheGateway(t *testing.T) {
	world := newDemandWorld(t)
	world.gatewayReady()
	manager := fixedManager{clients: map[multicluster.ClusterName]client.Client{"customer": world.customer}}
	fixture := newExternalFixture(t, world.store)
	clusters := projectsOf(manager)

	for _, obj := range []*unstructured.Unstructured{
		unstructuredObject(demandCertificateGVK, "service", world.name),
		unstructuredObject(demandRecordGVK, "service", world.name+"-route-a"),
	} {
		got := fixture.watches.stepSourceGatewayRequests(t.Context(), clusters, obj)
		if len(got) != 1 || got[0] != requestFor("customer", "default", "gw") {
			t.Fatalf("%s %s wakes %v, want its gateway", obj.GetKind(), obj.GetName(), got)
		}
	}
	for name, obj := range map[string]*unstructured.Unstructured{
		"another namespace":   unstructuredObject(demandRecordGVK, "elsewhere", world.name+"-route-a"),
		"not an endpoint's":   unstructuredObject(demandRecordGVK, "service", "www"),
		"an unknown endpoint": unstructuredObject(demandRecordGVK, "service", endpoints.Name("other", "other", "location-a")+"-route-a"),
	} {
		if got := fixture.watches.stepSourceGatewayRequests(t.Context(), clusters, obj); len(got) != 0 {
			t.Fatalf("a record of %s wakes %v, want nothing", name, got)
		}
	}

	record := func(generation int64, version string, conditions ...any) *unstructured.Unstructured {
		obj := unstructuredObject(demandRecordGVK, "service", world.name+"-route-a")
		obj.SetGeneration(generation)
		obj.SetResourceVersion(version)
		if conditions != nil {
			obj.Object["status"] = map[string]any{"conditions": conditions}
		}
		return obj
	}
	programmed := map[string]any{"type": "Programmed", "status": "True", "observedGeneration": int64(1)}
	failed := map[string]any{"type": "Programmed", "status": "False", "reason": "Failed", "observedGeneration": int64(1)}
	for _, test := range []struct {
		name         string
		old, updated *unstructured.Unstructured
		want         bool
	}{
		{"a resync", record(1, "1", programmed), record(1, "1", programmed), false},
		{"a write that changes no condition", record(1, "1", programmed), record(1, "2", programmed), false},
		{"a first condition", record(1, "1"), record(1, "2", programmed), true},
		{"a condition that changes", record(1, "1", failed), record(1, "2", programmed), true},
		{"a new generation", record(1, "1", programmed), record(2, "2", programmed), true},
	} {
		if got := stepSourceChanged.Update(event.TypedUpdateEvent[*unstructured.Unstructured]{ObjectOld: test.old, ObjectNew: test.updated}); got != test.want {
			t.Errorf("%s: passes = %v, want %v", test.name, got, test.want)
		}
	}
}
