package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// state runs the gateway controller's placement and status steps and returns
// the placement's Ready condition and the gateway's status.
func (world *demandWorld) state() (*metav1.Condition, connectv1alpha1.ConnectGatewayStatus) {
	world.t.Helper()
	world.gatewayReady()
	placement := &connectv1alpha1.ConnectGatewayPlacement{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.placement), placement); err != nil {
		world.t.Fatal(err)
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		world.t.Fatal(err)
	}
	return meta.FindStatusCondition(placement.Status.Conditions, "Ready"), gateway.Status
}

func (world *demandWorld) requireState(context, reason string, progressing metav1.ConditionStatus, progressingReason string) connectv1alpha1.ConnectGatewayStatus {
	world.t.Helper()
	ready, status := world.state()
	if ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != reason {
		world.t.Fatalf("%s: placement Ready = %+v, want False/%s", context, ready, reason)
	}
	condition := meta.FindStatusCondition(status.Conditions, "Progressing")
	if condition == nil || condition.Status != progressing || condition.Reason != progressingReason {
		world.t.Fatalf("%s: gateway Progressing = %+v, want %s/%s", context, condition, progressing, progressingReason)
	}
	return status
}

// metricValue reads a gauge or counter from the controller-runtime registry.
func metricValue(t *testing.T, name string) float64 {
	t.Helper()
	families, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name || len(family.GetMetric()) != 1 {
			continue
		}
		metric := family.GetMetric()[0]
		if gauge := metric.GetGauge(); gauge != nil {
			return gauge.GetValue()
		}
		return metric.GetCounter().GetValue()
	}
	t.Fatalf("metric %s is not registered", name)
	return 0
}

// A Location with no cell that can serve it is reported as not served, on
// the placement and the endpoint, and does not keep its gateway progressing.
// Karmada does not schedule the request again by itself once a cell appears,
// so the controller changes the request on a backoff until Karmada places it;
// the placement then goes back to pending and to Ready.
func TestDemandLocationWithoutACellIsNotServed(t *testing.T) {
	retries := func() float64 { return metricValue(t, "connect_gateway_request_schedule_retries_total") }
	before := retries()
	world := newDemandWorld(t)
	world.noCell = true
	world.gatewayReady()
	world.sweep(2)
	world.hostname = world.endpoint().Spec.Hostname
	world.sweep(2)
	status := world.requireState("no cluster fits", endpoints.ReasonLocationNotServed, metav1.ConditionFalse, "LocationsNotServed")
	if status.Matched != 1 || status.Ready != 0 || status.Unavailable != 1 || !meta.IsStatusConditionFalse(status.Conditions, "Ready") {
		t.Fatalf("counts changed meaning: %+v", status)
	}
	if ready := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready"); ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != endpoints.ReasonLocationNotServed {
		t.Fatalf("endpoint Ready = %+v, want False/%s rather than a pending certificate", ready, endpoints.ReasonLocationNotServed)
	}
	if got := metricValue(t, "connect_gateway_requests_unscheduled"); got != 1 {
		t.Fatalf("unscheduled requests = %v, want 1", got)
	}

	// The first retry ran as soon as the binding reported NoClusterFit; the
	// next waits 5 seconds.
	if got := retries() - before; got != 1 {
		t.Fatalf("schedule retries after the first NoClusterFit = %v, want 1", got)
	}
	world.sweep(2)
	if got := retries() - before; got != 1 {
		t.Fatalf("schedule retries inside the backoff = %v, want 1", got)
	}
	world.sweep(1)
	if got := retries() - before; got != 2 {
		t.Fatalf("schedule retries once the backoff passed = %v, want 2", got)
	}
	world.requireState("still no cluster fits", endpoints.ReasonLocationNotServed, metav1.ConditionFalse, "LocationsNotServed")

	// A cluster joins the Location. Karmada keeps its NoClusterFit result
	// until the controller changes the request again.
	world.noCell = false
	world.requireState("cell appeared, binding unchanged", endpoints.ReasonLocationNotServed, metav1.ConditionFalse, "LocationsNotServed")
	world.clock = world.clock.Add(5 * time.Minute)
	world.sweep(1)
	world.requireState("cell appeared", "EndpointPending", metav1.ConditionTrue, "PlacementsPending")

	world.issue()
	world.sweep(2)
	if got := metricValue(t, "connect_gateway_requests_unscheduled"); got != 0 {
		t.Fatalf("unscheduled requests once scheduled = %v, want 0", got)
	}
	world.place()
	world.observe("Serving", "", nil)
	world.sweep(1)
	world.requireReady(true, "served after the cell appeared")
}

// A Location whose cell exists but is still coming up stays pending, and the
// gateway keeps progressing.
func TestDemandServedLocationStillPendingKeepsProgressing(t *testing.T) {
	world := newDemandWorld(t)
	world.gatewayReady()
	world.sweep(2)
	world.hostname = world.endpoint().Spec.Hostname
	world.sweep(2)
	world.requireState("cell scheduled, no evidence", "EndpointPending", metav1.ConditionTrue, "PlacementsPending")
}

// The scheduler giving up for another reason is not evidence that nothing
// serves the Location.
func TestDemandUnscheduledOnlyOnNoClusterFit(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*bindingapi.ResourceBinding)
	}{
		{"scheduler error", func(b *bindingapi.ResourceBinding) {
			b.Status.Conditions[0].Reason = bindingapi.BindingReasonSchedulerError
		}},
		{"unschedulable", func(b *bindingapi.ResourceBinding) {
			b.Status.Conditions[0].Reason = bindingapi.BindingReasonUnschedulable
		}},
		{"previous request's binding", func(b *bindingapi.ResourceBinding) { b.Spec.Resource.UID = "previous-request" }},
		{"binding with clusters", func(b *bindingapi.ResourceBinding) { b.Spec.Clusters = []bindingapi.TargetCluster{{Name: "cell-a"}} }},
		{"other placement", func(b *bindingapi.ResourceBinding) {
			b.Spec.Placement.ClusterAffinity.LabelSelector.MatchLabels["x"] = "y"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			world := newDemandWorld(t)
			world.noCell = true
			world.gatewayReady()
			world.sweep(4)
			binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
			if err := world.hubGet(binding); err != nil {
				t.Fatal(err)
			}
			test.change(binding)
			if err := world.hubRaw.Update(world.ctx, binding); err != nil {
				t.Fatal(err)
			}
			world.requireState(test.name, "EndpointPending", metav1.ConditionTrue, "PlacementsPending")
			// Nor does the controller change the request to have it
			// scheduled again.
			revision := world.endpoint().Status.Revision
			world.clock = world.clock.Add(10 * time.Minute)
			world.sweep(1)
			if got := world.endpoint().Status.Revision; got != revision {
				t.Fatalf("%s: endpoint revision moved %d -> %d", test.name, revision, got)
			}
		})
	}
}

// summarizedGateway returns a gateway after the controller summed its two
// placements, each with the given Ready reason.
func summarizedGateway(t *testing.T, minReady int32, reasons map[string]string) *connectv1alpha1.ConnectGateway {
	t.Helper()
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "project", UID: "gateway-uid"}, Spec: connectv1alpha1.ConnectGatewaySpec{Placement: &connectv1alpha1.ConnectGatewayPlacementPolicy{}}}
	gateway.Spec.Placement.Availability.MinReady = minReady
	objects := []client.Object{gateway}
	selected := map[string]string{}
	for name, reason := range reasons {
		selected[name] = name
		condition := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: reason}
		if reason == "EndpointReady" {
			condition.Status = metav1.ConditionTrue
		}
		objects = append(objects, &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))}, Name: name, Namespace: "project"}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gateway", LocationRef: name}, Status: connectv1alpha1.ConnectGatewayPlacementStatus{Metro: name, Conditions: []metav1.Condition{condition}}})
	}
	customer := testClient(t).WithObjects(objects...).WithStatusSubresource(&connectv1alpha1.ConnectGatewayPlacement{}).Build()
	if err := updateManagedEndpointStatus(t.Context(), customer, gateway, selected); err != nil {
		t.Fatal(err)
	}
	return gateway
}

// A gateway is Progressing only while a Location that is not ready can still
// become ready. An unserved Location can come back later, so it does not make
// Ready final. A retired hostname never comes back, so Ready is final once the
// other Locations are fewer than minReady. unavailable counts all of them.
func TestManagedGatewaySummarizesPlacementsThatCannotProgress(t *testing.T) {
	const served, pending, unserved, retired = "EndpointReady", "EndpointPending", endpoints.ReasonLocationNotServed, endpoints.ReasonHostnameRetired
	for _, test := range []struct {
		name            string
		first, second   string
		minReady        int32
		progressing     string
		ready           string
		wantUnavailable int32
	}{
		{"served pending", served, pending, 1, "True/PlacementsPending", "True/MinimumReady", 1},
		{"not served", served, unserved, 1, "False/LocationsNotServed", "True/MinimumReady", 1},
		{"all ready", served, served, 1, "False/Complete", "True/MinimumReady", 0},
		{"none served", unserved, unserved, 1, "False/LocationsNotServed", "False/InsufficientReady", 2},
		{"all retired", retired, retired, 1, "False/HostnameRetired", "False/HostnameRetired", 2},
		{"retired, enough ready", served, retired, 1, "False/HostnameRetired", "True/MinimumReady", 1},
		{"retired, too few left", served, retired, 2, "False/HostnameRetired", "False/HostnameRetired", 1},
		{"retired, other pending", retired, pending, 1, "True/PlacementsPending", "False/InsufficientReady", 2},
		{"retired, other pending, too few left", retired, pending, 2, "True/PlacementsPending", "False/HostnameRetired", 2},
		{"retired, other not served", retired, unserved, 1, "False/HostnameRetired", "False/InsufficientReady", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			gateway := summarizedGateway(t, test.minReady, map[string]string{"location-a": test.first, "location-b": test.second})
			for kind, want := range map[string]string{"Progressing": test.progressing, "Ready": test.ready} {
				condition := meta.FindStatusCondition(gateway.Status.Conditions, kind)
				if condition == nil || string(condition.Status)+"/"+condition.Reason != want {
					t.Errorf("%s = %+v, want %s", kind, condition, want)
				} else if want == "False/HostnameRetired" && !strings.Contains(condition.Message, "recreate the gateway") {
					t.Errorf("%s message = %q, want it to say how to recover", kind, condition.Message)
				}
			}
			if gateway.Status.Matched != 2 || gateway.Status.Unavailable != test.wantUnavailable {
				t.Errorf("status = %+v", gateway.Status)
			}
		})
	}
}

// A reservation that served before keeps its assignment; losing its cluster
// is an outage, not an unserved Location.
func TestDemandServedBeforeIsNeverUnserved(t *testing.T) {
	world := newDemandWorld(t)
	world.noCell = true
	world.gatewayReady()
	world.sweep(4)
	endpoint := world.endpoint()
	endpoint.Spec.Assignment = world.assignment
	if err := world.store.Update(world.ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	world.requireState("assigned endpoint lost its cluster", "EndpointPending", metav1.ConditionTrue, "PlacementsPending")
}

// An endpoint that is serving when Karmada takes its request off every cluster
// stays Ready and keeps its records, and the controller asks Karmada to place
// the request again until it does.
func TestDemandServedEndpointIsRetriedWhenUnscheduled(t *testing.T) {
	world, _ := servedWorld(t)
	records := len(world.records())
	revision := world.endpoint().Status.Revision
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
	if err := world.hubGet(binding); err != nil {
		t.Fatal(err)
	}
	world.noCell = true
	binding.Generation++
	binding.Spec.Clusters = nil
	binding.Status.AggregatedStatus = nil
	binding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionFalse, Reason: bindingapi.BindingReasonNoClusterFit}}
	if err := world.hubRaw.Update(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
	world.reconcileEndpoint()
	endpoint := world.endpoint()
	if !meta.IsStatusConditionTrue(endpoint.Status.Conditions, "Ready") || records == 0 || len(world.records()) != records {
		t.Fatalf("served endpoint lost its cluster: Ready = %+v, records %d -> %d", meta.FindStatusCondition(endpoint.Status.Conditions, "Ready"), records, len(world.records()))
	}
	if endpoint.Status.Revision != revision+1 {
		t.Fatalf("revision = %d, want one attempt after %d", endpoint.Status.Revision, revision)
	}
	world.noCell = false
	world.clock = world.clock.Add(5 * time.Minute)
	world.reconcileEndpoint()
	world.schedule()
	if err := world.hubGet(binding); err != nil {
		t.Fatal(err)
	}
	if len(binding.Spec.Clusters) != 1 {
		t.Fatalf("request was not placed again: %+v", binding.Status.Conditions)
	}
}

// Until the scheduler looks at a changed request, its binding still holds the
// last NoClusterFit. The backoff keeps that from causing more than one attempt.
func TestDemandUnscheduledResultFromBeforeAChangeIsPaced(t *testing.T) {
	world := newDemandWorld(t)
	world.noCell = true
	world.gatewayReady()
	world.sweep(4)
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
	if err := world.hubGet(binding); err != nil {
		t.Fatal(err)
	}
	binding.Generation++
	if err := world.hubRaw.Update(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
	world.clock = world.clock.Add(5 * time.Minute)
	revision := world.endpoint().Status.Revision
	world.sweep(3)
	if got := world.endpoint().Status.Revision; got != revision+1 {
		t.Fatalf("revision moved %d -> %d, want one attempt", revision, got)
	}
}

// A failed read of the hub's bindings is not "no eligible cluster": every
// placement stays pending and the loop still updates the later ones.
func TestDemandBindingReadFailureKeepsPlacementsPending(t *testing.T) {
	world := newDemandWorld(t)
	world.noCell = true
	world.gatewayReady()
	world.sweep(4)
	location := unstructuredObject(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "iad")
	location.SetUID("iad-uid")
	location.Object["spec"] = map[string]any{"topology": map[string]any{"region": "iad"}}
	second := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(world.gateway, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))}, Namespace: "default", Name: "gw-iad", Labels: map[string]string{"connect.datum.net/gateway": "gw"}}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: "iad"}}
	for _, object := range []client.Object{location, second} {
		if err := world.customer.Create(world.ctx, object); err != nil {
			t.Fatal(err)
		}
	}
	selected := map[string]string{"dfw": "dfw", "iad": "iad"}
	reason := func(placement *connectv1alpha1.ConnectGatewayPlacement) string {
		if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(placement), placement); err != nil {
			t.Fatal(err)
		}
		if condition := meta.FindStatusCondition(placement.Status.Conditions, "Ready"); condition != nil {
			return condition.Reason
		}
		return ""
	}
	world.failBindingList = true
	if err := world.service.Sync(world.ctx, world.customer, "customer", world.gateway, selected); err != nil {
		t.Fatalf("a failed binding read failed the sync: %v", err)
	}
	if first, next := reason(world.placement), reason(second); first != "EndpointPending" || next != "EndpointPending" {
		t.Fatalf("placement reasons with the hub unreadable: %q, %q", first, next)
	}
	world.failBindingList = false
	if err := world.service.Sync(world.ctx, world.customer, "customer", world.gateway, selected); err != nil {
		t.Fatal(err)
	}
	if got := reason(world.placement); got != endpoints.ReasonLocationNotServed {
		t.Fatalf("placement reason once the hub is readable: %q", got)
	}
}

// certificateRequested reports whether the endpoint's certificate request
// exists, which is what orders a certificate.
func (world *demandWorld) certificateRequested() bool {
	world.t.Helper()
	err := world.store.Get(world.ctx, client.ObjectKey{Namespace: "service", Name: world.name}, unstructuredObject(demandCertificateGVK, "service", world.name))
	if err != nil && !apierrors.IsNotFound(err) {
		world.t.Fatal(err)
	}
	return err == nil
}

// orderedBeforeAnyReport makes the endpoint one whose certificate was ordered
// before its cell reported anything, as controllers did before the order
// waited for the report.
func (world *demandWorld) orderedBeforeAnyReport() {
	world.t.Helper()
	world.gatewayReady()
	world.sweep(4)
	world.hostname = world.endpoint().Spec.Hostname
	endpoint := world.endpoint()
	endpoint.Status.CertificateRef.Name = endpoint.Name
	if err := world.store.Status().Update(world.ctx, endpoint); err != nil {
		world.t.Fatal(err)
	}
	world.sweep(1)
}

// A certificate is ordered only once the Location's cell reports that it can
// serve, whether or not the request is scheduled.
func TestDemandOrdersNoCertificateBeforeACapacityReport(t *testing.T) {
	for name, noCell := range map[string]bool{"no cell": true, "cell has not reported": false} {
		t.Run(name, func(t *testing.T) {
			world := newDemandWorld(t)
			world.noCell = noCell
			world.gatewayReady()
			for range 6 {
				world.sweep(1)
				if world.certificateRequested() {
					t.Fatal("a certificate was ordered for a Location that has not reported it can serve")
				}
			}
			endpoint := world.endpoint()
			if endpoint.Status.CertificateRef.Name != "" {
				t.Fatalf("certificate reference %+v recorded without an order", endpoint.Status.CertificateRef)
			}
			want := endpoints.ReasonCapacityPending
			if noCell {
				want = endpoints.ReasonLocationNotServed
			}
			if ready := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready"); ready == nil || ready.Reason != want {
				t.Fatalf("endpoint Ready = %+v, want %s", ready, want)
			}

			// The Location becomes able to serve; the order follows by itself.
			world.noCell = false
			world.clock = world.clock.Add(5 * time.Minute)
			world.sweep(2)
			world.observe("CapacityVerified", "ProviderPending", nil)
			world.sweep(1)
			if !world.certificateRequested() {
				t.Fatal("no certificate was ordered after the cell reported capacity")
			}
		})
	}
}

// The cell writes its report once, so a pass that could not read it is run
// again without another event. A Location that has not reported is not polled.
func TestDemandRetriesAFailedReportRead(t *testing.T) {
	world := newDemandWorld(t)
	world.gatewayReady()
	world.sweep(4)
	world.place()
	world.sweep(1)
	if result := world.reconcileEndpoint(); result.RequeueAfter != 0 {
		t.Fatalf("a Location with no report is rechecked after %s", result.RequeueAfter)
	}
	world.report("CapacityVerified", "ProviderPending", nil)
	working, calls := world.service.Customer, 0
	world.service.Customer = func(ctx context.Context, project string) (client.Client, error) {
		// The first call is the ownership check; the report's read follows.
		if calls++; calls > 1 {
			return nil, errors.New("customer project unavailable")
		}
		return working(ctx, project)
	}
	if result := world.reconcileEndpoint(); result.RequeueAfter <= 0 || calls < 2 {
		t.Fatalf("a failed read of the report is not retried: %+v after %d reads", result, calls)
	}
	if world.certificateRequested() {
		t.Fatal("a certificate was ordered without reading the report")
	}
	world.service.Customer = working
	world.reconcileEndpoint()
	if !world.certificateRequested() {
		t.Fatal("no certificate was ordered once the report could be read")
	}
}

// Once ordered, a certificate no longer depends on the cell's report.
func TestDemandKeepsAnOrderedCertificateWithoutACapacityReport(t *testing.T) {
	world := newDemandWorld(t)
	world.orderedBeforeAnyReport()
	if !world.certificateRequested() {
		t.Fatal("the recorded certificate request was not kept")
	}
	revision := world.issue()
	world.sweep(3)
	if got := world.endpoint().Status.CertificateRevision; got != revision {
		t.Fatalf("delivered certificate revision %q, want %q", got, revision)
	}
}
