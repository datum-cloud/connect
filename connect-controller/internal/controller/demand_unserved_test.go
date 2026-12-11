package controller

import (
	"testing"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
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

// A Location with no cell that can serve it is reported as not served, and
// does not keep its gateway progressing. Once a cell appears the placement
// goes back to pending and then to Ready.
func TestDemandLocationWithoutACellIsNotServed(t *testing.T) {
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

	// A cluster joins the Location: the scheduler places the request.
	world.noCell = false
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
	if err := world.hubGet(binding); err != nil {
		t.Fatal(err)
	}
	binding.Spec.Clusters = []bindingapi.TargetCluster{{Name: "cell-a"}}
	binding.Generation++
	binding.Status.SchedulerObservedGeneration = binding.Generation
	binding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionTrue, Reason: bindingapi.BindingReasonSuccess}}
	if err := world.hubRaw.Update(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
	world.requireState("cell appeared", "EndpointPending", metav1.ConditionTrue, "PlacementsPending")

	world.issue()
	world.sweep(2)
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

// The scheduler giving up for another reason, or not having looked at the
// current generation, is not evidence that nothing serves the Location.
func TestDemandUnscheduledOnlyOnNoClusterFitAtCurrentGeneration(t *testing.T) {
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
		{"stale generation", func(b *bindingapi.ResourceBinding) { b.Generation++ }},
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
		})
	}
}

// A gateway with one served Location and one unserved Location is settled:
// minReady holds, nothing is pending, and unavailable still counts the
// unserved placement.
func TestManagedGatewayIgnoresUnservedPlacementsWhenProgressing(t *testing.T) {
	for _, test := range []struct {
		name        string
		secondReady bool
		reason      string
		wantStatus  metav1.ConditionStatus
		wantReason  string
	}{
		{"served pending", false, "EndpointPending", metav1.ConditionTrue, "PlacementsPending"},
		{"not served", false, endpoints.ReasonLocationNotServed, metav1.ConditionFalse, "LocationsNotServed"},
		{"all ready", true, "EndpointReady", metav1.ConditionFalse, "Complete"},
	} {
		t.Run(test.name, func(t *testing.T) {
			gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: "gateway", Namespace: "project", UID: "gateway-uid"}, Spec: connectv1alpha1.ConnectGatewaySpec{Placement: &connectv1alpha1.ConnectGatewayPlacementPolicy{}}}
			objects := []client.Object{gateway}
			selected := map[string]string{"location-a": "location-a", "location-b": "location-b"}
			second := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: test.reason}
			if test.secondReady {
				second.Status = metav1.ConditionTrue
			}
			for name, condition := range map[string]metav1.Condition{"location-a": {Type: "Ready", Status: metav1.ConditionTrue, Reason: "EndpointReady"}, "location-b": second} {
				objects = append(objects, &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))}, Name: name, Namespace: "project"}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gateway", LocationRef: name}, Status: connectv1alpha1.ConnectGatewayPlacementStatus{Metro: name, Conditions: []metav1.Condition{condition}}})
			}
			customer := testClient(t).WithObjects(objects...).WithStatusSubresource(&connectv1alpha1.ConnectGatewayPlacement{}).Build()
			if err := updateManagedEndpointStatus(t.Context(), customer, gateway, selected); err != nil {
				t.Fatal(err)
			}
			progressing := meta.FindStatusCondition(gateway.Status.Conditions, "Progressing")
			if progressing == nil || progressing.Status != test.wantStatus || progressing.Reason != test.wantReason {
				t.Fatalf("Progressing = %+v, want %s/%s", progressing, test.wantStatus, test.wantReason)
			}
			wantUnavailable := int32(1)
			if test.secondReady {
				wantUnavailable = 0
			}
			if gateway.Status.Matched != 2 || gateway.Status.Unavailable != wantUnavailable || !meta.IsStatusConditionTrue(gateway.Status.Conditions, "Ready") {
				t.Fatalf("status = %+v", gateway.Status)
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
