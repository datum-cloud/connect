package controller

import (
	"context"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
)

func requestNames(requests []reconcile.Request) []string {
	names := make([]string, 0, len(requests))
	for _, request := range requests {
		names = append(names, request.Namespace+"/"+request.Name)
	}
	slices.Sort(names)
	return names
}

func connector(namespace, name, class, key string) *connectv1alpha1.Connector {
	return &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}, Spec: connectv1alpha1.ConnectorSpec{ClassRef: class, PublicKey: key}}
}

// The objects that used to look again every minute are woken by what they
// read instead: a platform class, a Connector sharing a key, the bindings of
// an advertisement's Connector, and the gateways a policy resolves.
func TestProjectReconcilersFollowWhatTheyRead(t *testing.T) {
	ctx := context.Background()
	advertisement := func(name, connector string) *connectv1alpha1.ConnectorAdvertisement {
		return &connectv1alpha1.ConnectorAdvertisement{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}, Spec: connectv1alpha1.ConnectorAdvertisementSpec{ConnectorRef: connector}}
	}
	reader := testClient(t,
		connector("default", "laptop", "masque", "aa"), connector("default", "phone", "masque", "bb"), connector("other", "tablet", "legacy", "AA"),
		advertisement("laptop-lan", "laptop"), advertisement("phone-lan", "phone"),
		&connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"}},
		&connectv1alpha1.ConnectConnectionPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "policy"}},
		&connectv1alpha1.ConnectConnectionPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "other", Name: "elsewhere"}},
	).Build()

	got := requestNames(connectorsOfClass(ctx, reader, &connectv1alpha1.ConnectorClass{ObjectMeta: metav1.ObjectMeta{Name: "masque"}}))
	if want := []string{"default/laptop", "default/phone"}; !slices.Equal(got, want) {
		t.Errorf("a class change woke %v, want %v", got, want)
	}
	got = requestNames(projectedClassOf(ctx, reader, &connectv1alpha1.ConnectorClass{ObjectMeta: metav1.ObjectMeta{Name: "masque"}}))
	if want := []string{"/masque"}; !slices.Equal(got, want) {
		t.Errorf("a class change woke the projected class %v, want %v", got, want)
	}
	// Keys compare case-insensitively across namespaces, and a Connector does
	// not wake itself.
	got = requestNames(connectorsSharingKey(ctx, reader, connector("default", "laptop", "masque", "aa")))
	if want := []string{"other/tablet"}; !slices.Equal(got, want) {
		t.Errorf("a Connector change woke %v, want the one sharing its key %v", got, want)
	}
	got = requestNames(connectorAdvertisements(ctx, reader, connector("default", "laptop", "masque", "aa")))
	if want := []string{"default/laptop-lan"}; !slices.Equal(got, want) {
		t.Errorf("a Connector change woke advertisements %v, want %v", got, want)
	}
	got = requestNames(siblingAdvertisements(ctx, reader, advertisement("laptop-lan", "laptop")))
	if want := []string{"default/phone-lan"}; !slices.Equal(got, want) {
		t.Errorf("an advertisement change woke %v, want the others %v", got, want)
	}
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "phone-default"}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{ConnectorRef: "phone"}}
	got = requestNames(bindingAdvertisements(ctx, reader, binding))
	if want := []string{"default/phone-lan"}; !slices.Equal(got, want) {
		t.Errorf("a binding change woke %v, want its Connector's advertisements %v", got, want)
	}
	got = requestNames(gatewayPolicies(ctx, reader, &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"}}))
	if want := []string{"default/policy"}; !slices.Equal(got, want) {
		t.Errorf("a gateway change woke %v, want the policies of its namespace %v", got, want)
	}
}

// Only the changes a reader depends on wake it; a status write that moves a
// timestamp does not.
func TestProjectWatchPredicates(t *testing.T) {
	ready := func(status metav1.ConditionStatus) []metav1.Condition {
		return []metav1.Condition{{Type: "Ready", Status: status, Reason: "r", LastTransitionTime: metav1.Now()}}
	}
	base := connector("default", "laptop", "masque", "aa")
	base.Generation, base.Status.Conditions = 1, ready(metav1.ConditionTrue)
	timestampOnly := base.DeepCopy()
	timestampOnly.Status.Conditions[0].LastTransitionTime = metav1.Time{}
	flipped := base.DeepCopy()
	flipped.Status.Conditions = ready(metav1.ConditionFalse)
	edited := base.DeepCopy()
	edited.Generation = 2
	for name, test := range map[string]struct {
		updated *connectv1alpha1.Connector
		want    bool
	}{"timestamp only": {timestampOnly, false}, "readiness": {flipped, true}, "spec edit": {edited, true}} {
		if got := connectorAcceptanceChanged(event.UpdateEvent{ObjectOld: base, ObjectNew: test.updated}); got != test.want {
			t.Errorf("%s: connector change passes %v, want %v", name, got, test.want)
		}
	}

	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"a": "b"}}}
	relabeled := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"a": "c"}}}
	if gatewayLabelsChanged(event.UpdateEvent{ObjectOld: gateway, ObjectNew: gateway.DeepCopy()}) || !gatewayLabelsChanged(event.UpdateEvent{ObjectOld: gateway, ObjectNew: relabeled}) {
		t.Error("gateway change passes when its labels did not change, or not when they did")
	}

	plan := func(prefix string) *connectv1alpha1.ConnectNetworkBinding {
		return &connectv1alpha1.ConnectNetworkBinding{Status: connectv1alpha1.ConnectNetworkBindingStatus{NetworkPlan: &connectv1alpha1.ConnectNetworkPlanSummary{ExpectedPrefix: prefix}}}
	}
	if bindingPlanChanged(event.UpdateEvent{ObjectOld: plan("a"), ObjectNew: plan("a")}) || !bindingPlanChanged(event.UpdateEvent{ObjectOld: plan("a"), ObjectNew: plan("b")}) {
		t.Error("binding change passes when its prefix did not change, or not when it did")
	}
}
