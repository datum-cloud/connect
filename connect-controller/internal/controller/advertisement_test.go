package controller

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
)

func advertisementFixture(networks ...string) (*connectv1alpha1.ConnectorAdvertisement, []client.Object) {
	binding := func(name, connector, prefix string) *connectv1alpha1.ConnectNetworkBinding {
		b := &connectv1alpha1.ConnectNetworkBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       connectv1alpha1.ConnectNetworkBindingSpec{ConnectorRef: connector, GatewayRef: "gw"},
		}
		if prefix != "" {
			b.Status.NetworkPlan = &connectv1alpha1.ConnectNetworkPlanSummary{ExpectedPrefix: prefix}
		}
		return b
	}
	advertisement := &connectv1alpha1.ConnectorAdvertisement{
		ObjectMeta: metav1.ObjectMeta{Name: "home", Namespace: "default", Generation: 1},
		Spec:       connectv1alpha1.ConnectorAdvertisementSpec{ConnectorRef: "home", Networks: networks},
	}
	return advertisement, []client.Object{
		advertisement,
		&connectv1alpha1.Connector{
			ObjectMeta: metav1.ObjectMeta{Name: "home", Namespace: "default"},
			Status:     connectv1alpha1.ConnectorStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}},
		},
		binding("west", "home", "fd20:db8:4c::a:0:0/96"),
		binding("east", "home", "fd20:db8:4c::c:0:0/96"),
		binding("pending", "home", ""),
		binding("malformed", "home", "fd20:db8:4c::/64"),
		binding("other", "office", "fd20:db8:4c::e:0:0/96"),
	}
}

func reconcileAdvertisementFixture(t *testing.T, networks ...string) *connectv1alpha1.ConnectorAdvertisement {
	t.Helper()
	advertisement, objects := advertisementFixture(networks...)
	c := testClient(t).WithObjects(objects...).Build()
	if err := reconcileAdvertisement(context.Background(), c, advertisement); err != nil {
		t.Fatal(err)
	}
	var stored connectv1alpha1.ConnectorAdvertisement
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(advertisement), &stored); err != nil {
		t.Fatal(err)
	}
	return &stored
}

func TestAdvertisementMapsNetworksIntoEachBindingRange(t *testing.T) {
	stored := reconcileAdvertisementFixture(t, "192.168.1.0/24", "10.0.0.5/32")
	if !meta.IsStatusConditionTrue(stored.Status.Conditions, "Accepted") {
		t.Fatalf("advertisement was not accepted: %+v", stored.Status.Conditions)
	}
	want := []connectv1alpha1.AdvertisedRoute{
		{Network: "10.0.0.5/32", Binding: "east", Prefix: "fd20:db8:4c::c:a00:5/128"},
		{Network: "192.168.1.0/24", Binding: "east", Prefix: "fd20:db8:4c::c:c0a8:100/120"},
		{Network: "10.0.0.5/32", Binding: "west", Prefix: "fd20:db8:4c::a:a00:5/128"},
		{Network: "192.168.1.0/24", Binding: "west", Prefix: "fd20:db8:4c::a:c0a8:100/120"},
	}
	if !reflect.DeepEqual(stored.Status.Routes, want) {
		t.Fatalf("routes = %+v, want %+v", stored.Status.Routes, want)
	}
}

func TestAdvertisementWithoutNetworksHasNoRoutes(t *testing.T) {
	stored := reconcileAdvertisementFixture(t)
	if !meta.IsStatusConditionTrue(stored.Status.Conditions, "Accepted") || len(stored.Status.Routes) != 0 {
		t.Fatalf("status = %+v", stored.Status)
	}
}

func TestAdvertisementRefusesNetworksAConnectorNeverForwardsTo(t *testing.T) {
	for network, reason := range map[string]string{
		"0.0.0.0/0":           "overlaps",
		"127.0.0.0/8":         "overlaps",
		"127.0.0.1/32":        "overlaps",
		"169.254.169.254/32":  "overlaps",
		"168.0.0.0/6":         "overlaps",
		"224.0.0.0/4":         "overlaps",
		"255.255.255.255/32":  "overlaps",
		"192.168.1.7/24":      "must be masked",
		"192.168.1.0":         "must be an IPv4 CIDR",
		"fd00::/64":           "must be an IPv4 CIDR",
		"::ffff:10.0.0.0/104": "must be an IPv4 CIDR",
	} {
		stored := reconcileAdvertisementFixture(t, "10.0.0.0/8", network)
		condition := meta.FindStatusCondition(stored.Status.Conditions, "Accepted")
		if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != "InvalidNetwork" || !strings.Contains(condition.Message, reason) {
			t.Errorf("%s: condition = %+v, want InvalidNetwork mentioning %q", network, condition, reason)
		}
		if len(stored.Status.Routes) != 0 {
			t.Errorf("%s: a refused advertisement published routes %+v", network, stored.Status.Routes)
		}
	}
}

func TestAdvertisementWithdrawsRoutesWhenItStopsBeingAccepted(t *testing.T) {
	advertisement, objects := advertisementFixture("192.168.1.0/24")
	c := testClient(t).WithObjects(objects...).Build()
	ctx := context.Background()
	if err := reconcileAdvertisement(ctx, c, advertisement); err != nil {
		t.Fatal(err)
	}
	if len(advertisement.Status.Routes) != 2 {
		t.Fatalf("routes = %+v", advertisement.Status.Routes)
	}
	var connector connectv1alpha1.Connector
	if err := c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "home"}, &connector); err != nil {
		t.Fatal(err)
	}
	connector.Status.Conditions[0].Status = metav1.ConditionFalse
	if err := c.Status().Update(ctx, &connector); err != nil {
		t.Fatal(err)
	}
	if err := reconcileAdvertisement(ctx, c, advertisement); err != nil {
		t.Fatal(err)
	}
	if len(advertisement.Status.Routes) != 0 || meta.IsStatusConditionTrue(advertisement.Status.Conditions, "Accepted") {
		t.Fatalf("status = %+v", advertisement.Status)
	}
}

func TestAdvertisementCannotTakeANetworkAnotherConnectorHolds(t *testing.T) {
	ctx := context.Background()
	advertisement, objects := advertisementFixture("192.168.1.0/24", "10.0.5.0/24")
	created := metav1.NewTime(time.Now().Truncate(time.Second))
	earlier := metav1.NewTime(created.Add(-time.Hour))
	later := metav1.NewTime(created.Add(time.Hour))
	advertisement.CreationTimestamp = created
	held := func() []metav1.Condition {
		return []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionTrue, Reason: "Accepted"}}
	}
	refused := func(reason string) []metav1.Condition {
		return []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionFalse, Reason: reason}}
	}
	other := func(name, connector string, at metav1.Time, conditions []metav1.Condition, held []string, networks ...string) *connectv1alpha1.ConnectorAdvertisement {
		return &connectv1alpha1.ConnectorAdvertisement{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", Generation: 1, CreationTimestamp: at},
			Spec:       connectv1alpha1.ConnectorAdvertisementSpec{ConnectorRef: connector, Networks: networks},
			Status:     connectv1alpha1.ConnectorAdvertisementStatus{Conditions: conditions, Networks: held},
		}
	}
	reconcile := func(holding bool, others ...client.Object) *connectv1alpha1.ConnectorAdvertisement {
		t.Helper()
		subject := advertisement.DeepCopy()
		if holding {
			subject.Status.Conditions = held()
			subject.Status.Networks = subject.Spec.Networks
		}
		c := testClient(t).WithObjects(append(append([]client.Object{}, objects[1:]...), subject)...).WithObjects(others...).Build()
		if err := reconcileAdvertisement(ctx, c, subject); err != nil {
			t.Fatal(err)
		}
		return subject
	}
	for name, test := range map[string]struct {
		holding bool
		other   *connectv1alpha1.ConnectorAdvertisement
		reason  string
	}{
		// A held network cannot be taken, whatever the ages.
		"a newer one holds the network":                         {false, other("office", "office", later, held(), []string{"10.0.0.0/8"}, "10.0.0.0/8"), "NetworkOverlap"},
		"a newer one holds part of the network":                 {false, other("office", "office", later, held(), []string{"192.168.1.128/25"}, "192.168.1.128/25"), "NetworkOverlap"},
		"an older one adds a network this one holds":            {true, other("office", "office", earlier, held(), []string{"10.9.0.0/16"}, "10.9.0.0/16", "10.0.5.0/24"), "Accepted"},
		"an older, refused one adds a network this one holds":   {true, other("office", "office", earlier, refused("ConnectorNotFound"), nil, "10.0.5.0/24"), "Accepted"},
		"one that gave the network up":                          {false, other("office", "office", earlier, held(), []string{"10.0.5.0/24"}, "10.0.6.0/24"), "Accepted"},
		"one that held it before its Connector was deleted":     {false, other("office", "office", earlier, refused("ConnectorNotFound"), []string{"10.0.5.0/24"}, "10.0.5.0/24"), "Accepted"},
		"a newer one holds it while its Connector is not ready": {false, other("office", "office", later, refused("ConnectorNotReady"), []string{"10.0.5.0/24"}, "10.0.5.0/24"), "NetworkOverlap"},
		"one whose Connector is not ready and never held it":    {false, other("office", "office", earlier, refused("ConnectorNotReady"), nil, "10.0.5.0/24"), "Accepted"},
		// Age decides between two that ask at once, or that both hold.
		"both ask, the other is older":              {false, other("office", "office", earlier, nil, nil, "10.0.5.0/24"), "NetworkOverlap"},
		"both ask, the other is newer":              {false, other("office", "office", later, nil, nil, "10.0.5.0/24"), "Accepted"},
		"both ask, as old, the other first by name": {false, other("a", "office", created, nil, nil, "10.0.5.0/24"), "NetworkOverlap"},
		"both ask, as old, the other later by name": {false, other("office", "office", created, nil, nil, "10.0.5.0/24"), "Accepted"},
		"both hold, the other is older":             {true, other("office", "office", earlier, held(), []string{"10.0.5.0/24"}, "10.0.5.0/24"), "NetworkOverlap"},
		"both hold, the other is newer":             {true, other("office", "office", later, held(), []string{"10.0.5.0/24"}, "10.0.5.0/24"), "Accepted"},
		"an older one waiting on an overlap asks":   {false, other("office", "office", earlier, refused("NetworkOverlap"), nil, "10.0.5.0/24"), "NetworkOverlap"},
		// An advertisement refused for another reason asks for nothing.
		"an older one without a Connector":         {false, other("office", "office", earlier, refused("ConnectorNotFound"), nil, "10.0.5.0/24"), "Accepted"},
		"an older one with an invalid network":     {false, other("office", "office", earlier, nil, nil, "10.0.5.1/24"), "Accepted"},
		"an older one for the same Connector":      {false, other("office", "home", earlier, held(), []string{"10.0.5.0/24"}, "10.0.5.0/24"), "Accepted"},
		"an older one holding other networks only": {false, other("office", "office", earlier, held(), []string{"10.0.6.0/24"}, "10.0.6.0/24"), "Accepted"},
	} {
		subject := reconcile(test.holding, test.other)
		condition := meta.FindStatusCondition(subject.Status.Conditions, "Accepted")
		if condition == nil || condition.Reason != test.reason {
			t.Errorf("%s: condition = %+v, want reason %s", name, condition, test.reason)
			continue
		}
		if holds := len(subject.Status.Networks) != 0; holds != (test.reason == "Accepted") || (!holds && len(subject.Status.Routes) != 0) {
			t.Errorf("%s: status networks = %v, routes = %+v", name, subject.Status.Networks, subject.Status.Routes)
		}
	}
}

func TestAdvertisementKeepsItsNetworksWhileItsConnectorIsNotReady(t *testing.T) {
	ctx := context.Background()
	holder, objects := advertisementFixture("192.168.1.0/24")
	claimant := &connectv1alpha1.ConnectorAdvertisement{
		ObjectMeta: metav1.ObjectMeta{Name: "office", Namespace: "default", Generation: 1},
		Spec:       connectv1alpha1.ConnectorAdvertisementSpec{ConnectorRef: "office", Networks: []string{"192.168.1.0/24"}},
	}
	office := &connectv1alpha1.Connector{
		ObjectMeta: metav1.ObjectMeta{Name: "office", Namespace: "default"},
		Status:     connectv1alpha1.ConnectorStatus{Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}},
	}
	c := testClient(t).WithObjects(objects...).WithObjects(claimant, office).Build()
	reconcile := func(name string) *connectv1alpha1.ConnectorAdvertisement {
		t.Helper()
		var obj connectv1alpha1.ConnectorAdvertisement
		if err := c.Get(ctx, client.ObjectKey{Namespace: "default", Name: name}, &obj); err != nil {
			t.Fatal(err)
		}
		if err := reconcileAdvertisement(ctx, c, &obj); err != nil {
			t.Fatal(err)
		}
		return &obj
	}
	ready := func(status metav1.ConditionStatus) {
		t.Helper()
		var connector connectv1alpha1.Connector
		if err := c.Get(ctx, client.ObjectKey{Namespace: "default", Name: "home"}, &connector); err != nil {
			t.Fatal(err)
		}
		connector.Status.Conditions[0].Status = status
		if err := c.Status().Update(ctx, &connector); err != nil {
			t.Fatal(err)
		}
	}
	reason := func(obj *connectv1alpha1.ConnectorAdvertisement) string {
		return meta.FindStatusCondition(obj.Status.Conditions, "Accepted").Reason
	}

	if got := reconcile(holder.Name); reason(got) != "Accepted" {
		t.Fatalf("holder = %+v", got.Status)
	}
	ready(metav1.ConditionFalse)
	down := reconcile(holder.Name)
	if reason(down) != "ConnectorNotReady" || len(down.Status.Routes) != 0 || !reflect.DeepEqual(down.Status.Networks, []string{"192.168.1.0/24"}) {
		t.Fatalf("holder while not ready = %+v", down.Status)
	}
	if got := reconcile(claimant.Name); reason(got) != "NetworkOverlap" {
		t.Fatalf("claimant took the network during the outage: %+v", got.Status)
	}
	ready(metav1.ConditionTrue)
	if got := reconcile(holder.Name); reason(got) != "Accepted" || len(got.Status.Routes) == 0 {
		t.Fatalf("holder after recovery = %+v", got.Status)
	}
	if got := reconcile(claimant.Name); reason(got) != "NetworkOverlap" {
		t.Fatalf("claimant after recovery = %+v", got.Status)
	}
}
