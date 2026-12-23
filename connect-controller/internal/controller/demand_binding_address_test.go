package controller

import (
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A Ready binding on a demand gateway shows the address a client takes from
// its Connector's /96 as the assigned address, keeps the range in networkPlan,
// shows the network's routes, and shows none of them while it is not Ready.
func TestDemandBindingPublishesAddressAndRoutes(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	if key == nil {
		t.Fatal("no key delivered for the bound Connector")
	}
	pending := world.reconcile("laptop-default")
	if condition := readyCondition(pending); condition == nil || condition.Status != metav1.ConditionFalse || pending.Status.AssignedAddress != "" || pending.Status.Routes != nil {
		t.Fatalf("binding before its key is Ready: %+v", pending.Status)
	}

	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	ready := world.reconcile("laptop-default")
	if condition := readyCondition(ready); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("binding not Ready: %+v", ready.Status)
	}
	assigned, _ := world.claimed(world.gateway, laptopKey)
	want, err := demandClientAddress(assigned)
	if assigned == "" || err != nil || ready.Status.NetworkPlan.ExpectedPrefix != assigned || ready.Status.AssignedAddress != want {
		t.Fatalf("assignedAddress = %q, want %q from the assigned range %q of plan %+v", ready.Status.AssignedAddress, want, assigned, ready.Status.NetworkPlan)
	}
	if !slices.Equal(ready.Status.Routes, []string{networkPrefixValue}) || !slices.Equal(ready.Status.Routes, ready.Status.NetworkPlan.DestinationPrefixes) {
		t.Fatalf("routes = %v, want the network's routes %v", ready.Status.Routes, ready.Status.NetworkPlan.DestinationPrefixes)
	}
	// The address and routes are part of the status compared before a
	// write, so a reconcile that changes nothing writes nothing.
	if again := world.reconcile("laptop-default"); again.ResourceVersion != ready.ResourceVersion {
		t.Fatal("unchanged binding status rewritten")
	}

	world.setConnectorReady("laptop", false)
	down := world.reconcile("laptop-default")
	if condition := readyCondition(down); condition == nil || condition.Status != metav1.ConditionFalse || down.Status.AssignedAddress != "" || down.Status.Routes != nil {
		t.Fatalf("binding kept its address or routes while not Ready: %+v", down.Status)
	}
}

// The client's address is the first address after its range's own, as the SDK
// contract fixes it.
func TestDemandClientAddress(t *testing.T) {
	for _, test := range []struct {
		prefix, want string
		wantErr      bool
	}{
		{prefix: "2001:db8:1::/96", want: "2001:db8:1::1"},
		{prefix: "fd20:db8:27:0:6::/96", want: "fd20:db8:27:0:6::1"},
		{prefix: "2001:db8:1::5/96", want: "2001:db8:1::1"},
		{prefix: "192.0.2.0/24", wantErr: true},
		{prefix: "2001:db8:1::/64", wantErr: true},
		{prefix: "2001:db8:1::1/128", wantErr: true},
		{prefix: "::ffff:192.0.2.0/96", wantErr: true},
		{prefix: "not-a-prefix", wantErr: true},
		{prefix: "", wantErr: true},
	} {
		got, err := demandClientAddress(test.prefix)
		if (err != nil) != test.wantErr || got != test.want {
			t.Errorf("demandClientAddress(%q) = %q, %v; want %q, error %t", test.prefix, got, err, test.want, test.wantErr)
		}
	}
}
