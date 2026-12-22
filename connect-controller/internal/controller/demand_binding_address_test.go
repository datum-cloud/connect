package controller

import (
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A Ready binding on a demand gateway shows its Connector's /96 as the
// assigned address and the network's routes, the values its networkPlan
// holds, and shows neither while it is not Ready.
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
	if assigned == "" || ready.Status.AssignedAddress != assigned || ready.Status.AssignedAddress != ready.Status.NetworkPlan.ExpectedPrefix {
		t.Fatalf("assignedAddress = %q, want the assigned range %q of plan %+v", ready.Status.AssignedAddress, assigned, ready.Status.NetworkPlan)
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
