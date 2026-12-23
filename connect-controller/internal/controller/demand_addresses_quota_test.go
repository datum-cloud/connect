package controller

import (
	"errors"
	"slices"
	"strings"
	"testing"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func quotaRefusal() error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "ipam.miloapis.com", Resource: "ipclaims"}, "x", errors.New("exceeded quota: ipclaims, requested: count/ipclaims=1, used: 1, limited: 1"))
}

// When the quota refuses the second address of a pair, the first is released
// instead of staying held alone, the refusal is a named reason and not an
// error, and the next reconcile completes the pair once the quota allows it.
func TestDemandAddressQuotaRefusalLeavesNoHalfHeldPair(t *testing.T) {
	world := newKeyWorld(t)
	names := world.claimNames(laptopKey)
	failing := claimFailure{Client: world.customer, reads: map[string]error{}, creates: map[string]error{names[1]: quotaRefusal()}}
	gateway := world.gateway.DeepCopy()
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(gateway), gateway); err != nil {
		t.Fatal(err)
	}

	_, _, reason, message, err := demandAddresses(world.ctx, failing, gateway, laptopKey, "default", "dfw")
	if err != nil || reason != "AddressQuotaExceeded" || !strings.Contains(message, "quota") {
		t.Fatalf("reason %q, message %q, error %v: want AddressQuotaExceeded with a message and no error", reason, message, err)
	}
	if held := world.claimsAt(); held["dfw"] != 0 {
		t.Fatalf("claims after the refused pair: %v, want none", held)
	}

	// The pair is retried whole once the quota allows it.
	if _, _, reason, _, err := demandAddresses(world.ctx, world.customer, gateway, laptopKey, "default", "dfw"); err != nil || reason != "AddressPending" {
		t.Fatalf("retry: reason %q, error %v, want AddressPending", reason, err)
	}
	if held := world.claimsAt(); held["dfw"] != 2 {
		t.Fatalf("claims after the retry: %v, want a whole pair", held)
	}
}

// A quota refusal holds the Connector's key with no reconcile error, and the
// other Connector's key is delivered.
func TestDemandKeyHeldOnQuotaRefusalWithoutError(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	failing := claimFailure{Client: world.customer, reads: map[string]error{}, creates: map[string]error{}}
	for _, name := range world.claimNames(laptopKey) {
		failing.creates[name] = quotaRefusal()
	}
	desired, err := DemandAuthorizedKeys(world.ctx, failing, world.service, world.endpoint())
	if err != nil || desired.Err != nil {
		t.Fatalf("a quota refusal returned an error: %v, %v", err, desired.Err)
	}
	held := endpoints.AuthorizedKeyName(world.name, endpoints.AuthorizedKey{PublicKey: laptopKey, VPC: world.vpc})
	if !slices.Contains(desired.Held, held) {
		t.Fatalf("held keys %v do not include the refused Connector's", desired.Held)
	}
}

// Which Locations demand addresses is a decision: an endpoint counts once a
// cell is assigned, whether or not it serves yet, and not before.
func TestDemandWhichEndpointsDemandAddresses(t *testing.T) {
	assigned := connectv1alpha1.EndpointAssignment{Cell: "cell-a"}
	served := &connectv1alpha1.ServingCertificate{}
	cases := []struct {
		name     string
		endpoint connectv1alpha1.ConnectEndpoint
		want     bool
	}{
		{"no cell, never served", connectv1alpha1.ConnectEndpoint{}, false},
		{"cell assigned, not serving yet", connectv1alpha1.ConnectEndpoint{Spec: connectv1alpha1.ConnectEndpointSpec{Assignment: assigned}}, true},
		{"served before, now without a cell", connectv1alpha1.ConnectEndpoint{Status: connectv1alpha1.ConnectEndpointStatus{PreviousServing: served}}, true},
	}
	for _, test := range cases {
		if got := endpoints.CanServe(&test.endpoint); got != test.want {
			t.Errorf("%s: CanServe = %v, want %v", test.name, got, test.want)
		}
	}
}
