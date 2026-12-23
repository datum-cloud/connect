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

// Both quota messages are refusals: the API server's and Milo's admission
// plugin's. Another forbidden error is not.
func TestQuotaRefusalMatchesBothForms(t *testing.T) {
	gr := schema.GroupResource{Group: "ipam.miloapis.com", Resource: "ipclaims"}
	cases := map[string]struct {
		message string
		want    bool
	}{
		"api server":  {"exceeded quota: ipclaims, requested: count/ipclaims=1", true},
		"milo plugin": {"You've reached your quota for this resource type (ipclaims). Delete unused resources or request more.", true},
		"rbac":        {"cannot create resource", false},
		"near miss":   {"exceeded quota soon", false},
	}
	for name, test := range cases {
		if got := quotaRefusal(apierrors.NewForbidden(gr, "x", errors.New(test.message))); got != test.want {
			t.Errorf("%s: quotaRefusal = %v, want %v", name, got, test.want)
		}
	}
}

// The half-pair case also runs against Milo's message, since that is what the
// IPAM service returns.
func TestDemandAddressMiloQuotaRefusalLeavesNoHalfHeldPair(t *testing.T) {
	world := newKeyWorld(t)
	names := world.claimNames(laptopKey)
	milo := apierrors.NewForbidden(schema.GroupResource{Group: "ipam.miloapis.com", Resource: "ipclaims"}, "x", errors.New("You've reached your quota for this resource type (ipclaims). Delete unused resources or request more."))
	failing := claimFailure{Client: world.customer, reads: map[string]error{}, creates: map[string]error{names[1]: milo}}
	gateway := world.gateway.DeepCopy()
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(gateway), gateway); err != nil {
		t.Fatal(err)
	}
	_, _, reason, _, err := demandAddresses(world.ctx, failing, gateway, laptopKey, "default", "dfw")
	if err != nil || reason != "AddressQuotaExceeded" {
		t.Fatalf("reason %q, error %v, want AddressQuotaExceeded", reason, err)
	}
	if held := world.claimsAt(); held["dfw"] != 0 {
		t.Fatalf("claims after the refused pair: %v, want none", held)
	}
}

func quotaForbidden() error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "ipam.miloapis.com", Resource: "ipclaims"}, "x", errors.New("exceeded quota: ipclaims, requested: count/ipclaims=1, used: 1, limited: 1"))
}

// When the quota refuses the second address of a pair, the first is released
// instead of staying held alone, the refusal is a named reason and not an
// error, and the next reconcile completes the pair once the quota allows it.
func TestDemandAddressQuotaRefusalLeavesNoHalfHeldPair(t *testing.T) {
	world := newKeyWorld(t)
	names := world.claimNames(laptopKey)
	failing := claimFailure{Client: world.customer, reads: map[string]error{}, creates: map[string]error{names[1]: quotaForbidden()}}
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
	if _, _, reason, _, err := demandAddresses(world.ctx, world.customer, gateway, laptopKey, "default", "dfw"); err != nil || reason == "AddressQuotaExceeded" {
		t.Fatalf("retry: reason %q, error %v, want the pair made", reason, err)
	}
	if held := world.claimsAt(); held["dfw"] != 2 {
		t.Fatalf("claims after the retry: %v, want a whole pair", held)
	}
}

// A quota refusal in the middle of a pair holds the Connector's key and keeps
// the reconcile rechecking on the slow quota wait, since nothing wakes it when
// quota frees up. The
// other Connector's key is still delivered, the refused one leaves no claim,
// and the binding reports the reason.
func TestDemandKeyHeldOnQuotaRefusalAndBindingReportsIt(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	names := world.claimNames(laptopKey)
	failing := claimFailure{Client: world.customer, reads: map[string]error{}, creates: map[string]error{names[1]: quotaForbidden()}}
	desired, err := DemandAuthorizedKeys(world.ctx, failing, world.service, world.endpoint())
	if err != nil || desired.Err == nil || !strings.Contains(desired.Err.Error(), "quota") {
		t.Fatalf("a quota refusal returned %v, %v, want an error that retries", err, desired.Err)
	}
	held := endpoints.AuthorizedKeyName(world.name, endpoints.AuthorizedKey{PublicKey: laptopKey, VPC: world.vpc})
	if !slices.Contains(desired.Held, held) {
		t.Fatalf("held keys %v do not include the refused Connector's", desired.Held)
	}
	if len(desired.Keys) != 1 || desired.Keys[0].PublicKey != phoneKey {
		t.Fatalf("desired keys %+v, want only the other Connector's", desired.Keys)
	}
	for _, claim := range world.claims(world.gateway) {
		if strings.Contains(claim.GetName(), names[0]) {
			t.Fatalf("the refused pair left %s behind", claim.GetName())
		}
	}

	binding := &connectv1alpha1.ConnectNetworkBinding{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: "laptop-default"}, binding); err != nil {
		t.Fatal(err)
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		t.Fatal(err)
	}
	if grant, reason, message, err := resolveDemandBinding(world.ctx, failing, world.service, binding, gateway); grant != nil || reason != "AddressQuotaExceeded" || message == "" || err != nil {
		t.Fatalf("binding grant %v, reason %q, message %q, error %v: want AddressQuotaExceeded with a message", grant, reason, message, err)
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
