package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// claimFailure fails reads and creates of the named IPClaims, as an IPAM
// service that rejects or cannot serve one Connector's claims would.
type claimFailure struct {
	client.Client
	reads, creates map[string]error
}

func (failing claimFailure) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := failing.reads[key.Name]; err != nil && obj.GetObjectKind().GroupVersionKind() == ipClaimGVK {
		return err
	}
	return failing.Client.Get(ctx, key, obj, opts...)
}

func (failing claimFailure) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if err := failing.creates[obj.GetName()]; err != nil && obj.GetObjectKind().GroupVersionKind() == ipClaimGVK {
		return err
	}
	return failing.Client.Create(ctx, obj, opts...)
}

// bindAll binds the world's laptop and phone to the gateway: in demand mode
// only a bound Connector gets a key.
func (world *keyWorld) bindAll() {
	world.t.Helper()
	world.bind("laptop-default", "laptop")
	world.bind("phone-default", "phone")
}

func (world *keyWorld) claimNames(publicKey string) []string {
	return []string{
		demandAddressClaimName(world.gateway, publicKey, "default", "dfw", demandAddressClient),
		demandAddressClaimName(world.gateway, publicKey, "default", "dfw", demandAddressPool),
	}
}

// One Connector whose claims fail holds only its own key: a deleted
// Connector's key on the same endpoint is still revoked in that sweep, and a
// delivered key whose claim cannot be read keeps its spec.
func TestDemandKeyClaimFailureRevokesOthers(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	world.sweep(1)
	laptop, phone := world.keyNamed(laptopKey), world.keyNamed(phoneKey)
	if laptop == nil || phone == nil {
		t.Fatalf("keys before the failure: %v", world.publicKeys())
	}

	tabletKey := strings.Repeat("12", 32)
	denied := apierrors.NewForbidden(schema.GroupResource{Group: "ipam.miloapis.com", Resource: "ipclaims"}, "", errors.New("quota exceeded"))
	timeout := apierrors.NewTimeoutError("timed out", 1)
	failing := claimFailure{Client: world.customer, reads: map[string]error{}, creates: map[string]error{}}
	for _, name := range world.claimNames(tabletKey) {
		failing.creates[name] = denied
	}
	for _, name := range world.claimNames(laptopKey) {
		failing.reads[name] = timeout
	}
	world.projects = map[string]client.Client{"customer": failing}
	world.addConnector("tablet", tabletKey, true)
	world.bind("tablet-default", "tablet")

	desired, err := DemandAuthorizedKeys(world.ctx, failing, world.service, world.endpoint())
	if err != nil {
		t.Fatalf("one Connector's claim failure failed the whole sweep: %v", err)
	}
	held := []string{
		endpoints.AuthorizedKeyName(world.name, endpoints.AuthorizedKey{PublicKey: laptopKey, VPC: world.vpc}),
		endpoints.AuthorizedKeyName(world.name, endpoints.AuthorizedKey{PublicKey: tabletKey, VPC: world.vpc}),
	}
	slices.Sort(held)
	if !slices.Equal(desired.Held, held) || !errors.Is(desired.Err, denied) || !errors.Is(desired.Err, timeout) {
		t.Fatalf("held %v (%v), want %v with both failures", desired.Held, desired.Err, held)
	}
	if len(desired.Keys) != 1 || desired.Keys[0].PublicKey != phoneKey {
		t.Fatalf("desired keys: %+v", desired.Keys)
	}

	if err := world.customer.Delete(world.ctx, &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "phone"}}); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(phone, "Connector deleted while another Connector's claims fail")
	kept := world.keyNamed(laptopKey)
	if kept == nil || kept.GetUID() != laptop.GetUID() || !equalJSON(kept.Object["spec"], laptop.Object["spec"]) {
		t.Fatalf("a key whose claim could not be read changed: %v", kept)
	}
	if world.keyNamed(tabletKey) != nil {
		t.Fatal("a key was delivered without its addresses")
	}

	// Once the IPAM service recovers, the held keys converge.
	world.projects = nil
	world.sweep(2)
	if got := world.publicKeys(); !slices.Equal(got, []string{tabletKey, laptopKey}) {
		t.Fatalf("keys after the IPAM service recovered: %v", got)
	}
}

// A delivered key whose claim is momentarily not bound keeps the spec it was
// delivered with, and a claim being released revokes it.
func TestDemandKeyHeldWhileClaimUnbound(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	world.sweep(1)
	laptop := world.keyNamed(laptopKey)
	if laptop == nil {
		t.Fatal("laptop key not delivered")
	}
	claim := unstructuredObject(ipClaimGVK, "default", world.claimNames(laptopKey)[1])
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(claim), claim); err != nil {
		t.Fatal(err)
	}
	bound := claim.Object["status"]
	claim.Object["status"] = map[string]any{"phase": "Pending"}
	if err := world.customer.Update(world.ctx, claim); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	kept := world.keyNamed(laptopKey)
	if kept == nil || kept.GetUID() != laptop.GetUID() || !equalJSON(kept.Object["spec"], laptop.Object["spec"]) || len(world.deletions) != 0 {
		t.Fatalf("a key whose claim is not bound was not kept as delivered: %v, deletions %v", kept, world.deletions)
	}
	if world.keyNamed(phoneKey) == nil {
		t.Fatal("another Connector's key was touched")
	}

	claim.Object["status"] = bound
	if err := world.customer.Update(world.ctx, claim); err != nil {
		t.Fatal(err)
	}
	world.sweep(2)
	if kept := world.keyNamed(laptopKey); kept == nil || kept.GetUID() != laptop.GetUID() {
		t.Fatalf("key after its claim was bound again: %v", kept)
	}

	// A claim on its way out is not a transient state: the key goes.
	claim.SetFinalizers([]string{"example.com/hold"})
	if err := world.customer.Update(world.ctx, claim); err != nil {
		t.Fatal(err)
	}
	if err := world.customer.Delete(world.ctx, claim); err != nil {
		t.Fatal(err)
	}
	world.deletions = nil
	world.sweep(3)
	world.requireRevoked(laptop, "claim being released")
}

// A key created before its UID was recorded (nonce only) and then given a
// new spec converges instead of failing every sweep.
func TestDemandKeyInterruptedCreateConverges(t *testing.T) {
	world := newKeyWorld(t)
	world.bindAll()
	world.sweep(1)
	laptop := world.keyNamed(laptopKey)
	if laptop == nil {
		t.Fatal("laptop key not delivered")
	}
	// Roll the receipt back to the state a create interrupted after the
	// object was made, but before its UID was recorded, leaves.
	endpoint := world.endpoint()
	interrupted := false
	for index := range endpoint.Status.DeliveryReceipts {
		receipt := &endpoint.Status.DeliveryReceipts[index]
		if receipt.Kind == demandKeyGVK.Kind && receipt.Name == laptop.GetName() {
			if receipt.AttemptNonce == "" || !hasNonce(laptop, receipt.AttemptNonce) {
				t.Fatalf("delivered key carries no attempt nonce: %+v", receipt)
			}
			receipt.UID, receipt.State = "", "Planned"
			interrupted = true
		}
	}
	if !interrupted {
		t.Fatal("no receipt for the laptop key")
	}
	if err := world.store.Status().Update(world.ctx, endpoint); err != nil {
		t.Fatal(err)
	}

	// The Network's prefix changes, so the key's routes must change.
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"})
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: "default"}, network); err != nil {
		t.Fatal(err)
	}
	const moved = "fd20:2::/48"
	network.Object["status"] = map[string]any{"ipam": map[string]any{"ipv6Prefix": moved}}
	if err := world.customer.Update(world.ctx, network); err != nil {
		t.Fatal(err)
	}
	world.sweep(2)
	key := world.keyNamed(laptopKey)
	if key == nil || key.GetUID() != laptop.GetUID() {
		t.Fatalf("key was recreated or lost: %v", key)
	}
	if routes, _, _ := unstructured.NestedStringSlice(key.Object, "spec", "routes"); !slices.Equal(routes, []string{moved}) {
		t.Fatalf("key routes %v, want %s", routes, moved)
	}
	for _, receipt := range world.endpoint().Status.DeliveryReceipts {
		if receipt.Kind == demandKeyGVK.Kind && receipt.Name == key.GetName() && (receipt.UID != string(key.GetUID()) || receipt.State != "Created") {
			t.Fatalf("receipt not confirmed: %+v", receipt)
		}
	}
}

// hasNonce reports whether any annotation of obj carries nonce.
func hasNonce(obj *unstructured.Unstructured, nonce string) bool {
	for _, value := range obj.GetAnnotations() {
		if value == nonce {
			return true
		}
	}
	return false
}
