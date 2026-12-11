package controller

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// keyEnabled reads spec.enabled of the hub key for publicKey.
func (world *keyWorld) keyEnabled(publicKey string) bool {
	world.t.Helper()
	key := world.keyNamed(publicKey)
	if key == nil {
		world.t.Fatalf("no hub key for %s", publicKey)
	}
	enabled, found, err := unstructured.NestedBool(key.Object, "spec", "enabled")
	if err != nil || !found {
		world.t.Fatalf("key %s has no enabled flag: %v", key.GetName(), err)
	}
	return enabled
}

// revocationPending returns the endpoint's RevocationPending condition.
func (world *keyWorld) revocationPending() *metav1.Condition {
	world.t.Helper()
	return meta.FindStatusCondition(world.endpoint().Status.Conditions, "RevocationPending")
}

// requireRevoking checks the key is still on the hub as the same incarnation,
// disabled, recorded, and reported on the endpoint.
func (world *keyWorld) requireRevoking(key *unstructured.Unstructured, publicKey, context string) {
	world.t.Helper()
	current := world.keyNamed(publicKey)
	if current == nil || current.GetUID() != key.GetUID() {
		world.t.Fatalf("%s: key %s deleted before its cell reported it disabled (deletions %v)", context, key.GetName(), world.deletions)
	}
	if world.keyEnabled(publicKey) {
		world.t.Fatalf("%s: revoked key %s still enabled on the hub", context, key.GetName())
	}
	if len(world.deletions) != 0 {
		world.t.Fatalf("%s: deleted %v while the cell has not reported", context, world.deletions)
	}
	recorded := false
	for _, receipt := range world.endpoint().Status.DeliveryReceipts {
		recorded = recorded || (receipt.Name == key.GetName() && receipt.UID == string(key.GetUID()))
	}
	if !recorded {
		world.t.Fatalf("%s: receipt for %s forgotten", context, key.GetName())
	}
	condition := world.revocationPending()
	if condition == nil || condition.Status != metav1.ConditionTrue || !strings.Contains(condition.Message, key.GetName()) {
		world.t.Fatalf("%s: revocation not reported: %+v", context, condition)
	}
}

// A revoked key on a cell that does not answer stays on the hub, disabled
// and reported, and is deleted only once that cell reports it disabled.
func TestDemandKeyRevocationWaitsForTheCell(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.bind("phone-default", "phone")
	world.sweep(1)
	phone := world.keyNamed(phoneKey)
	laptop := world.keyNamed(laptopKey)
	world.placeKey(phone, "cell-a", galacticStatus(true, "Authorized", 4))
	world.placeKey(laptop, "cell-a", galacticStatus(true, "Authorized", 4))

	// The cell is unreachable: its last report still shows the key enabled.
	world.setConnectorReady("phone", false)
	world.deletions = nil
	world.sweep(3)
	world.requireRevoking(phone, phoneKey, "cell unreachable")
	world.sweep(5)
	world.requireRevoking(phone, phoneKey, "cell still unreachable")

	// A report that is not about the disabled generation, or not about this
	// key, is no confirmation.
	for name, status := range map[string]map[string]any{
		"older generation": galacticStatus(false, "Disabled", 3),
		"no status":        nil,
	} {
		world.placeKey(world.keyNamed(phoneKey), "cell-a", status)
		world.sweep(2)
		world.requireRevoking(phone, phoneKey, name)
	}
	world.mutateMember = func(member *unstructured.Unstructured) {
		member.SetAnnotations(map[string]string{"resourcetemplate.karmada.io/uid": "an-earlier-key"})
	}
	world.placeKey(world.keyNamed(phoneKey), "cell-a", galacticStatus(false, "Disabled", 4))
	world.sweep(2)
	world.requireRevoking(phone, phoneKey, "report about another incarnation")
	world.mutateMember = nil

	if !world.keyEnabled(laptopKey) || world.keyNamed(laptopKey).GetUID() != laptop.GetUID() {
		t.Fatal("another Connector's key was touched")
	}

	// The cell reports the key disabled: the key and its policy go.
	world.placeKey(world.keyNamed(phoneKey), "cell-a", galacticStatus(false, "Disabled", 4))
	world.sweep(3)
	world.requireRevoked(phone, "cell reported the key disabled")
	if condition := world.revocationPending(); condition != nil {
		t.Fatalf("revocation still reported after the cell confirmed: %+v", condition)
	}
	if got := world.publicKeys(); !slices.Equal(got, []string{laptopKey}) {
		t.Fatalf("hub keys: %v", got)
	}
}

// A Connector authorized again while its key waits on the cell gets the same
// key back, enabled, and nothing is deleted.
func TestDemandKeyReauthorizedDuringRevocation(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("phone-default", "phone")
	world.sweep(1)
	phone := world.keyNamed(phoneKey)
	world.placeKey(phone, "cell-a", galacticStatus(true, "Authorized", 4))
	world.setConnectorReady("phone", false)
	world.deletions = nil
	world.sweep(2)
	world.requireRevoking(phone, phoneKey, "revoked")

	world.setConnectorReady("phone", true)
	world.sweep(2)
	if key := world.keyNamed(phoneKey); key == nil || key.GetUID() != phone.GetUID() || !world.keyEnabled(phoneKey) {
		t.Fatalf("re-authorized key not re-enabled in place: %v", key)
	}
	if len(world.deletions) != 0 {
		t.Fatalf("re-authorizing deleted %v", world.deletions)
	}
	if condition := world.revocationPending(); condition != nil {
		t.Fatalf("revocation still reported: %+v", condition)
	}
}

// A key Karmada never propagated reached no cell, so it is deleted at once
// and no revocation is reported.
func TestDemandKeyNeverPropagatedIsDeletedAtOnce(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("phone-default", "phone")
	world.sweep(1)
	phone := world.keyNamed(phoneKey)
	world.setConnectorReady("phone", false)
	world.deletions = nil
	world.sweep(1)
	if condition := world.revocationPending(); condition != nil {
		t.Fatalf("revocation of an unpropagated key reported: %+v", condition)
	}
	world.sweep(2)
	world.requireRevoked(phone, "never propagated")
}
