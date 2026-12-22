package controller

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/workloadidentity"
)

// claims returns project-a's address claims by role.
func (f *wiFixture) claims() map[string]*unstructured.Unstructured {
	f.t.Helper()
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(ipClaimGVK.GroupVersion().WithKind("IPClaimList"))
	if err := f.project.List(context.Background(), &list); err != nil {
		f.t.Fatal(err)
	}
	claims := map[string]*unstructured.Unstructured{}
	for i := range list.Items {
		for _, role := range []string{workloadAddressSessions, workloadAddressGateway} {
			if prefix := "connect-workload-" + role + "-"; len(list.Items[i].GetName()) > len(prefix) &&
				list.Items[i].GetName()[:len(prefix)] == prefix {
				claims[role] = &list.Items[i]
			}
		}
	}
	if len(claims) != len(list.Items) {
		f.t.Fatalf("%d claims, %d recognised", len(list.Items), len(claims))
	}
	return claims
}

// pool returns the pool delivered at the fixture's metro.
func (f *wiFixture) pool() (sessions, gateway string) {
	f.t.Helper()
	u := f.at(wiMetro)
	sessions, _, _ = unstructured.NestedString(u.Object, "spec", "pool", "prefix")
	gateway, _, _ = unstructured.NestedString(u.Object, "spec", "pool", "clientPool")
	return sessions, gateway
}

// A network that admits someone gets two /96s, claimed for it alone and kept
// for it when a claim is deleted.
func TestWorkloadAddressesAreClaimedForTheNetwork(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	claims := f.claims()
	if len(claims) != 2 {
		t.Fatalf("%d claims, want 2", len(claims))
	}
	for role, claim := range claims {
		owner := metav1.GetControllerOf(claim)
		class, _, _ := unstructured.NestedString(claim.Object, "spec", "className")
		policy, _, _ := unstructured.NestedString(claim.Object, "spec", "reclaimPolicy")
		network, _, _ := unstructured.NestedString(claim.Object, "spec", "scope", "network", "name")
		location, _, _ := unstructured.NestedString(claim.Object, "spec", "scope", "location", "name")
		if owner == nil || owner.UID != "network-uid" || owner.Kind != "Network" || class != "datum-endpoint-ipv6" ||
			policy != "Retain" || network != "net" || location != wiMetro {
			t.Fatalf("%s claim: owner %v, spec %v", role, owner, claim.Object["spec"])
		}
	}
	sessions, gateway := f.pool()
	bound := func(role string) string {
		block, _, _ := unstructured.NestedString(claims[role].Object, "status", "allocatedCIDR")
		return block
	}
	if sessions != bound(workloadAddressSessions) || gateway != bound(workloadAddressGateway) || sessions == gateway {
		t.Fatalf("delivered pool %s and %s, bound %s and %s", sessions, gateway, bound(workloadAddressSessions),
			bound(workloadAddressGateway))
	}
}

// Nothing is claimed for a network that admits no one.
func TestWorkloadAddressesAreNotClaimedForNoOne(t *testing.T) {
	f := newWIFixture(t, nil)
	if err := f.project.Delete(context.Background(), acceptedNetworkRule(t)); err != nil {
		t.Fatal(err)
	}
	if items := f.delivered(); len(items) != 0 || len(f.claims()) != 0 {
		t.Fatalf("%d objects and %d claims for a network without a rule", len(items), len(f.claims()))
	}
}

// Only a claim Connect made, bound to a /96 inside the network, is used.
// Anyone who can write claims in the project can plant one under the name.
func TestWorkloadAddressesRefuseWhatConnectDidNotClaim(t *testing.T) {
	set := func(value any, fields ...string) func(claim *unstructured.Unstructured) {
		return func(claim *unstructured.Unstructured) {
			if err := unstructured.SetNestedField(claim.Object, value, fields...); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, plant := range map[string]func(claim *unstructured.Unstructured){
		"no owner": func(claim *unstructured.Unstructured) { claim.SetOwnerReferences(nil) },
		"another network's UID": func(claim *unstructured.Unstructured) {
			owners := claim.GetOwnerReferences()
			owners[0].UID = "another-uid"
			claim.SetOwnerReferences(owners)
		},
		"an owner of another kind": func(claim *unstructured.Unstructured) {
			owners := claim.GetOwnerReferences()
			owners[0].Kind = "ConnectGateway"
			claim.SetOwnerReferences(owners)
		},
		"another Location's label": set("elsewhere", "metadata", "labels", workloadAddressLocationLabel),
		"another network's scope":  set("other", "spec", "scope", "network", "name"),
		"another class":            set("datum-vpc-ipv6", "spec", "className"),
		"a block of its choosing":  set("2001:db8:1:10:0:99::/96", "spec", "address"),
		"a length of its choosing": set(int64(80), "spec", "prefixLength"),
		"released on deletion":     set("Delete", "spec", "reclaimPolicy"),
		"not bound":                set("Pending", "status", "phase"),
		"outside the network":      set("2001:db8:2:10:0:1::/96", "status", "allocatedCIDR"),
		"larger than a /96":        set("2001:db8:1:10::/80", "status", "allocatedCIDR"),
		"smaller than a /96":       set("2001:db8:1:10:0:1:1::/112", "status", "allocatedCIDR"),
		"not masked":               set("2001:db8:1:10:0:1:0:1/96", "status", "allocatedCIDR"),
		"no block":                 set("", "status", "allocatedCIDR"),
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			network := workloadNetwork{Namespace: "default", Name: "net", UID: "network-uid",
				Prefix: netip.MustParsePrefix("2001:db8:1::/48")}
			if _, why, err := workloadAddresses(context.Background(), f.project, network, wiMetro); why != "" || err != nil {
				t.Fatalf("before: %q, %v", why, err)
			}
			claim := f.claims()[workloadAddressSessions]
			plant(claim)
			if err := f.project.Update(context.Background(), claim); err != nil {
				t.Fatal(err)
			}
			if pool, why, err := workloadAddresses(context.Background(), f.project, network, wiMetro); why == "" ||
				err != nil || pool.Prefix != "" || pool.ClientPool != "" {
				t.Fatalf("used %+v (%v)", pool, err)
			}
			if items := f.delivered(); len(items) != 0 {
				t.Fatal("the network was delivered")
			}
		})
	}
	t.Run("one block for both", func(t *testing.T) {
		f := newWIFixture(t, nil)
		f.ipam.block = "2001:db8:1:10:0:7::/96"
		if items := f.delivered(); len(items) != 0 {
			t.Fatal("the network was delivered with one range for its sessions and its gateway")
		}
	})
}

// A claim is its network's alone: another namespace's network of the same
// name, a network created again, and another Location each have their own.
func TestWorkloadAddressesAreNeverShared(t *testing.T) {
	f := newWIFixture(t, nil)
	prefix := netip.MustParsePrefix("2001:db8:1::/48")
	seen := map[string]string{}
	for name, tc := range map[string]struct {
		network  workloadNetwork
		location string
	}{
		"the network":           {workloadNetwork{"default", "net", "network-uid", prefix}, wiMetro},
		"another namespace":     {workloadNetwork{"team", "net", "network-uid-2", prefix}, wiMetro},
		"created again":         {workloadNetwork{"default", "net", "network-uid-3", prefix}, wiMetro},
		"at another Location":   {workloadNetwork{"default", "net", "network-uid", prefix}, "location-b"},
		"another network there": {workloadNetwork{"default", "net-2", "network-uid-4", prefix}, wiMetro},
	} {
		pool, why, err := workloadAddresses(context.Background(), f.project, tc.network, tc.location)
		if why != "" || err != nil {
			t.Fatalf("%s: %q, %v", name, why, err)
		}
		for _, block := range []string{pool.Prefix, pool.ClientPool} {
			if other, taken := seen[block]; taken {
				t.Fatalf("%s and %s share %s", name, other, block)
			}
			seen[block] = name
		}
	}
}

// Claims that can't be read, or aren't bound yet, hold back nothing already
// delivered: an issuer's withdrawal goes through on the pool it has.
func TestWorkloadAddressesNeverHoldBackAWithdrawal(t *testing.T) {
	for name, fail := range map[string]func(f *wiFixture){
		"IPAM unreadable": func(f *wiFixture) { f.ipam.err = errors.New("IPAM is unavailable") },
		"IPAM unserved":   func(f *wiFixture) { f.ipam.err = staleMapping },
		"claims deleted, and not bound again": func(f *wiFixture) {
			for _, claim := range f.claims() {
				if err := f.project.Delete(context.Background(), claim); err != nil {
					f.t.Fatal(err)
				}
			}
			f.ipam.pending = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.addSecondIssuer()
			f.deliver()
			sessions, gateway := f.pool()
			fail(f)
			f.disableIssuer()
			f.deliver()
			if s := settingsOf(t, f.at(wiMetro)); len(s.Rules) != 1 {
				t.Fatalf("after one of two issuers was disabled: %+v", s)
			}
			if a, b := f.pool(); a != sessions || b != gateway {
				t.Fatalf("the pool changed from %s, %s to %s, %s", sessions, gateway, a, b)
			}
		})
	}
}

// A claim deleted under a delivered network is made again and gets the same
// block, so nothing changes; were it given another, that one is delivered and
// the old is not used again.
func TestWorkloadAddressesSurviveADeletedClaim(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	before := f.at(wiMetro)
	remove := func() {
		if err := f.project.Delete(context.Background(), f.claims()[workloadAddressSessions]); err != nil {
			t.Fatal(err)
		}
	}
	remove()
	if f.deliver(); f.at(wiMetro).GetResourceVersion() != before.GetResourceVersion() {
		t.Fatal("a claim made again changed the settings")
	}
	old, _ := f.pool()
	remove()
	clear(f.ipam.retained)
	f.deliver()
	if sessions, _ := f.pool(); sessions == old {
		t.Fatalf("still delivering %s, which the claim no longer holds", old)
	}
}

// The claims outlast the settings: they go once every cell reports the
// settings disabled, not before.
func TestWorkloadAddressesAreReleasedLast(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	name := f.at(wiMetro).GetName()
	f.bind(name, "Applied")
	f.setPlacementReady(false)
	f.sweep()
	f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter)
	f.sweep()
	f.sweep()
	if f.enabled(name) || len(f.claims()) != 2 {
		t.Fatalf("enabled %t, %d claims; want disabled, and its claims kept", f.enabled(name), len(f.claims()))
	}
	f.bind(name, "Disabled")
	if f.sweep(); len(f.claims()) != 0 {
		t.Fatalf("%d claims kept after the cell withdrew the settings", len(f.claims()))
	}
}

// Only allowed Locations are delivered to or claimed for, and one taken off
// the list is withdrawn from as one no longer served.
func TestWorkloadIdentityRendererKeepsToItsLocations(t *testing.T) {
	f := newWIFixture(t, nil)
	f.renderer.Locations = map[string]bool{"location-b": true}
	if items := f.delivered(); len(items) != 0 || len(f.claims()) != 0 {
		t.Fatalf("%d objects and %d claims outside the allowed Locations", len(items), len(f.claims()))
	}
	f.addLocation("location-b")
	if items := f.delivered(); len(items) != 1 || items[0].GetName() != f.at("location-b").GetName() {
		t.Fatalf("%d objects, want the allowed Location's alone", len(items))
	}
	name := f.at("location-b").GetName()
	f.renderer.Locations = map[string]bool{wiMetro: true}
	f.sweep()
	f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter)
	if f.sweep(); f.enabled(name) {
		t.Fatal("still delivering to a Location taken off the list")
	}
}

// IPAM gives a retained block to any claim of the same name. When someone
// else's claim holds the network's, withdrawals still go through, but the
// settings are never stamped as fresh again, so cells stop admitting into a
// block the network may no longer hold within the hour. So it is while IPAM can't
// be read.
func TestWorkloadAddressesTakenOverAreNeverFreshAgain(t *testing.T) {
	for name, begin := range map[string]func(f *wiFixture){
		"a planted claim": func(f *wiFixture) {
			claim := f.claims()[workloadAddressSessions]
			claim.SetOwnerReferences(nil)
			if err := f.project.Update(context.Background(), claim); err != nil {
				f.t.Fatal(err)
			}
		},
		"IPAM unreadable": func(f *wiFixture) { f.ipam.err = errors.New("IPAM is unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.addSecondIssuer()
			f.deliver()
			stamped := settingsOf(t, f.at(wiMetro)).RenderedAt
			begin(f)
			f.clock = f.clock.Add(12 * time.Hour)
			f.deliver()
			if after := settingsOf(t, f.at(wiMetro)); !after.RenderedAt.Equal(stamped) || len(after.Rules) != 2 {
				t.Fatalf("stamped %s, then %s with %d rules", stamped, after.RenderedAt, len(after.Rules))
			}
			f.disableIssuer()
			f.deliver()
			if after := settingsOf(t, f.at(wiMetro)); !after.RenderedAt.Equal(stamped) || len(after.Rules) != 1 {
				t.Fatalf("after a withdrawal: stamped %s with %d rules", after.RenderedAt, len(after.Rules))
			}
		})
	}
}

// While IPAM can't be read, nothing is added to what is delivered, though the
// network and its rules can be read, and placements go on saying what they said.
// A Location with nothing delivered waits. All of it is delivered once IPAM can be
// read again.
func TestWorkloadAddressesUnreadAddNothing(t *testing.T) {
	f := newWIFixture(t, nil)
	f.reported()
	f.apply(1)
	said, before := f.reported(), f.at(wiMetro)
	if !meta.IsStatusConditionTrue(said.Status.Conditions, connectv1alpha1.ConditionWorkloadIdentityProgrammed) || f.pending {
		t.Fatalf("before: %+v, pending %t", said.Status.Conditions, f.pending)
	}
	f.ipam.err = errors.New("IPAM is unavailable")
	f.addSecondIssuer()
	f.addLocation("location-b")
	f.clock = f.clock.Add(2 * workloadidentity.RefreshAfter)
	if after := f.reported(); after.ResourceVersion != said.ResourceVersion || !f.pending {
		t.Fatalf("the placement says %+v, pending %t; want it unchanged, and checked again soon", after.Status, f.pending)
	}
	if f.at(wiMetro).GetResourceVersion() != before.GetResourceVersion() || len(f.objects()) != 1 {
		t.Fatalf("%d objects, the first %s; want only the one delivered before, unchanged", len(f.objects()),
			configurationOf(*f.at(wiMetro)))
	}
	f.ipam.err = nil
	f.reported()
	for _, metro := range []string{wiMetro, "location-b"} {
		if s := settingsOf(t, f.at(metro)); len(s.Rules) != 2 || !s.RenderedAt.Equal(f.clock) {
			t.Fatalf("%s, once IPAM can be read: %d rules stamped %s", metro, len(s.Rules), s.RenderedAt)
		}
	}
}

// A release that fails is tried again: the settings' object stays until it
// succeeds.
func TestWorkloadAddressesReleaseIsRetried(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	name := f.at(wiMetro).GetName()
	f.bind(name, "Disabled")
	f.setPlacementReady(false)
	f.sweep()
	f.clock = f.clock.Add(WorkloadIdentityWithdrawAfter)
	f.sweep()
	f.ipam.err = errors.New("IPAM is unavailable")
	if err := f.renderer.Sweep(context.Background()); err == nil || len(f.objects()) != 1 {
		t.Fatalf("a failed release: %v, %d objects", err, len(f.objects()))
	}
	f.ipam.err = nil
	if f.sweep(); len(f.claims()) != 0 || len(f.objects()) != 0 {
		t.Fatalf("%d claims and %d objects left", len(f.claims()), len(f.objects()))
	}
}
