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
	"sigs.k8s.io/controller-runtime/pkg/client"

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

// A network that admits someone gets two /96s, claimed for it alone. Nothing owns
// the claims, so deleting the network doesn't delete them, and their blocks go
// back when they are deleted.
func TestWorkloadAddressesAreClaimedForTheNetwork(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	claims := f.claims()
	if len(claims) != 2 {
		t.Fatalf("%d claims, want 2", len(claims))
	}
	for role, claim := range claims {
		class, _, _ := unstructured.NestedString(claim.Object, "spec", "className")
		policy, _, _ := unstructured.NestedString(claim.Object, "spec", "reclaimPolicy")
		network, _, _ := unstructured.NestedString(claim.Object, "spec", "scope", "network", "name")
		location, _, _ := unstructured.NestedString(claim.Object, "spec", "scope", "location", "name")
		if len(claim.GetOwnerReferences()) != 0 || class != "datum-endpoint-ipv6" || policy != "Delete" || network != "net" ||
			location != wiMetro {
			t.Fatalf("%s claim: owners %v, spec %v", role, claim.GetOwnerReferences(), claim.Object["spec"])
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
		"an owner": func(claim *unstructured.Unstructured) {
			owner := &unstructured.Unstructured{}
			owner.SetName("net")
			owner.SetUID("network-uid")
			claim.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(owner, networkGVK)})
		},
		"another network's UID":    set("another-uid", "metadata", "labels", workloadAddressNetworkLabel),
		"another Location's label": set("elsewhere", "metadata", "labels", workloadAddressLocationLabel),
		"another network's scope":  set("other", "spec", "scope", "network", "name"),
		"another class":            set("datum-vpc-ipv6", "spec", "className"),
		"a block of its choosing":  set("2001:db8:1:10:0:99::/96", "spec", "address"),
		"a length of its choosing": set(int64(80), "spec", "prefixLength"),
		"retained on deletion":     set("Retain", "spec", "reclaimPolicy"),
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

// A claim deleted under a delivered network is made again, and the block it then
// gets is delivered: the old one is not used again.
func TestWorkloadAddressesSurviveADeletedClaim(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	old, gateway := f.pool()
	if err := f.project.Delete(context.Background(), f.claims()[workloadAddressSessions]); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	if sessions, same := f.pool(); sessions == old || same != gateway {
		t.Fatalf("delivering %s and %s, where the claim for %s is gone and the one for %s isn't", sessions, same, old, gateway)
	}
}

// The claims outlast the settings, and the sessions: they go ReleaseAfter after
// every cell reports the settings disabled, not before, and the settings' object
// with them.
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
	f.sweep()
	f.clock = f.clock.Add(workloadidentity.ReleaseAfter - time.Second)
	if f.sweep(); len(f.claims()) != 2 || len(f.objects()) != 1 {
		t.Fatalf("%d claims and %d objects while sessions may still be ending", len(f.claims()), len(f.objects()))
	}
	f.clock = f.clock.Add(time.Second)
	if f.sweep(); len(f.claims()) != 0 || len(f.objects()) != 0 {
		t.Fatalf("%d claims and %d objects kept after the sessions ended", len(f.claims()), len(f.objects()))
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

// Someone who can write claims can replace the network's by another under its
// name. While that one isn't as Connect makes it, withdrawals still go through, but the
// settings are never stamped as fresh again, so cells stop admitting into a
// block the network may no longer hold within the hour. So it is while IPAM can't
// be read.
func TestWorkloadAddressesTakenOverAreNeverFreshAgain(t *testing.T) {
	for name, begin := range map[string]func(f *wiFixture){
		"a planted claim": func(f *wiFixture) {
			claim := f.claims()[workloadAddressSessions]
			claim.SetLabels(nil)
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

// deleteNetwork deletes project-a's network "net", which a finalizer holds, as
// NSO's does until the network's range is free.
func (f *wiFixture) deleteNetwork() {
	f.t.Helper()
	network := &unstructured.Unstructured{}
	f.change(networkGVK, "net", func(u *unstructured.Unstructured) {
		u.SetFinalizers([]string{"example.com/range"})
		network = u
	})
	if err := f.project.Delete(context.Background(), network); err != nil {
		f.t.Fatal(err)
	}
}

// A cell the hub still lists but that never answers holds the addresses only until
// no session can be left. The disabled object stays, for the cell to follow once
// it is back, and goes when it does.
func TestWorkloadAddressesOutlastASilentCellByADay(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	name := f.at(wiMetro).GetName()
	f.bind(name, "Applied")
	f.deleteNetwork()
	f.sweep()
	f.clock = settingsOf(t, f.at(wiMetro)).RenderedAt.Add(workloadidentity.SettledAfter - time.Second)
	if f.sweep(); len(f.claims()) != 2 || f.enabled(name) {
		t.Fatalf("%d claims, enabled %t, while a session may be left", len(f.claims()), f.enabled(name))
	}
	f.clock = f.clock.Add(time.Second)
	for range 2 {
		if f.sweep(); len(f.claims()) != 0 || len(f.objects()) != 1 {
			t.Fatalf("%d claims, %d objects; want only the object kept", len(f.claims()), len(f.objects()))
		}
	}
	f.bind(name, "Disabled")
	if f.sweep(); len(f.objects()) != 0 {
		t.Fatal("the object stays once its cell is back and done with it")
	}
}

// Claims nothing on the hub names go back once their network is being deleted,
// also with no gateway left. They hold the network's range, so it would never
// go. Nothing is released while the hub can't be read, or before sessions of
// something delivered on them have ended.
func TestWorkloadAddressesOfADeletedNetworkGoBack(t *testing.T) {
	ctx := context.Background()
	key := client.ObjectKey{Namespace: "default", Name: "net"}
	for name, tc := range map[string]struct {
		// undelivered leaves the claims unbound, so nothing is delivered.
		undelivered bool
		begin       func(f *wiFixture)
		deleted     bool
		// left are the claims left once ReleaseAfter has passed.
		left int
	}{
		"nothing delivered": {true, func(*wiFixture) {}, true, 0},
		"nothing delivered, and the gateway gone": {true, func(f *wiFixture) {
			if err := f.project.DeleteAllOf(ctx, &connectv1alpha1.ConnectGateway{}, client.InNamespace("default")); err != nil {
				f.t.Fatal(err)
			}
		}, true, 0},
		"delivered, which the sweep ends": {false, func(*wiFixture) {}, true, 2},
		"the network still there":         {true, func(*wiFixture) {}, false, 2},
		"a claim not as Connect makes it": {true, func(f *wiFixture) {
			claim := f.claims()[workloadAddressGateway]
			mustSet(f.t, claim, "Retain", "spec", "reclaimPolicy")
			if err := f.project.Update(ctx, claim); err != nil {
				f.t.Fatal(err)
			}
		}, true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.ipam.pending = tc.undelivered
			f.deliver()
			if (len(f.objects()) == 0) != tc.undelivered || len(f.claims()) != 2 {
				t.Fatalf("before: %d objects, %d claims", len(f.objects()), len(f.claims()))
			}
			tc.begin(f)
			if tc.deleted {
				f.deleteNetwork()
			}
			release := func() {
				result, err := deletedNetworks{f.renderer}.release(ctx, "project-a", f.project, key)
				if err != nil || (result.RequeueAfter != 0) != tc.deleted {
					t.Fatalf("result %+v, %v; want another look while the network is being deleted: %t", result, err, tc.deleted)
				}
			}
			release()
			f.clock = f.clock.Add(workloadidentity.ReleaseAfter - time.Second)
			if release(); len(f.claims()) != 2 {
				t.Fatalf("%d claims before the wait is over", len(f.claims()))
			}
			f.clock = f.clock.Add(time.Second)
			if release(); len(f.claims()) != tc.left {
				t.Fatalf("%d claims left, want %d", len(f.claims()), tc.left)
			}
		})
	}
	t.Run("the hub unreadable", func(t *testing.T) {
		f := newWIFixture(t, nil)
		f.deliver()
		f.deleteNetwork()
		f.hubLists = errors.New("the hub is unavailable")
		for range 2 {
			if _, err := (deletedNetworks{f.renderer}).release(ctx, "project-a", f.project, key); err == nil || len(f.claims()) != 2 {
				t.Fatalf("%v, %d claims", err, len(f.claims()))
			}
			f.clock = f.clock.Add(2 * workloadidentity.ReleaseAfter)
		}
	})
}

// A network created again under the same name waits until its predecessor's
// addresses have gone back, and then gets its own.
func TestWorkloadAddressesOfAReCreatedNetworksPredecessorGoBack(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	name, old := f.at(wiMetro).GetName(), f.claims()[workloadAddressSessions].GetName()
	f.change(networkGVK, "net", func(u *unstructured.Unstructured) { u.SetUID("network-uid-2") })
	f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) {
		mustSet(f.t, u, "network-uid-2", "spec", "networkRef", "uid")
		u.SetGeneration(2)
	})
	held := func() bool {
		claim := &unstructured.Unstructured{}
		claim.SetGroupVersionKind(ipClaimGVK)
		return f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: old}, claim) == nil
	}
	f.deliver()
	f.bind(name, "Disabled")
	f.deliver()
	f.sweep()
	if f.enabled(name) || !held() {
		t.Fatalf("enabled %t, the predecessor's claim held %t", f.enabled(name), held())
	}
	f.clock = f.clock.Add(workloadidentity.ReleaseAfter)
	if f.sweep(); held() || len(f.objects()) != 0 {
		t.Fatalf("the predecessor's claim held %t, %d objects", held(), len(f.objects()))
	}
	f.deliver()
	if uid, _, _ := unstructured.NestedString(f.at(wiMetro).Object, "spec", "networkUID"); uid != "network-uid-2" {
		t.Fatalf("delivering network %s", uid)
	}
}

// An address service that doesn't serve claims for a moment answers a read as if
// they were missing. That gives nothing back, so the release is tried again.
func TestWorkloadAddressesReleaseNeedsAnAnswer(t *testing.T) {
	for name, lists := range map[string]error{"read as missing, yet listed": nil, "neither read nor listed": staleMapping} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.deliver()
			f.bind(f.at(wiMetro).GetName(), "Disabled")
			f.deleteNetwork()
			f.sweep()
			f.sweep()
			f.clock = f.clock.Add(workloadidentity.ReleaseAfter)
			f.ipam.err, f.ipam.lists = staleMapping, lists
			if err := f.renderer.Sweep(context.Background()); err == nil || len(f.objects()) != 1 {
				t.Fatalf("%v, %d objects; want the release to fail", err, len(f.objects()))
			}
			f.ipam.err, f.ipam.lists = nil, nil
			if f.sweep(); len(f.objects()) != 0 || len(f.claims()) != 0 {
				t.Fatalf("%d objects, %d claims", len(f.objects()), len(f.claims()))
			}
		})
	}
}

// Addresses that can't be given back, since the project's client failed, aren't
// taken for gone with the project.
func TestWorkloadAddressesReleaseNeedsTheProject(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	name := f.at(wiMetro).GetName()
	f.bind(name, "Disabled")
	f.deleteNetwork()
	f.sweep()
	f.sweep()
	f.clock = f.clock.Add(workloadidentity.ReleaseAfter)
	projectClient, calls := f.renderer.ProjectClient, 0
	f.renderer.ProjectClient = func(ctx context.Context, project string) (client.Client, error) {
		if calls++; calls > 1 {
			return nil, errors.New("the project's client failed")
		}
		return projectClient(ctx, project)
	}
	if err := f.renderer.Sweep(context.Background()); err == nil || len(f.objects()) != 1 || len(f.claims()) != 2 {
		t.Fatalf("%v, %d objects, %d claims; want both kept", err, len(f.objects()), len(f.claims()))
	}
	f.renderer.ProjectClient = projectClient
	if f.sweep(); len(f.objects()) != 0 || len(f.claims()) != 0 {
		t.Fatalf("%d objects, %d claims", len(f.objects()), len(f.claims()))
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
	f.sweep()
	f.clock = f.clock.Add(workloadidentity.ReleaseAfter)
	f.ipam.err = errors.New("IPAM is unavailable")
	if err := f.renderer.Sweep(context.Background()); err == nil || len(f.objects()) != 1 {
		t.Fatalf("a failed release: %v, %d objects", err, len(f.objects()))
	}
	f.ipam.err = nil
	if f.sweep(); len(f.claims()) != 0 || len(f.objects()) != 0 {
		t.Fatalf("%d claims and %d objects left", len(f.claims()), len(f.objects()))
	}
}
