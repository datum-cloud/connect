package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/controller/priorityqueue"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/workloadidentity"
)

// addRules adds n rules to project-a, each changed by change.
func (f *wiFixture) addRules(n int, change func(i int, rule *unstructured.Unstructured)) {
	f.t.Helper()
	for i := range n {
		rule := acceptedNetworkRule(f.t)
		rule.SetName(fmt.Sprintf("more-%03d", i))
		rule.SetUID(types.UID(fmt.Sprintf("uid-more-%03d", i)))
		change(i, rule)
		if err := f.project.Create(context.Background(), rule); err != nil {
			f.t.Fatal(err)
		}
	}
}

// serve checks project-a's gateway, and returns whether rules are left to report
// on.
func (f *wiFixture) serve() bool {
	f.t.Helper()
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "gw"}, gateway); err != nil {
		f.t.Fatal(err)
	}
	_, unwritten, err := f.renderer.serve(context.Background(), "project-a", f.project, gateway)
	if err != nil {
		f.t.Fatal(err)
	}
	return unwritten
}

// removePlacement takes the gateway out of a Location.
func (f *wiFixture) removePlacement(metro string) {
	f.t.Helper()
	placement := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: "gw-" + metro, Namespace: "default"}}
	if err := f.project.Delete(context.Background(), placement); err != nil {
		f.t.Fatal(err)
	}
}

// A rule that is turned off leaves the settings, also where no gateway serves
// any more, before any rule's status is written.
func TestAWithdrawalDoesntWaitForReports(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addLocation("location-b")
	f.serve()
	f.removePlacement("location-b")
	f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) {
		mustSet(t, u, true, "spec", "disabled")
		u.SetGeneration(2)
	})
	left := -1
	f.beforeStatusWrite = func(string) error {
		left = len(settingsOf(t, f.at(wiMetro)).Rules) + len(settingsOf(t, f.at("location-b")).Rules)
		return nil
	}
	if f.serve(); left != 0 || f.accepted("join") != "False Disabled@2" {
		t.Fatalf("%d rules were still delivered when the status was written: %s", left, f.accepted("join"))
	}
}

// Rules that name missing networks cost a project's checks one listing of its
// networks a round, however many rules and gateways there are, and a rule that
// changes doesn't wait for the round.
func TestStrayRulesAreReportedOnOnceARound(t *testing.T) {
	f := newWIFixture(t, nil)
	missing := func(i int, rule *unstructured.Unstructured) {
		mustSet(t, rule, fmt.Sprintf("absent-%d", i), "spec", "networkRef", "name")
	}
	f.addRules(maxRuleWrites, missing)
	reads := func(check func()) (gets, listings int) {
		gets, listings = f.networkGets, f.networkListings
		check()
		return f.networkGets - gets, f.networkListings - listings
	}
	// The gateway's own network is read twice, by its delivery.
	const own = 2
	if gets, listings := reads(func() { f.serve() }); gets != own || listings != 1 {
		t.Fatalf("the first check: %d reads and %d listings of networks", gets, listings)
	}
	for _, name := range []string{"more-000", fmt.Sprintf("more-%03d", maxRuleWrites-1)} {
		if got := f.accepted(name); got != "False NetworkNotFound@1" {
			t.Fatalf("%s: %q", name, got)
		}
	}
	if gets, listings := reads(func() { f.serve(); f.serve() }); gets != 2*own || listings != 0 {
		t.Fatalf("other gateways' checks in the round: %d reads and %d listings", gets, listings)
	}
	f.clock = f.clock.Add(WorkloadIdentityResync)
	if _, listings := reads(func() { f.serve() }); listings != 1 {
		t.Fatalf("the next round: %d listings", listings)
	}
	f.renderer.strayRulesChanged("project-a")
	if _, listings := reads(func() { f.serve() }); listings != 1 {
		t.Fatalf("after a rule changed: %d listings", listings)
	}
	f.renderer.strayRulesChanged("project-b")
	if _, listings := reads(func() { f.serve() }); listings != 0 {
		t.Fatalf("after another project's rule changed: %d listings", listings)
	}
}

// Networks that can't be listed leave every rule as it is, and are tried again
// in the next round. A gateway list that fails is tried at the next check.
func TestStrayRulesWaitForAListingThatFails(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addRules(1, func(_ int, rule *unstructured.Unstructured) {
		mustSet(t, rule, "absent", "spec", "networkRef", "name")
	})
	f.networkLists = errors.New("no networks")
	if f.reportStrays(); f.accepted("more-000") != "" {
		t.Fatal("judged without the networks")
	}
	f.networkLists = nil
	report := func() {
		if _, err := f.renderer.reportStrayRules(context.Background(), "project-a", f.project); err != nil {
			t.Fatal(err)
		}
	}
	if report(); f.accepted("more-000") != "" {
		t.Fatal("listed again in the same round")
	}
	f.clock = f.clock.Add(WorkloadIdentityResync)
	if report(); f.accepted("more-000") != "False NetworkNotFound@1" {
		t.Fatalf("the next round: %q", f.accepted("more-000"))
	}
}

// One pass writes a bounded number of rules' statuses, so many new rules never
// hold up other projects, and the passes after it write the rest, soon.
func TestAPassWritesABoundedNumberOfRuleStatuses(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, rule *unstructured.Unstructured){
		"rules on missing networks": func(t *testing.T, rule *unstructured.Unstructured) {
			mustSet(t, rule, "absent", "spec", "networkRef", "name")
		},
		"rules on a served network": func(t *testing.T, rule *unstructured.Unstructured) {
			mustSet(t, rule, "other", "spec", "issuerRef", "name")
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.serve()
			f.ruleWrites = nil
			f.addRules(2*maxRuleWrites+5, func(_ int, rule *unstructured.Unstructured) { change(t, rule) })
			f.renderer.strayRulesChanged("project-a")
			for pass, want := range []int{maxRuleWrites, maxRuleWrites, 5} {
				f.ruleWrites = nil
				if left := f.serve(); len(f.ruleWrites) != want || left != (want == maxRuleWrites) {
					t.Fatalf("pass %d: %d writes, more left %t; want %d", pass, len(f.ruleWrites), left, want)
				}
			}
			f.ruleWrites, f.ruleGets = nil, 0
			f.clock = f.clock.Add(WorkloadIdentityResync)
			if left := f.serve(); left || len(f.ruleWrites) != 0 || f.ruleGets != 0 {
				t.Fatalf("with nothing changed: %d writes, %d reads of a rule, more left %t", len(f.ruleWrites), f.ruleGets, left)
			}
			if got := f.accepted(fmt.Sprintf("more-%03d", 2*maxRuleWrites+4)); got == "" {
				t.Fatal("the last rule was never reported on")
			}
		})
	}
	f := newWIFixture(t, nil)
	if soon, usual := f.renderer.nextCheck("k", false, true), f.renderer.nextCheck("k", false, false); soon != WorkloadIdentityPendingRecheck ||
		usual != WorkloadIdentityResync {
		t.Fatalf("checked again after %s with rules left, %s without", soon, usual)
	}
}

// Conflicts are written before other verdicts: one not on record would let its
// rule in once the rival is gone.
func TestConflictsAreWrittenFirst(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addRules(maxRuleWrites+3, func(int, *unstructured.Unstructured) {})
	var verdicts []workloadidentity.RuleVerdict
	for i := range maxRuleWrites + 3 {
		v := workloadidentity.RuleVerdict{Name: fmt.Sprintf("more-%03d", i), UID: types.UID(fmt.Sprintf("uid-more-%03d", i)),
			Generation: 1, Reason: workloadidentity.RuleIssuerNotUsable, Detail: "x"}
		if i >= maxRuleWrites {
			v.Reason = workloadidentity.RuleConflicting
		}
		verdicts = append(verdicts, v)
	}
	if !f.reportRules(verdicts...) || len(f.ruleWrites) != maxRuleWrites {
		t.Fatalf("%d written", len(f.ruleWrites))
	}
	if want := []string{"more-020", "more-021", "more-022", "more-000"}; !slices.Equal(f.ruleWrites[:4], want) {
		t.Fatalf("written first: %v, want %v", f.ruleWrites[:4], want)
	}
}

// A verdict on a copy that is out of date is refused, read again, and never
// replaces a conflict another writer recorded meanwhile.
func TestReportRulesFromAnOldCopyKeepsAConflict(t *testing.T) {
	f := newWIFixture(t, nil)
	old := f.rules()
	f.reportRules(workloadidentity.RuleVerdict{Name: "join", UID: "rule-uid", Generation: 1,
		Reason: workloadidentity.RuleConflicting, Detail: "another writer's"})
	f.ruleWrites, f.ruleGets = nil, 0
	if _, err := f.renderer.reportRules(context.Background(), f.project, "project-a/default/net", []workloadidentity.RuleVerdict{{Name: "join",
		UID: "rule-uid", Generation: 1, Compiled: true, Reason: workloadidentity.RuleAccepted}}, old); err != nil {
		t.Fatal(err)
	}
	if got := f.accepted("join"); got != "False ConflictingRules@1" || len(f.ruleWrites) != 0 {
		t.Fatalf("%s, after %d writes", got, len(f.ruleWrites))
	}
}

type clientCluster struct{ cluster.Cluster }

func (clientCluster) GetClient() client.Client { return nil }

// A watch tells which project changed before it queues what the change maps to,
// so the check it wakes sees that.
func TestAWatchTellsWhichProjectChanged(t *testing.T) {
	var order []string
	queue := priorityqueue.New[mcreconcile.Request]("test")
	defer queue.ShutDown()
	handler := clusterMapped(func(context.Context, client.Reader, client.Object) []reconcile.Request {
		order = append(order, "mapped")
		return nil
	}, func(project string) { order = append(order, project) })("project-a", clientCluster{})
	handler.Create(context.Background(), event.TypedCreateEvent[client.Object]{Object: acceptedNetworkRule(t)}, queue)
	if want := []string{"project-a", "mapped"}; !slices.Equal(order, want) {
		t.Fatalf("got %v, want %v", order, want)
	}
	clusterMapped(func(context.Context, client.Reader, client.Object) []reconcile.Request { return nil }, nil)("project-a",
		clientCluster{}).Create(context.Background(), event.TypedCreateEvent[client.Object]{Object: acceptedNetworkRule(t)}, queue)
}

// More rules conflict than one pass may write about. Those not on record yet
// are remembered: once their rivals are gone none of them is let in, until it is
// edited, just as if its conflict had been written.
func TestAConflictTooManyToRecordIsRemembered(t *testing.T) {
	const survivor = "more-019" // the last by name, so the one a pass leaves
	remove := func(f *wiFixture, name string) {
		rule := &unstructured.Unstructured{}
		rule.SetGroupVersionKind(workloadidentity.NetworkRuleGVK)
		rule.SetNamespace("default")
		rule.SetName(name)
		if err := f.project.Delete(context.Background(), rule); err != nil {
			f.t.Fatal(err)
		}
	}
	for name, after := range map[string]func(f *wiFixture, rivals []string){
		"its rivals deleted": func(f *wiFixture, rivals []string) {
			for _, rival := range rivals {
				remove(f, rival)
			}
		},
		"its rivals disabled": func(f *wiFixture, rivals []string) {
			for _, rival := range rivals {
				f.change(workloadidentity.NetworkRuleGVK, rival, func(u *unstructured.Unstructured) {
					mustSet(f.t, u, true, "spec", "disabled")
					u.SetGeneration(2)
				})
			}
		},
		"after a pass that couldn't read the issuers": func(f *wiFixture, rivals []string) {
			f.issuerLists = errors.New("no issuers")
			for range 2 {
				_, _ = f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net")
			}
			f.issuerLists = nil
			for _, rival := range rivals {
				remove(f, rival)
			}
		},
		"its labels changed": func(f *wiFixture, rivals []string) {
			f.change(workloadidentity.NetworkRuleGVK, survivor, func(u *unstructured.Unstructured) {
				u.SetLabels(map[string]string{"a": "b"})
			})
			for _, rival := range rivals {
				remove(f, rival)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.serve()
			f.addRules(maxRuleWrites, func(int, *unstructured.Unstructured) {})
			if left := f.serve(); !left || f.accepted(survivor) != "" || f.accepted("join") != "False ConflictingRules@1" {
				t.Fatalf("the first pass: more left %t, %s %q", left, survivor, f.accepted(survivor))
			}
			rivals := []string{"join"}
			for i := range maxRuleWrites - 1 {
				rivals = append(rivals, fmt.Sprintf("more-%03d", i))
			}
			after(f, rivals)
			f.serve()
			if rules := settingsOf(t, f.at(wiMetro)).Rules; len(rules) != 0 || f.accepted(survivor) != "False ConflictingRules@1" {
				t.Fatalf("let in once its rivals were gone: %v, %s", rules, f.accepted(survivor))
			}
			f.change(workloadidentity.NetworkRuleGVK, survivor, func(u *unstructured.Unstructured) { u.SetGeneration(2) })
			f.serve()
			if rules := settingsOf(t, f.at(wiMetro)).Rules; len(rules) != 1 || f.accepted(survivor) != "True Accepted@2" {
				t.Fatalf("not let in once edited: %v, %s", rules, f.accepted(survivor))
			}
		})
	}
}

// A conflict whose write fails is remembered too.
func TestAConflictThatCouldntBeRecordedIsRemembered(t *testing.T) {
	f := newWIFixture(t, nil)
	f.serve()
	f.addRules(1, func(int, *unstructured.Unstructured) {})
	f.beforeStatusWrite = func(name string) error {
		if name == "more-000" {
			return errors.New("not now")
		}
		return nil
	}
	if _, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net"); err == nil ||
		f.accepted("more-000") != "" || f.accepted("join") != "False ConflictingRules@1" {
		t.Fatalf("%v, %q", err, f.accepted("more-000"))
	}
	f.beforeStatusWrite = nil
	f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) {
		mustSet(t, u, true, "spec", "disabled")
		u.SetGeneration(2)
	})
	f.serve()
	if rules := settingsOf(t, f.at(wiMetro)).Rules; len(rules) != 0 || f.accepted("more-000") != "False ConflictingRules@1" {
		t.Fatalf("let in once its rival was gone: %v, %s", rules, f.accepted("more-000"))
	}
}

// A rule still delivered though its conflict is only remembered, as after a
// withdrawal that failed, is withdrawn by a pass that can't read the issuers, or
// the network, just as it would be with the conflict on record.
func TestARememberedConflictWithdraws(t *testing.T) {
	for name, unreadable := range map[string]func(f *wiFixture){
		"the issuers can't be read": func(f *wiFixture) { f.issuerLists = errors.New("no issuers") },
		"the network can't be read": func(f *wiFixture) { f.networkReads = errors.New("no network") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.serve()
			unreadable(f)
			delivered := func() int {
				_, _ = f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net")
				return len(settingsOf(t, f.at(wiMetro)).Rules)
			}
			if n := delivered(); n != 1 {
				t.Fatalf("%d rules delivered with no conflict, want 1", n)
			}
			f.renderer.setUnrecordedConflicts("project-a/default/net", map[types.UID]int64{"rule-uid": 1})
			if n := delivered(); n != 0 {
				t.Fatalf("%d rules delivered with one", n)
			}
		})
	}
}

// What is remembered of a network goes with it.
func TestUnrecordedConflictsGoWithTheirNetwork(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addRules(maxRuleWrites, func(int, *unstructured.Unstructured) {})
	if f.serve(); len(f.renderer.unrecorded) != 1 {
		t.Fatalf("%d networks remembered, want 1", len(f.renderer.unrecorded))
	}
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(networkGVK)
	network.SetNamespace("default")
	network.SetName("net")
	if err := f.project.Delete(context.Background(), network); err != nil {
		t.Fatal(err)
	}
	if f.serve(); len(f.renderer.unrecorded) != 0 {
		t.Fatal("the network is gone, and its conflicts are remembered")
	}
}

// A conflict not on record is written before the messages of those that are, which
// all change as a rule joins them.
func TestNewConflictsAreWrittenBeforeOldOnesMessages(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addRules(maxRuleWrites+2, func(int, *unstructured.Unstructured) {})
	f.serve()
	last := acceptedNetworkRule(t)
	last.SetName("zz")
	last.SetUID("uid-zz")
	if err := f.project.Create(context.Background(), last); err != nil {
		t.Fatal(err)
	}
	f.ruleWrites = nil
	f.serve()
	if want := []string{"more-019", "more-020", "more-021", "zz"}; len(f.ruleWrites) != maxRuleWrites ||
		!slices.Equal(f.ruleWrites[:4], want) {
		t.Fatalf("written: %v, want %v first, and %d in all", f.ruleWrites, want, maxRuleWrites)
	}
}
