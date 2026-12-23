package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"go.datum.net/connect-controller/internal/workloadidentity"
)

// unreadable are the ways a network or its rules can't be read: the kind not
// served, to a renderer started since and to one already running, which keeps
// its REST mapping, or the API failing.
var unreadable = map[string]func(f *wiFixture){
	"networks unserved, the renderer started since": func(f *wiFixture) {
		f.unserveNetworks(&meta.NoKindMatchError{GroupKind: networkGVK.GroupKind(),
			SearchedVersions: []string{networkGVK.Version}})
	},
	"networks unserved, the renderer already running": func(f *wiFixture) { f.unserveNetworks(staleMapping) },
	"networks failing":                func(f *wiFixture) { f.unserveNetworks(errors.New("networks are unavailable")) },
	"networks missing, but listed":    func(f *wiFixture) { f.networkReads = staleMapping },
	"rules unserved, already running": func(f *wiFixture) { f.ruleLists = staleMapping },
	"rules failing":                   func(f *wiFixture) { f.ruleLists = errors.New("rules are unavailable") },
	"both unserved": func(f *wiFixture) {
		f.unserveNetworks(staleMapping)
		f.ruleLists = staleMapping
	},
}

// readable ends whatever unreadable began.
func (f *wiFixture) readable() {
	f.unserveNetworks(nil)
	f.ruleLists = nil
}

// restart replaces the renderer with one that remembers nothing.
func (f *wiFixture) restart() {
	old := f.renderer
	f.renderer = &WorkloadIdentityRenderer{Root: old.Root, ProjectClient: old.ProjectClient, Service: old.Service,
		Hub: old.Hub, Writer: old.Writer, Locations: old.Locations, Now: old.Now}
}

// unserveNetworks makes project-a's control plane answer err for networks,
// or serve them again when err is nil.
func (f *wiFixture) unserveNetworks(err error) { f.networkReads, f.networkLists = err, err }

// deliver delivers project-a's network "net", and must succeed.
func (f *wiFixture) deliver() {
	f.t.Helper()
	if _, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net"); err != nil {
		f.t.Fatal(err)
	}
}

// at returns the hub's object for "net" at metro.
func (f *wiFixture) at(metro string) *unstructured.Unstructured {
	f.t.Helper()
	return f.hubObject(workloadidentity.ObjectName("project-a", "default", "net", metro))
}

// addLocation places the gateway in a second metro with an active endpoint.
func (f *wiFixture) addLocation(metro string) {
	f.t.Helper()
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "gw"}, gateway); err != nil {
		f.t.Fatal(err)
	}
	placement := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: "gw-" + metro,
		Namespace: "default", Labels: map[string]string{"connect.datum.net/gateway": "gw"},
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway,
			connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))}},
		Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: metro}}
	placement.Status.Metro = metro
	meta.SetStatusCondition(&placement.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue,
		Reason: "Ready"})
	endpoint := &connectv1alpha1.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{
		Name: endpoints.Name(wiProjectUID, "gw-uid", metro), Namespace: "service"},
		Spec: connectv1alpha1.ConnectEndpointSpec{CustomerProjectUID: wiProjectUID, GatewayUID: "gw-uid",
			Metro: metro, Hostname: metro + "." + wiHost, CustomerProject: "project-a", GatewayNamespace: "default",
			GatewayName: "gw", Lifecycle: "Active"}}
	if err := f.project.Create(context.Background(), placement); err != nil {
		f.t.Fatal(err)
	}
	if err := f.service.Create(context.Background(), endpoint); err != nil {
		f.t.Fatal(err)
	}
}

// change edits project-a's object of kind gvk named name.
func (f *wiFixture) change(gvk schema.GroupVersionKind, name string, edit func(u *unstructured.Unstructured)) {
	f.t.Helper()
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gvk)
	if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: name}, u); err != nil {
		f.t.Fatal(err)
	}
	edit(u)
	if err := f.project.Update(context.Background(), u); err != nil {
		f.t.Fatal(err)
	}
}

// reportStrays reports on project-a's stray rules now, and returns whether some
// are left.
func (f *wiFixture) reportStrays() bool {
	f.t.Helper()
	f.renderer.strayRulesChanged("project-a")
	unwritten, err := f.renderer.reportStrayRules(context.Background(), "project-a", f.project)
	if err != nil {
		f.t.Fatal(err)
	}
	return unwritten
}

// reportRules reports verdicts on project-a's rules as they are now, and returns
// whether some are left.
func (f *wiFixture) reportRules(verdicts ...workloadidentity.RuleVerdict) bool {
	f.t.Helper()
	unwritten, err := f.renderer.reportRules(context.Background(), f.project, "project-a/default/net", verdicts, f.rules())
	if err != nil {
		f.t.Fatal(err)
	}
	return unwritten
}

// rules lists project-a's rules.
func (f *wiFixture) rules() []unstructured.Unstructured {
	f.t.Helper()
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(networkRuleListGVK)
	if err := f.project.List(context.Background(), &list); err != nil {
		f.t.Fatal(err)
	}
	return list.Items
}

// disableIssuer sets spec.disabled on project-a's issuer.
func (f *wiFixture) disableIssuer() {
	f.t.Helper()
	f.change(workloadIdentityIssuerGVK, "idp", func(u *unstructured.Unstructured) {
		mustSet(f.t, u, true, "spec", "disabled")
	})
}

// setIssuerKeys sets where project-a's issuer says its keys come from, and where
// its status says those it holds came from, fetched now.
func (f *wiFixture) setIssuerKeys(asked, recorded string) {
	f.t.Helper()
	f.change(workloadIdentityIssuerGVK, "idp", func(u *unstructured.Unstructured) {
		mustSet(f.t, u, asked, "spec", "oidc", "jwks", "source")
		mustSet(f.t, u, recorded, "status", "keySetSource")
		mustSet(f.t, u, "https://keys.example.net/jwks", "status", "jwksUri")
		mustSet(f.t, u, f.clock.Format(time.RFC3339), "status", "lastFetchTime")
	})
}

// suspend suspends project-a.
func (f *wiFixture) suspend() {
	f.t.Helper()
	project := &unstructured.Unstructured{}
	project.SetGroupVersionKind(projectGVK)
	if err := f.root.Get(context.Background(), client.ObjectKey{Name: "project-a"}, project); err != nil {
		f.t.Fatal(err)
	}
	mustSet(f.t, project, []any{map[string]any{"type": "Suspended", "status": "True"}}, "status", "conditions")
	if err := f.root.Update(context.Background(), project); err != nil {
		f.t.Fatal(err)
	}
}

// addSecondIssuer registers another usable issuer, and a rule letting its
// workloads join "net".
func (f *wiFixture) addSecondIssuer() {
	f.t.Helper()
	issuer := usableIssuer()
	issuer.SetName("idp-2")
	issuer.SetUID("issuer-uid-2")
	mustSet(f.t, issuer, "https://oidc.eks.us-west-2.amazonaws.com/id/FEDCBA9876543210FEDCBA9876543210", "spec", "oidc", "issuerUri")
	mustSet(f.t, issuer, "https://oidc.eks.us-west-2.amazonaws.com/id/FEDCBA9876543210FEDCBA9876543210", "status", "issuer")
	rule := acceptedNetworkRule(f.t)
	rule.SetName("join-2")
	rule.SetUID("rule-uid-2")
	mustSet(f.t, rule, "idp-2", "spec", "issuerRef", "name")
	mustSet(f.t, rule, "issuer-uid-2", "spec", "issuerRef", "uid")
	for _, u := range []*unstructured.Unstructured{issuer, rule} {
		if err := f.project.Create(context.Background(), u); err != nil {
			f.t.Fatal(err)
		}
	}
}

// settings are the parts of a delivered configuration these tests compare.
type settings struct {
	Revision   int64             `json:"revision"`
	RenderedAt time.Time         `json:"renderedAt"`
	Issuers    []json.RawMessage `json:"issuers"`
	Rules      []struct {
		Name string `json:"name"`
	} `json:"rules"`
}

func settingsOf(t *testing.T, u *unstructured.Unstructured) settings {
	t.Helper()
	var s settings
	if err := json.Unmarshal([]byte(configurationOf(*u)), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// accepted returns rule name's Accepted condition as "<status> <reason>@<generation>".
func (f *wiFixture) accepted(name string) string {
	f.t.Helper()
	rule := &unstructured.Unstructured{}
	rule.SetGroupVersionKind(workloadidentity.NetworkRuleGVK)
	if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: name}, rule); err != nil {
		f.t.Fatal(err)
	}
	conditions, _, _ := unstructured.NestedSlice(rule.Object, "status", "conditions")
	if len(conditions) == 0 {
		return ""
	}
	c, _ := conditions[0].(map[string]any)
	if len(conditions) != 1 || c["type"] != "Accepted" || c["message"] == "" || c["lastTransitionTime"] == "" {
		f.t.Fatalf("%s: conditions %v", name, conditions)
	}
	return fmt.Sprintf("%v %v@%v", c["status"], c["reason"], c["observedGeneration"])
}

// While a network or its rules can't be read, what its issuers no longer
// allow still leaves its settings, and so does a rule that can be read and no
// longer admits, also after a restart. Nothing else changes, and the settings
// aren't stamped, so cells stop admitting within the hour.
func TestWorkloadIdentityRendererOnlyWithdrawsWhileUnreadable(t *testing.T) {
	changeRule := func(edit func(t *testing.T, u *unstructured.Unstructured)) func(f *wiFixture) {
		return func(f *wiFixture) {
			f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) {
				edit(f.t, u)
				u.SetGeneration(2)
			})
		}
	}
	deleteRule := func(f *wiFixture) {
		if err := f.project.Delete(context.Background(), acceptedNetworkRule(f.t)); err != nil {
			f.t.Fatal(err)
		}
	}
	for state, begin := range unreadable {
		for name, tc := range map[string]struct {
			withdraw func(f *wiFixture)
			rules    int
		}{
			"the rule disabled": {changeRule(func(t *testing.T, u *unstructured.Unstructured) {
				mustSet(t, u, true, "spec", "disabled")
			}), 1},
			"the rule deleted": {deleteRule, 1},
			"the rule being deleted": {func(f *wiFixture) {
				changeRule(func(_ *testing.T, u *unstructured.Unstructured) { u.SetFinalizers([]string{"example.com/held"}) })(f)
				deleteRule(f)
			}, 1},
			"the rule replaced": {changeRule(func(_ *testing.T, u *unstructured.Unstructured) { u.SetUID("rule-uid-new") }), 1},
			"the rule left out over a conflict": {func(f *wiFixture) {
				rule := acceptedNetworkRule(f.t)
				if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(rule), rule); err != nil {
					f.t.Fatal(err)
				}
				mustSet(f.t, rule, []any{map[string]any{"type": "Accepted", "status": "False", "reason": workloadidentity.RuleConflicting,
					"observedGeneration": rule.GetGeneration()}}, "status", "conditions")
				if err := f.project.Status().Update(context.Background(), rule); err != nil {
					f.t.Fatal(err)
				}
			}, 1},
			"the rule for another workload": {changeRule(func(t *testing.T, u *unstructured.Unstructured) {
				mustSet(t, u, []any{map[string]any{"path": "/sub", "operator": "In", "values": []any{"app-2"}}}, "spec", "claims")
			}), 1},
			"the issuer disabled":                    {(*wiFixture).disableIssuer, 1},
			"the issuer's keys from another address": {func(f *wiFixture) { f.setIssuerKeys("ExplicitURL", "Discovery") }, 1},
			"the issuer deleted": {func(f *wiFixture) {
				if err := f.project.Delete(context.Background(), usableIssuer()); err != nil {
					f.t.Fatal(err)
				}
			}, 1},
			"the issuer replaced": {func(f *wiFixture) {
				f.change(workloadIdentityIssuerGVK, "idp", func(u *unstructured.Unstructured) { u.SetUID("issuer-uid-new") })
			}, 1},
			"the project suspended": {(*wiFixture).suspend, 0},
			"nothing":               {func(*wiFixture) {}, 2},
		} {
			for _, noWatch := range []bool{false, true} {
				if noWatch && state != "networks failing" {
					// One state is enough to show the same without the watch.
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/without the watch %t", state, name, noWatch), func(t *testing.T) {
					f, tc := newWIFixture(t, nil), tc
					f.noWatch = noWatch
					f.addSecondIssuer()
					f.addLocation("location-b")
					f.deliver()
					before := settingsOf(t, f.at("location-b"))
					if len(before.Rules) != 2 {
						t.Fatalf("before: %+v", before)
					}
					begin(f)
					f.restart()
					f.clock = f.clock.Add(2 * workloadidentity.RefreshAfter)
					tc.withdraw(f)
					if strings.HasPrefix(name, "the rule ") && f.ruleLists != nil {
						// The change can't be seen, so nothing is withdrawn.
						tc.rules = 2
					}
					f.addLocation("location-c")
					f.deliver()
					f.deliver()
					for _, metro := range []string{wiMetro, "location-b"} {
						after := settingsOf(t, f.at(metro))
						want := before.Revision
						if tc.rules != 2 {
							want++
						}
						if len(after.Rules) != tc.rules || len(after.Issuers) != tc.rules || after.Revision != want ||
							!after.RenderedAt.Equal(before.RenderedAt) || !f.enabled(f.at(metro).GetName()) {
							t.Fatalf("%s: %+v, want %d rules at revision %d", metro, after, tc.rules, want)
						}
					}
					if items := f.objects(); len(items) != 2 {
						t.Fatalf("%d objects on the hub, want the two delivered before", len(items))
					}
					f.readable()
					// A suspended project's network admits no one, so no new
					// Location is delivered.
					if f.deliver(); !settingsOf(t, f.at(wiMetro)).RenderedAt.Equal(f.clock) ||
						len(f.objects()) != map[bool]int{true: 3, false: 2}[tc.rules > 0] {
						t.Fatal("not delivered in full once readable again")
					}
				})
			}
		}
	}
}

// objects returns the hub's objects without delivering first.
func (f *wiFixture) objects() []unstructured.Unstructured {
	f.t.Helper()
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK.GroupVersion().
		WithKind("NetworkWorkloadIdentityList"))
	if err := f.hub.List(context.Background(), &list, client.InNamespace("masque-system")); err != nil {
		f.t.Fatal(err)
	}
	return list.Items
}

// Whatever can't be read, what can be still withdraws: a pass fails, so it is
// tried again, and takes away all it knows is no longer allowed. It adds
// nothing, and says nothing new of the rules.
func TestWorkloadIdentityRendererWithdrawsWhatItCanJudge(t *testing.T) {
	disableRule := func(f *wiFixture) {
		f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) {
			mustSet(f.t, u, true, "spec", "disabled")
			u.SetGeneration(2)
		})
	}
	noIssuers := func(f *wiFixture) { f.beforeIssuerRead = func() { f.issuerLists = errors.New("no issuers") } }
	noProjects := func(f *wiFixture) { f.projectReads = errors.New("no projects") }
	for name, tc := range map[string]struct {
		fail, withdraw func(f *wiFixture)
		unread         bool
		rules          int
	}{
		"issuers unreadable, the issuer disabled":               {noIssuers, (*wiFixture).disableIssuer, false, 1},
		"issuers unreadable, the rule disabled":                 {noIssuers, disableRule, false, 0},
		"issuers and network unreadable, the issuer disabled":   {noIssuers, (*wiFixture).disableIssuer, true, 1},
		"issuers and network unreadable, the rule disabled":     {noIssuers, disableRule, true, 0},
		"issuers unreadable, the project suspended":             {noIssuers, (*wiFixture).suspend, false, 0},
		"issuers and network unreadable, the project suspended": {func(f *wiFixture) { f.issuerLists = errors.New("no issuers") }, (*wiFixture).suspend, true, 0},
		"suspension unknown, nothing withdrawn":                 {noProjects, func(f *wiFixture) { f.addSecondIssuer() }, false, 1},
		"suspension unknown, the issuer disabled":               {noProjects, (*wiFixture).disableIssuer, false, 0},
		"suspension unknown, the rule disabled":                 {noProjects, disableRule, false, 0},
		"suspension and network unknown, the issuer disabled":   {noProjects, (*wiFixture).disableIssuer, true, 0},
		"suspension and network unknown, nothing withdrawn":     {noProjects, func(*wiFixture) {}, true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			f.deliver()
			said, before := f.accepted("join"), settingsOf(t, f.at(wiMetro))
			if tc.unread {
				f.unserveNetworks(staleMapping)
			}
			tc.fail(f)
			tc.withdraw(f)
			f.clock = f.clock.Add(2 * workloadidentity.RefreshAfter)
			// Without the network or the issuers, a suspended project's access is
			// still all taken away, which leaves nothing to try again.
			_, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net")
			if done := name == "issuers and network unreadable, the project suspended"; (err == nil) != done {
				t.Fatalf("Deliver: %v", err)
			}
			after := settingsOf(t, f.at(wiMetro))
			if len(after.Rules) != tc.rules || !after.RenderedAt.Equal(before.RenderedAt) || f.accepted("join") != said {
				t.Fatalf("%d rules stamped %s, want %d as stamped before; the rule says %s", len(after.Rules), after.RenderedAt, tc.rules,
					f.accepted("join"))
			}
		})
	}
}

// Keys nobody fetches again are withdrawn once they are too old, though nothing
// about the issuer changes and it stays Ready. Another issuer, whose keys were
// pasted in, isn't affected. Once the keys are fetched again, the rule counts
// again by itself.
func TestWorkloadIdentityRendererWithdrawsStaleKeys(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addSecondIssuer()
	f.setIssuerKeys("Discovery", "Discovery")
	f.deliver()
	expect := func(when string, rules int, said string) {
		t.Helper()
		if s := settingsOf(t, f.at(wiMetro)); len(s.Rules) != rules || !strings.Contains(f.accepted("join"), said) {
			t.Fatalf("%s: %d rules, want %d; the rule says %s, want %s", when, len(s.Rules), rules, f.accepted("join"), said)
		}
	}
	expect("just fetched", 2, workloadidentity.RuleAccepted)
	f.clock = f.clock.Add(workloadidentity.DefaultMaxKeyAge)
	f.deliver()
	expect("at the limit", 2, workloadidentity.RuleAccepted)
	f.clock = f.clock.Add(time.Second)
	f.deliver()
	expect("past it", 1, workloadidentity.RuleKeySetStale)
	if s := f.accepted("join-2"); !strings.Contains(s, workloadidentity.RuleAccepted) {
		t.Fatalf("the rule on pasted keys says %s", s)
	}
	f.setIssuerKeys("Discovery", "Discovery")
	f.deliver()
	expect("fetched again", 2, workloadidentity.RuleAccepted)
}

// Stale keys are withdrawn also by a pass that can't read the network, which
// judges the issuers apart from it. Keys still fresh are left alone.
func TestWorkloadIdentityRendererWithdrawsStaleKeysWithoutTheNetwork(t *testing.T) {
	f := newWIFixture(t, nil)
	f.setIssuerKeys("Discovery", "Discovery")
	f.deliver()
	f.unserveNetworks(errors.New("network unreadable"))
	for _, step := range []struct {
		wait  time.Duration
		rules int
	}{{workloadidentity.DefaultMaxKeyAge, 1}, {time.Second, 0}} {
		f.clock = f.clock.Add(step.wait)
		_, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net")
		if s := settingsOf(t, f.at(wiMetro)); len(s.Rules) != step.rules {
			t.Fatalf("%v later: %d rules, want %d (Deliver: %v)", step.wait, len(s.Rules), step.rules, err)
		}
	}
}

// A withdrawal reaches a Location no ready placement serves, and one beside
// settings that can't be read.
func TestWorkloadIdentityRendererWithdrawsAtEveryLocation(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addLocation("location-b")
	f.deliver()
	f.setPlacementReady(false)
	broken := f.at("location-b")
	mustSet(t, broken, "{", "spec", "configuration")
	if err := f.hub.Update(context.Background(), broken); err != nil {
		t.Fatal(err)
	}
	f.disableIssuer()
	if _, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net"); err == nil {
		t.Fatal("settings that can't be read weren't reported")
	}
	if s := settingsOf(t, f.at(wiMetro)); len(s.Rules) != 0 || !f.enabled(f.at(wiMetro).GetName()) {
		t.Fatalf("%d rules still delivered", len(s.Rules))
	}
}

// Each rule says whether it admits, for the generation judged, and nothing is
// written again until that changes.
func TestWorkloadIdentityRendererReportsOnEachRule(t *testing.T) {
	f := newWIFixture(t, nil)
	f.addSecondIssuer()
	f.deliver()
	if a, b := f.accepted("join"), f.accepted("join-2"); a != "True Accepted@1" || b != "True Accepted@1" {
		t.Fatalf("join %s, join-2 %s", a, b)
	}
	version := func() string {
		rule := acceptedNetworkRule(t)
		if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(rule), rule); err != nil {
			t.Fatal(err)
		}
		return rule.GetResourceVersion()
	}
	written := version()
	f.clock = f.clock.Add(time.Hour)
	if f.deliver(); version() != written {
		t.Fatal("a status that says the same was written again")
	}
	edit := func(change func(u *unstructured.Unstructured)) {
		f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) {
			change(u)
			u.SetGeneration(u.GetGeneration() + 1)
		})
		f.deliver()
	}
	edit(func(u *unstructured.Unstructured) { mustSet(t, u, true, "spec", "disabled") })
	if got := f.accepted("join"); got != "False Disabled@2" || f.accepted("join-2") != "True Accepted@1" {
		t.Fatalf("disabled: %s", got)
	}
	edit(func(u *unstructured.Unstructured) { mustSet(t, u, false, "spec", "disabled") })
	if got := f.accepted("join"); got != "True Accepted@3" {
		t.Fatalf("enabled again: %s", got)
	}
	// Without a ready gateway the rule is still judged.
	f.setPlacementReady(false)
	f.disableIssuer()
	if f.deliver(); f.accepted("join") != "False IssuerNotUsable@3" {
		t.Fatalf("with its issuer disabled and no gateway ready: %s", f.accepted("join"))
	}
}

// A network lets in no one by an issuer whose keys come from an address of the
// project's choosing, from the moment it is set until keys from a sound source
// replace those fetched from it. The rule says so throughout.
func TestWorkloadIdentityRendererRefusesKeysFromAnotherAddress(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	for _, step := range []struct {
		name, asked, recorded, says string
		rules                       int
	}{
		{"found by discovery", "Discovery", "Discovery", "True Accepted@1", 1},
		{"another address asked for", "ExplicitURL", "Discovery", "False UnsupportedKeySource@1", 0},
		{"its keys fetched", "ExplicitURL", "ExplicitURL", "False UnsupportedKeySource@1", 0},
		{"discovery asked for again", "Discovery", "ExplicitURL", "False UnsupportedKeySource@1", 0},
		{"its keys found again", "Discovery", "Discovery", "True Accepted@1", 1},
	} {
		f.setIssuerKeys(step.asked, step.recorded)
		f.deliver()
		s := settingsOf(t, f.at(wiMetro))
		if len(s.Rules) != step.rules || len(s.Issuers) != step.rules || f.accepted("join") != step.says {
			t.Fatalf("%s: %d rules, %d issuers, the rule says %s; want %d and %s", step.name, len(s.Rules), len(s.Issuers),
				f.accepted("join"), step.rules, step.says)
		}
	}
}

// Two rules for one issuer end the access either gave. Removing one doesn't
// bring the other back: that takes an edit, or disabling and enabling it.
func TestWorkloadIdentityRendererKeepsASurvivingRuleOut(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	second := acceptedNetworkRule(t)
	second.SetName("join-2")
	second.SetUID("rule-uid-2")
	if err := f.project.Create(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	if len(settingsOf(t, f.at(wiMetro)).Rules) != 0 || f.accepted("join") != "False ConflictingRules@1" ||
		f.accepted("join-2") != "False ConflictingRules@1" {
		t.Fatalf("join %s, join-2 %s", f.accepted("join"), f.accepted("join-2"))
	}
	if err := f.project.Delete(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	f.restart()
	f.deliver()
	if len(settingsOf(t, f.at(wiMetro)).Rules) != 0 || f.accepted("join") != "False ConflictingRules@1" {
		t.Fatalf("removing one rule let the other in: %s", f.accepted("join"))
	}
	f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) { u.SetGeneration(2) })
	f.deliver()
	if len(settingsOf(t, f.at(wiMetro)).Rules) != 1 || f.accepted("join") != "True Accepted@2" {
		t.Fatalf("edited since: %s", f.accepted("join"))
	}
}

// Rules on a network no managed gateway is on are reported on too, and only
// those: the others are Deliver's.
func TestWorkloadIdentityRendererReportsOnStrayRules(t *testing.T) {
	f := newWIFixture(t, nil)
	stray := func(name, network, uid string) {
		rule := acceptedNetworkRule(t)
		rule.SetName(name)
		rule.SetUID(types.UID("uid-" + name))
		mustSet(t, rule, network, "spec", "networkRef", "name")
		mustSet(t, rule, uid, "spec", "networkRef", "uid")
		if err := f.project.Create(context.Background(), rule); err != nil {
			t.Fatal(err)
		}
	}
	quiet := &unstructured.Unstructured{}
	quiet.SetGroupVersionKind(networkGVK)
	quiet.SetNamespace("default")
	quiet.SetName("quiet")
	quiet.SetUID("quiet-uid")
	if err := f.project.Create(context.Background(), quiet); err != nil {
		t.Fatal(err)
	}
	stray("missing", "absent", "uid")
	stray("quiet", "quiet", "quiet-uid")
	stray("replaced", "quiet", "old-uid")
	report := func() {
		f.reportStrays()
	}
	f.unserveNetworks(staleMapping)
	if report(); f.accepted("missing") != "" {
		t.Fatal("judged with networks unreadable")
	}
	f.readable()
	report()
	got := map[string]string{}
	for _, name := range []string{"missing", "quiet", "replaced", "join"} {
		got[name] = f.accepted(name)
	}
	if want := map[string]string{"missing": "False NetworkNotFound@1", "quiet": "False NoGateway@1",
		"replaced": "False NetworkReplaced@1", "join": ""}; !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A rule left out over a conflict stays out while its network has no gateway,
// and once it has one again: no report forgets the conflict.
func TestWorkloadIdentityRendererRemembersAConflictWithNoGateway(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	second := acceptedNetworkRule(t)
	second.SetName("join-2")
	second.SetUID("rule-uid-2")
	if err := f.project.Create(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	if err := f.project.Delete(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	onNetwork := func(network string) {
		gateway := &connectv1alpha1.ConnectGateway{}
		if err := f.project.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "gw"}, gateway); err != nil {
			t.Fatal(err)
		}
		gateway.Spec.NetworkRef = network
		if err := f.project.Update(context.Background(), gateway); err != nil {
			t.Fatal(err)
		}
		f.reportStrays()
	}
	onNetwork("another")
	if got := f.accepted("join"); got != "False ConflictingRules@1" {
		t.Fatalf("with no gateway on its network: %s", got)
	}
	onNetwork("net")
	f.deliver()
	if len(settingsOf(t, f.at(wiMetro)).Rules) != 0 || f.accepted("join") != "False ConflictingRules@1" {
		t.Fatalf("with its gateway back: %s", f.accepted("join"))
	}
}

// So it is through its network's absence, as in a restore, which brings the
// network back under the UID the rule pins.
func TestWorkloadIdentityRendererRemembersAConflictWithNoNetwork(t *testing.T) {
	ctx := context.Background()
	f := newWIFixture(t, nil)
	f.deliver()
	second := acceptedNetworkRule(t)
	second.SetName("join-2")
	second.SetUID("rule-uid-2")
	if err := f.project.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(networkGVK)
	if err := f.project.Get(ctx, client.ObjectKey{Namespace: "default", Name: "net"}, network); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*unstructured.Unstructured{network.DeepCopy(), second} {
		if err := f.project.Delete(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	f.reportStrays()
	network.SetResourceVersion("")
	if err := f.project.Create(ctx, network); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	if len(settingsOf(t, f.at(wiMetro)).Rules) != 0 || f.accepted("join") != "False ConflictingRules@1" {
		t.Fatalf("with the network back: %s", f.accepted("join"))
	}
}

// A rule whose network is gone says so, though a gateway still names the
// network.
func TestWorkloadIdentityRendererReportsAGoneNetwork(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(networkGVK)
	network.SetNamespace("default")
	network.SetName("net")
	if err := f.project.Delete(context.Background(), network); err != nil {
		t.Fatal(err)
	}
	f.deliver()
	f.reportStrays()
	if got := f.accepted("join"); got != "False NetworkNotFound@1" {
		t.Fatalf("got %s", got)
	}
}

// A network that lost its prefix, or whose endpoints can't be read, still
// loses what its rules and issuers no longer allow, and gains nothing.
func TestWorkloadIdentityRendererWithdrawsWhatItCantDeliverInFull(t *testing.T) {
	for state, tc := range map[string]struct {
		begin func(f *wiFixture)
		fails bool
	}{
		"no prefix": {func(f *wiFixture) {
			f.change(networkGVK, "net", func(u *unstructured.Unstructured) { unstructured.RemoveNestedField(u.Object, "status") })
		}, false},
		"endpoints unreadable": {func(f *wiFixture) { f.serviceLists = errors.New("the service project is unavailable") }, true},
	} {
		for name, change := range map[string]struct {
			do    func(f *wiFixture)
			rules int
		}{
			"nothing":             {func(*wiFixture) {}, 1},
			"a rule added":        {func(f *wiFixture) { f.addSecondIssuer() }, 1},
			"the issuer disabled": {(*wiFixture).disableIssuer, 0},
			"the rule deleted": {func(f *wiFixture) {
				if err := f.project.Delete(context.Background(), acceptedNetworkRule(f.t)); err != nil {
					f.t.Fatal(err)
				}
			}, 0},
			"the rule replaced": {func(f *wiFixture) {
				f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) { u.SetUID("rule-uid-new") })
			}, 0},
		} {
			t.Run(state+"/"+name, func(t *testing.T) {
				f := newWIFixture(t, nil)
				f.deliver()
				before := settingsOf(t, f.at(wiMetro))
				tc.begin(f)
				change.do(f)
				f.clock = f.clock.Add(2 * workloadidentity.RefreshAfter)
				if _, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net"); (err != nil) != tc.fails {
					t.Fatalf("Deliver: %v, want an error %t", err, tc.fails)
				}
				after := settingsOf(t, f.at(wiMetro))
				if len(after.Rules) != change.rules || !after.RenderedAt.Equal(before.RenderedAt) {
					t.Fatalf("%+v, want %d rules, stamped as before", after, change.rules)
				}
			})
		}
	}
}

// Only the rule judged is reported on, at the generation judged, and one that
// was still changing isn't: the next pass judges it.
func TestReportRulesOnlyReportsOnWhatWasJudged(t *testing.T) {
	f := newWIFixture(t, nil)
	judged := workloadidentity.RuleVerdict{Name: "join", UID: "rule-uid", Generation: 1, Compiled: true,
		Reason: workloadidentity.RuleAccepted}
	report := func(change func(v *workloadidentity.RuleVerdict)) string {
		v := judged
		change(&v)
		f.reportRules(v)
		return f.accepted("join")
	}
	for name, change := range map[string]func(v *workloadidentity.RuleVerdict){
		"another rule of the name": func(v *workloadidentity.RuleVerdict) { v.UID = "rule-uid-old" },
		"edited since":             func(v *workloadidentity.RuleVerdict) { v.Generation = 0 },
		"still changing": func(v *workloadidentity.RuleVerdict) {
			v.Compiled, v.Reason = false, workloadidentity.RuleChangedDuringRead
		},
	} {
		if got := report(change); got != "" {
			t.Errorf("%s: reported %s", name, got)
		}
	}
	if got := report(func(*workloadidentity.RuleVerdict) {}); got != "True Accepted@1" {
		t.Errorf("the rule judged: %q", got)
	}
	// One deleted since it was listed has nothing left to report on.
	listed := f.rules()
	if err := f.project.Delete(context.Background(), acceptedNetworkRule(t)); err != nil {
		t.Fatal(err)
	}
	judged.Compiled, judged.Reason = false, workloadidentity.RuleIssuerNotUsable
	if _, err := f.renderer.reportRules(context.Background(), f.project, "project-a/default/net", []workloadidentity.RuleVerdict{judged}, listed); err != nil {
		t.Errorf("a rule deleted since: %v", err)
	}
}

// A rule whose issuer the network's settings have no room for says so.
func TestWorkloadIdentityRendererReportsARuleThatDoesntFit(t *testing.T) {
	f := newWIFixture(t, nil)
	f.deliver()
	f.addSecondIssuer()
	f.change(workloadIdentityIssuerGVK, "idp-2", func(u *unstructured.Unstructured) {
		mustSet(t, u, `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"1","note":"`+
			strings.Repeat("a", workloadidentity.MaxConfigurationLength)+`"}]}`, "status", "keySet")
	})
	f.deliver()
	if a, b := f.accepted("join"), f.accepted("join-2"); a != "True Accepted@1" || b != "False TooLarge@1" {
		t.Fatalf("join %s, join-2 %s", a, b)
	}
}

// A conflict only one of its rules has on record still leaves both out, also
// after a restart, and the pass that couldn't record the other fails, so it is
// tried again.
func TestWorkloadIdentityRendererLetsNoRuleInOnALostReport(t *testing.T) {
	ctx := context.Background()
	f := newWIFixture(t, nil)
	f.deliver()
	second := acceptedNetworkRule(t)
	second.SetName("join-2")
	second.SetUID("rule-uid-2")
	if err := f.project.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	f.beforeStatusWrite = func(name string) error {
		if name == "join-2" {
			return errors.New("the connection was lost")
		}
		return nil
	}
	for range 2 {
		if _, err := f.renderer.Deliver(ctx, "project-a", f.project, "default", "net"); err == nil {
			t.Fatal("a report that was lost isn't tried again")
		}
		if len(settingsOf(t, f.at(wiMetro)).Rules) != 0 || f.accepted("join") != "False ConflictingRules@1" || f.accepted("join-2") != "" {
			t.Fatalf("join %s, join-2 %q", f.accepted("join"), f.accepted("join-2"))
		}
		f.restart()
	}
	f.beforeStatusWrite = nil
	if f.deliver(); len(settingsOf(t, f.at(wiMetro)).Rules) != 0 || f.accepted("join-2") != "False ConflictingRules@1" {
		t.Fatalf("once it can be written: join-2 %s", f.accepted("join-2"))
	}
}

// A verdict from before another writer recorded a conflict never replaces it,
// though the write itself would succeed. One for a later generation does.
func TestReportRulesNeverForgetsARecordedConflict(t *testing.T) {
	for name, tc := range map[string]struct {
		generation int64
		verdict    workloadidentity.RuleVerdict
		want       string
	}{
		"an older acceptance": {1, workloadidentity.RuleVerdict{Compiled: true, Reason: workloadidentity.RuleAccepted}, "False ConflictingRules@1"},
		"an older refusal":    {1, workloadidentity.RuleVerdict{Reason: workloadidentity.RuleIssuerNotUsable, Detail: "x"}, "False ConflictingRules@1"},
		"the conflict again":  {1, workloadidentity.RuleVerdict{Reason: workloadidentity.RuleConflicting, Detail: "x"}, "False ConflictingRules@1"},
		"a later generation":  {2, workloadidentity.RuleVerdict{Compiled: true, Reason: workloadidentity.RuleAccepted}, "True Accepted@2"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			report := func(v workloadidentity.RuleVerdict) {
				v.Name, v.UID = "join", "rule-uid"
				f.reportRules(v)
			}
			report(workloadidentity.RuleVerdict{Generation: 1, Reason: workloadidentity.RuleConflicting, Detail: "another writer's"})
			if tc.generation == 2 {
				f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) { u.SetGeneration(2) })
			}
			tc.verdict.Generation = tc.generation
			report(tc.verdict)
			if got := f.accepted("join"); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

// A report beaten by a change to the rule's metadata is written on the rule as
// it is now. One beaten by an edit isn't: the next pass judges the edit. A rule
// that never stops changing fails the pass.
func TestWorkloadIdentityRendererReportsPastAMetadataChange(t *testing.T) {
	for name, tc := range map[string]struct {
		beaten         int
		edit, conflict bool
		want           string
		fails          bool
	}{
		"beaten once":                            {1, false, false, "True Accepted@1", false},
		"beaten three times":                     {3, false, false, "True Accepted@1", false},
		"beaten every time":                      {100, false, false, "", true},
		"edited in the meantime":                 {1, true, false, "", false},
		"beaten by another report of a conflict": {1, false, true, "False ConflictingRules@1", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWIFixture(t, nil)
			beaten := 0
			f.beforeStatusWrite = func(string) error {
				if beaten++; beaten > tc.beaten {
					return nil
				}
				f.change(workloadidentity.NetworkRuleGVK, "join", func(u *unstructured.Unstructured) {
					u.SetLabels(map[string]string{"touched": fmt.Sprint(beaten)})
					if tc.edit {
						u.SetGeneration(2)
					}
				})
				if tc.conflict {
					rule := acceptedNetworkRule(t)
					if err := f.project.Get(context.Background(), client.ObjectKeyFromObject(rule), rule); err != nil {
						t.Fatal(err)
					}
					rule.Object["status"] = map[string]any{}
					mustSet(t, rule, []any{map[string]any{"type": "Accepted", "status": "False", "reason": "ConflictingRules",
						"message": "from another writer", "lastTransitionTime": "2026-12-16T12:00:00Z", "observedGeneration": int64(1)}},
						"status", "conditions")
					if err := f.project.Status().Update(context.Background(), rule); err != nil {
						t.Fatal(err)
					}
				}
				// What an API server answers a patch pinned to the version before; the
				// fake one takes it.
				return apierrors.NewConflict(schema.GroupResource{Resource: "networkaccessrules"}, "join", nil)
			}
			if _, err := f.renderer.Deliver(context.Background(), "project-a", f.project, "default", "net"); (err != nil) != tc.fails {
				t.Fatalf("Deliver: %v", err)
			}
			if got := f.accepted("join"); got != tc.want {
				t.Fatalf("reported %q, want %q", got, tc.want)
			}
		})
	}
}
