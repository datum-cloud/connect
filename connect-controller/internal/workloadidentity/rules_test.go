package workloadidentity

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8stypes "k8s.io/apimachinery/pkg/types"
)

var testRuleNetwork = NetworkIdentity{Namespace: "default", Name: "net", UID: "uid-net"}

var ruleCreated = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

// testRuleIssuer is a usable issuer with a UID and required claims of its own.
func testRuleIssuer(t *testing.T, claims map[string]string) Issuer {
	t.Helper()
	u := issuerObject("idp")
	u.SetUID("uid-iss")
	if err := unstructured.SetNestedStringMap(u.Object, claims, "status", "requiredClaims"); err != nil {
		t.Fatal(err)
	}
	selected, _ := Select([]unstructured.Unstructured{u}, false)
	if len(selected) != 1 {
		t.Fatal("a usable issuer is left out")
	}
	return selected[0]
}

func in(path string, values ...any) map[string]any {
	return map[string]any{"path": path, "operator": "In", "values": values}
}

// testRule is a rule letting issuer's workloads that meet every claim join
// testRuleNetwork, with both references pinned.
func testRule(name string, issuer Issuer, claims ...any) unstructured.Unstructured {
	u := unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
		"networkRef": map[string]any{"name": testRuleNetwork.Name, "uid": testRuleNetwork.UID},
		"issuerRef":  map[string]any{"name": issuer.Name, "uid": issuer.UID},
		"claims":     claims,
	}}}
	u.SetGroupVersionKind(NetworkRuleGVK)
	u.SetNamespace(testRuleNetwork.Namespace)
	u.SetName(name)
	u.SetUID(k8stypes.UID("uid-" + name))
	u.SetGeneration(2)
	u.SetResourceVersion("1")
	u.SetCreationTimestamp(metav1.NewTime(ruleCreated))
	return u
}

func mustSet(u *unstructured.Unstructured, value any, fields ...string) {
	if err := unstructured.SetNestedField(u.Object, value, fields...); err != nil {
		panic(err)
	}
}

// setAccepted sets u's Accepted condition for generation.
func setAccepted(u *unstructured.Unstructured, status, reason string, generation int64) {
	mustSet(u, []any{map[string]any{"type": "Accepted", "status": status, "reason": reason,
		"observedGeneration": generation}}, "status", "conditions")
}

// reasons are the verdicts' reasons by rule.
func reasons(verdicts []RuleVerdict) map[string]string {
	out := map[string]string{}
	for _, v := range verdicts {
		if v.Compiled != (v.Reason == RuleAccepted) {
			panic(fmt.Sprintf("%+v", v))
		}
		out[v.Name] = v.Reason
	}
	return out
}

func requiredClaimsOf(t *testing.T, issuer Issuer) map[string]string {
	t.Helper()
	var entry struct {
		RequiredClaims map[string]string `json:"requiredClaims"`
	}
	if err := json.Unmarshal(issuer.Entry, &entry); err != nil {
		t.Fatal(err)
	}
	return entry.RequiredClaims
}

// A rule is compiled into its network as its issuer's entry, with the rule's
// claims merged into the issuer's own, and a gateway rule named after it and
// its UID. The configuration that results is one the gateway loads.
func TestCompileRulesMergesTheRulesClaimsIntoItsIssuer(t *testing.T) {
	issuer := testRuleIssuer(t, map[string]string{"env": "a"})
	compiled, verdicts := CompileRules([]unstructured.Unstructured{
		testRule("join", issuer, in("/tenant_id", "cust-1"), in("/env", "a"))}, []Issuer{issuer}, testRuleNetwork, nil)
	if len(compiled) != 1 || len(verdicts) != 1 || !verdicts[0].Compiled || verdicts[0].Reason != RuleAccepted ||
		verdicts[0].Generation != 2 || verdicts[0].UID != "uid-join" {
		t.Fatalf("compiled %d, verdicts %+v", len(compiled), verdicts)
	}
	want := map[string]string{"env": "a", "tenant_id": "cust-1"}
	if got := requiredClaimsOf(t, compiled[0]); !maps.Equal(got, want) || !maps.Equal(compiled[0].Claims, want) {
		t.Fatalf("required claims %v (Claims %v), want %v", got, compiled[0].Claims, want)
	}
	if issuer.Claims["tenant_id"] != "" {
		t.Fatal("compiling changed the usable issuer's own claims")
	}
	data, err := Render(testNetwork, compiled, 1, testRenderedAt)
	if err != nil || !strings.Contains(string(data), `"name":"NetworkAccessRule/join/uid-join"`) {
		t.Fatalf("configuration %s (%v)", data, err)
	}
}

// Every check a rule must pass, each failing alone, leaves that rule out and
// names why; an issuer no rule names isn't listed, so the network admits no
// one.
func TestCompileRulesLeavesOutARuleThatFailsACheck(t *testing.T) {
	many := func(n int) []any {
		claims := []any{}
		for i := range n {
			claims = append(claims, in(fmt.Sprintf("/c%d", i), "v"))
		}
		return claims
	}
	for name, tc := range map[string]struct {
		change func(u *unstructured.Unstructured)
		reason string
	}{
		"nothing": {func(*unstructured.Unstructured) {}, RuleAccepted},
		"deleting": {func(u *unstructured.Unstructured) {
			now := metav1.Now()
			u.SetDeletionTimestamp(&now)
		}, RuleDeleting},
		"disabled":               {func(u *unstructured.Unstructured) { mustSet(u, true, "spec", "disabled") }, RuleDisabled},
		"disabled not a boolean": {func(u *unstructured.Unstructured) { mustSet(u, "false", "spec", "disabled") }, RuleDisabled},
		"disabled plainly false": {func(u *unstructured.Unstructured) { mustSet(u, false, "spec", "disabled") }, RuleAccepted},
		"another network's UID": {func(u *unstructured.Unstructured) {
			mustSet(u, "uid-net-old", "spec", "networkRef", "uid")
		}, RuleNetworkReplaced},
		"no network UID": {func(u *unstructured.Unstructured) {
			unstructured.RemoveNestedField(u.Object, "spec", "networkRef", "uid")
		}, RuleNetworkReplaced},
		"another issuer's UID": {func(u *unstructured.Unstructured) {
			mustSet(u, "uid-iss-old", "spec", "issuerRef", "uid")
		}, RuleIssuerReplaced},
		"no issuer UID": {func(u *unstructured.Unstructured) {
			unstructured.RemoveNestedField(u.Object, "spec", "issuerRef", "uid")
		}, RuleIssuerReplaced},
		"an issuer that isn't usable": {func(u *unstructured.Unstructured) {
			mustSet(u, "other", "spec", "issuerRef", "name")
		}, RuleIssuerNotUsable},
		"no claims":      {func(u *unstructured.Unstructured) { mustSet(u, []any{}, "spec", "claims") }, RuleUnsupportedClaims},
		"claims missing": {func(u *unstructured.Unstructured) { unstructured.RemoveNestedField(u.Object, "spec", "claims") }, RuleUnsupportedClaims},
		"several values": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/tenant_id", "a", "b")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"no value": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/tenant_id")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"a value that isn't text": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/tenant_id", int64(1))}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"another operator": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{map[string]any{"path": "/tenant_id", "operator": "Exists"}}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"another operator, one value": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{map[string]any{"path": "/tenant_id", "operator": "NotIn", "values": []any{"a"}}}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"a nested claim": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/a/b", "v")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"an escaped claim": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/a~1b", "v")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"one claim, two values": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/tenant_id", "a"), in("/tenant_id", "b")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"another value than the issuer's": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/env", "test")}, "spec", "claims")
		}, RuleConflictsWithIssuerClaims},
		"16 claims with the issuer's": {func(u *unstructured.Unstructured) { mustSet(u, many(15), "spec", "claims") }, RuleAccepted},
		"17 claims with the issuer's": {func(u *unstructured.Unstructured) { mustSet(u, many(16), "spec", "claims") }, RuleTooManyClaims},
		"a claim the gateway refuses": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/iss", "v")}, "spec", "claims")
		}, RuleRefused},
	} {
		t.Run(name, func(t *testing.T) {
			issuer := testRuleIssuer(t, map[string]string{"env": "a"})
			u := testRule("join", issuer, in("/tenant_id", "cust-1"))
			tc.change(&u)
			compiled, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, testRuleNetwork, nil)
			if got := reasons(verdicts)["join"]; got != tc.reason || (len(compiled) == 1) != (tc.reason == RuleAccepted) {
				t.Fatalf("reason %q, %d compiled; want %q (%+v)", got, len(compiled), tc.reason, verdicts)
			}
			if tc.reason != RuleAccepted && tc.reason != RuleDeleting && verdicts[0].Detail == "" {
				t.Fatal("no explanation")
			}
		})
	}
}

// A rule in another namespace, or naming another network, is another's: it
// neither compiles nor gets a verdict. A network being deleted takes none.
func TestCompileRulesTakesOnlyTheNetworksRules(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	elsewhere, other := testRule("elsewhere", issuer, in("/a", "v")), testRule("other", issuer, in("/a", "v"))
	elsewhere.SetNamespace("team")
	mustSet(&other, "net-2", "spec", "networkRef", "name")
	rules := []unstructured.Unstructured{elsewhere, other, testRule("join", issuer, in("/a", "v"))}
	compiled, verdicts := CompileRules(rules, []Issuer{issuer}, testRuleNetwork, nil)
	if len(compiled) != 1 || !maps.Equal(reasons(verdicts), map[string]string{"join": RuleAccepted}) {
		t.Fatalf("%d compiled, %+v", len(compiled), verdicts)
	}
	deleting := testRuleNetwork
	deleting.Deleting = true
	if compiled, verdicts := CompileRules(rules, []Issuer{issuer}, deleting, nil); len(compiled) != 0 ||
		reasons(verdicts)["join"] != RuleNetworkDeleting {
		t.Fatalf("%d compiled into a network being deleted, %+v", len(compiled), verdicts)
	}
}

// Two rules for one issuer address admit no one, and say so. A rule that
// fails a check of its own is no contender.
func TestCompileRulesAdmitsNeitherOfTwoRulesForOneIssuer(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	a, b := testRule("a", issuer, in("/tenant_id", "1")), testRule("b", issuer, in("/tenant_id", "2"))
	b.SetCreationTimestamp(metav1.NewTime(ruleCreated.Add(time.Hour)))
	compiled, verdicts := CompileRules([]unstructured.Unstructured{a, b}, []Issuer{issuer}, testRuleNetwork, nil)
	if len(compiled) != 0 || !maps.Equal(reasons(verdicts), map[string]string{"a": RuleConflicting, "b": RuleConflicting}) ||
		!strings.Contains(verdicts[0].Detail, "a, b") {
		t.Fatalf("%d compiled, %+v", len(compiled), verdicts)
	}
	mustSet(&b, true, "spec", "disabled")
	if compiled, verdicts = CompileRules([]unstructured.Unstructured{a, b}, []Issuer{issuer}, testRuleNetwork,
		nil); len(compiled) != 1 || reasons(verdicts)["a"] != RuleAccepted {
		t.Fatalf("beside a disabled rule never in conflict: %+v", verdicts)
	}
}

// A rule reported in conflict stays out once the other is gone, so removing
// one never lets the other in, until its spec changes. The condition is only
// ever read to keep a rule out.
func TestCompileRulesKeepsASurvivorOutUntilItIsEdited(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	for name, tc := range map[string]struct {
		status, reason string
		generation     int64
		want           string
	}{
		"in conflict at this generation": {"False", RuleConflicting, 2, RuleConflicting},
		"edited since":                   {"False", RuleConflicting, 1, RuleAccepted},
		"left out for another reason":    {"False", RuleIssuerNotUsable, 2, RuleAccepted},
		"accepted":                       {"True", RuleAccepted, 2, RuleAccepted},
	} {
		t.Run(name, func(t *testing.T) {
			u := testRule("a", issuer, in("/tenant_id", "1"))
			setAccepted(&u, tc.status, tc.reason, tc.generation)
			_, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, testRuleNetwork, nil)
			if got := reasons(verdicts)["a"]; got != tc.want {
				t.Fatalf("reason %q, want %q", got, tc.want)
			}
		})
	}
	// Accepted in status admits no rule that fails a check.
	u := testRule("a", issuer, in("/tenant_id", "1", "2"))
	setAccepted(&u, "True", RuleAccepted, 2)
	if compiled, _ := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, testRuleNetwork, nil); len(compiled) != 0 {
		t.Fatal("a status let a rule in")
	}
	// A rule that fails a check of its own still says it is kept out over the
	// conflict: another reason would forget it.
	unusable := testRule("a", issuer, in("/tenant_id", "1", "2"))
	setAccepted(&unusable, "False", RuleConflicting, 2)
	if _, verdicts := CompileRules([]unstructured.Unstructured{unusable}, []Issuer{issuer}, testRuleNetwork, nil); reasons(verdicts)["a"] != RuleConflicting {
		t.Fatalf("%+v", verdicts)
	}
}

// Two enabled rules for one issuer stay out whichever of them has the conflict
// on record: neither, one, or both, as after a status write that was lost. So
// does a new rule beside one kept out, until that one is disabled.
func TestCompileRulesAdmitsNoRivalOfARuleKeptOut(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	for name, recorded := range map[string][]bool{"neither": {false, false}, "one": {true, false}, "the other": {false, true},
		"both": {true, true}} {
		rules := []unstructured.Unstructured{testRule("a", issuer, in("/tenant_id", "1")), testRule("b", issuer, in("/tenant_id", "2"))}
		for i := range rules {
			if recorded[i] {
				setAccepted(&rules[i], "False", RuleConflicting, 2)
			}
		}
		compiled, verdicts := CompileRules(rules, []Issuer{issuer}, testRuleNetwork, nil)
		if len(compiled) != 0 || !maps.Equal(reasons(verdicts), map[string]string{"a": RuleConflicting, "b": RuleConflicting}) {
			t.Errorf("on record for %s: %d compiled, %v", name, len(compiled), reasons(verdicts))
		}
		// The other retired, one with nothing on record admits; one kept out doesn't.
		mustSet(&rules[0], true, "spec", "disabled")
		compiled, _ = CompileRules(rules, []Issuer{issuer}, testRuleNetwork, nil)
		if (len(compiled) == 1) == recorded[1] {
			t.Errorf("on record for %s, a disabled: %d compiled", name, len(compiled))
		}
	}
}

// A rule kept out that couldn't admit here anyway, since it pins an earlier
// network of this name, counts against no other.
func TestCompileRulesIgnoresARuleKeptOutOfAnotherNetwork(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	earlier := testRule("a", issuer, in("/tenant_id", "1"))
	mustSet(&earlier, "uid-net-old", "spec", "networkRef", "uid")
	setAccepted(&earlier, "False", RuleConflicting, 2)
	_, verdicts := CompileRules([]unstructured.Unstructured{earlier, testRule("b", issuer, in("/tenant_id", "2"))},
		[]Issuer{issuer}, testRuleNetwork, nil)
	if !maps.Equal(reasons(verdicts), map[string]string{"a": RuleConflicting, "b": RuleAccepted}) {
		t.Fatalf("%v", reasons(verdicts))
	}
}

// However many rules conflict, and however long their names, what each says
// fits in a condition.
func TestCompileRulesBoundsWhatAConflictSays(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	var rules []unstructured.Unstructured
	for i := range 140 {
		rules = append(rules, testRule(fmt.Sprintf("r%03d-", i)+strings.Repeat("a", 248), issuer, in("/tenant_id", "1")))
	}
	_, verdicts := CompileRules(rules, []Issuer{issuer}, testRuleNetwork, nil)
	if n := len(verdicts[0].Detail); len(verdicts) != 140 || n > 2048 || !strings.Contains(verdicts[0].Detail, "140 rules") ||
		!strings.Contains(verdicts[0].Detail, "and 135 more") {
		t.Fatalf("%d verdicts, %d characters: %.200s", len(verdicts), n, verdicts[0].Detail)
	}
	_, verdicts = CompileRules(rules[:2], []Issuer{issuer}, testRuleNetwork, nil)
	if strings.Contains(verdicts[0].Detail, "more") || !strings.Contains(verdicts[0].Detail, rules[1].GetName()) {
		t.Fatalf("two rules: %s", verdicts[0].Detail)
	}
}

// While an issuer's status is behind its spec, a rule keeps the access it is
// delivered with, and a new or edited one waits.
func TestCompileRulesAddsNothingOnALaggingIssuer(t *testing.T) {
	issuer := testRuleIssuer(t, map[string]string{"env": "a"})
	issuer.lagging = true
	u := testRule("join", issuer, in("/tenant_id", "1"))
	name := GatewayRuleName("join", "uid-join")
	for state, tc := range map[string]struct {
		delivered DeliveredClaims
		want      string
	}{
		"not delivered":                  {nil, RuleIssuerStatusBehind},
		"delivered with the same claims": {DeliveredClaims{name: {"env": "a", "tenant_id": "1"}}, RuleAccepted},
		"delivered with others":          {DeliveredClaims{name: {"env": "a", "tenant_id": "2"}}, RuleIssuerStatusBehind},
		"another rule delivered":         {DeliveredClaims{"NetworkAccessRule/join/uid-old": {"env": "a", "tenant_id": "1"}}, RuleIssuerStatusBehind},
	} {
		_, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, testRuleNetwork, tc.delivered)
		if got := reasons(verdicts)["join"]; got != tc.want {
			t.Errorf("%s: reason %q, want %q", state, got, tc.want)
		}
	}
}

// A rule on an issuer that signs for many customers needs a condition, with a
// value, on a claim that names one of them.
func TestCompileRulesNeedsACustomerOnASharedIssuer(t *testing.T) {
	const github = "https://token.actions.githubusercontent.com"
	issuer := testRuleIssuer(t, nil)
	issuer.URL = github
	for name, tc := range map[string]struct {
		claims []any
		pinned bool
	}{
		"its owner's ID": {[]any{in("/repository_owner_id", "42"), in("/ref", "main")}, true},
		"no such claim":  {[]any{in("/repository", "acme/app")}, false},
		"an empty value": {[]any{in("/repository_owner_id", "")}, false},
	} {
		u := testRule("join", issuer, tc.claims...)
		_, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, testRuleNetwork, nil)
		if got := reasons(verdicts)["join"]; (got != RuleSharedIssuerNeedsPin) != tc.pinned {
			t.Errorf("%s: reason %q", name, got)
		}
	}
}

// Every shared issuer is one a rule can pin by a claim a gateway enforces, or
// one no rule compiles on.
func TestSharedIssuersAreAlwaysPinned(t *testing.T) {
	for address, claims := range SharedIssuers {
		issuer := testRuleIssuer(t, nil)
		issuer.URL = address
		u := testRule("join", issuer, in("/some_name", "acme"))
		if _, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, testRuleNetwork, nil); reasons(verdicts)["join"] != RuleSharedIssuerNeedsPin {
			t.Errorf("%s: a rule that pins no customer: %+v", address, verdicts)
		}
		for _, claim := range claims {
			u := testRule("join", issuer, in(claim, "42"))
			if compiled, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, testRuleNetwork, nil); len(compiled) != 1 {
				t.Errorf("%s: a rule on %s: %+v", address, claim, verdicts)
			}
		}
	}
}

// Only rules unchanged across the issuer read are used. One that changed, or
// is new, is left out with every other for its issuer; a rule for another
// issuer, and a change to another network's rule, leave the rest alone.
func TestStableRules(t *testing.T) {
	issuer, second := testRuleIssuer(t, nil), testRuleIssuer(t, nil)
	second.Name = "idp-2"
	a, rival := testRule("a", issuer, in("/x", "1")), testRule("rival", issuer, in("/x", "2"))
	other, stray := testRule("other", second, in("/x", "1")), testRule("stray", issuer, in("/x", "1"))
	mustSet(&stray, "net-2", "spec", "networkRef", "name")
	changed := func(u unstructured.Unstructured) unstructured.Unstructured {
		c := *u.DeepCopy()
		c.SetResourceVersion("2")
		return c
	}
	recreated := *a.DeepCopy()
	recreated.SetUID("uid-new")
	type list = []unstructured.Unstructured
	for name, tc := range map[string]struct {
		before, after list
		stable, out   string
	}{
		"nothing changed":             {list{a, rival, other}, list{a, rival, other}, "a rival other", ""},
		"one changed":                 {list{a, rival, other}, list{changed(a), rival, other}, "other", "a rival"},
		"one appeared":                {list{a, other}, list{a, rival, other}, "other", "a rival"},
		"one went":                    {list{a, rival, other}, list{a, other}, "a other", ""},
		"created again":               {list{a, other}, list{recreated, other}, "other", "a"},
		"another network's changed":   {list{a, stray}, list{a, changed(stray)}, "a stray", ""},
		"a rule for another issuer's": {list{a, other}, list{a, changed(other)}, "a", "other"},
	} {
		stable, out := StableRules(tc.before, tc.after, testRuleNetwork)
		var names, left []string
		for i := range stable {
			names = append(names, stable[i].GetName())
		}
		for _, v := range out {
			if v.Reason != RuleChangedDuringRead {
				t.Errorf("%s: %+v", name, v)
			}
			left = append(left, v.Name)
		}
		if strings.Join(names, " ") != tc.stable || strings.Join(left, " ") != tc.out {
			t.Errorf("%s: stable %v, left out %v; want %q and %q", name, names, left, tc.stable, tc.out)
		}
	}
}
