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

// testCluster is a cluster's own issuer.
const testCluster = "https://oidc.eks.us-west-2.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF"

// testRuleIssuer is a cluster's usable issuer, with a UID and required claims of
// its own.
func testRuleIssuer(t *testing.T, claims map[string]string) Issuer {
	t.Helper()
	u := issuerObject("idp")
	u.SetUID("uid-iss")
	mustSet(&u, testCluster, "status", "issuer")
	if err := unstructured.SetNestedStringMap(u.Object, claims, "status", "requiredClaims"); err != nil {
		t.Fatal(err)
	}
	selected, _ := Select([]unstructured.Unstructured{u}, false, testFresh)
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
		testRule("join", issuer, in("/sub", "cust-1"), in("/env", "a"))}, []Issuer{issuer}, nil, testRuleNetwork, nil)
	if len(compiled) != 1 || len(verdicts) != 1 || !verdicts[0].Compiled || verdicts[0].Reason != RuleAccepted ||
		verdicts[0].Generation != 2 || verdicts[0].UID != "uid-join" {
		t.Fatalf("compiled %d, verdicts %+v", len(compiled), verdicts)
	}
	want := map[string]string{"env": "a", "sub": "cust-1"}
	if got := requiredClaimsOf(t, compiled[0]); !maps.Equal(got, want) || !maps.Equal(compiled[0].Claims, want) {
		t.Fatalf("required claims %v (Claims %v), want %v", got, compiled[0].Claims, want)
	}
	if issuer.Claims["sub"] != "" {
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
		claims := []any{in("/sub", "v")}
		for i := range n - 1 {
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
			mustSet(u, []any{in("/sub", "a", "b")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"no value": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/sub")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"a value that isn't text": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/sub", int64(1))}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"another operator": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{map[string]any{"path": "/sub", "operator": "Exists"}}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"another operator, one value": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{map[string]any{"path": "/sub", "operator": "NotIn", "values": []any{"a"}}}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"a nested claim": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/a/b", "v")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"an escaped claim": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/a~1b", "v")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"one claim, two values": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/sub", "a"), in("/sub", "b")}, "spec", "claims")
		}, RuleUnsupportedClaims},
		"another value than the issuer's": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/sub", "v"), in("/env", "test")}, "spec", "claims")
		}, RuleConflictsWithIssuerClaims},
		"16 claims with the issuer's": {func(u *unstructured.Unstructured) { mustSet(u, many(15), "spec", "claims") }, RuleAccepted},
		"17 claims with the issuer's": {func(u *unstructured.Unstructured) { mustSet(u, many(16), "spec", "claims") }, RuleTooManyClaims},
		"a claim the gateway refuses": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{in("/sub", "v"), in("/iss", "v")}, "spec", "claims")
		}, RuleRefused},
	} {
		t.Run(name, func(t *testing.T) {
			issuer := testRuleIssuer(t, map[string]string{"env": "a"})
			u := testRule("join", issuer, in("/sub", "cust-1"))
			tc.change(&u)
			compiled, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, nil, testRuleNetwork, nil)
			if got := reasons(verdicts)["join"]; got != tc.reason || (len(compiled) == 1) != (tc.reason == RuleAccepted) {
				t.Fatalf("reason %q, %d compiled; want %q (%+v)", got, len(compiled), tc.reason, verdicts)
			}
			if tc.reason != RuleAccepted && tc.reason != RuleDeleting && verdicts[0].Detail == "" {
				t.Fatal("no explanation")
			}
		})
	}
}

// A rule on an issuer whose keys come from another address says what to change.
// Any other issuer left out is only said not to be usable.
func TestCompileRulesSaysWhyAnIssuersKeysDontCount(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	rules := []unstructured.Unstructured{testRule("join", issuer, in("/sub", "cust-1"))}
	for name, tc := range map[string]struct {
		change         func(u *unstructured.Unstructured)
		reason, detail string
	}{
		"asked for": {func(u *unstructured.Unstructured) {
			setKeySource(u, "ExplicitURL", "ExplicitURL", "https://keys.example.net/jwks")
		}, RuleUnsupportedKeySource, "set its spec.oidc.jwks.source to Discovery or Inline"},
		"published still": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Discovery", "ExplicitURL", "https://keys.example.net/jwks")
		}, RuleUnsupportedKeySource, "once keys from the source it names now replace them"},
		"not ready": {func(u *unstructured.Unstructured) { setReady(u, "False") }, RuleIssuerNotUsable, "not Ready"},
	} {
		t.Run(name, func(t *testing.T) {
			u := issuerObject("idp")
			tc.change(&u)
			usable, judged := Select([]unstructured.Unstructured{issuerObject("other"), u}, false, testFresh)
			compiled, verdicts := CompileRules(rules, usable, judged, testRuleNetwork, nil)
			if len(compiled) != 0 || len(verdicts) != 1 || verdicts[0].Reason != tc.reason ||
				!strings.HasPrefix(verdicts[0].Detail, "issuer idp") || !strings.Contains(verdicts[0].Detail, tc.detail) {
				t.Fatalf("%d compiled, %+v", len(compiled), verdicts)
			}
		})
	}
}

// A rule in another namespace, or naming another network, is another's: it
// neither compiles nor gets a verdict. A network being deleted takes none.
func TestCompileRulesTakesOnlyTheNetworksRules(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	elsewhere, other := testRule("elsewhere", issuer, in("/sub", "v")), testRule("other", issuer, in("/sub", "v"))
	elsewhere.SetNamespace("team")
	mustSet(&other, "net-2", "spec", "networkRef", "name")
	rules := []unstructured.Unstructured{elsewhere, other, testRule("join", issuer, in("/sub", "v"))}
	compiled, verdicts := CompileRules(rules, []Issuer{issuer}, nil, testRuleNetwork, nil)
	if len(compiled) != 1 || !maps.Equal(reasons(verdicts), map[string]string{"join": RuleAccepted}) {
		t.Fatalf("%d compiled, %+v", len(compiled), verdicts)
	}
	deleting := testRuleNetwork
	deleting.Deleting = true
	if compiled, verdicts := CompileRules(rules, []Issuer{issuer}, nil, deleting, nil); len(compiled) != 0 ||
		reasons(verdicts)["join"] != RuleNetworkDeleting {
		t.Fatalf("%d compiled into a network being deleted, %+v", len(compiled), verdicts)
	}
}

// Two rules for one issuer address admit no one, and say so. A rule that
// fails a check of its own is no contender.
func TestCompileRulesAdmitsNeitherOfTwoRulesForOneIssuer(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	a, b := testRule("a", issuer, in("/sub", "1")), testRule("b", issuer, in("/sub", "2"))
	b.SetCreationTimestamp(metav1.NewTime(ruleCreated.Add(time.Hour)))
	compiled, verdicts := CompileRules([]unstructured.Unstructured{a, b}, []Issuer{issuer}, nil, testRuleNetwork, nil)
	if len(compiled) != 0 || !maps.Equal(reasons(verdicts), map[string]string{"a": RuleConflicting, "b": RuleConflicting}) ||
		!strings.Contains(verdicts[0].Detail, "a, b") {
		t.Fatalf("%d compiled, %+v", len(compiled), verdicts)
	}
	mustSet(&b, true, "spec", "disabled")
	if compiled, verdicts = CompileRules([]unstructured.Unstructured{a, b}, []Issuer{issuer}, nil, testRuleNetwork,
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
			u := testRule("a", issuer, in("/sub", "1"))
			setAccepted(&u, tc.status, tc.reason, tc.generation)
			_, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, nil, testRuleNetwork, nil)
			if got := reasons(verdicts)["a"]; got != tc.want {
				t.Fatalf("reason %q, want %q", got, tc.want)
			}
		})
	}
	// Accepted in status admits no rule that fails a check.
	u := testRule("a", issuer, in("/sub", "1", "2"))
	setAccepted(&u, "True", RuleAccepted, 2)
	if compiled, _ := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, nil, testRuleNetwork, nil); len(compiled) != 0 {
		t.Fatal("a status let a rule in")
	}
	// A rule that fails a check of its own still says it is kept out over the
	// conflict: another reason would forget it.
	unusable := testRule("a", issuer, in("/sub", "1", "2"))
	setAccepted(&unusable, "False", RuleConflicting, 2)
	if _, verdicts := CompileRules([]unstructured.Unstructured{unusable}, []Issuer{issuer}, nil, testRuleNetwork, nil); reasons(verdicts)["a"] != RuleConflicting {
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
		rules := []unstructured.Unstructured{testRule("a", issuer, in("/sub", "1")), testRule("b", issuer, in("/sub", "2"))}
		for i := range rules {
			if recorded[i] {
				setAccepted(&rules[i], "False", RuleConflicting, 2)
			}
		}
		compiled, verdicts := CompileRules(rules, []Issuer{issuer}, nil, testRuleNetwork, nil)
		if len(compiled) != 0 || !maps.Equal(reasons(verdicts), map[string]string{"a": RuleConflicting, "b": RuleConflicting}) {
			t.Errorf("on record for %s: %d compiled, %v", name, len(compiled), reasons(verdicts))
		}
		// The other retired, one with nothing on record admits; one kept out doesn't.
		mustSet(&rules[0], true, "spec", "disabled")
		compiled, _ = CompileRules(rules, []Issuer{issuer}, nil, testRuleNetwork, nil)
		if (len(compiled) == 1) == recorded[1] {
			t.Errorf("on record for %s, a disabled: %d compiled", name, len(compiled))
		}
	}
}

// A rule kept out that couldn't admit here anyway, since it pins an earlier
// network of this name, counts against no other.
func TestCompileRulesIgnoresARuleKeptOutOfAnotherNetwork(t *testing.T) {
	issuer := testRuleIssuer(t, nil)
	earlier := testRule("a", issuer, in("/sub", "1"))
	mustSet(&earlier, "uid-net-old", "spec", "networkRef", "uid")
	setAccepted(&earlier, "False", RuleConflicting, 2)
	_, verdicts := CompileRules([]unstructured.Unstructured{earlier, testRule("b", issuer, in("/sub", "2"))},
		[]Issuer{issuer}, nil, testRuleNetwork, nil)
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
		rules = append(rules, testRule(fmt.Sprintf("r%03d-", i)+strings.Repeat("a", 248), issuer, in("/sub", "1")))
	}
	_, verdicts := CompileRules(rules, []Issuer{issuer}, nil, testRuleNetwork, nil)
	if n := len(verdicts[0].Detail); len(verdicts) != 140 || n > 2048 || !strings.Contains(verdicts[0].Detail, "140 rules") ||
		!strings.Contains(verdicts[0].Detail, "and 135 more") {
		t.Fatalf("%d verdicts, %d characters: %.200s", len(verdicts), n, verdicts[0].Detail)
	}
	_, verdicts = CompileRules(rules[:2], []Issuer{issuer}, nil, testRuleNetwork, nil)
	if strings.Contains(verdicts[0].Detail, "more") || !strings.Contains(verdicts[0].Detail, rules[1].GetName()) {
		t.Fatalf("two rules: %s", verdicts[0].Detail)
	}
}

// While an issuer's status is behind its spec, a rule keeps the access it is
// delivered with, and a new or edited one waits.
func TestCompileRulesAddsNothingOnALaggingIssuer(t *testing.T) {
	issuer := testRuleIssuer(t, map[string]string{"env": "a"})
	issuer.lagging = true
	u := testRule("join", issuer, in("/sub", "1"))
	name := GatewayRuleName("join", "uid-join")
	for state, tc := range map[string]struct {
		delivered DeliveredClaims
		want      string
	}{
		"not delivered":                  {nil, RuleIssuerStatusBehind},
		"delivered with the same claims": {DeliveredClaims{name: {"env": "a", "sub": "1"}}, RuleAccepted},
		"delivered with others":          {DeliveredClaims{name: {"env": "a", "sub": "2"}}, RuleIssuerStatusBehind},
		"another rule delivered":         {DeliveredClaims{"NetworkAccessRule/join/uid-old": {"env": "a", "sub": "1"}}, RuleIssuerStatusBehind},
	} {
		_, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, nil, testRuleNetwork, tc.delivered)
		if got := reasons(verdicts)["join"]; got != tc.want {
			t.Errorf("%s: reason %q, want %q", state, got, tc.want)
		}
	}
}

// A rule compiles only on an issuer known to sign for one customer, with an exact
// subject, or on a shared one, with a claim that names the customer. An address
// that only resembles such an issuer's is neither.
func TestCompileRulesNeedsAnIssuerOfOneCustomer(t *testing.T) {
	const (
		github = "https://token.actions.githubusercontent.com"
		aks    = "https://eastus.oic.prod-aks.azure.com/00000000-0000-0000-0000-000000000001/00000000-0000-0000-0000-000000000002/"
		gke    = "https://container.googleapis.com/v1/projects/example-project/locations/us-central1-a/clusters/example"
		okta   = "https://example.okta.com/oauth2/aus1a2B3c4D5e6F7g8H9"
		auth0  = "https://example.eu.auth0.com/"
		aws    = "https://00000000-0000-0000-0000-000000000003.tokens.sts.global.api.aws"
	)
	subject := in("/sub", "system:serviceaccount:default:app")
	for name, tc := range map[string]struct {
		address string
		claims  []any
		want    string
	}{
		"a shared issuer, its owner's ID": {github, []any{in("/repository_owner_id", "42"), in("/ref", "main")}, RuleAccepted},
		"a shared issuer, no such claim":  {github, []any{in("/repository", "acme/app")}, RuleSharedIssuerNeedsPin},
		"a shared issuer, its subject":    {github, []any{subject}, RuleSharedIssuerNeedsPin},
		"a shared issuer, an empty value": {github, []any{in("/repository_owner_id", "")}, RuleSharedIssuerNeedsPin},

		"Terraform in Europe, a branch":  {"https://app.eu.terraform.io", []any{in("/ref", "refs/heads/main")}, RuleSharedIssuerNeedsPin},
		"Terraform in Europe, its owner": {"https://app.eu.terraform.io", []any{in("/terraform_organization_id", "org-1")}, RuleAccepted},
		"Bitrise, a branch":              {"https://token.builds.bitrise.io", []any{in("/ref", "refs/heads/main")}, RuleSharedIssuerNeedsPin},
		"Bitrise, its workspace":         {"https://token.builds.bitrise.io", []any{in("/workspace_id", "1")}, RuleAccepted},

		"an EKS cluster":                {testCluster, []any{subject}, RuleAccepted},
		"an AKS cluster":                {aks, []any{subject}, RuleAccepted},
		"a GKE cluster":                 {gke, []any{subject}, RuleAccepted},
		"an Okta server":                {okta, []any{subject}, RuleAccepted},
		"an Auth0 tenant":               {auth0, []any{subject}, RuleAccepted},
		"an Auth0 tenant, no region":    {"https://example.auth0.com/", []any{subject}, RuleAccepted},
		"an AWS account":                {aws, []any{subject}, RuleAccepted},
		"a cluster, no subject":         {testCluster, []any{in("/namespace", "default")}, RuleIssuerNeedsSubject},
		"a cluster, an empty subject":   {testCluster, []any{in("/sub", "")}, RuleIssuerNeedsSubject},
		"an Okta server, only its app":  {okta, []any{in("/cid", "app-1")}, RuleIssuerNeedsSubject},
		"an Auth0 tenant, only its app": {auth0, []any{in("/client_id", "app-1")}, RuleIssuerNeedsSubject},
		"an AWS account, no subject":    {aws, []any{in("/env", "a")}, RuleIssuerNeedsSubject},
		"a cluster, the subject beside": {testCluster, []any{in("/env", "a"), subject}, RuleAccepted},

		"an issuer nobody listed":          {"https://idp.example.com", []any{subject}, RuleUnsupportedIssuer},
		"a listed one, a slash more":       {github + "/", []any{in("/repository_owner_id", "42")}, RuleUnsupportedIssuer},
		"a listed one, in capitals":        {"https://Token.Actions.GitHubUserContent.com", []any{in("/repository_owner_id", "42")}, RuleUnsupportedIssuer},
		"a listed one, with its port":      {github + ":443", []any{in("/repository_owner_id", "42")}, RuleUnsupportedIssuer},
		"an EKS address, a slash more":     {testCluster + "/", []any{subject}, RuleUnsupportedIssuer},
		"an EKS address, a path more":      {testCluster + "/x", []any{subject}, RuleUnsupportedIssuer},
		"an EKS address, a short ID":       {strings.TrimSuffix(testCluster, "F"), []any{subject}, RuleUnsupportedIssuer},
		"EKS's host alone":                 {"https://oidc.eks.us-west-2.amazonaws.com", []any{subject}, RuleUnsupportedIssuer},
		"an EKS address on another domain": {strings.Replace(testCluster, "amazonaws.com", "amazonaws.com.example.com", 1), []any{subject}, RuleUnsupportedIssuer},
		"an EKS address after another":     {"https://example.com/" + testCluster, []any{subject}, RuleUnsupportedIssuer},
		"an EKS address with a user":       {strings.Replace(testCluster, "https://", "https://user@", 1), []any{subject}, RuleUnsupportedIssuer},
		"an AKS address, no slash":         {strings.TrimSuffix(aks, "/"), []any{subject}, RuleUnsupportedIssuer},
		"an AKS tenant alone":              {strings.TrimSuffix(aks, "00000000-0000-0000-0000-000000000002/"), []any{subject}, RuleUnsupportedIssuer},
		"Okta's default server":            {"https://example.okta.com/oauth2/default", []any{subject}, RuleUnsupportedIssuer},
		"an Okta organization alone":       {"https://example.okta.com", []any{subject}, RuleUnsupportedIssuer},
		"an Okta server with no ID":        {"https://example.okta.com/oauth2/aus", []any{subject}, RuleUnsupportedIssuer},
		"an Okta server, a path more":      {okta + "/v1", []any{subject}, RuleUnsupportedIssuer},
		"an Okta server, a slash more":     {okta + "/", []any{subject}, RuleUnsupportedIssuer},
		"an Okta server, two labels":       {strings.Replace(okta, "example.", "a.example.", 1), []any{subject}, RuleUnsupportedIssuer},
		"an Okta server, own domain":       {strings.Replace(okta, "example.okta.com", "login.example.com", 1), []any{subject}, RuleUnsupportedIssuer},
		"an Okta server, another's domain": {strings.Replace(okta, "okta.com", "okta.com.example.com", 1), []any{subject}, RuleUnsupportedIssuer},
		"an Auth0 tenant, no slash":        {strings.TrimSuffix(auth0, "/"), []any{subject}, RuleUnsupportedIssuer},
		"an Auth0 tenant, no such region":  {"https://example.zz.auth0.com/", []any{subject}, RuleUnsupportedIssuer},
		"an Auth0 tenant, two labels":      {"https://a.example.eu.auth0.com/", []any{subject}, RuleUnsupportedIssuer},
		"an Auth0 tenant, own domain":      {"https://login.example.com/", []any{subject}, RuleUnsupportedIssuer},
		"Auth0's host alone":               {"https://auth0.com/", []any{subject}, RuleUnsupportedIssuer},
		"an AWS account, a slash more":     {aws + "/", []any{subject}, RuleUnsupportedIssuer},
		"an AWS account, two labels":       {strings.Replace(aws, "https://", "https://a.", 1), []any{subject}, RuleUnsupportedIssuer},
		"an AWS account, a bad label":      {"https://-a.tokens.sts.global.api.aws", []any{subject}, RuleUnsupportedIssuer},
		"a host like AWS's":                {strings.Replace(aws, "tokens.sts", "tokensxsts", 1), []any{subject}, RuleUnsupportedIssuer},
		"a shared provider nobody listed":  {"https://ai.jumpcloud.com", []any{subject}, RuleUnsupportedIssuer},
		"a private cluster":                {"https://kubernetes.default.svc.cluster.local", []any{subject}, RuleUnsupportedIssuer},
		"a GKE project alone":              {strings.TrimSuffix(gke, "/locations/us-central1-a/clusters/example"), []any{subject}, RuleUnsupportedIssuer},
	} {
		issuer := testRuleIssuer(t, nil)
		issuer.URL = tc.address
		u := testRule("join", issuer, tc.claims...)
		compiled, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, nil, testRuleNetwork, nil)
		if got := reasons(verdicts)["join"]; got != tc.want || (len(compiled) == 1) != (tc.want == RuleAccepted) {
			t.Errorf("%s: reason %q, %d compiled; want %q", name, got, len(compiled), tc.want)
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
		if _, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, nil, testRuleNetwork, nil); reasons(verdicts)["join"] != RuleSharedIssuerNeedsPin {
			t.Errorf("%s: a rule that pins no customer: %+v", address, verdicts)
		}
		for _, claim := range claims {
			u := testRule("join", issuer, in(claim, "42"))
			if compiled, verdicts := CompileRules([]unstructured.Unstructured{u}, []Issuer{issuer}, nil, testRuleNetwork, nil); len(compiled) != 1 {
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
