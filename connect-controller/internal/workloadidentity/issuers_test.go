package workloadidentity

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// testKeySet is RFC 7517's example P-256 public key.
const testKeySet = `{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",` +
	`"y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","kid":"1"}]}`

// issuerObject is a usable issuer, as its controller reports it.
func issuerObject(name string) unstructured.Unstructured {
	u := unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"oidc": map[string]any{"issuerUri": "https://idp.example.com"}},
		"status": map[string]any{
			"issuer":             "https://idp.example.com",
			"keySet":             testKeySet,
			"maxTokenLifetime":   "1h0m0s",
			"requiredClaims":     map[string]any{},
			"observedGeneration": int64(1),
			"conditions":         []any{map[string]any{"type": "Ready", "status": "True", "reason": "KeySetVerified"}},
		},
	}}
	u.SetName(name)
	u.SetGeneration(1)
	return u
}

func setReady(u *unstructured.Unstructured, status string) {
	mustSet(u, []any{map[string]any{"type": "Ready", "status": status}}, "status", "conditions")
}

// Each issuer is used or left out alone, on its own spec and status.
func TestSelect(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(u *unstructured.Unstructured)
		reason string
	}{
		"nothing":         {func(*unstructured.Unstructured) {}, ReasonUsable},
		"no spec":         {func(u *unstructured.Unstructured) { delete(u.Object, "spec") }, ReasonUsable},
		"plainly enabled": {func(u *unstructured.Unstructured) { mustSet(u, false, "spec", "disabled") }, ReasonUsable},
		"a domain not verified": {func(u *unstructured.Unstructured) {
			mustSet(u, []any{map[string]any{"type": "Ready", "status": "True"},
				map[string]any{"type": "DomainVerified", "status": "False"}}, "status", "conditions")
		}, ReasonUsable},
		"a status behind its spec":   {func(u *unstructured.Unstructured) { u.SetGeneration(2) }, ReasonLaggingStatusKept},
		"disabled":                   {func(u *unstructured.Unstructured) { mustSet(u, true, "spec", "disabled") }, ReasonDisabled},
		"disabled, not as a boolean": {func(u *unstructured.Unstructured) { mustSet(u, "false", "spec", "disabled") }, ReasonDisabled},
		"disabled, its status behind": {func(u *unstructured.Unstructured) {
			mustSet(u, true, "spec", "disabled")
			u.SetGeneration(2)
		}, ReasonDisabled},
		"deleting": {func(u *unstructured.Unstructured) {
			now := metav1.Now()
			u.SetDeletionTimestamp(&now)
		}, ReasonDeleting},
		"never reconciled": {func(u *unstructured.Unstructured) { delete(u.Object, "status") }, ReasonNotReady},
		"not ready":        {func(u *unstructured.Unstructured) { setReady(u, "False") }, ReasonNotReady},
		"ready unknown":    {func(u *unstructured.Unstructured) { setReady(u, "Unknown") }, ReasonNotReady},
		"no key set":       {func(u *unstructured.Unstructured) { mustSet(u, "", "status", "keySet") }, ReasonKeySetMissing},
		"a required claim that isn't text": {func(u *unstructured.Unstructured) {
			mustSet(u, map[string]any{"tenant": int64(1)}, "status", "requiredClaims")
		}, ReasonNonStringRequiredClaim},
		"required claims that aren't a map": {func(u *unstructured.Unstructured) {
			mustSet(u, "tenant", "status", "requiredClaims")
		}, ReasonNonStringRequiredClaim},
		// Longer than a day: the gateway would refuse the whole configuration.
		"what the gateway refuses": {func(u *unstructured.Unstructured) {
			mustSet(u, "25h0m0s", "status", "maxTokenLifetime")
		}, ReasonRefused},
	} {
		t.Run(name, func(t *testing.T) {
			u, other := issuerObject("idp"), issuerObject("other")
			mustSet(&other, "https://other.example.com", "status", "issuer")
			tc.change(&u)
			selected, verdicts := Select([]unstructured.Unstructured{u, other}, false)
			use := tc.reason == ReasonUsable || tc.reason == ReasonLaggingStatusKept
			if v := verdicts[0]; v.Reason != tc.reason || v.Use != use || (v.Detail != "") != (tc.reason == ReasonRefused) {
				t.Fatalf("verdict %+v, want %s", v, tc.reason)
			}
			if !verdicts[1].Use || len(selected) != map[bool]int{true: 2, false: 1}[use] {
				t.Fatalf("selected %+v, the other issuer %+v", selected, verdicts[1])
			}
			if use && selected[0].lagging != (tc.reason == ReasonLaggingStatusKept) {
				t.Fatalf("lagging %t", selected[0].lagging)
			}
			if selected, _ := Select([]unstructured.Unstructured{u, other}, true); len(selected) != 0 {
				t.Fatal("an issuer of a suspended project was selected")
			}
		})
	}
}

// Two usable issuers with one address are both left out; one that isn't usable
// is no twin.
func TestSelectLeavesOutIssuersThatShareAnAddress(t *testing.T) {
	a, b := issuerObject("a"), issuerObject("b")
	if selected, verdicts := Select([]unstructured.Unstructured{a, b}, false); len(selected) != 0 ||
		verdicts[0].Reason != ReasonDuplicateIssuer || verdicts[1].Reason != ReasonDuplicateIssuer {
		t.Fatalf("both usable: %+v", verdicts)
	}
	setReady(&b, "False")
	if selected, _ := Select([]unstructured.Unstructured{a, b}, false); len(selected) != 1 || selected[0].Name != "a" {
		t.Fatalf("one not ready: %+v", selected)
	}
}
