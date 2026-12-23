package workloadidentity

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// testKeySet is RFC 7517's example P-256 public key.
const testKeySet = `{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",` +
	`"y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","kid":"1"}]}`

// testFresh judges fetched keys at a fixed time.
var testFresh = Freshness{Now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), MaxAge: DefaultMaxKeyAge}

// issuerObject is a usable issuer, as its controller reports it.
func issuerObject(name string) unstructured.Unstructured {
	u := unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"oidc": map[string]any{
			"issuerUri": "https://idp.example.com", "jwks": map[string]any{"source": "Inline"}}},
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

// setKeySource says where u's keys come from: asked in its spec, recorded in its
// status with the URL they were fetched from, just now. An empty one is left as
// it is.
func setKeySource(u *unstructured.Unstructured, asked, recorded, url string) {
	for value, fields := range map[*string][]string{&asked: {"spec", "oidc", "jwks", "source"},
		&recorded: {"status", "keySetSource"}, &url: {"status", "jwksUri"}} {
		if *value != "" {
			mustSet(u, *value, fields...)
		}
	}
	if url != "" {
		setFetched(u, 0)
	}
}

// setFetched records that u's keys were last fetched age before testFresh.Now.
func setFetched(u *unstructured.Unstructured, age time.Duration) {
	mustSet(u, testFresh.Now.Add(-age).Format(time.RFC3339), "status", "lastFetchTime")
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
		"keys its discovery document names, on another host": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Discovery", "Discovery", "https://keys.example.net/jwks")
		}, ReasonUsable},
		"keys pasted in": {func(u *unstructured.Unstructured) { setKeySource(u, "Inline", "", "") }, ReasonUsable},
		// The API allows it, though its controller doesn't record it today.
		"keys pasted in, and recorded so": {func(u *unstructured.Unstructured) { setKeySource(u, "Inline", "Inline", "") }, ReasonUsable},
		"keys from another address": {func(u *unstructured.Unstructured) {
			setKeySource(u, "ExplicitURL", "ExplicitURL", "https://keys.example.net/jwks")
		}, ReasonUnsupportedKeySource},
		// Its source is what the project must change, so Ready isn't the reason.
		"keys from another address, not fetched": {func(u *unstructured.Unstructured) {
			setKeySource(u, "ExplicitURL", "", "")
			mustSet(u, "", "status", "keySet")
			setReady(u, "False")
		}, ReasonUnsupportedKeySource},
		// Until keys from the new source are fetched, status is the old one's.
		"changed to another address, its status behind": {func(u *unstructured.Unstructured) {
			setKeySource(u, "ExplicitURL", "Discovery", "https://idp.example.com/jwks")
			u.SetGeneration(2)
		}, ReasonUnsupportedKeySource},
		"changed from another address to discovery, its status behind": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Discovery", "ExplicitURL", "https://keys.example.net/jwks")
			u.SetGeneration(2)
		}, ReasonUnsupportedKeySource},
		"changed from another address to pasted keys, its status behind": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Inline", "ExplicitURL", "https://keys.example.net/jwks")
			u.SetGeneration(2)
		}, ReasonUnsupportedKeySource},
		"changed from discovery to pasted keys, its status behind": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Inline", "Discovery", "https://idp.example.com/jwks")
			u.SetGeneration(2)
		}, ReasonLaggingStatusKept},
		"changed from pasted keys to discovery, its status behind": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Discovery", "", "")
			u.SetGeneration(2)
		}, ReasonLaggingStatusKept},
		"keys from a URL, its source not recorded": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Discovery", "", "https://idp.example.com/jwks")
		}, ReasonUnsupportedKeySource},
		"a source that isn't known": {func(u *unstructured.Unstructured) { setKeySource(u, "DNS", "", "") }, ReasonUnsupportedKeySource},
		"a record that isn't known": {func(u *unstructured.Unstructured) { setKeySource(u, "", "DNS", "") }, ReasonUnsupportedKeySource},
		"a source that isn't text":  {func(u *unstructured.Unstructured) { mustSet(u, int64(1), "spec", "oidc", "jwks", "source") }, ReasonUnsupportedKeySource},
		"a record that isn't text":  {func(u *unstructured.Unstructured) { mustSet(u, true, "status", "keySetSource") }, ReasonUnsupportedKeySource},
		"a key URL that isn't text": {func(u *unstructured.Unstructured) { mustSet(u, int64(1), "status", "jwksUri") }, ReasonUnsupportedKeySource},
		"disabled, from an address": {func(u *unstructured.Unstructured) {
			setKeySource(u, "ExplicitURL", "", "")
			mustSet(u, true, "spec", "disabled")
		}, ReasonDisabled},
		// Longer than a day: the gateway would refuse the whole configuration.
		"what the gateway refuses": {func(u *unstructured.Unstructured) {
			mustSet(u, "25h0m0s", "status", "maxTokenLifetime")
		}, ReasonRefused},
	} {
		t.Run(name, func(t *testing.T) {
			u, other := issuerObject("idp"), issuerObject("other")
			mustSet(&other, "https://other.example.com", "status", "issuer")
			tc.change(&u)
			selected, verdicts := Select([]unstructured.Unstructured{u, other}, false, testFresh)
			use := tc.reason == ReasonUsable || tc.reason == ReasonLaggingStatusKept
			explained := tc.reason == ReasonRefused || tc.reason == ReasonUnsupportedKeySource || tc.reason == ReasonKeySetStale
			if v := verdicts[0]; v.Reason != tc.reason || v.Use != use || (v.Detail != "") != explained {
				t.Fatalf("verdict %+v, want %s", v, tc.reason)
			}
			if !verdicts[1].Use || len(selected) != map[bool]int{true: 2, false: 1}[use] {
				t.Fatalf("selected %+v, the other issuer %+v", selected, verdicts[1])
			}
			if use && selected[0].lagging != (tc.reason == ReasonLaggingStatusKept) {
				t.Fatalf("lagging %t", selected[0].lagging)
			}
			if selected, _ := Select([]unstructured.Unstructured{u, other}, true, testFresh); len(selected) != 0 {
				t.Fatal("an issuer of a suspended project was selected")
			}
		})
	}
}

// Fetched keys count for as long as Freshness says since they were last fetched,
// also under a status behind its spec. Pasted ones always do. A record that
// can't be right counts as neither.
func TestSelectLeavesOutStaleKeys(t *testing.T) {
	const url = "https://idp.example.com/jwks"
	fetched := func(age time.Duration) func(u *unstructured.Unstructured) {
		return func(u *unstructured.Unstructured) {
			setKeySource(u, "Discovery", "Discovery", url)
			setFetched(u, age)
		}
	}
	recorded := func(value any) func(u *unstructured.Unstructured) {
		return func(u *unstructured.Unstructured) {
			fetched(0)(u)
			mustSet(u, value, "status", "lastFetchTime")
		}
	}
	for name, tc := range map[string]struct {
		change func(u *unstructured.Unstructured)
		stale  bool
	}{
		"fetched a day ago":         {fetched(24 * time.Hour), false},
		"at the limit":              {fetched(DefaultMaxKeyAge), false},
		"past it":                   {fetched(DefaultMaxKeyAge + time.Second), true},
		"by a clock a minute ahead": {fetched(-fetchSkew), false},
		"by a clock further ahead":  {fetched(-fetchSkew - time.Second), true},
		"no time recorded": {func(u *unstructured.Unstructured) {
			fetched(0)(u)
			unstructured.RemoveNestedField(u.Object, "status", "lastFetchTime")
		}, true},
		"an empty time":               {recorded(""), true},
		"the zero time":               {recorded("0001-01-01T00:00:00Z"), true},
		"not a time":                  {recorded("yesterday"), true},
		"not text":                    {recorded(int64(1766491200)), true},
		"fetched, but not from where": {func(u *unstructured.Unstructured) { setKeySource(u, "Discovery", "Discovery", ""); setFetched(u, 0) }, true},
		"fetched, but not from where, now to be pasted in": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Inline", "Discovery", "")
			u.SetGeneration(2)
		}, true},
		// As an API that doesn't know the two fields would store it.
		"fetched, but status has neither from where nor how": {func(u *unstructured.Unstructured) { setKeySource(u, "Discovery", "", ""); setFetched(u, 0) }, true},
		"no source asked for, which means discovery": {func(u *unstructured.Unstructured) {
			unstructured.RemoveNestedField(u.Object, "spec", "oidc", "jwks", "source")
		}, true},
		"no spec":              {func(u *unstructured.Unstructured) { delete(u.Object, "spec") }, true},
		"pasted, long ago":     {func(u *unstructured.Unstructured) { setKeySource(u, "Inline", "", ""); setFetched(u, 1000*time.Hour) }, false},
		"pasted, with no time": {func(u *unstructured.Unstructured) { setKeySource(u, "Inline", "", "") }, false},
		"fetched, now to be pasted in": {func(u *unstructured.Unstructured) {
			fetched(DefaultMaxKeyAge + time.Second)(u)
			mustSet(u, "Inline", "spec", "oidc", "jwks", "source")
			u.SetGeneration(2)
		}, true},
		"pasted, now to be fetched": {func(u *unstructured.Unstructured) {
			setKeySource(u, "Discovery", "", "")
			setFetched(u, 1000*time.Hour)
			u.SetGeneration(2)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			u := issuerObject("idp")
			tc.change(&u)
			selected, verdicts := Select([]unstructured.Unstructured{u}, false, testFresh)
			if v := verdicts[0]; (len(selected) == 0) != tc.stale || (v.Reason == ReasonKeySetStale) != tc.stale || (v.Detail != "") != tc.stale {
				t.Fatalf("verdict %+v, want stale %t", v, tc.stale)
			}
		})
	}
}

// Two usable issuers with one address are both left out; one that isn't usable
// is no twin.
func TestSelectLeavesOutIssuersThatShareAnAddress(t *testing.T) {
	a, b := issuerObject("a"), issuerObject("b")
	if selected, verdicts := Select([]unstructured.Unstructured{a, b}, false, testFresh); len(selected) != 0 ||
		verdicts[0].Reason != ReasonDuplicateIssuer || verdicts[1].Reason != ReasonDuplicateIssuer {
		t.Fatalf("both usable: %+v", verdicts)
	}
	setReady(&b, "False")
	if selected, _ := Select([]unstructured.Unstructured{a, b}, false, testFresh); len(selected) != 1 || selected[0].Name != "a" {
		t.Fatalf("one not ready: %+v", selected)
	}
	setReady(&b, "True")
	setKeySource(&b, "ExplicitURL", "ExplicitURL", "https://keys.example.net/jwks")
	if selected, _ := Select([]unstructured.Unstructured{a, b}, false, testFresh); len(selected) != 1 || selected[0].Name != "a" {
		t.Fatalf("one with keys from another address: %+v", selected)
	}
	setKeySource(&b, "Discovery", "Discovery", "https://idp.example.com/jwks")
	setFetched(&b, DefaultMaxKeyAge+time.Second)
	if selected, _ := Select([]unstructured.Unstructured{a, b}, false, testFresh); len(selected) != 1 || selected[0].Name != "a" {
		t.Fatalf("one with stale keys: %+v", selected)
	}
}
