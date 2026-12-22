package workloadidentity

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	keyOne = `{"kty":"OKP","crv":"Ed25519","kid":"1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`
	keyTwo = `{"kty":"OKP","crv":"Ed25519","kid":"2","x":"PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw"}`
	// keyOneAgain is keyOne with its members in another order.
	keyOneAgain = `{"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"1","crv":"Ed25519","kty":"OKP"}`
)

// issuerWith is a usable issuer whose entry holds members over its own.
func issuerWith(t *testing.T, claims map[string]string, members map[string]string) Issuer {
	t.Helper()
	issuer := testRuleIssuer(t, claims)
	entry := map[string]json.RawMessage{}
	if err := json.Unmarshal(issuer.Entry, &entry); err != nil {
		t.Fatal(err)
	}
	for name, value := range members {
		entry[name] = json.RawMessage(value)
	}
	data, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	issuer.Entry = data
	return issuer
}

// With the network unreadable, only what its project's issuers no longer
// allow is withdrawn. Nothing is added, and the stamp stays.
func TestReduceOnlyWithdraws(t *testing.T) {
	both := map[string]string{"keys": `{"keys":[` + keyOne + `,` + keyTwo + `]}`, "maxTokenLifetimeSeconds": "3600",
		"deviceCredentialMaxLifetimeSeconds": "7200"}
	with := func(name, value string) map[string]string {
		members := map[string]string{}
		for k, v := range both {
			members[k] = v
		}
		if value == "" {
			delete(members, name)
		} else {
			members[name] = value
		}
		return members
	}
	env := map[string]string{"env": "a"}
	for name, tc := range map[string]struct {
		now func(t *testing.T) []Issuer
		// kept is whether the issuer stays, and keys the key IDs left.
		kept    bool
		changed bool
		keys    string
	}{
		"nothing changed": {func(t *testing.T) []Issuer { return []Issuer{issuerWith(t, env, both)} }, true, false, "1 2"},
		"the issuer gone": {func(*testing.T) []Issuer { return nil }, false, true, ""},
		"another issuer at its address": {func(t *testing.T) []Issuer {
			issuer := issuerWith(t, env, both)
			issuer.UID = "uid-new"
			return []Issuer{issuer}
		}, false, true, ""},
		"another address": {func(t *testing.T) []Issuer {
			issuer := issuerWith(t, env, both)
			issuer.URL = "https://other.example.com"
			return []Issuer{issuer}
		}, false, true, ""},
		"a key removed": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, env, with("keys", `{"keys":[`+keyTwo+`]}`))}
		}, true, true, "2"},
		"a key removed and another added": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, env, with("keys", `{"keys":[`+keyTwo+`,`+strings.ReplaceAll(keyOne, `"kid":"1"`, `"kid":"3"`)+`]}`))}
		}, true, true, "2"},
		"a key added": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, env, with("keys", `{"keys":[`+keyOneAgain+`,`+keyTwo+`,`+strings.ReplaceAll(keyOne, `"kid":"1"`, `"kid":"3"`)+`]}`))}
		}, true, false, "1 2"},
		"every key replaced": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, env, with("keys", `{"keys":[`+strings.ReplaceAll(keyOne, `"kid":"1"`, `"kid":"3"`)+`]}`))}
		}, false, true, ""},
		"its claims loosened": {func(t *testing.T) []Issuer { return []Issuer{issuerWith(t, nil, both)} }, true, false, "1 2"},
		"its claims tightened": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, map[string]string{"env": "a", "team": "a"}, both)}
		}, false, true, ""},
		"a claim's value changed": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, map[string]string{"env": "test"}, both)}
		}, false, true, ""},
		"a shorter lifetime": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, env, with("maxTokenLifetimeSeconds", "600"))}
		}, false, true, ""},
		"a longer lifetime": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, env, with("maxTokenLifetimeSeconds", "7200"))}
		}, true, false, "1 2"},
		"devices no longer accepted": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, env, with("deviceCredentialMaxLifetimeSeconds", ""))}
		}, false, true, ""},
		"devices for less long": {func(t *testing.T) []Issuer {
			return []Issuer{issuerWith(t, env, with("deviceCredentialMaxLifetimeSeconds", "3600"))}
		}, false, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newHubFixture(t)
			target := testTarget(t)
			delivered := issuerWith(t, map[string]string{"env": "a", "tenant_id": "1"}, both)
			delivered.Rule = "NetworkAccessRule/join/uid-join"
			target.Issuers = []Issuer{delivered}
			object := f.write(target).Name
			before, _, stamp := f.delivered(object)
			f.now = f.now.Add(RefreshAfter * 2)
			changed, err := f.w.Reduce(context.Background(), "project-a", "default", "net",
				Allowed{Issuers: tc.now(t), RulesUnread: true}, nil)
			if err != nil || (len(changed) == 1) != tc.changed {
				t.Fatalf("changed %v (%v), want %t", changed, err, tc.changed)
			}
			after, revision, restamp := f.delivered(object)
			if want := int64(1); revision != want+map[bool]int64{true: 1}[tc.changed] || restamp != stamp {
				t.Fatalf("revision %d, stamped %s; was stamped %s", revision, restamp, stamp)
			}
			if !tc.changed && after.GetResourceVersion() != before.GetResourceVersion() {
				t.Fatal("written with nothing withdrawn")
			}
			settings, err := settingsOf(after)
			if err != nil || (len(settings.Issuers) == 1) != tc.kept || (len(settings.Rules) == 1) != tc.kept ||
				len(settings.Audiences) != 2 {
				t.Fatalf("settings %+v (%v)", settings, err)
			}
			if !tc.kept {
				return
			}
			var entry deliveredIssuer
			if err := json.Unmarshal(settings.Issuers[0], &entry); err != nil {
				t.Fatal(err)
			}
			keys, _ := keysOf(entry.Keys)
			var ids []string
			for _, key := range keys {
				var member struct {
					ID string `json:"kid"`
				}
				_ = json.Unmarshal(key, &member)
				ids = append(ids, member.ID)
			}
			if strings.Join(ids, " ") != tc.keys || entry.RequiredClaims["tenant_id"] != "1" || entry.RequiredClaims["env"] != "a" {
				t.Fatalf("keys %v, claims %v", ids, entry.RequiredClaims)
			}
		})
	}
}

// With rules read, an entry stays only under a rule that still admits, and
// requires no claim the settings don't; issuers that can't be read take nothing
// away. Settings that can't be read, or that were just written, are left alone,
// and hold back no others.
func TestReduceByRules(t *testing.T) {
	const name = "NetworkAccessRule/join/uid-join"
	for what, tc := range map[string]struct {
		rules map[string]map[string]string
		kept  bool
	}{
		"the rule admits":          {map[string]map[string]string{name: {"tenant_id": "1"}}, true},
		"it asks for less":         {map[string]map[string]string{name: {}}, true},
		"it asks for more":         {map[string]map[string]string{name: {"tenant_id": "1", "env": "a"}}, false},
		"it asks for another":      {map[string]map[string]string{name: {"tenant_id": "2"}}, false},
		"no rule admits":           {nil, false},
		"another rule of the name": {map[string]map[string]string{"NetworkAccessRule/join/uid-new": {"tenant_id": "1"}}, false},
	} {
		t.Run(what, func(t *testing.T) {
			f := newHubFixture(t)
			target := testTarget(t)
			delivered := issuerWith(t, map[string]string{"tenant_id": "1"}, nil)
			delivered.Rule = name
			target.Issuers = []Issuer{delivered}
			object := f.write(target).Name
			target.Network.Location = "broken"
			broken, _, _ := f.delivered(f.write(target).Name)
			mustSet(broken, "{", "spec", "configuration")
			if err := f.hub.Update(context.Background(), broken); err != nil {
				t.Fatal(err)
			}
			allowed := Allowed{Rules: tc.rules, IssuersUnread: true}
			if changed, _ := f.w.Reduce(context.Background(), "project-a", "default", "net", allowed, map[string]bool{object: true}); len(changed) != 0 {
				t.Fatalf("reduced what was just written: %v", changed)
			}
			changed, err := f.w.Reduce(context.Background(), "project-a", "default", "net", allowed, nil)
			if err == nil || (len(changed) == 1) == tc.kept {
				t.Fatalf("changed %v (%v), want kept %t and the broken object reported", changed, err, tc.kept)
			}
			u, _, _ := f.delivered(object)
			settings, err := settingsOf(u)
			if err != nil || (len(settings.Rules) == 1) != tc.kept || (len(settings.Issuers) == 1) != tc.kept {
				t.Fatalf("settings %+v (%v)", settings, err)
			}
			if claims, err := f.w.Delivered(context.Background(), "project-a", "default", "net"); err != nil || (len(claims) == 1) != tc.kept {
				t.Fatalf("beside a broken object, delivered %v (%v)", claims, err)
			}
		})
	}
}

// Settings are settled once no session admitted under them can be left.
func TestSettled(t *testing.T) {
	f := newHubFixture(t)
	u, _, _ := f.delivered(f.write(testTarget(t, "a")).Name)
	if Settled(u, testRenderedAt.Add(SettledAfter-time.Second)) || !Settled(u, testRenderedAt.Add(SettledAfter)) {
		t.Fatal("not settled 26 hours after its stamp")
	}
	// The longest a session can last: admitted an hour after the stamp, with a
	// day-long token issued 30 s ahead of the cell's clock.
	if longest := time.Hour + 30*time.Second + 24*time.Hour; SettledAfter < longest+30*time.Minute {
		t.Fatalf("%s leaves no margin over the %s a session can last", SettledAfter, longest)
	}
	mustSet(u, "{", "spec", "configuration")
	if Settled(u, testRenderedAt.Add(2*SettledAfter)) {
		t.Fatal("settings that can't be read count as settled")
	}
}

// Only the network's own objects are reduced, at every Location, and one
// being revoked is left alone.
func TestReduceKeepsToTheNetwork(t *testing.T) {
	f := newHubFixture(t)
	names := map[string]string{}
	for key, change := range map[string]func(target *Target){
		"here": func(*Target) {}, "there": func(target *Target) { target.Network.Location = "location-b" },
		"revoked":           func(target *Target) { target.Network.Location = "location-c" },
		"another project":   func(target *Target) { target.Project = "project-b" },
		"another namespace": func(target *Target) { target.Network.Namespace = "team" },
		"another network":   func(target *Target) { target.Network.Name = "net-2" },
	} {
		target := testTarget(t)
		issuer := testRuleIssuer(t, nil)
		issuer.Rule = "NetworkAccessRule/join/uid"
		target.Issuers = []Issuer{issuer}
		change(&target)
		names[key] = f.write(target).Name
	}
	if _, err := f.w.Revoke(context.Background(), names["revoked"], nil); err != nil {
		t.Fatal(err)
	}
	changed, err := f.w.Reduce(context.Background(), "project-a", "default", "net", Allowed{Issuers: nil, RulesUnread: true}, nil)
	if err != nil || len(changed) != 2 {
		t.Fatalf("changed %v (%v)", changed, err)
	}
	for key, name := range names {
		u, _, _ := f.delivered(name)
		settings, err := settingsOf(u)
		if err != nil || (len(settings.Rules) == 0) != (key == "here" || key == "there") {
			t.Errorf("%s: %+v (%v)", key, settings, err)
		}
		if enabled, _, _ := unstructured.NestedBool(u.Object, "spec", "enabled"); enabled == (key == "revoked") {
			t.Errorf("%s: enabled %t", key, enabled)
		}
	}
}

// Delivered reads back each gateway rule's claims, and leaves out one that
// two Locations deliver differently.
func TestDelivered(t *testing.T) {
	f := newHubFixture(t)
	deliver := func(location, rule string, claims map[string]string) {
		target := testTarget(t)
		target.Network.Location = location
		issuer, err := withClaims(testRuleIssuer(t, nil), claims)
		if err != nil {
			t.Fatal(err)
		}
		issuer.Rule = rule
		target.Issuers = []Issuer{issuer}
		f.write(target)
	}
	deliver("location-a", "same", map[string]string{"a": "1"})
	deliver("location-b", "same", map[string]string{"a": "1"})
	got, err := f.w.Delivered(context.Background(), "project-a", "default", "net")
	if err != nil || len(got) != 1 || got["same"]["a"] != "1" {
		t.Fatalf("delivered %v (%v)", got, err)
	}
	deliver("location-c", "same", map[string]string{"a": "2"})
	if got, err = f.w.Delivered(context.Background(), "project-a", "default", "net"); err != nil || len(got) != 0 {
		t.Fatalf("delivered %v (%v), want nothing for a rule delivered two ways", got, err)
	}
}
