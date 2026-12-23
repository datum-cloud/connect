package workloadidentity

import (
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	galacticwi "go.datum.net/galactic/pkg/workloadidentity"
)

var testNetwork = Network{Namespace: "default", Name: "net", Location: "location-a", ProjectUID: "project-uid",
	Hosts:  []string{"b.gateway.example.com", "a.gateway.example.com", "a.gateway.example.com"},
	Prefix: "2001:db8:1::/48"}

var testRenderedAt = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

// usableIssuers returns a usable issuer (issuerObject) under each name,
// each as a network rule named for it compiles it.
func usableIssuers(t *testing.T, names ...string) []Issuer {
	t.Helper()
	var objects []unstructured.Unstructured
	for i, name := range names {
		u := issuerObject(name)
		if err := unstructured.SetNestedField(u.Object, "https://idp"+string(rune('a'+i))+".example.com",
			"status", "issuer"); err != nil {
			t.Fatal(err)
		}
		objects = append(objects, u)
	}
	selected, _ := Select(objects, false, testFresh)
	if len(selected) != len(names) {
		t.Fatalf("selected %d issuers, want %d", len(selected), len(names))
	}
	for i := range selected {
		selected[i].Rule = "NetworkAccessRule/" + selected[i].Name + "/uid-" + selected[i].Name
	}
	return selected
}

func TestRenderIsWhatTheGatewayLoads(t *testing.T) {
	issuers := usableIssuers(t, "second", "first")
	data, err := Render(testNetwork, issuers, 7, testRenderedAt)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := galacticwi.CheckConfiguration(data)
	if err != nil {
		t.Fatal(err)
	}
	wantAudiences := []string{"https://a.gateway.example.com/projects/project-uid",
		"https://b.gateway.example.com/projects/project-uid"}
	if summary.Revision != 7 || !slices.Equal(summary.Audiences, wantAudiences) {
		t.Fatalf("summary %+v", summary)
	}
	var c configuration
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if c.RenderedAt != "2026-12-17T10:00:00Z" || len(c.Rules) != 2 || c.Rules[0].Name != "NetworkAccessRule/first/uid-first" ||
		!slices.Equal(c.Rules[0].Grant.Routes, []string{testNetwork.Prefix}) {
		t.Fatalf("configuration %s", data)
	}
	if strings.Contains(string(data), `"network"`) {
		t.Fatal("the configuration names its network, which the cell adds")
	}
}

func TestRenderIsStable(t *testing.T) {
	issuers := usableIssuers(t, "first", "second")
	one, err := Render(testNetwork, issuers, 1, testRenderedAt)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Render(testNetwork, []Issuer{issuers[1], issuers[0]}, 1, testRenderedAt)
	if err != nil {
		t.Fatal(err)
	}
	if string(one) != string(two) {
		t.Fatalf("the issuers' order changed the bytes:\n%s\n%s", one, two)
	}
}

func TestRenderWithNoIssuersAdmitsNoOne(t *testing.T) {
	data, err := Render(testNetwork, nil, 2, testRenderedAt)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"issuers":[]`) || !strings.Contains(string(data), `"rules":[]`) {
		t.Fatalf("configuration %s", data)
	}
}

func TestRenderRefusesWhatTheGatewayWouldRefuse(t *testing.T) {
	issuers := usableIssuers(t, "first")
	noPrefix := testNetwork
	noPrefix.Prefix = ""
	noHosts := testNetwork
	noHosts.Hosts = nil
	for name, network := range map[string]Network{"NoPrefix": noPrefix, "NoHosts": noHosts} {
		if _, err := Render(network, issuers, 1, testRenderedAt); err == nil {
			t.Errorf("%s: Render accepted it", name)
		}
	}
	if _, err := Render(testNetwork, append(issuers, issuers[0]), 1, testRenderedAt); err == nil {
		t.Error("Render accepted one issuer listed twice")
	}
}

func TestCheckSize(t *testing.T) {
	if err := checkSize([]byte("ééé"), 3, 6); err != nil {
		t.Fatalf("three characters in six bytes refused against limits of three and six: %v", err)
	}
	if err := checkSize([]byte("éééé"), 3, 100); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("four characters against a limit of three: %v", err)
	}
	if err := checkSize([]byte("ééé"), 100, 5); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("six bytes against a limit of five: %v", err)
	}
}

// limitTo lowers Render's character limit so that the largest pair of
// issuers takes AdditionShare of it, so any two fit, as additions too, and no
// three do, until the test ends.
func limitTo(t *testing.T, issuers []Issuer) {
	t.Helper()
	largest := 0
	for i := range issuers {
		for j := i + 1; j < len(issuers); j++ {
			data, err := Render(testNetwork, []Issuer{issuers[i], issuers[j]}, math.MaxInt64, time.Unix(0, 0))
			if err != nil {
				t.Fatal(err)
			}
			largest = max(largest, len(data))
		}
	}
	saved := sizeLimits
	sizeLimits.characters = (largest*100 + AdditionShare - 1) / AdditionShare
	t.Cleanup(func() { sizeLimits = saved })
}

// Fit keeps the issuers a network's settings already list, then the others
// with the older rule first, each while the settings still fit, and
// leaves out the rest; with everything fitting, it keeps everything.
func TestFit(t *testing.T) {
	issuers := usableIssuers(t, "a", "b", "c", "d")
	all, left, err := Fit(testNetwork, issuers, func(Issuer) bool { return false })
	if err != nil || len(all) != 4 || len(left) != 0 {
		t.Fatalf("Fit under the real limits: %d kept, %d left out, %v", len(all), len(left), err)
	}
	limitTo(t, issuers)
	issuers[3].created = testRenderedAt.Add(-2 * time.Hour)
	issuers[0].created, issuers[1].created = testRenderedAt, testRenderedAt
	issuers[2].created = testRenderedAt.Add(-time.Hour)
	for name, tc := range map[string]struct {
		delivered map[string]bool
		kept      []string
	}{
		"older rule first":               {map[string]bool{}, []string{"d", "c"}},
		"delivered before older":         {map[string]bool{"a": true, "b": true}, []string{"a", "b"}},
		"one delivered, then the oldest": {map[string]bool{"b": true}, []string{"b", "d"}},
	} {
		kept, left, err := Fit(testNetwork, issuers, func(issuer Issuer) bool { return tc.delivered[issuer.Name] })
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var names []string
		for _, issuer := range kept {
			names = append(names, issuer.Name)
		}
		if !slices.Equal(names, tc.kept) || len(left) != 2 {
			t.Errorf("%s: kept %v and left out %d, want %v and 2", name, names, len(left), tc.kept)
		}
		data, err := Render(testNetwork, kept, math.MaxInt64, testRenderedAt)
		if err != nil || len(data) > sizeLimits.characters {
			t.Errorf("%s: what Fit kept renders %d bytes over the limit, or fails: %v", name, len(data), err)
		}
	}
}

func TestSameContent(t *testing.T) {
	issuers := usableIssuers(t, "first")
	base, err := Render(testNetwork, issuers, 1, testRenderedAt)
	if err != nil {
		t.Fatal(err)
	}
	restamped, err := Render(testNetwork, issuers, 2, testRenderedAt.Add(15*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	moved := testNetwork
	moved.Prefix = "2001:db8:2::/48"
	changed, err := Render(moved, issuers, 1, testRenderedAt)
	if err != nil {
		t.Fatal(err)
	}
	if same, err := SameContent(base, restamped); err != nil || !same {
		t.Fatalf("a new revision and stamp alone: same %t, err %v", same, err)
	}
	if same, err := SameContent(base, changed); err != nil || same {
		t.Fatalf("another prefix: same %t, err %v", same, err)
	}
}

func TestObjectName(t *testing.T) {
	name := ObjectName("project-a", "ns", "net", "location-a")
	if name != ObjectName("project-a", "ns", "net", "location-a") || len(name) != 35 || !strings.HasPrefix(name, "wi-") {
		t.Fatalf("name %q", name)
	}
	for _, other := range []string{ObjectName("project-a", "ns", "net", "location-b"),
		ObjectName("project-a", "ns", "net2", "location-a"), ObjectName("project-a", "ns2", "net", "location-a"),
		ObjectName("project-a", "ns", "netl", "ocation-a"), ObjectName("project-b", "ns", "net", "location-a"),
		ObjectName("project-an", "s", "net", "location-a")} {
		if other == name {
			t.Fatalf("%q names two networks", name)
		}
	}
}

// Issuers a network's settings don't list yet fill at most AdditionShare of
// the limits; those it lists may grow to the limits, as a key set grows while
// its keys rotate, so a rotation never pushes a listed issuer out.
func TestFitKeepsRoomForTheIssuersItLists(t *testing.T) {
	issuers := usableIssuers(t, "a", "b", "c")
	all, err := Render(testNetwork, issuers, math.MaxInt64, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	saved := sizeLimits
	sizeLimits.characters = len(all)
	t.Cleanup(func() { sizeLimits = saved })
	for name, tc := range map[string]struct {
		delivered []string
		kept      int
	}{
		"three additions at the limit":             {nil, 2},
		"three listed issuers at the limit":        {[]string{"a", "b", "c"}, 3},
		"two listed and one addition at the limit": {[]string{"a", "b"}, 2},
	} {
		kept, left, err := Fit(testNetwork, issuers, func(issuer Issuer) bool {
			return slices.Contains(tc.delivered, issuer.Name)
		})
		if err != nil || len(kept) != tc.kept || len(left) != 3-tc.kept {
			t.Errorf("%s: kept %d, left out %d, %v; want %d kept", name, len(kept), len(left), err, tc.kept)
		}
	}
}
