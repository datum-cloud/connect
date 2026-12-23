package workloadidentity

import (
	"context"
	"slices"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

var testRef = NetworkRef{Project: "project-a", Namespace: testNetwork.Namespace, Name: testNetwork.Name}

// watch is what a Writer's Names answers: by network, or that it isn't ready.
type watch struct {
	has   map[NetworkRef][]string
	ready bool
}

func (w *watch) names(_ context.Context, network NetworkRef) ([]string, bool) {
	return w.has[network], w.ready
}

func (f *hubFixture) known() []string {
	f.t.Helper()
	objects, err := f.w.networkObjects(context.Background(), testRef)
	if err != nil {
		f.t.Fatal(err)
	}
	var names []string
	for i := range objects {
		names = append(names, objects[i].GetName())
	}
	return names
}

func hubObjectNamed(name string, network NetworkRef) unstructured.Unstructured {
	u := unstructured.Unstructured{}
	u.SetName(name)
	u.SetAnnotations(map[string]string{AnnotationNetwork: network.Project + "/" + network.Namespace + "/" + network.Name + "/location-a"})
	return u
}

// What this writer has just created is found though the watch doesn't have it,
// and what the watch has is found though this writer didn't create it.
func TestNetworkObjectsAreFoundByName(t *testing.T) {
	f, w := newHubFixture(t), &watch{ready: true}
	f.w.Names = w.names
	name := f.write(testTarget(t, "idp")).Name
	if got := f.known(); !slices.Equal(got, []string{name}) {
		t.Fatalf("just created: %v", got)
	}
	w.has = map[NetworkRef][]string{testRef: {name, "wi-gone"}}
	f.w.noted = nil
	if got := f.known(); !slices.Equal(got, []string{name}) {
		t.Fatalf("from the watch, with one that is gone: %v", got)
	}
	w.has = nil
	if got := f.known(); got != nil {
		t.Fatalf("known to neither: %v", got)
	}
	w.ready = false
	if got := f.known(); !slices.Equal(got, []string{name}) {
		t.Fatalf("with a watch that isn't ready: %v", got)
	}
}

// An object the watch gets while a check asks for the network's names is found:
// the sweep forgets it at that moment, since the watch has it.
func TestNamesFindsWhatTheWatchGetsMeanwhile(t *testing.T) {
	f, w := newHubFixture(t), &watch{ready: true, has: map[NetworkRef][]string{}}
	f.w.Names = w.names
	f.w.note(testRef, "a", testRenderedAt.Add(-time.Hour))
	f.w.Names = func(ctx context.Context, network NetworkRef) ([]string, bool) {
		names, ready := w.names(ctx, network)
		if len(names) == 0 {
			// Just after this answer.
			f.w.Names = w.names
			w.has[testRef] = []string{"a"}
			f.w.Observe(ctx, testRenderedAt, []unstructured.Unstructured{hubObjectNamed("a", testRef)})
		}
		return names, ready
	}
	if names, ready := f.w.names(context.Background(), testRef); !ready || !slices.Equal(names, []string{"a"}) {
		t.Fatalf("%v, %t", names, ready)
	}
}

// A listing adds what the watch lacks, once, and forgets only what it could have
// had: a name noted before it began.
func TestObserve(t *testing.T) {
	began := testRenderedAt
	other := NetworkRef{Project: "project-b", Namespace: "default", Name: "net"}
	for name, tc := range map[string]struct {
		noted    map[string]time.Time
		watched  []string
		listed   []string
		notReady bool
		unknown  bool
		after    []string
	}{
		"the watch has it":                  {listed: []string{"a"}, watched: []string{"a"}},
		"nothing has it":                    {listed: []string{"a"}, unknown: true, after: []string{"a"}},
		"noted earlier, the watch lacks it": {listed: []string{"a"}, noted: map[string]time.Time{"a": began.Add(-time.Hour)}, after: []string{"a"}},
		"noted earlier, the watch has it":   {listed: []string{"a"}, watched: []string{"a"}, noted: map[string]time.Time{"a": began.Add(-time.Hour)}},
		"noted earlier, gone":               {noted: map[string]time.Time{"a": began.Add(-time.Second)}},
		"noted as the listing ran":          {noted: map[string]time.Time{"a": began.Add(time.Second)}, after: []string{"a"}},
		"one known, one not":                {listed: []string{"a", "b"}, watched: []string{"a"}, unknown: true, after: []string{"b"}},
		"the watch isn't ready":             {listed: []string{"a"}, notReady: true},
	} {
		t.Run(name, func(t *testing.T) {
			f, w := newHubFixture(t), &watch{ready: !tc.notReady, has: map[NetworkRef][]string{testRef: tc.watched, other: {"z"}}}
			f.w.Names = w.names
			for name, since := range tc.noted {
				f.w.note(testRef, name, since)
			}
			objects := []unstructured.Unstructured{hubObjectNamed("z", other), {}}
			for _, name := range tc.listed {
				objects = append(objects, hubObjectNamed(name, testRef))
			}
			if got := f.w.Observe(context.Background(), began, objects); (len(got) == 1 && got[0] == testRef) != tc.unknown || len(got) > 1 {
				t.Fatalf("unknown: %v", got)
			}
			var after []string
			for name := range f.w.noted[testRef] {
				after = append(after, name)
			}
			if slices.Sort(after); !slices.Equal(after, tc.after) {
				t.Fatalf("noted after: %v, want %v", after, tc.after)
			}
			if got := f.w.Observe(context.Background(), began.Add(time.Minute), objects); len(got) != 0 {
				t.Fatalf("unknown again: %v", got)
			}
		})
	}
}

// Only a rule of the network on an issuer whose status is behind relies on what
// is delivered.
func TestReliesOnDelivered(t *testing.T) {
	current, behind := testRuleIssuer(t, nil), testRuleIssuer(t, nil)
	behind.Name, behind.lagging = "behind", true
	issuers := []Issuer{current, behind}
	on := func(issuer Issuer, network string) unstructured.Unstructured {
		u := testRule("join", issuer, in("/sub", "app"))
		mustSet(&u, network, "spec", "networkRef", "name")
		return u
	}
	for name, tc := range map[string]struct {
		rules []unstructured.Unstructured
		want  bool
	}{
		"no rule":                  {nil, false},
		"an issuer up to date":     {[]unstructured.Unstructured{on(current, testRuleNetwork.Name)}, false},
		"another network's":        {[]unstructured.Unstructured{on(behind, "other")}, false},
		"one behind, among others": {[]unstructured.Unstructured{on(current, testRuleNetwork.Name), on(behind, testRuleNetwork.Name)}, true},
	} {
		if got := ReliesOnDelivered(tc.rules, issuers, testRuleNetwork); got != tc.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}
