package binding

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

const placementsPath = connectBase + "connectgatewayplacements"

// placement is a ConnectGatewayPlacement of gateway in location.
func placement(gateway, location, hostname string, ready bool) object {
	status := "False"
	if ready {
		status = "True"
	}
	return object{
		"metadata": object{"name": gateway + "-" + location, "generation": 1, "labels": object{gatewayLabel: gateway}},
		"spec":     object{"gatewayRef": gateway, "locationRef": location},
		"status": object{
			"hostname":   hostname,
			"conditions": []any{object{"type": "Ready", "status": status, "observedGeneration": 1}},
		},
	}
}

func (f *fakeCluster) putPlacement(p object) {
	f.put(placementsPath+"/"+p["metadata"].(object)["name"].(string), p)
}

func host(location string) string { return "gw-" + location + ".example.test" }

// nearTwo puts ready placements of gw-managed in two locations.
func nearTwo(f *fakeCluster) {
	f.putPlacement(placement("gw-managed", "region-one", host("region-one"), true))
	f.putPlacement(placement("gw-managed", "region-two", host("region-two"), true))
}

func withProbes(w *Writer, times script) *fakeNetwork {
	n := &fakeNetwork{times: times}
	w.prober = testProber(n)
	return n
}

func bindingSpecOf(f *fakeCluster) object {
	obj := f.get(bindingsPath + "/" + bindingName())
	if obj == nil {
		return nil
	}
	return obj["spec"].(object)
}

func patches(f *fakeCluster) []string {
	var out []string
	for _, r := range f.writes() {
		if strings.HasPrefix(r, http.MethodPatch) {
			out = append(out, r)
		}
	}
	return out
}

func existingBinding(location string) object {
	spec := object{"networkRef": writerNetwork, "gatewayRef": "gw-managed", "connectorRef": writerConnector}
	if location != "" {
		spec["preferredLocation"] = location
	}
	return object{"metadata": object{"name": bindingName()}, "spec": spec}
}

func TestEnsureBindingPrefersTheNearestLocation(t *testing.T) {
	ctx := context.Background()

	t.Run("a new binding is created with the nearest ready location of its gateway", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		// None of these may be probed, though each is the fastest.
		f.putPlacement(placement("gw-managed", "region-three", host("region-three"), false))
		f.putPlacement(placement("other-gw", "region-four", host("region-four"), true))
		f.putPlacement(placement("gw-managed", "region-five", "", true))
		w := newWriter(t, server, nil)
		n := withProbes(w, script{
			host("region-one"): {ms(80)}, host("region-two"): {ms(20)},
			host("region-three"): {ms(1)}, host("region-four"): {ms(1)}, host("region-five"): {ms(1)},
		})

		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil {
			t.Fatal(err)
		}
		if got := bindingSpecOf(f)["preferredLocation"]; got != "region-two" {
			t.Errorf("preferredLocation = %v, want region-two", got)
		}
		if joined.PreferredLocation != "region-two" || !joined.Created {
			t.Errorf("joined %+v", joined)
		}
		hosts := n.hosts()
		slices.Sort(hosts)
		if want := []string{host("region-one"), host("region-two")}; !slices.Equal(hosts, want) {
			t.Errorf("probed %v, want %v", hosts, want)
		}
		if got := patches(f); len(got) != 0 {
			t.Errorf("patched a binding it created: %v", got)
		}
	})

	t.Run("with nothing to measure the binding is created without a preference", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		w := newWriter(t, server, nil)
		n := withProbes(w, nil)
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if _, ok := bindingSpecOf(f)["preferredLocation"]; ok {
			t.Errorf("spec %v holds a preference", bindingSpecOf(f))
		}
		if len(n.hosts()) != 0 {
			t.Errorf("probed %v", n.hosts())
		}
	})

	t.Run("a single ready location that answers is preferred", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.putPlacement(placement("gw-managed", "region-one", host("region-one"), true))
		w := newWriter(t, server, nil)
		n := withProbes(w, script{host("region-one"): {ms(8)}})
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := bindingSpecOf(f)["preferredLocation"]; got != "region-one" || len(n.hosts()) == 0 {
			t.Errorf("preferredLocation %v, probed %v", got, n.hosts())
		}
	})

	t.Run("a single ready location that cannot be reached is not preferred", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.putPlacement(placement("gw-managed", "region-one", host("region-one"), true))
		w := newWriter(t, server, nil)
		withProbes(w, script{host("region-one"): {-1}})
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got, ok := bindingSpecOf(f)["preferredLocation"]; ok {
			t.Errorf("preferredLocation %v was set for a location that does not answer", got)
		}
	})

	t.Run("probes that all fail leave no preference", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		w := newWriter(t, server, nil)
		withProbes(w, script{host("region-one"): {-1}, host("region-two"): {-1}})
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if _, ok := bindingSpecOf(f)["preferredLocation"]; ok {
			t.Error("a preference was set though nothing was measured")
		}
	})
}

func TestEnsureBindingUpdatesAnExistingBinding(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, current string) (*Writer, *fakeCluster) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		f.put(bindingsPath+"/"+bindingName(), existingBinding(current))
		f.put(connectorsPath+"/"+writerConnector, ownConnector())
		return newWriter(t, server, nil), f
	}
	times := script{host("region-one"): {ms(90)}, host("region-two"): {ms(20)}}

	t.Run("a different nearest location is patched in with the resourceVersion", func(t *testing.T) {
		w, f := setup(t, "region-one")
		withProbes(w, times)
		before := f.get(bindingsPath + "/" + bindingName())["metadata"].(object)["resourceVersion"]
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil {
			t.Fatal(err)
		}
		if got := patches(f); !slices.Equal(got, []string{"PATCH " + bindingsPath + "/" + bindingName()}) {
			t.Fatalf("patches %q", got)
		}
		if !slices.Equal(f.patchTypes, []string{"application/merge-patch+json"}) {
			t.Errorf("content types %q", f.patchTypes)
		}
		want := object{"metadata": object{"resourceVersion": before}, "spec": object{"preferredLocation": "region-two"}}
		if got := f.lastBody(); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("patch body %v, want %v", got, want)
		}
		if got := bindingSpecOf(f)["preferredLocation"]; got != "region-two" || joined.PreferredLocation != "region-two" || joined.Created {
			t.Errorf("spec %v, joined %+v", got, joined)
		}
		// Nothing but the preference was written: the immutable fields stay.
		spec := bindingSpecOf(f)
		if spec["gatewayRef"] != "gw-managed" || spec["connectorRef"] != writerConnector || spec["networkRef"] != writerNetwork {
			t.Errorf("spec %v", spec)
		}
	})

	t.Run("a binding with no preference gets one", func(t *testing.T) {
		w, f := setup(t, "")
		withProbes(w, times)
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := bindingSpecOf(f)["preferredLocation"]; got != "region-two" {
			t.Errorf("preferredLocation = %v", got)
		}
	})

	t.Run("an equal preference is not written again", func(t *testing.T) {
		w, f := setup(t, "region-two")
		withProbes(w, times)
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := f.writes(); len(got) != 0 {
			t.Errorf("writes %q", got)
		}
	})

	t.Run("a current location within the margin is kept", func(t *testing.T) {
		w, f := setup(t, "region-one")
		withProbes(w, script{host("region-one"): {ms(25)}, host("region-two"): {ms(20)}})
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := f.writes(); len(got) != 0 {
			t.Errorf("writes %q", got)
		}
	})

	t.Run("no measurement leaves the preference as it is", func(t *testing.T) {
		w, f := setup(t, "region-one")
		withProbes(w, script{host("region-one"): {-1}, host("region-two"): {-1}})
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil {
			t.Fatal(err)
		}
		if got := f.writes(); len(got) != 0 || joined.PreferredLocation != "region-one" {
			t.Errorf("writes %q, joined %+v", got, joined)
		}
	})

	t.Run("a refused patch does not fail the join", func(t *testing.T) {
		for _, status := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusInternalServerError} {
			w, f := setup(t, "region-one")
			withProbes(w, times)
			f.refuse["PATCH "+bindingsPath+"/"+bindingName()] = refusalAnswer{status: status, body: validationError}
			joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
			if err != nil {
				t.Errorf("HTTP %d: EnsureBinding: %v", status, err)
				continue
			}
			if got := bindingSpecOf(f)["preferredLocation"]; got != "region-one" || joined.PreferredLocation != "region-one" {
				t.Errorf("HTTP %d: spec %v, joined %+v", status, got, joined)
			}
		}
	})

	t.Run("a conflict is read again and retried once", func(t *testing.T) {
		w, f := setup(t, "region-one")
		withProbes(w, times)
		f.patchConflicts = 1
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := len(patches(f)); got != 2 {
			t.Fatalf("%d patches, want 2", got)
		}
		if got := bindingSpecOf(f)["preferredLocation"]; got != "region-two" {
			t.Errorf("preferredLocation = %v", got)
		}
		// The retry carries the resourceVersion read after the conflict.
		first, retry := f.bodies[len(f.bodies)-2], f.bodies[len(f.bodies)-1]
		sentFirst := first["metadata"].(map[string]any)["resourceVersion"]
		sentRetry := retry["metadata"].(map[string]any)["resourceVersion"]
		if sentFirst == nil || sentRetry == nil || sentFirst == sentRetry {
			t.Errorf("resourceVersions sent: %v then %v", sentFirst, sentRetry)
		}
	})

	t.Run("a second conflict is not retried and does not fail the join", func(t *testing.T) {
		w, f := setup(t, "region-one")
		withProbes(w, times)
		f.patchConflicts = 5
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := len(patches(f)); got != 2 {
			t.Errorf("%d patches, want 2", got)
		}
		if got := bindingSpecOf(f)["preferredLocation"]; got != "region-one" {
			t.Errorf("preferredLocation = %v", got)
		}
	})

	t.Run("a conflict that someone else settled the same way is not patched again", func(t *testing.T) {
		w, f := setup(t, "region-one")
		withProbes(w, times)
		f.patchConflicts = 1
		f.controller = func(path string, obj object) {
			readyController(path, obj)
			if path == bindingsPath+"/"+bindingName() && len(f.patchTypes) > 0 {
				obj["spec"].(object)["preferredLocation"] = "region-two"
			}
		}
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := len(patches(f)); got != 1 {
			t.Errorf("%d patches, want 1", got)
		}
	})
}

func TestEnsureBindingMeasuresOnceWhenAFirstGatewayBecomesReady(t *testing.T) {
	ctx := context.Background()
	f, server := newFakeCluster(t)
	noGatewayProject(f)
	gatewayPath := gatewaysPath + "/" + GatewayName(writerNetwork)
	gatewayReads := 0
	f.controller = func(path string, obj object) {
		switch {
		case strings.HasPrefix(path, connectorsPath+"/"):
			markReady(obj, "Ready")
		case path == gatewayPath:
			gatewayReads++
			if gatewayReads >= 3 {
				markReady(obj, "Ready")
				if f.objects[placementsPath+"/a"] == nil {
					f.store(placementsPath+"/a", placement(GatewayName(writerNetwork), "region-one", host("region-one"), true))
					f.store(placementsPath+"/b", placement(GatewayName(writerNetwork), "region-two", host("region-two"), true))
				}
			}
		case path == bindingsPath+"/"+bindingName():
			// The binding is Ready once the gateway is.
			if gw := f.objects[gatewayPath]; gw != nil && gw["status"] != nil {
				markReady(obj, "Ready")
			} else {
				obj["status"] = object{"conditions": []any{object{"type": "Ready", "status": "False", "reason": "GatewayProvisioning", "observedGeneration": obj["metadata"].(object)["generation"]}}}
			}
		}
	}
	w := newWriter(t, server, func(c *WriterConfig) { c.BindingTimeout = 5 * time.Second })
	n := withProbes(w, script{host("region-one"): {ms(70)}, host("region-two"): {ms(15)}})

	joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	var created object
	for _, body := range f.bodies {
		if body["kind"] == "ConnectNetworkBinding" {
			created = body["spec"].(map[string]any)
		}
	}
	if _, ok := created["preferredLocation"]; ok {
		t.Errorf("the binding was created with a preference: %v", created)
	}
	if got := patches(f); len(got) != 1 {
		t.Errorf("patches %q, want one", got)
	}
	if got := bindingSpecOf(f)["preferredLocation"]; got != "region-two" || joined.PreferredLocation != "region-two" {
		t.Errorf("preferredLocation %v, joined %+v", got, joined)
	}
	for host, calls := range n.calls {
		if calls != 3 {
			t.Errorf("%s was probed %d times: the join measured more than once", host, calls)
		}
	}
	if !joined.Created {
		t.Error("the binding was not created by this join")
	}
}

func TestEnsureBindingMeasuresOnlyOnceWhenThereIsNothingToMeasure(t *testing.T) {
	// A gateway that is Ready but has no ready location: the wait asks for
	// the placements once, not on every poll.
	f, server := newFakeCluster(t)
	project(f)
	lists := 0
	f.controller = func(path string, obj object) {
		readyController(path, obj)
		if path == bindingsPath+"/"+bindingName() {
			markNotReady(obj)
		}
	}
	w := newWriter(t, server, func(c *WriterConfig) { c.BindingTimeout = 100 * time.Millisecond })
	withProbes(w, nil)
	_, _ = w.EnsureBinding(context.Background(), writerNetwork, GatewayChoice{})
	for _, r := range f.requests {
		if r == "GET "+placementsPath {
			lists++
		}
	}
	// The placements are listed once per join.
	if lists != 1 {
		t.Errorf("placements listed %d times, want 1", lists)
	}
}

func markNotReady(obj object) {
	obj["status"] = object{"conditions": []any{object{"type": "Ready", "status": "False", "reason": "GatewayProvisioning", "observedGeneration": obj["metadata"].(object)["generation"]}}}
}

func TestEnsureBindingNeverFailsOnTheMeasurement(t *testing.T) {
	ctx := context.Background()

	t.Run("a placement list the control plane refuses", func(t *testing.T) {
		for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError} {
			f, server := newFakeCluster(t)
			project(f)
			nearTwo(f)
			f.refuse["GET "+placementsPath] = refusalAnswer{status: status}
			w := newWriter(t, server, nil)
			withProbes(w, script{host("region-one"): {ms(1)}, host("region-two"): {ms(1)}})
			joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
			if err != nil || joined.PreferredLocation != "" {
				t.Errorf("HTTP %d: joined %+v, err %v", status, joined, err)
			}
		}
	})

	t.Run("probes that never answer end at the budget", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		w := newWriter(t, server, nil)
		withProbes(w, script{host("region-one"): {block}, host("region-two"): {hang}})
		w.prober.budget = 100 * time.Millisecond
		started := time.Now()
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(started); took > 5*time.Second {
			t.Errorf("the join took %s with a budget of 100ms", took)
		}
		if joined.PreferredLocation != "" {
			t.Errorf("joined %+v", joined)
		}
	})

	t.Run("an error is not an ownership or availability failure", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		f.put(bindingsPath+"/"+bindingName(), existingBinding("region-one"))
		f.refuse["PATCH "+bindingsPath+"/"+bindingName()] = refusalAnswer{status: http.StatusForbidden}
		w := newWriter(t, server, nil)
		withProbes(w, script{host("region-one"): {ms(90)}, host("region-two"): {ms(5)}})
		_, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		var owner *OwnershipError
		var unavailable *UnavailableError
		if errors.As(err, &owner) || errors.As(err, &unavailable) || err != nil {
			t.Errorf("EnsureBinding: %v", err)
		}
	})
}

func TestReadyCandidatesSkipsWhatCannotBeProbed(t *testing.T) {
	f, server := newFakeCluster(t)
	project(f)
	// No condition generation: fresh only by the status's.
	noCond := placement("gw-managed", "region-nocond", host("region-nocond"), true)
	noCond["status"].(object)["conditions"].([]any)[0].(object)["observedGeneration"] = 0
	noCond["status"].(object)["observedGeneration"] = 1
	f.putPlacement(noCond)
	// No generation anywhere: not known to be current.
	unknown := placement("gw-managed", "region-unknown", host("region-unknown"), true)
	unknown["status"].(object)["conditions"].([]any)[0].(object)["observedGeneration"] = 0
	f.putPlacement(unknown)
	// The status is behind the placement.
	behind := placement("gw-managed", "region-behind", host("region-behind"), true)
	behind["status"].(object)["conditions"].([]any)[0].(object)["observedGeneration"] = 0
	behind["status"].(object)["observedGeneration"] = 0
	behind["metadata"].(object)["generation"] = 3
	f.putPlacement(behind)
	old := placement("gw-managed", "region-old", host("region-old"), true)
	old["status"].(object)["conditions"].([]any)[0].(object)["observedGeneration"] = 7
	f.putPlacement(old)
	byLabel := placement("gw-managed", "region-label", host("region-label"), true)
	delete(byLabel["spec"].(object), "gatewayRef")
	f.putPlacement(byLabel)
	f.putPlacement(placement("gw-managed", "Bad_Location", host("bad"), true))
	f.putPlacement(placement("gw-managed", "region-one", host("region-one"), true))
	dup := placement("gw-managed", "region-one", host("region-one-again"), true)
	dup["metadata"].(object)["name"] = "dup"
	f.putPlacement(dup)
	w := newWriter(t, server, nil)

	var got []string
	for _, c := range w.readyCandidates(context.Background(), "gw-managed") {
		got = append(got, c.Location)
	}
	if want := []string{"region-label", "region-nocond", "region-one"}; !slices.Equal(got, want) {
		t.Errorf("candidates %v, want %v", got, want)
	}
}

func TestMeasurementStaysInsideTheJoinBudget(t *testing.T) {
	ctx := context.Background()

	t.Run("with too little time left nothing is measured", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		w := newWriter(t, server, func(c *WriterConfig) { c.JoinBudget = 2 * time.Second })
		w.minMeasure = 5 * time.Second
		n := withProbes(w, script{host("region-one"): {ms(5)}, host("region-two"): {ms(1)}})
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range f.requests {
			if r == "GET "+placementsPath {
				t.Error("the placements were listed with too little time left")
			}
		}
		if len(n.hosts()) != 0 || joined.PreferredLocation != "" {
			t.Errorf("probed %v, joined %+v", n.hosts(), joined)
		}
	})

	t.Run("a measurement is cut off at the end of the budget", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		w := newWriter(t, server, func(c *WriterConfig) { c.JoinBudget = 400 * time.Millisecond })
		w.minMeasure = 100 * time.Millisecond
		withProbes(w, script{host("region-one"): {block}, host("region-two"): {block}})
		w.prober.budget = 20 * time.Second // the measurement's own budget is far longer
		started := time.Now()
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(started); took > 10*time.Second {
			t.Errorf("the join took %s with a budget of 400ms", took)
		}
	})

	t.Run("the context's deadline bounds it too", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		w := newWriter(t, server, nil)
		w.minMeasure = 100 * time.Millisecond
		withProbes(w, script{host("region-one"): {block}, host("region-two"): {block}})
		w.prober.budget = 20 * time.Second
		ctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
		defer cancel()
		started := time.Now()
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(started); took > 10*time.Second {
			t.Errorf("the join took %s with a deadline of 800ms", took)
		}
	})

	t.Run("a late measurement is skipped when the wait is nearly over", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		gatewayPath := gatewaysPath + "/" + GatewayName(writerNetwork)
		f.controller = func(path string, obj object) {
			switch {
			case strings.HasPrefix(path, connectorsPath+"/"), path == gatewayPath:
				markReady(obj, "Ready")
			case path == bindingsPath+"/"+bindingName():
				markNotReady(obj)
			}
		}
		w := newWriter(t, server, func(c *WriterConfig) { c.BindingTimeout = 200 * time.Millisecond })
		w.minMeasure = 5 * time.Second
		n := withProbes(w, nil)
		_, _ = w.EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
		lists := 0
		for _, r := range f.requests {
			if r == "GET "+placementsPath {
				lists++
			}
		}
		// Once before the binding was made, when the whole budget was left;
		// not again once the wait was nearly over.
		if len(n.hosts()) != 0 || lists != 1 {
			t.Errorf("probed %v, placements listed %d times, want 1", n.hosts(), lists)
		}
	})
}

// A patch that failed leaves the binding at the generation it had, and the
// wait is for that generation, not for one the patch would have made.
func TestAFailedPatchIsNotWaitedFor(t *testing.T) {
	f, server := newFakeCluster(t)
	project(f)
	nearTwo(f)
	f.put(bindingsPath+"/"+bindingName(), existingBinding("region-one"))
	f.put(connectorsPath+"/"+writerConnector, ownConnector())
	f.refuse["PATCH "+bindingsPath+"/"+bindingName()] = refusalAnswer{status: http.StatusInternalServerError}
	w := newWriter(t, server, func(c *WriterConfig) { c.BindingTimeout = 5 * time.Second })
	withProbes(w, script{host("region-one"): {ms(90)}, host("region-two"): {ms(5)}})
	started := time.Now()
	if _, err := w.EnsureBinding(context.Background(), writerNetwork, GatewayChoice{}); err != nil {
		t.Fatal(err)
	}
	if got := f.get(bindingsPath + "/" + bindingName())["metadata"].(object)["generation"]; got != 1 {
		t.Errorf("generation %v: the binding changed", got)
	}
	if time.Since(started) > 5*time.Second {
		t.Error("the join waited for a generation that never came")
	}
}

// The late measurement is best effort: a join whose binding is Ready returns
// as it did before the feature, with no gateway read, and the placements are
// listed once.
func TestAReadyBindingIsNotHeldUpByTheMeasurement(t *testing.T) {
	run := func(t *testing.T, choice GatewayChoice, refuseGateway bool) []string {
		f, server := newFakeCluster(t)
		project(f)
		f.put(bindingsPath+"/"+bindingName(), existingBinding(""))
		f.put(connectorsPath+"/"+writerConnector, ownConnector())
		if refuseGateway {
			f.refuse["GET "+gatewaysPath+"/gw-managed"] = refusalAnswer{status: http.StatusInternalServerError}
		}
		w := newWriter(t, server, nil)
		withProbes(w, nil)
		if _, err := w.EnsureBinding(context.Background(), writerNetwork, choice); err != nil {
			t.Fatalf("EnsureBinding: %v", err)
		}
		return f.requests
	}
	before := run(t, GatewayChoice{NoMeasure: true}, false) // what a join asked before the feature
	after := run(t, GatewayChoice{}, true)                  // the gateway read fails too
	want := append(slices.Clone(before), "GET "+placementsPath)
	slices.Sort(want)
	slices.Sort(after)
	if !slices.Equal(after, want) {
		t.Errorf("requests\n got %q\nwant %q", after, want)
	}
}

func TestSetupNeitherMeasuresNorPatches(t *testing.T) {
	ctx := context.Background()
	t.Run("an existing binding keeps its preference", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		f.put(bindingsPath+"/"+bindingName(), existingBinding("region-one"))
		f.put(connectorsPath+"/"+writerConnector, ownConnector())
		w := newWriter(t, server, nil)
		n := withProbes(w, script{host("region-one"): {ms(90)}, host("region-two"): {ms(5)}})
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{NoMeasure: true}); err != nil {
			t.Fatal(err)
		}
		if len(n.hosts()) != 0 || len(f.writes()) != 0 {
			t.Errorf("probed %v, wrote %q", n.hosts(), f.writes())
		}
		for _, r := range f.requests {
			if r == "GET "+placementsPath {
				t.Error("the placements were listed")
			}
		}
	})
	t.Run("a new binding is made without one", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		nearTwo(f)
		w := newWriter(t, server, nil)
		n := withProbes(w, script{host("region-one"): {ms(90)}, host("region-two"): {ms(5)}})
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{NoMeasure: true}); err != nil {
			t.Fatal(err)
		}
		if _, ok := bindingSpecOf(f)["preferredLocation"]; ok || len(n.hosts()) != 0 {
			t.Errorf("spec %v, probed %v", bindingSpecOf(f), n.hosts())
		}
	})
}

func TestACurrentPreferenceThatCouldNotBeMeasuredIsKeptWhileServed(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, ready bool, placements func(*fakeCluster)) (*Writer, *fakeCluster) {
		f, server := newFakeCluster(t)
		project(f)
		placements(f)
		f.put(bindingsPath+"/"+bindingName(), existingBinding("region-one"))
		f.put(connectorsPath+"/"+writerConnector, ownConnector())
		if !ready {
			f.controller = func(path string, obj object) {
				if !strings.HasPrefix(path, bindingsPath+"/") {
					readyController(path, obj)
				}
			}
		}
		return newWriter(t, server, func(c *WriterConfig) { c.BindingTimeout = 100 * time.Millisecond }), f
	}
	blocked := script{host("region-one"): {-1}, host("region-two"): {ms(20)}}

	t.Run("probes that all fail for it, binding Ready: kept", func(t *testing.T) {
		w, f := setup(t, true, nearTwo)
		withProbes(w, blocked)
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := f.writes(); len(got) != 0 {
			t.Errorf("writes %q", got)
		}
	})
	t.Run("no fresh placement for it, binding Ready: kept", func(t *testing.T) {
		w, f := setup(t, true, func(f *fakeCluster) {
			f.putPlacement(placement("gw-managed", "region-two", host("region-two"), true))
			f.putPlacement(placement("gw-managed", "region-three", host("region-three"), true))
		})
		withProbes(w, script{host("region-two"): {ms(20)}, host("region-three"): {ms(30)}})
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := f.writes(); len(got) != 0 {
			t.Errorf("writes %q", got)
		}
	})
	t.Run("binding not Ready: moved", func(t *testing.T) {
		w, f := setup(t, false, nearTwo)
		withProbes(w, blocked)
		_, _ = w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}) // never Ready; only the patch matters
		if got := bindingSpecOf(f)["preferredLocation"]; got != "region-two" {
			t.Errorf("preferredLocation = %v, want region-two", got)
		}
	})
	t.Run("measured and slower than the margin, binding Ready: moved", func(t *testing.T) {
		w, f := setup(t, true, nearTwo)
		withProbes(w, script{host("region-one"): {ms(90)}, host("region-two"): {ms(20)}})
		if _, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{}); err != nil {
			t.Fatal(err)
		}
		if got := bindingSpecOf(f)["preferredLocation"]; got != "region-two" {
			t.Errorf("preferredLocation = %v, want region-two", got)
		}
	})
}
