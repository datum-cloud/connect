package binding

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// relocateSetup is a project with a binding of preferred location current
// and Ready placements in two Locations.
func relocateSetup(t *testing.T, current string, times script) (*Writer, *fakeCluster, *fakeNetwork) {
	t.Helper()
	f, server := newFakeCluster(t)
	project(f)
	nearTwo(f)
	f.put(bindingsPath+"/"+bindingName(), existingBinding(current))
	f.put(connectorsPath+"/"+writerConnector, ownConnector())
	w := newWriter(t, server, nil)
	return w, f, withProbes(w, times)
}

func TestRelocate(t *testing.T) {
	ctx := context.Background()
	one, two := host("region-one"), host("region-two")
	tests := []struct {
		name       string
		current    string
		served     string
		tunnelDown bool
		times      script
		wantPrefer string // preferredLocation afterwards
		wantMoved  bool
		wantProbed bool
		wantStuck  bool // ServedUnreachable
		looks      int  // how many looks to make; one when zero
	}{
		{
			name:    "no preference: the nearest ready location is asked for",
			current: "", served: "region-one",
			times:      script{one: {ms(90)}, two: {ms(20)}},
			wantPrefer: "region-two", wantMoved: true, wantProbed: true,
		},
		{
			// The staging failure: the location the platform served from has
			// a name with only an AAAA record, and this host has no IPv6.
			name:    "no preference and the served location has no usable address",
			current: "", served: "region-one", tunnelDown: true,
			times:      script{one: {-1}, two: {ms(30)}},
			wantPrefer: "region-two", wantMoved: true, wantProbed: true,
		},
		{
			name:    "no preference and the served location is the nearest: it is pinned, not moved",
			current: "", served: "region-two",
			times:      script{one: {ms(90)}, two: {ms(20)}},
			wantPrefer: "region-two", wantProbed: true,
		},
		{
			name:    "no preference and the served location is close enough: it is kept",
			current: "", served: "region-one",
			times:      script{one: {ms(25)}, two: {ms(20)}},
			wantPrefer: "region-one", wantProbed: true,
		},
		{
			name:    "a preference that cannot be reached is replaced when the tunnel is down, at the second look",
			current: "region-one", served: "region-one", tunnelDown: true,
			times:      script{one: {-1}, two: {ms(30)}},
			wantPrefer: "region-two", wantMoved: true, wantProbed: true, looks: 2,
		},
		{
			// Kills the mutant that needs the served Location to be unreachable
			// too: nothing is being served yet.
			name:    "a preference that cannot be reached is replaced when nothing is served",
			current: "region-one", served: "", tunnelDown: true,
			times:      script{one: {-1}, two: {ms(30)}},
			wantPrefer: "region-two", wantMoved: true, wantProbed: true, looks: 2,
		},
		{
			// The served Location answers, so it is not what failed, but the
			// preference does not, so it is replaced all the same.
			name:    "a preference that cannot be reached is replaced when the served location answers",
			current: "region-one", served: "region-two", tunnelDown: true,
			times:      script{one: {-1}, two: {ms(30)}},
			wantPrefer: "region-two", wantProbed: true, looks: 2,
		},
		{
			name:    "a preference that answers is kept, and the unreachable served location is reported",
			current: "region-two", served: "region-one", tunnelDown: true,
			times:      script{one: {-1}, two: {ms(20)}},
			wantPrefer: "region-two", wantProbed: true, wantStuck: true,
		},
		{
			name:    "a preference that cannot be reached is not replaced at the first look",
			current: "region-one", served: "region-one", tunnelDown: true,
			times:      script{one: {-1}, two: {ms(30)}},
			wantPrefer: "region-one", wantProbed: true,
		},
		{
			name:    "a preference that answers is kept when the tunnel is down",
			current: "region-one", served: "region-one", tunnelDown: true,
			times:      script{one: {ms(90)}, two: {ms(20)}},
			wantPrefer: "region-one", wantProbed: true,
		},
		{
			name:    "a preference that cannot be reached is left alone while the tunnel works",
			current: "region-one", served: "region-one",
			times:      script{one: {-1}, two: {ms(30)}},
			wantPrefer: "region-one",
		},
		{
			name:    "nothing reachable leaves the binding as it is and says the served location is unreachable",
			current: "", served: "region-one", tunnelDown: true,
			times:      script{one: {-1}, two: {-1}},
			wantPrefer: "", wantProbed: true, wantStuck: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, f, n := relocateSetup(t, tt.current, tt.times)
			var got Relocation
			var err error
			for range max(tt.looks, 1) {
				got, err = w.Relocate(ctx, writerNetwork, tt.served, tt.tunnelDown)
				if err != nil {
					t.Fatal(err)
				}
			}
			spec := bindingSpecOf(f)
			prefer, _ := spec["preferredLocation"].(string)
			if prefer != tt.wantPrefer || got.Moved != tt.wantMoved || got.ServedUnreachable != tt.wantStuck {
				t.Errorf("preferredLocation %q moved %v stuck %v; want %q %v %v (%+v)",
					prefer, got.Moved, got.ServedUnreachable, tt.wantPrefer, tt.wantMoved, tt.wantStuck, got)
			}
			if probed := len(n.hosts()) > 0; probed != tt.wantProbed {
				t.Errorf("probed %v, want %v", probed, tt.wantProbed)
			}
			if tt.wantPrefer == tt.current && len(patches(f)) != 0 {
				t.Errorf("the binding was patched: %v", patches(f))
			}
		})
	}
}

func TestRelocateReportsTheUnreachableLocationsAndWhy(t *testing.T) {
	w, _, _ := relocateSetup(t, "", script{host("region-one"): {-1}, host("region-two"): {ms(5)}})
	got, err := w.Relocate(context.Background(), writerNetwork, "region-one", true)
	if err != nil {
		t.Fatal(err)
	}
	if why := got.Unreachable["region-one"]; why == nil || !strings.Contains(why.Error(), "connection refused") {
		t.Errorf("Unreachable = %v", got.Unreachable)
	}
	if _, ok := got.Unreachable["region-two"]; ok {
		t.Error("a location that answered is reported unreachable")
	}
}

func TestRelocateWithNoBindingDoesNothing(t *testing.T) {
	f, server := newFakeCluster(t)
	project(f)
	nearTwo(f)
	w := newWriter(t, server, nil)
	n := withProbes(w, script{})
	got, err := w.Relocate(context.Background(), writerNetwork, "", true)
	if err != nil || got.Gateway != "" || len(n.hosts()) != 0 {
		t.Errorf("got %+v, %v, probed %v", got, err, n.hosts())
	}
}

func TestRelocateIgnoresPlacementsThatAreNotReady(t *testing.T) {
	f, server := newFakeCluster(t)
	project(f)
	f.putPlacement(placement("gw-managed", "region-one", host("region-one"), false))
	f.putPlacement(placement("gw-managed", "region-two", host("region-two"), true))
	f.put(bindingsPath+"/"+bindingName(), existingBinding(""))
	f.put(connectorsPath+"/"+writerConnector, ownConnector())
	w := newWriter(t, server, nil)
	n := withProbes(w, script{host("region-two"): {ms(10)}})
	if _, err := w.Relocate(context.Background(), writerNetwork, "region-one", true); err != nil {
		t.Fatal(err)
	}
	if got := n.hosts(); !slices.Equal(got, []string{host("region-two")}) {
		t.Errorf("probed %v", got)
	}
	if got := bindingSpecOf(f)["preferredLocation"]; got != "region-two" {
		t.Errorf("preferredLocation %v", got)
	}
}

func TestRelocateFailsWhenThePlacementsCannotBeListed(t *testing.T) {
	w, f, _ := relocateSetup(t, "", script{})
	f.refuse["GET "+placementsPath] = refusalAnswer{status: http.StatusForbidden}
	if _, err := w.Relocate(context.Background(), writerNetwork, "", true); !errors.Is(err, ErrRefused) {
		t.Errorf("err = %v, want a refusal", err)
	}
}

// TestAnAAAAOnlyGatewayNameIsNotReachableOnAnIPv4OnlyHost drives the real
// connector with the resolver's answer on a host with no IPv6: the name has
// no usable address, which is the "no such host" every dial met in staging.
func TestAnAAAAOnlyGatewayNameIsNotReachableOnAnIPv4OnlyHost(t *testing.T) {
	noSuchHost := &net.DNSError{Err: "no such host", Name: host("region-one"), IsNotFound: true}
	dialed := map[string]bool{}
	var mu sync.Mutex
	conn := tcpConnector{
		lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			if name == host("region-one") {
				return nil, noSuchHost
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
		},
		dial: func(_ context.Context, address string) (net.Conn, error) {
			mu.Lock()
			dialed[address] = true
			mu.Unlock()
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		},
		now: time.Now, port: probePort, dialTimeout: time.Second,
	}
	p := prober{connectTime: conn.connectTime, samples: 1, budget: time.Second, dialTimeout: time.Second}
	m := p.nearest(context.Background(), candidates("region-one", "region-two"), "")
	if m.Location != "region-two" {
		t.Errorf("Location = %q, want region-two", m.Location)
	}
	var dnsErr *net.DNSError
	if !m.unreachable("region-one") || !errors.As(m.Failed["region-one"], &dnsErr) {
		t.Errorf("region-one is not unreachable for want of an address: %v", m.Failed)
	}
	// Alone it is no preference either: it used to be returned unprobed.
	alone := p.nearest(context.Background(), candidates("region-one"), "")
	if alone.Location != "" || !alone.unreachable("region-one") {
		t.Errorf("a lone AAAA-only location: %+v", alone)
	}
}

// placementStream is a server that answers a placement watch with the events
// it is given, then holds the stream open.
type placementStream struct {
	t      *testing.T
	mu     sync.Mutex
	opens  int
	events chan string // a line to send; "" ends the stream
	query  []string
}

func (p *placementStream) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.opens++
	p.query = append(p.query, r.URL.RawQuery)
	p.mu.Unlock()
	rw.WriteHeader(http.StatusOK)
	rw.(http.Flusher).Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case line := <-p.events:
			if line == "" {
				return
			}
			fmt.Fprintln(rw, line)
			rw.(http.Flusher).Flush()
		}
	}
}

func (p *placementStream) opened() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.opens
}

func placementEventLine(kind, gateway string, ready bool) string {
	return placementEventNamed(kind, gateway, gateway+"-x", ready)
}

func placementEventNamed(kind, gateway, name string, ready bool) string {
	status := "False"
	if ready {
		status = "True"
	}
	line, _ := json.Marshal(map[string]any{"type": kind, "object": map[string]any{
		"metadata": map[string]any{"name": name, "labels": map[string]string{gatewayLabel: gateway}},
		"spec":     map[string]any{"gatewayRef": gateway},
		"status":   map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": status}}},
	}})
	return string(line)
}

func TestWatchPlacementsCallsChangedWhenAPlacementIsReady(t *testing.T) {
	stream := &placementStream{t: t, events: make(chan string)}
	server := httptest.NewServer(stream)
	t.Cleanup(server.Close)
	w := newWriter(t, server, nil)
	ctx, cancel := context.WithCancel(context.Background())
	changed := make(chan struct{}, 8)
	done := make(chan error, 1)
	go func() { done <- w.WatchPlacements(ctx, "gw-managed", func() { changed <- struct{}{} }) }()

	expect := func(want bool, what string) {
		t.Helper()
		select {
		case <-changed:
			if !want {
				t.Fatalf("changed was called for %s", what)
			}
		case <-time.After(300 * time.Millisecond):
			if want {
				t.Fatalf("changed was not called for %s", what)
			}
		}
	}
	// None of these is a placement of the gateway that is Ready.
	stream.events <- placementEventLine("ADDED", "gw-managed", false)
	stream.events <- placementEventLine("MODIFIED", "gw-other", true)
	stream.events <- placementEventLine("DELETED", "gw-managed", true)
	expect(false, "a placement that is not Ready, another gateway's, or a deletion")
	stream.events <- placementEventLine("MODIFIED", "gw-managed", true)
	expect(true, "a placement becoming Ready")

	stream.mu.Lock()
	query := stream.query[0]
	stream.mu.Unlock()
	if !strings.Contains(query, "watch=true") || !strings.Contains(query, "labelSelector=connect.datum.net%2Fgateway%3Dgw-managed") {
		t.Errorf("query %q", query)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("WatchPlacements = %v", err)
	}
}

func TestWatchPlacementsOpensTheStreamAgainWithBackoff(t *testing.T) {
	stream := &placementStream{t: t, events: make(chan string)}
	server := httptest.NewServer(stream)
	t.Cleanup(server.Close)
	w := newWriter(t, server, nil)
	w.watchBackoff, w.watchMaxBackoff = 20*time.Millisecond, 80*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	changed := make(chan struct{}, 8)
	done := make(chan error, 1)
	go func() { done <- w.WatchPlacements(ctx, "gw-managed", func() { changed <- struct{}{} }) }()

	waitFor := func(opens int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for stream.opened() < opens {
			if time.Now().After(deadline) {
				t.Fatalf("the stream was opened %d times, want %d", stream.opened(), opens)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFor(1)
	stream.events <- "" // the server closes the stream
	waitFor(2)
	stream.events <- placementEventLine("ADDED", "gw-managed", true)
	select {
	case <-changed:
	case <-time.After(time.Second):
		t.Fatal("no event after the stream was opened again")
	}
	cancel()
	<-done
}

func TestWatchPlacementsBacksOffWhileTheControlPlaneRefuses(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		rw.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	w := newWriter(t, server, nil)
	w.watchBackoff, w.watchMaxBackoff = 20*time.Millisecond, 60*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if err := w.WatchPlacements(ctx, "gw-managed", func() { t.Error("changed was called") }); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	// Waits of 20, 40, 60, 60... ms: well under the 20 opens a fixed 20 ms
	// wait would make in 400 ms, and the later gaps reach the cap.
	if len(times) < 4 || len(times) > 10 {
		t.Fatalf("the stream was opened %d times", len(times))
	}
	if first, last := times[1].Sub(times[0]), times[len(times)-1].Sub(times[len(times)-2]); last <= first {
		t.Errorf("the wait did not grow: first %v, last %v", first, last)
	}
}

// look sets what the network does for the next Relocate and makes one.
func look(t *testing.T, w *Writer, n *fakeNetwork, times script, served string, tunnelDown bool) Relocation {
	t.Helper()
	n.mu.Lock()
	n.times, n.calls = times, nil
	n.mu.Unlock()
	got, err := w.Relocate(context.Background(), writerNetwork, served, tunnelDown)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRelocateWaitsForASecondLookBeforeReplacingAPreference(t *testing.T) {
	one, two := host("region-one"), host("region-two")
	failing := script{one: {-1}, two: {ms(30)}}
	w, f, n := relocateSetup(t, "region-one", failing)

	first := look(t, w, n, failing, "region-one", true)
	if first.Moved || !first.Pending || len(patches(f)) != 0 {
		t.Fatalf("the first look moved the binding or did not wait: %+v, patches %v", first, patches(f))
	}
	second := look(t, w, n, failing, "region-one", true)
	if !second.Moved || second.Pending || bindingSpecOf(f)["preferredLocation"] != "region-two" {
		t.Errorf("the second look did not move the binding: %+v", second)
	}
}

func TestRelocateDoesNotFlapOnOneTransientFailure(t *testing.T) {
	one, two := host("region-one"), host("region-two")
	failing := script{one: {-1}, two: {ms(30)}}
	answering := script{one: {ms(40)}, two: {ms(30)}}
	w, f, n := relocateSetup(t, "region-one", failing)

	// A, failing once, answering again, failing once, answering again.
	for i, times := range []script{failing, answering, failing, answering} {
		got := look(t, w, n, times, "region-one", true)
		if got.Moved || len(patches(f)) != 0 || bindingSpecOf(f)["preferredLocation"] != "region-one" {
			t.Fatalf("look %d moved the binding: %+v, patches %v", i+1, got, patches(f))
		}
	}
	// The tunnel working between two failed looks breaks the run too.
	look(t, w, n, failing, "region-one", true)
	look(t, w, n, failing, "region-one", false)
	if got := look(t, w, n, failing, "region-one", true); got.Moved || !got.Pending || len(patches(f)) != 0 {
		t.Errorf("a failed look after a working tunnel moved the binding: %+v", got)
	}
	_, _ = one, two
}

func TestRelocateSetsAnUnsetPreferenceAtTheFirstLook(t *testing.T) {
	two := host("region-two")
	w, f, n := relocateSetup(t, "", script{host("region-one"): {-1}, two: {ms(30)}})
	got := look(t, w, n, script{host("region-one"): {-1}, two: {ms(30)}}, "region-one", true)
	if !got.Moved || got.Pending || bindingSpecOf(f)["preferredLocation"] != "region-two" {
		t.Errorf("an unset preference was not set at the first look: %+v", got)
	}
}

func TestRelocateLeavesABindingWithNoGatewayAlone(t *testing.T) {
	f, server := newFakeCluster(t)
	project(f)
	nearTwo(f)
	b := existingBinding("")
	delete(b["spec"].(object), "gatewayRef")
	f.put(bindingsPath+"/"+bindingName(), b)
	f.put(connectorsPath+"/"+writerConnector, ownConnector())
	w := newWriter(t, server, nil)
	n := withProbes(w, script{})
	if _, err := w.Relocate(context.Background(), writerNetwork, "region-one", true); err != nil {
		t.Fatal(err)
	}
	if len(n.hosts()) != 0 || len(patches(f)) != 0 {
		t.Errorf("probed %v, patched %v", n.hosts(), patches(f))
	}
	for _, r := range f.requests {
		if strings.Contains(r, "connectgatewayplacements") {
			t.Errorf("the placements were read for a binding with no gateway: %v", f.requests)
		}
	}
}

func TestWatchPlacementsCallsChangedOnlyWhenAPlacementBecomesReady(t *testing.T) {
	stream := &placementStream{t: t, events: make(chan string)}
	server := httptest.NewServer(stream)
	t.Cleanup(server.Close)
	w := newWriter(t, server, nil)
	w.watchBackoff, w.watchMaxBackoff = 10*time.Millisecond, 20*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel) // runs before the server closes, so a failed test does not hang
	changed := make(chan struct{}, 8)
	done := make(chan error, 1)
	go func() { done <- w.WatchPlacements(ctx, "gw-managed", func() { changed <- struct{}{} }) }()

	expect := func(want bool, what string) {
		t.Helper()
		select {
		case <-changed:
			if !want {
				t.Fatalf("changed was called for %s", what)
			}
		case <-time.After(150 * time.Millisecond):
			if want {
				t.Fatalf("changed was not called for %s", what)
			}
		}
	}
	send := func(kind, name string, ready bool) {
		stream.events <- placementEventNamed(kind, "gw-managed", name, ready)
	}
	send("ADDED", "p1", true)
	expect(true, "the first report of a Ready placement")
	send("MODIFIED", "p1", true)
	send("MODIFIED", "p1", true)
	expect(false, "a Ready placement that stays Ready")
	send("MODIFIED", "p1", false)
	expect(false, "a placement that is no longer Ready")
	send("MODIFIED", "p1", true)
	expect(true, "a placement that became Ready again")
	send("ADDED", "p2", true)
	expect(true, "another placement that is Ready")
	send("DELETED", "p2", true)
	send("ADDED", "p2", true)
	expect(true, "a placement that was deleted and made again")

	// The stream is opened anew and lists what exists: placements that are
	// still Ready are not news.
	stream.events <- ""
	for stream.opened() < 2 {
		time.Sleep(time.Millisecond)
	}
	send("ADDED", "p1", true)
	send("ADDED", "p2", true)
	expect(false, "a Ready placement listed again after a reconnect")
	cancel()
	<-done
}

func TestWatchPlacementsKeepsBackingOffFromAStreamThatClosesAtOnce(t *testing.T) {
	var mu sync.Mutex
	var opens []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		opens = append(opens, time.Now())
		mu.Unlock()
		// The initial burst, then the end of the stream.
		fmt.Fprintln(rw, placementEventLine("ADDED", "gw-managed", true))
	}))
	t.Cleanup(server.Close)
	w := newWriter(t, server, nil)
	w.watchBackoff, w.watchMaxBackoff, w.watchStable = 20*time.Millisecond, 160*time.Millisecond, time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if err := w.WatchPlacements(ctx, "gw-managed", func() {}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	// Waits of 20, 40, 80, 160, 160... ms make about 7 opens in 600 ms; a
	// wait that starts over at each event makes about 25.
	if len(opens) < 4 || len(opens) > 10 {
		t.Fatalf("the stream was opened %d times", len(opens))
	}
	if last := opens[len(opens)-1].Sub(opens[len(opens)-2]); last < 100*time.Millisecond {
		t.Errorf("the last wait was %v: the wait started over", last)
	}
}

func TestWatchPlacementsStartsTheWaitOverAfterAStreamThatStayedOpen(t *testing.T) {
	stream := &placementStream{t: t, events: make(chan string)}
	server := httptest.NewServer(stream)
	t.Cleanup(server.Close)
	w := newWriter(t, server, nil)
	w.watchBackoff, w.watchMaxBackoff, w.watchStable = 50*time.Millisecond, time.Second, 60*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel) // runs before the server closes, so a failed test does not hang
	done := make(chan error, 1)
	go func() { done <- w.WatchPlacements(ctx, "gw-managed", func() {}) }()
	waitOpens := func(n int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for stream.opened() < n {
			if time.Now().After(deadline) {
				t.Fatalf("the stream was opened %d times, want %d", stream.opened(), n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	// Three streams that end at once leave the next wait at 200 ms.
	for opens := 1; opens <= 3; opens++ {
		waitOpens(opens)
		stream.events <- ""
	}
	waitOpens(4)
	time.Sleep(100 * time.Millisecond) // this one stays open long enough
	closed := time.Now()
	stream.events <- ""
	waitOpens(5)
	if gap := time.Since(closed); gap > 150*time.Millisecond {
		t.Errorf("the stream was opened again %v after a stable one ended; want about 50ms", gap)
	}
	cancel()
	<-done
}

func TestRelocateForgetsTheLooksWhenTheTunnelRecovers(t *testing.T) {
	failing := script{host("region-one"): {-1}, host("region-two"): {ms(30)}}
	w, f, n := relocateSetup(t, "region-one", failing)
	look(t, w, n, failing, "region-one", true)
	// The session came up, and hours later an unrelated failure comes.
	w.Recovered(writerNetwork)
	got := look(t, w, n, failing, "region-one", true)
	if got.Moved || !got.Pending || len(patches(f)) != 0 {
		t.Errorf("a failure after a recovery moved the binding on its second look: %+v", got)
	}
}

func TestRelocateKeepsAPreferenceThatAnswersWhenANearerLocationExists(t *testing.T) {
	f, server := newFakeCluster(t)
	project(f)
	nearTwo(f)
	f.putPlacement(placement("gw-managed", "region-three", host("region-three"), true))
	f.put(bindingsPath+"/"+bindingName(), existingBinding("region-two"))
	f.put(connectorsPath+"/"+writerConnector, ownConnector())
	w := newWriter(t, server, nil)
	times := script{host("region-one"): {-1}, host("region-two"): {ms(90)}, host("region-three"): {ms(10)}}
	n := withProbes(w, times)
	// The served Location cannot be reached, but the preference answers.
	for range 3 {
		got := look(t, w, n, times, "region-one", true)
		if got.Moved || !got.ServedUnreachable || len(patches(f)) != 0 || bindingSpecOf(f)["preferredLocation"] != "region-two" {
			t.Fatalf("a preference that answers was replaced: %+v, patches %v", got, patches(f))
		}
	}
}
