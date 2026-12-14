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
			name:    "a preference that cannot be reached is replaced when the tunnel is down",
			current: "region-one", served: "region-one", tunnelDown: true,
			times:      script{one: {-1}, two: {ms(30)}},
			wantPrefer: "region-two", wantMoved: true, wantProbed: true,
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
			got, err := w.Relocate(ctx, writerNetwork, tt.served, tt.tunnelDown)
			if err != nil {
				t.Fatal(err)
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
	status := "False"
	if ready {
		status = "True"
	}
	line, _ := json.Marshal(map[string]any{"type": kind, "object": map[string]any{
		"metadata": map[string]any{"name": gateway + "-x", "labels": map[string]string{gatewayLabel: gateway}},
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
