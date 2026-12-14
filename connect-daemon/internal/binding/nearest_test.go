package binding

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// script is what a fake network does for one host: its connect times in
// order (the last repeats), an error for a time below zero, and a block
// until the context ends for a time of block.
type script map[string][]time.Duration

const (
	block = time.Duration(1<<62 - 1)
	// hang ignores the context and returns after 10s, like a dial that does
	// not look at it.
	hang = time.Duration(1<<62 - 2)
)

type fakeNetwork struct {
	mu    sync.Mutex
	times script
	calls map[string]int
}

func (n *fakeNetwork) connectTime(ctx context.Context, host string) (time.Duration, error) {
	n.mu.Lock()
	if n.calls == nil {
		n.calls = map[string]int{}
	}
	steps := n.times[host]
	i := min(n.calls[host], len(steps)-1)
	n.calls[host]++
	n.mu.Unlock()
	if len(steps) == 0 {
		return 0, errors.New("no route")
	}
	switch d := steps[i]; {
	case d == block:
		<-ctx.Done()
		return 0, ctx.Err()
	case d == hang:
		time.Sleep(10 * time.Second)
		return 0, errors.New("late")
	case d < 0:
		return 0, errors.New("connection refused")
	default:
		return d, nil
	}
}

func (n *fakeNetwork) hosts() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []string
	for h := range n.calls {
		out = append(out, h)
	}
	return out
}

func testProber(n *fakeNetwork) prober {
	return prober{connectTime: n.connectTime, samples: 3, budget: time.Second, dialTimeout: time.Second}
}

func candidates(names ...string) []candidate {
	var out []candidate
	for _, name := range names {
		out = append(out, candidate{Location: name, Hostname: "gw-" + name + ".example.test"})
	}
	return out
}

func ms(n int) time.Duration { return time.Duration(n) * time.Millisecond }

func TestNearest(t *testing.T) {
	const bad = -1 * time.Millisecond
	tests := []struct {
		name    string
		times   script
		names   []string
		current string
		want    string
	}{
		{
			name:  "one location that answers is returned",
			names: []string{"region-one"},
			times: script{"gw-region-one.example.test": {ms(40)}},
			want:  "region-one",
		},
		{name: "one location that does not answer is no preference", names: []string{"region-one"}, want: ""},
		{name: "no location is no preference", names: nil, want: ""},
		{
			name:  "the fastest location wins",
			names: []string{"region-one", "region-two", "region-three"},
			times: script{
				"gw-region-one.example.test":   {ms(80)},
				"gw-region-two.example.test":   {ms(30)},
				"gw-region-three.example.test": {ms(55)},
			},
			want: "region-two",
		},
		{
			name:  "a location is judged by the least of its samples",
			names: []string{"region-one", "region-two"},
			times: script{
				"gw-region-one.example.test": {ms(90), ms(20), ms(60)}, // 20
				"gw-region-two.example.test": {ms(40), ms(45), ms(50)}, // 40
			},
			want: "region-one",
		},
		{
			name:  "a location that fails is ignored",
			names: []string{"region-one", "region-two"},
			times: script{
				"gw-region-one.example.test": {bad},
				"gw-region-two.example.test": {ms(200)},
			},
			want: "region-two",
		},
		{
			name:  "a failed sample does not hide the ones that worked",
			names: []string{"region-one", "region-two"},
			times: script{
				"gw-region-one.example.test": {bad, ms(10), bad},
				"gw-region-two.example.test": {ms(40)},
			},
			want: "region-one",
		},
		{
			name:  "every location failing is no preference",
			names: []string{"region-one", "region-two"},
			times: script{"gw-region-one.example.test": {bad}, "gw-region-two.example.test": {bad}},
			want:  "",
		},
		{
			name:    "the current location is kept within ten milliseconds",
			names:   []string{"region-one", "region-two"},
			current: "region-one",
			times:   script{"gw-region-one.example.test": {ms(18)}, "gw-region-two.example.test": {ms(10)}},
			want:    "region-one",
		},
		{
			name:    "the current location is kept within twenty percent of a slow fastest",
			names:   []string{"region-one", "region-two"},
			current: "region-one",
			times:   script{"gw-region-one.example.test": {ms(235)}, "gw-region-two.example.test": {ms(200)}},
			want:    "region-one",
		},
		{
			name:    "the current location is left when it is clearly slower",
			names:   []string{"region-one", "region-two"},
			current: "region-one",
			times:   script{"gw-region-one.example.test": {ms(60)}, "gw-region-two.example.test": {ms(10)}},
			want:    "region-two",
		},
		{
			name:    "the current location is left just past the margin",
			names:   []string{"region-one", "region-two"},
			current: "region-one",
			times:   script{"gw-region-one.example.test": {ms(241)}, "gw-region-two.example.test": {ms(200)}},
			want:    "region-two",
		},
		{
			name:    "a current location that did not answer is not kept",
			names:   []string{"region-one", "region-two"},
			current: "region-one",
			times:   script{"gw-region-one.example.test": {bad}, "gw-region-two.example.test": {ms(10)}},
			want:    "region-two",
		},
		{
			name:    "a current location that is no longer offered is not kept",
			names:   []string{"region-two", "region-three"},
			current: "region-one",
			times:   script{"gw-region-two.example.test": {ms(50)}, "gw-region-three.example.test": {ms(20)}},
			want:    "region-three",
		},
		{
			name:  "equal times go to the lower name",
			names: []string{"region-two", "region-one", "region-three"},
			times: script{
				"gw-region-one.example.test":   {ms(25)},
				"gw-region-two.example.test":   {ms(25)},
				"gw-region-three.example.test": {ms(25)},
			},
			want: "region-one",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := &fakeNetwork{times: tt.times}
			got := testProber(n).nearest(context.Background(), candidates(tt.names...), tt.current)
			if got.Location != tt.want {
				t.Errorf("nearest = %q, want %q (times %v)", got.Location, tt.want, got.Times)
			}
			if len(tt.names) == 1 && len(n.hosts()) == 0 {
				t.Error("a single location was not probed")
			}
		})
	}
}

func TestNearestRecordsTheLocationsThatCouldNotBeReached(t *testing.T) {
	failing := errors.New("no such host")
	p := prober{samples: 3, budget: time.Second, dialTimeout: time.Second,
		connectTime: func(_ context.Context, host string) (time.Duration, error) {
			if host == "gw-region-one.example.test" {
				return 0, failing
			}
			return ms(12), nil
		}}
	m := p.nearest(context.Background(), candidates("region-one", "region-two"), "")
	if m.Location != "region-two" {
		t.Errorf("Location = %q, want region-two", m.Location)
	}
	if !m.unreachable("region-one") || !errors.Is(m.Failed["region-one"], failing) {
		t.Errorf("region-one is not recorded as unreachable: %v", m.Failed)
	}
	if m.unreachable("region-two") {
		t.Error("region-two answered and is recorded as unreachable")
	}
}

func TestNearestTakesEverySample(t *testing.T) {
	n := &fakeNetwork{times: script{"gw-region-one.example.test": {ms(5)}, "gw-region-two.example.test": {ms(6)}}}
	testProber(n).nearest(context.Background(), candidates("region-one", "region-two"), "")
	for host, calls := range n.calls {
		if calls != 3 {
			t.Errorf("%s was connected to %d times, want 3", host, calls)
		}
	}
}

func TestNearestStopsAtTheBudget(t *testing.T) {
	// One location answers and one never does: the run ends at the budget
	// with the one that answered.
	n := &fakeNetwork{times: script{"gw-region-one.example.test": {block}, "gw-region-two.example.test": {ms(90)}}}
	p := testProber(n)
	p.budget = 100 * time.Millisecond
	started := time.Now()
	got := p.nearest(context.Background(), candidates("region-one", "region-two"), "")
	if got.Location != "region-two" {
		t.Errorf("nearest = %q, want region-two", got.Location)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("the run took %s with a budget of 100ms", took)
	}
}

func TestNearestDoesNotWaitForAProbeThatIgnoresTheBudget(t *testing.T) {
	n := &fakeNetwork{times: script{"gw-region-one.example.test": {hang}, "gw-region-two.example.test": {ms(90)}}}
	p := testProber(n)
	p.budget = 50 * time.Millisecond
	started := time.Now()
	if got := p.nearest(context.Background(), candidates("region-one", "region-two"), ""); got.Location != "region-two" {
		t.Errorf("nearest = %q, want region-two", got.Location)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("the run took %s with a budget of 50ms", took)
	}
}

func TestNearestKeepsPartialSamplesAtTheBudget(t *testing.T) {
	// The first sample of a location is in, the next ones hang: what is in
	// counts.
	n := &fakeNetwork{times: script{
		"gw-region-one.example.test": {ms(10), block},
		"gw-region-two.example.test": {ms(30), block},
	}}
	p := testProber(n)
	p.budget = 100 * time.Millisecond
	if got := p.nearest(context.Background(), candidates("region-one", "region-two"), ""); got.Location != "region-one" {
		t.Errorf("nearest = %q, want region-one", got.Location)
	}
}

func TestNearestWithNothingBeforeTheBudget(t *testing.T) {
	n := &fakeNetwork{times: script{"gw-region-one.example.test": {block}, "gw-region-two.example.test": {block}}}
	p := testProber(n)
	p.budget = 50 * time.Millisecond
	started := time.Now()
	if got := p.nearest(context.Background(), candidates("region-one", "region-two"), ""); got.Location != "" {
		t.Errorf("nearest = %q, want none", got.Location)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("the run took %s with a budget of 50ms", took)
	}
}

func TestNearestEndsWithItsContext(t *testing.T) {
	n := &fakeNetwork{times: script{"gw-region-one.example.test": {block}, "gw-region-two.example.test": {block}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if got := testProber(n).nearest(ctx, candidates("region-one", "region-two"), ""); got.Location != "" {
		t.Errorf("nearest = %q, want none", got.Location)
	}
	if time.Since(started) > 5*time.Second {
		t.Error("a cancelled context did not end the run")
	}
}

// fakeConn is a connection that only records that it was closed.
type fakeConn struct {
	net.Conn
	closed *bool
}

func (c fakeConn) Close() error { *c.closed = true; return nil }

func TestConnectTimeCountsOnlyTheConnect(t *testing.T) {
	now := time.Unix(1000, 0)
	closed := false
	var dialed []string
	c := tcpConnector{
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			now = now.Add(5 * time.Second) // slow name resolution is not counted
			return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
		},
		dial: func(_ context.Context, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			now = now.Add(42 * time.Millisecond)
			return fakeConn{closed: &closed}, nil
		},
		now:         func() time.Time { return now },
		port:        "443",
		dialTimeout: time.Second,
	}
	got, err := c.connectTime(context.Background(), "gw-example-one.example.test")
	if err != nil || got != 42*time.Millisecond {
		t.Fatalf("connectTime = %v, %v; want 42ms", got, err)
	}
	if len(dialed) != 1 || dialed[0] != "[2001:db8::1]:443" {
		t.Errorf("dialed %v", dialed)
	}
	if !closed {
		t.Error("the connection was not closed at once")
	}
}

func TestConnectTimeSkipsAnAddressThatFails(t *testing.T) {
	now := time.Unix(1000, 0)
	c := tcpConnector{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1")}, nil
		},
		dial: func(_ context.Context, address string) (net.Conn, error) {
			if address == "[2001:db8::1]:443" {
				now = now.Add(900 * time.Millisecond) // a connect that times out costs time but is not counted
				return nil, errors.New("unreachable")
			}
			now = now.Add(15 * time.Millisecond)
			closed := false
			return fakeConn{closed: &closed}, nil
		},
		now:         func() time.Time { return now },
		port:        "443",
		dialTimeout: time.Second,
	}
	got, err := c.connectTime(context.Background(), "gw-example-one.example.test")
	if err != nil || got != 15*time.Millisecond {
		t.Errorf("connectTime = %v, %v; want 15ms", got, err)
	}
}

func TestConnectTimeRefusesWhatIsNotAHostname(t *testing.T) {
	c := tcpConnector{
		lookup: func(context.Context, string) ([]netip.Addr, error) { t.Error("looked up"); return nil, nil },
		dial:   func(context.Context, string) (net.Conn, error) { t.Error("dialed"); return nil, nil },
		now:    time.Now, port: "443", dialTimeout: time.Second,
	}
	for _, host := range []string{"", "192.0.2.1", "2001:db8::1", "Gateway.Example.Test", "gw.example.test:80", "a/b", "-x.example.test"} {
		if _, err := c.connectTime(context.Background(), host); err == nil {
			t.Errorf("connectTime(%q) did not refuse it", host)
		}
	}
}

func TestConnectTimeToALocalListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	c := tcpConnector{
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		dial: func(ctx context.Context, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", address)
		},
		now: time.Now, port: port, dialTimeout: time.Second,
	}
	if _, err := c.connectTime(context.Background(), "gw-example-one.example.test"); err != nil {
		t.Errorf("connectTime: %v", err)
	}
	l.Close()
	if _, err := c.connectTime(context.Background(), "gw-example-one.example.test"); err == nil {
		t.Error("connectTime to a closed port succeeded")
	}
}

func TestNearestProbesAtMostSixteenLocations(t *testing.T) {
	var names []string
	times := script{}
	for i := range 40 {
		name := fmt.Sprintf("region-%02d", i)
		names = append(names, name)
		times[host(name)] = []time.Duration{ms(10 + i)}
	}
	// Offered in a scrambled order: the choice does not depend on it.
	slices.Reverse(names)

	t.Run("the first sixteen by name", func(t *testing.T) {
		n := &fakeNetwork{times: times}
		got := testProber(n).nearest(context.Background(), candidates(names...), "")
		hosts := n.hosts()
		slices.Sort(hosts)
		if len(hosts) != 16 || hosts[0] != host("region-00") || hosts[15] != host("region-15") || got.Candidates != 16 || got.Location != "region-00" {
			t.Errorf("probed %d hosts %v, candidates %d, chose %q", len(hosts), hosts, got.Candidates, got.Location)
		}
	})
	t.Run("the current preference survives the cap", func(t *testing.T) {
		n := &fakeNetwork{times: times}
		got := testProber(n).nearest(context.Background(), candidates(names...), "region-39")
		hosts := n.hosts()
		if len(hosts) != 16 || !slices.Contains(hosts, host("region-39")) || !slices.Contains(hosts, host("region-14")) || slices.Contains(hosts, host("region-15")) {
			t.Errorf("probed %d hosts %v", len(hosts), hosts)
		}
		// It was measured, and 29 ms is further from 10 ms than the margin.
		if _, ok := got.Times["region-39"]; !ok || got.Location != "region-00" {
			t.Errorf("times %v, chose %q", got.Times, got.Location)
		}
	})
}

func TestNearestDoesNotRecordALocationTheBudgetCutOff(t *testing.T) {
	// These Locations' connects are still waiting when the budget ends and
	// fail with the context's error then. That is no evidence about a
	// Location: none may be reported unreachable, or a tunnel failing on a
	// slow network would have a good preference replaced.
	times := script{"gw-fast.example.test": {ms(5)}}
	names := []string{"fast"}
	for i := range 15 {
		name := fmt.Sprintf("slow-%02d", i)
		names = append(names, name)
		times["gw-"+name+".example.test"] = []time.Duration{block}
	}
	p := testProber(&fakeNetwork{times: times})
	p.budget = 50 * time.Millisecond
	// The probes see the budget end and return at once; the results are
	// read only after they have had time to record, if they were going to.
	p.beforeSnapshot = func() { time.Sleep(30 * time.Millisecond) }
	got := p.nearest(context.Background(), candidates(names...), "")
	if len(got.Failed) != 0 {
		t.Errorf("Locations cut off by the budget were recorded as failed: %v", got.Failed)
	}
	if got.Location != "fast" {
		t.Errorf("nearest = %q, want fast", got.Location)
	}
}
