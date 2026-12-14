package binding

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// probePort is the TCP port every gateway Location listens on.
	probePort = "443"
	// probeSamples is how many connects are timed per Location.
	probeSamples = 3
	// probeBudget bounds the whole measurement.
	probeBudget = 2 * time.Second
	// probeDialTimeout bounds one connect.
	probeDialTimeout = time.Second
	// maxCandidates caps how many Locations are probed, so that a long list
	// of placements cannot fan out without bound.
	maxCandidates = 16
	// stayWithin and stayFraction say how much slower than the fastest
	// Location the current one may be and still be kept: the larger of
	// stayWithin and stayFraction of the fastest time.
	stayWithin   = 10 * time.Millisecond
	stayFraction = 5 // one fifth, 20%
)

// candidate is one Location a gateway runs in and the hostname the gateway
// answers on there.
type candidate struct {
	Location string
	Hostname string
}

// measurement is what a probe run learned.
type measurement struct {
	// Location is the Location to ask to be served from. It is empty when
	// the run has no preference.
	Location string
	// Candidates is how many Locations were offered.
	Candidates int
	// Skipped is set when no measurement was made for want of time.
	Skipped bool
	// Times is the fastest connect time seen per Location that answered.
	Times map[string]time.Duration
	// Failed holds, for each Location probed that no connect reached, the
	// last error a probe met: the name has no address this host can use, or
	// every connect failed. A Location the run was cut off before it
	// finished is not in it, and neither is a Location that answered.
	Failed map[string]error
}

// unreachable reports whether the run probed location and none of its
// connects succeeded.
func (m measurement) unreachable(location string) bool {
	_, failed := m.Failed[location]
	_, answered := m.Times[location]
	return failed && !answered
}

// prober measures the connection time to the Locations of a gateway. The
// only thing it sends is a TCP connect to each Location's gateway address,
// closed at once: no TLS, no HTTP and no credential.
type prober struct {
	// connectTime returns how long a TCP connect to host takes. Its default
	// resolves the name first and times only the connect.
	connectTime func(ctx context.Context, host string) (time.Duration, error)
	// samples, budget and dialTimeout are probeSamples, probeBudget and
	// probeDialTimeout unless a test sets them.
	samples     int
	budget      time.Duration
	dialTimeout time.Duration
	// beforeSnapshot, when set, runs when the run ends and before its
	// results are read. Tests use it to let probes that saw the budget end
	// finish first.
	beforeSnapshot func()
}

// newProber returns the prober a Writer uses.
func newProber() prober {
	p := prober{samples: probeSamples, budget: probeBudget, dialTimeout: probeDialTimeout}
	network := tcpConnector{
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial: func(ctx context.Context, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", address)
		},
		now:         time.Now,
		port:        probePort,
		dialTimeout: p.dialTimeout,
	}
	p.connectTime = network.connectTime
	return p
}

// tcpConnector times a TCP connect. Its pieces are fields so a test needs no
// network.
type tcpConnector struct {
	lookup      func(ctx context.Context, host string) ([]netip.Addr, error)
	dial        func(ctx context.Context, address string) (net.Conn, error)
	now         func() time.Time
	port        string
	dialTimeout time.Duration
}

// connectTime resolves host, then connects to its addresses in turn and
// returns the time the first successful connect took. The time spent
// resolving, and in connects that failed, is not counted. The connection is
// closed at once.
func (t tcpConnector) connectTime(ctx context.Context, host string) (time.Duration, error) {
	if !probeHost(host) {
		return 0, errors.New("binding: not a hostname to probe")
	}
	addrs, err := t.lookup(ctx, host)
	if err != nil {
		return 0, err
	}
	var last error = errors.New("binding: the name has no address")
	for _, addr := range addrs {
		dialCtx, cancel := context.WithTimeout(ctx, t.dialTimeout)
		start := t.now()
		conn, err := t.dial(dialCtx, net.JoinHostPort(addr.String(), t.port))
		elapsed := t.now().Sub(start)
		cancel()
		if err == nil {
			_ = conn.Close()
			return elapsed, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return 0, last
}

// probeHost reports whether host is a DNS name worth probing. An IP address,
// or anything that is not a resource-style name, is not: the control plane
// publishes names, and the probe must not be pointed at an address.
func probeHost(host string) bool {
	if !validName(host) {
		return false
	}
	_, err := netip.ParseAddr(host)
	return err != nil
}

// nearest measures the candidates and returns the Location to prefer.
//
// Every candidate is probed, one alone too: a Location whose gateway name
// has no address this host can use, such as an AAAA record only on a host
// with no IPv6, must not be taken for the one to ask for. The candidates are
// probed in parallel, each connect timed probeSamples times in a row, and a
// candidate's time is the least of its successful samples. The whole run is
// cut off at the budget and uses what has been measured by then; a
// candidate with no successful sample is left out and, when a probe failed
// for it, recorded in Failed. When none is left the result has no
// preference.
//
// The fastest Location wins, the first by name among equals. When current,
// the Location the binding already prefers, was measured and is within the
// larger of 10 ms and 20% of the fastest time, it is kept, so that jitter
// does not move a device.
func (p prober) nearest(ctx context.Context, candidates []candidate, current string) measurement {
	candidates = capCandidates(candidates, current)
	result := measurement{Candidates: len(candidates)}
	if len(candidates) == 0 {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, p.budget)
	defer cancel()

	var mu sync.Mutex
	best := map[string]time.Duration{}
	failed := map[string]error{}
	var wg sync.WaitGroup
	for _, c := range candidates {
		wg.Go(func() {
			for range p.samples {
				if ctx.Err() != nil {
					return
				}
				took, err := p.connectTime(ctx, c.Hostname)
				if err != nil {
					if ctx.Err() == nil {
						mu.Lock()
						failed[c.Location] = err
						mu.Unlock()
					}
					continue
				}
				mu.Lock()
				if old, ok := best[c.Location]; !ok || took < old {
					best[c.Location] = took
				}
				mu.Unlock()
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
	if p.beforeSnapshot != nil {
		p.beforeSnapshot()
	}
	mu.Lock()
	result.Times = maps.Clone(best)
	result.Failed = maps.Clone(failed)
	mu.Unlock()
	result.Location = choose(result.Times, current)
	return result
}

// choose picks the fastest Location, keeping current when it is close
// enough. Equal times go to the lower name.
func choose(times map[string]time.Duration, current string) string {
	if len(times) == 0 {
		return ""
	}
	names := make([]string, 0, len(times))
	for name := range times {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(times[a], times[b]), strings.Compare(a, b))
	})
	fastest := names[0]
	if kept, ok := times[current]; ok {
		margin := max(stayWithin, times[fastest]/stayFraction)
		if kept-times[fastest] <= margin {
			return current
		}
	}
	return fastest
}

// capCandidates keeps at most maxCandidates, chosen by sorted Location name,
// and always the current preference when it is one of them.
func capCandidates(candidates []candidate, current string) []candidate {
	if len(candidates) <= maxCandidates {
		return candidates
	}
	sorted := slices.Clone(candidates)
	slices.SortFunc(sorted, func(a, b candidate) int { return strings.Compare(a.Location, b.Location) })
	kept := sorted[:maxCandidates]
	if i := slices.IndexFunc(sorted, func(c candidate) bool { return c.Location == current }); i >= maxCandidates {
		kept = append(slices.Clone(kept[:maxCandidates-1]), sorted[i])
	}
	return kept
}
