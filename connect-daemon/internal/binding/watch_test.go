package binding

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// watcher runs Watch in the background and hands its events to the test.
type watcher struct {
	t      *testing.T
	events chan Event
	done   chan error
	cancel context.CancelFunc
}

func startWatch(t *testing.T, resolver *Resolver) *watcher {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	w := &watcher{t: t, events: make(chan Event, 16), done: make(chan error, 1), cancel: cancel}
	go func() { w.done <- resolver.Watch(ctx, testNetwork, func(event Event) { w.events <- event }) }()
	t.Cleanup(w.stop)
	return w
}

func (w *watcher) stop() {
	w.cancel()
	select {
	case err := <-w.done:
		if err != nil {
			w.t.Errorf("Watch returned %v", err)
		}
		w.done <- nil
	case <-time.After(5 * time.Second):
		w.t.Error("Watch did not return after its context ended")
	}
}

func (w *watcher) next() Event {
	w.t.Helper()
	select {
	case event := <-w.events:
		return event
	case <-time.After(5 * time.Second):
		w.t.Fatal("no event from Watch")
		return Event{}
	}
}

// quiet fails the test if Watch reports anything over several intervals.
func (w *watcher) quiet(api *fakeAPI) {
	w.t.Helper()
	before := api.requestCount()
	deadline := time.Now().Add(5 * time.Second)
	for api.requestCount() < before+3 {
		if time.Now().After(deadline) {
			w.t.Fatal("Watch stopped polling")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case event := <-w.events:
		w.t.Fatalf("unexpected event for an unchanged binding: %+v", event)
	default:
	}
}

func fastWatch(c *Config) {
	c.Interval = 2 * time.Millisecond
	c.MaxBackoff = 4 * time.Millisecond
}

func TestWatchReportsChangesAndWithdrawals(t *testing.T) {
	const key = "connectnetworkbindings/" + testBinding
	denied := setConditions(object{"type": "Ready", "status": "False", "reason": "PolicyDenied", "observedGeneration": 3})
	notReady := func(reason string) func(*testing.T, Event) {
		return func(t *testing.T, event Event) {
			var err *NotReadyError
			if !errors.As(event.Err, &err) || err.Reason != reason {
				t.Errorf("event error = %v, want a NotReadyError with reason %s", event.Err, reason)
			}
		}
	}
	planWith := func(prefix string) func(*testing.T, Event) {
		return func(t *testing.T, event Event) {
			if event.Withdrawn() || event.Plan.AllowedAddress.String() != prefix {
				t.Errorf("event = %+v, want a Plan with prefix %s", event, prefix)
			}
		}
	}
	// Each step changes the API and names the one event that must follow.
	steps := []struct {
		name   string
		change func(api *fakeAPI)
		check  func(*testing.T, Event)
	}{
		{"initial plan", func(*fakeAPI) {}, planWith("fd20:db8:4c:0:6::/96")},
		{"prefix changes", func(api *fakeAPI) {
			api.set(key, readyBinding(func(b object) { networkPlan(b)["expectedPrefix"] = "fd20:db8:4c:0:7::/96" }))
		}, planWith("fd20:db8:4c:0:7::/96")},
		{"authorization lost", func(api *fakeAPI) { api.set(key, readyBinding(denied)) }, notReady("PolicyDenied")},
		{"withdrawal reason changes", func(api *fakeAPI) {
			api.set(key, readyBinding(setConditions(object{"type": "Ready", "status": "False", "reason": "NoReadyPlacement", "observedGeneration": 3})))
		}, notReady("NoReadyPlacement")},
		{"authorized again with the same plan", func(api *fakeAPI) { api.set(key, readyBinding()) }, planWith("fd20:db8:4c:0:6::/96")},
		{"binding deleted", func(api *fakeAPI) { api.set(key, nil) }, func(t *testing.T, event Event) {
			if !errors.Is(event.Err, ErrBindingNotFound) {
				t.Errorf("event error = %v, want ErrBindingNotFound", event.Err)
			}
		}},
		{"binding created again", func(api *fakeAPI) { api.set(key, readyBinding()) }, planWith("fd20:db8:4c:0:6::/96")},
		{"credential refused", func(api *fakeAPI) { api.setStatus(http.StatusForbidden) }, func(t *testing.T, event Event) {
			if !errors.Is(event.Err, ErrRefused) {
				t.Errorf("event error = %v, want ErrRefused", event.Err)
			}
		}},
		{"credential accepted again", func(api *fakeAPI) { api.setStatus(0) }, planWith("fd20:db8:4c:0:6::/96")},
	}

	api, server := newFakeAPI(t)
	api.set(key, readyBinding())
	w := startWatch(t, newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, fastWatch))
	for _, step := range steps {
		step.change(api)
		event := w.next()
		step.check(t, event)
		if t.Failed() {
			t.Fatalf("after step %q", step.name)
		}
		// Nothing more is reported while the binding stays as it is.
		w.quiet(api)
	}
}

func TestWatchWithdrawsWhenStale(t *testing.T) {
	api, server := newFakeAPI(t)
	api.set("connectnetworkbindings/"+testBinding, readyBinding())
	w := startWatch(t, newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, func(c *Config) {
		fastWatch(c)
		c.StaleAfter = 3
	}))
	if event := w.next(); event.Withdrawn() {
		t.Fatalf("first event = %+v, want a Plan", event)
	}

	before := api.requestCount()
	api.setStatus(http.StatusServiceUnavailable)
	event := w.next()
	if !errors.Is(event.Err, ErrStale) {
		t.Fatalf("event error = %v, want ErrStale", event.Err)
	}
	var apiErr *APIError
	if !errors.As(event.Err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable {
		t.Errorf("the stale error does not wrap the last failure: %v", event.Err)
	}
	if failed := api.requestCount() - before; failed < 3 {
		t.Errorf("withdrawn after %d failed reads, want at least 3", failed)
	}
	// Further failures are not reported again.
	w.quiet(api)

	api.setStatus(0)
	if event := w.next(); event.Withdrawn() {
		t.Errorf("event = %+v, want the Plan back once the API answers", event)
	}
}

func TestWatchBacksOffWhileFailing(t *testing.T) {
	api, server := newFakeAPI(t)
	api.setStatus(http.StatusServiceUnavailable)
	resolver := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, func(c *Config) {
		c.Interval = 20 * time.Millisecond
		c.MaxBackoff = time.Hour
		c.StaleAfter = 100
	})
	startWatch(t, resolver)
	// Reads at 0, 20, 60 and 140 ms: four in the first 200 ms, where a
	// fixed interval would make ten.
	time.Sleep(200 * time.Millisecond)
	if n := api.requestCount(); n < 2 || n > 5 {
		t.Errorf("%d reads in 200ms, want the delay to double from 20ms", n)
	}
}

func TestRefreshRereadsEarly(t *testing.T) {
	api, server := newFakeAPI(t)
	api.set("connectnetworkbindings/"+testBinding, readyBinding())
	resolver := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, func(c *Config) { c.Interval = time.Hour })
	resolver.nudgeGap = 50 * time.Millisecond
	w := startWatch(t, resolver)
	if event := w.next(); event.Withdrawn() {
		t.Fatalf("first event = %+v, want a Plan", event)
	}

	api.set("connectnetworkbindings/"+testBinding, nil)
	resolver.Refresh()
	if event := w.next(); !errors.Is(event.Err, ErrBindingNotFound) {
		t.Fatalf("event error = %v, want ErrBindingNotFound", event.Err)
	}

	// A second nudge right away waits out the gap.
	api.set("connectnetworkbindings/"+testBinding, readyBinding())
	nudged := time.Now()
	resolver.Refresh()
	if event := w.next(); event.Withdrawn() {
		t.Fatalf("event = %+v, want a Plan", event)
	}
	if waited := time.Since(nudged); waited < 30*time.Millisecond {
		t.Errorf("the second early re-read came after %v, want it held back", waited)
	}
}

func TestWatchRejectsBadNetworkName(t *testing.T) {
	_, server := newFakeAPI(t)
	resolver := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil)
	if err := resolver.Watch(t.Context(), "../other", func(Event) {}); err == nil {
		t.Error("Watch accepted a bad network name")
	}
}
