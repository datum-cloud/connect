package daemon

import (
	"context"
	"errors"
	"go.datum.net/connect-daemon/internal/tunnel"
	"go.datum.net/connect-go/masque"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/localapi"
)

var errNoSuchHost = errors.New("dial gw-1.connect.example.com:443: lookup gw-1.connect.example.com: no such host")

// locatorEnv is an environment with a network whose binding is served from
// region-one.
func locatorEnv(t *testing.T) (*env, binding.Plan, string) {
	t.Helper()
	e := newEnv(t)
	e.up()
	plan := testPlan("net-a", 1)
	plan.Location = "region-one"
	return e, plan, e.network(plan)
}

func (e *env) relocates(n int) []relocateCall {
	e.t.Helper()
	var calls []relocateCall
	eventually(e.t, "the locator to ask the control plane", func() bool {
		calls = e.control.relocateCalls()
		return len(calls) >= n
	})
	return calls
}

func TestTunnelDownMakesTheLocatorRechooseTheLocation(t *testing.T) {
	e, plan, iface := locatorEnv(t)
	e.control.relocations = []binding.Relocation{{Gateway: plan.Gateway, Preferred: "region-two", Moved: true}}
	e.tunnels.setDown(iface, errNoSuchHost)
	e.d.joinWait = 50 * time.Millisecond

	// The join does not report success: the gateway could not be attached to.
	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
	if err == nil {
		t.Fatal("a join whose tunnel is down reported success")
	}
	calls := e.relocates(1)
	if calls[0] != (relocateCall{network: "net-a", served: "region-one", tunnelDown: true}) {
		t.Errorf("Relocate was called with %+v", calls[0])
	}
	// The move is read by the binding watch at once, not at its interval.
	eventually(t, "the binding watch to be nudged", func() bool { return e.resolver.refreshed() > 0 })
}

func TestJoinSaysWhenTheGatewayCannotBeReachedFromThisHost(t *testing.T) {
	e, plan, iface := locatorEnv(t)
	e.control.relocations = []binding.Relocation{{
		Gateway: plan.Gateway, Candidates: 1, ServedUnreachable: true,
		Unreachable: map[string]error{"region-one": errNoSuchHost},
	}}
	e.tunnels.setDown(iface, errNoSuchHost)
	e.d.joinWait = 400 * time.Millisecond

	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
	var apiErr *localapi.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway {
		t.Fatalf("Join = %v, want a 502", err)
	}
	for _, want := range []string{"region-one", "cannot be reached from this host", "no such host"} {
		if !strings.Contains(apiErr.Message, want) {
			t.Errorf("the message %q does not say %q", apiErr.Message, want)
		}
	}
	// A failed join leaves nothing behind.
	if status := e.status("net-a"); status.Running {
		t.Errorf("the failed join left an attachment: %+v", status)
	}
}

func TestJoinReportsADownTunnelEvenWhenNothingTellsWhy(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.tunnels.setDown(iface, errNoSuchHost)
	e.d.joinWait = 100 * time.Millisecond
	_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
	var apiErr *localapi.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway || !strings.Contains(apiErr.Message, "no such host") {
		t.Errorf("Join = %v", err)
	}
}

func TestAJoinStillSettingUpIsNotAFailure(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.tunnels.setHold(iface, make(chan struct{}))
	e.d.joinWait = 50 * time.Millisecond
	if joined := e.join("net-a"); joined.State != localapi.StateReconnecting || !joined.Running {
		t.Errorf("joined %+v", joined)
	}
}

func TestAReadyPlacementMakesTheLocatorLookWhileAttached(t *testing.T) {
	e, plan, iface := locatorEnv(t)
	events := make(chan struct{})
	e.control.placements = events
	e.control.relocations = []binding.Relocation{{Gateway: plan.Gateway, Preferred: "region-two", Moved: true}}
	e.join("net-a")
	e.waitState("net-a", localapi.StateConnected)
	_ = iface

	// Nothing is asked until an event arrives.
	time.Sleep(50 * time.Millisecond)
	if calls := e.control.relocateCalls(); len(calls) != 0 {
		t.Fatalf("the locator asked without an event: %+v", calls)
	}
	events <- struct{}{}
	calls := e.relocates(1)
	if calls[0] != (relocateCall{network: "net-a", served: "region-one", tunnelDown: false}) {
		t.Errorf("Relocate was called with %+v", calls[0])
	}
	if got := e.control.watched; len(got) != 1 || got[0] != plan.Gateway {
		t.Errorf("the placement watch was opened for %v, want the plan's gateway", got)
	}
}

func TestTheLocatorWaitsLongerEachTimeItFindsNothingToChange(t *testing.T) {
	e, plan, _ := locatorEnv(t)
	e.d.backoff = Backoff{Initial: 60 * time.Millisecond, Max: 240 * time.Millisecond}
	events := make(chan struct{})
	e.control.placements = events
	// Candidates were measured and none moved.
	e.control.relocations = []binding.Relocation{{Gateway: plan.Gateway, Candidates: 2}}
	e.join("net-a")
	e.waitState("net-a", localapi.StateConnected)

	start := time.Now()
	events <- struct{}{}
	e.relocates(1)
	events <- struct{}{}
	e.relocates(2)
	first := time.Since(start)
	events <- struct{}{}
	e.relocates(3)
	if second := time.Since(start) - first; first < 50*time.Millisecond || second < 100*time.Millisecond {
		t.Errorf("the second look came after %v and the third %v later; want about 60ms and 120ms", first, second)
	}
}

func TestTheLocatorStaysQuietWithoutEvents(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.control.placements = make(chan struct{})
	e.join("net-a")
	e.waitState("net-a", localapi.StateConnected)
	time.Sleep(150 * time.Millisecond)
	if calls := e.control.relocateCalls(); len(calls) != 0 {
		t.Errorf("the locator asked %d times with no event", len(calls))
	}
	_ = iface
}

func TestTheLocatorWaitsAfterALookThatMeasuredNothing(t *testing.T) {
	e, plan, _ := locatorEnv(t)
	e.d.backoff = Backoff{Initial: 150 * time.Millisecond, Max: 300 * time.Millisecond}
	events := make(chan struct{})
	e.control.placements = events
	// No Location was ready to measure.
	e.control.relocations = []binding.Relocation{{Gateway: plan.Gateway}}
	e.join("net-a")
	e.waitState("net-a", localapi.StateConnected)

	start := time.Now()
	events <- struct{}{}
	e.relocates(1)
	events <- struct{}{}
	e.relocates(2)
	if took := time.Since(start); took < 120*time.Millisecond {
		t.Errorf("the second look came %v after the first event; the locator did not wait", took)
	}
}

func TestTheLocatorSkipsALookWhenNothingHasChanged(t *testing.T) {
	e, plan, _ := locatorEnv(t)
	e.d.backoff = Backoff{Initial: 10 * time.Millisecond, Max: 20 * time.Millisecond}
	events := make(chan struct{})
	e.control.placements = events
	e.control.relocations = []binding.Relocation{{Gateway: plan.Gateway, Candidates: 2, Preferred: "region-two"}}
	e.join("net-a")
	e.waitState("net-a", localapi.StateConnected)
	e.d.mu.Lock()
	a := e.d.projects[testProject].attachments["net-a"]
	e.d.mu.Unlock()

	// The tunnel failing again and again, as in a long outage.
	a.nudgeLocate()
	e.relocates(1)
	for range 3 {
		time.Sleep(40 * time.Millisecond)
		a.nudgeLocate()
	}
	time.Sleep(60 * time.Millisecond)
	if calls := e.control.relocateCalls(); len(calls) != 1 {
		t.Fatalf("the locator looked %d times with nothing changed: %+v", len(calls), calls)
	}

	// A Location becoming Ready is a change.
	events <- struct{}{}
	e.relocates(2)
	time.Sleep(40 * time.Millisecond)
	a.nudgeLocate()
	time.Sleep(60 * time.Millisecond)
	if calls := e.control.relocateCalls(); len(calls) != 2 {
		t.Errorf("the locator looked %d times, want 2: a look is owed for the event only", len(calls))
	}
}

func TestTheLocatorLooksAgainWhenTheTunnelFailsAfterARecovery(t *testing.T) {
	e, plan, iface := locatorEnv(t)
	e.d.backoff = Backoff{Initial: 10 * time.Millisecond, Max: 20 * time.Millisecond}
	e.control.relocations = []binding.Relocation{{Gateway: plan.Gateway, Candidates: 2, Preferred: "region-two"}}
	e.join("net-a")
	e.waitState("net-a", localapi.StateConnected)
	cfg := e.tunnels.config(iface)

	cfg.Notify(tunnel.Update{Err: errors.New("down")})
	e.relocates(1)
	time.Sleep(50 * time.Millisecond)
	// The session comes up: the outage is over and nothing is looked at.
	cfg.Notify(tunnel.Update{Attached: true})
	eventually(t, "the control plane to be told of the recovery", func() bool {
		e.control.mu.Lock()
		defer e.control.mu.Unlock()
		return len(e.control.recovered) > 0
	})
	if calls := e.control.relocateCalls(); len(calls) != 1 {
		t.Fatalf("the recovery caused a look: %+v", calls)
	}
	// A new outage is looked at, though the inputs are as they were.
	cfg.Notify(tunnel.Update{Err: errors.New("down again")})
	e.relocates(2)
}

// releasingError is a refusal with a delay to wait, as the gateway sends
// while it releases a device's previous admission.
type releasingError struct{}

func (releasingError) Error() string {
	return "masque: provider refused the h3 request: 503 Service Unavailable"
}
func (releasingError) RetryAfter() time.Duration { return time.Second }

// joinWhileRefused starts a join whose tunnel the gateway refuses with err
// and returns what the join answers, with the hold that lets it attach.
func joinWhileRefused(t *testing.T, e *env, iface string, err error) (chan struct{}, <-chan error, time.Time) {
	t.Helper()
	hold := make(chan struct{})
	e.tunnels.setHold(iface, hold)
	started := time.Now()
	done := make(chan error, 1)
	go func() {
		_, err := e.d.Join(context.Background(), testProject, "net-a", localapi.JoinOptions{})
		done <- err
	}()
	eventually(t, "the tunnel to start", func() bool { return e.tunnels.config(iface).Notify != nil })
	e.tunnels.config(iface).Notify(tunnel.Update{Err: err})
	return hold, done, started
}

func TestJoinKeepsWaitingWhileTheGatewayReleasesAPreviousAdmission(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.d.joinWait, e.d.joinRefusedWait = 500*time.Millisecond, 5*time.Second
	hold, done, started := joinWhileRefused(t, e, iface, releasingError{})

	// Past the ordinary wait, still refused: the join does not answer.
	select {
	case err := <-done:
		t.Fatalf("the join answered while the gateway only asked it to wait: %v", err)
	case <-time.After(750 * time.Millisecond):
	}
	close(hold) // the previous admission is released and the session attaches
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Join = %v, want success once the session attached", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the join did not end when the session attached")
	}
	if time.Since(started) < 750*time.Millisecond {
		t.Error("the join ended before the gateway let it attach")
	}
	e.waitState("net-a", localapi.StateConnected)
}

func TestJoinFailsNamingTheReasonWhenTheGatewayKeepsAskingToWait(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.d.joinWait, e.d.joinRefusedWait = 100*time.Millisecond, 400*time.Millisecond
	_, done, started := joinWhileRefused(t, e, iface, releasingError{})

	var err error
	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the join did not end at its deadline")
	}
	var apiErr *localapi.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway || !strings.Contains(apiErr.Message, "still releasing a previous admission") {
		t.Fatalf("Join = %v, want a 502 naming the release", err)
	}
	if took := time.Since(started); took < 350*time.Millisecond {
		t.Errorf("the join gave up after %v, before its deadline", took)
	}
	if status := e.status("net-a"); status.Running {
		t.Errorf("the failed join left an attachment: %+v", status)
	}
}

func TestJoinFailsAtOnceOnABadRequest(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.d.joinWait, e.d.joinRefusedWait = 5*time.Second, 5*time.Second
	_, done, started := joinWhileRefused(t, e, iface, &masque.StatusError{Code: http.StatusBadRequest})

	var err error
	select {
	case err = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the join waited on a refusal that will not change")
	}
	var apiErr *localapi.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway || !strings.Contains(apiErr.Message, "refused") {
		t.Errorf("Join = %v, want a 502 saying the gateway refused", err)
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("the join took %v", took)
	}
}

func TestJoinDoesNotFailAtOnceOnA404WhileTheGatewayProvisions(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.d.joinWait, e.d.joinRefusedWait = 400*time.Millisecond, 5*time.Second
	_, done, started := joinWhileRefused(t, e, iface, &masque.StatusError{Code: http.StatusNotFound})

	select {
	case err := <-done:
		t.Fatalf("the join answered before its wait ended: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	var err error
	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the join did not end at its wait")
	}
	var apiErr *localapi.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway {
		t.Errorf("Join = %v, want a 502 at the end of the wait", err)
	}
	if took := time.Since(started); took < 350*time.Millisecond {
		t.Errorf("the join ended after %v, before its wait", took)
	}
}

func TestJoinEndsAtOnceWhenTheGatewayIsFoundUnreachableWhileWaiting(t *testing.T) {
	e, plan, iface := locatorEnv(t)
	e.d.backoff = Backoff{Initial: 10 * time.Millisecond, Max: 20 * time.Millisecond}
	e.d.joinWait, e.d.joinRefusedWait = 100*time.Millisecond, 10*time.Second
	events := make(chan struct{})
	e.control.placements = events
	e.control.relocations = []binding.Relocation{{Gateway: plan.Gateway, Candidates: 1}}
	_, done, started := joinWhileRefused(t, e, iface, releasingError{})

	select {
	case err := <-done:
		t.Fatalf("the join answered while the gateway only asked it to wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	// A Location becomes Ready, and the look finds the served one unreachable.
	e.control.mu.Lock()
	e.control.relocations = []binding.Relocation{{
		Gateway: plan.Gateway, Candidates: 1, ServedUnreachable: true,
		Unreachable: map[string]error{"region-one": errNoSuchHost},
	}}
	e.control.mu.Unlock()
	events <- struct{}{}

	var err error
	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the join kept waiting on a gateway that cannot be reached")
	}
	var apiErr *localapi.Error
	if !errors.As(err, &apiErr) || !strings.Contains(apiErr.Message, "cannot be reached from this host") {
		t.Errorf("Join = %v, want the unreachable message", err)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("the join took %v", took)
	}
}

func TestJoinKeepsWaitingThroughAFailureOfAnotherKind(t *testing.T) {
	e, _, iface := locatorEnv(t)
	// The ordinary wait is long enough that a slow machine records the first
	// refusal before it ends, or the join answers early without waiting.
	e.d.joinWait, e.d.joinRefusedWait = 500*time.Millisecond, 10*time.Second
	hold, done, _ := joinWhileRefused(t, e, iface, releasingError{})
	time.Sleep(750 * time.Millisecond) // past the ordinary wait
	// One network error between two refusals does not end the wait.
	e.tunnels.config(iface).Notify(tunnel.Update{Err: errors.New("read udp: i/o timeout")})
	select {
	case err := <-done:
		t.Fatalf("one failure of another kind ended the longer wait: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(hold)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Join = %v, want success once the session attached", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the join did not end when the session attached")
	}
}

func TestJoinEndsAtOnceOnABadRequestAfterAFailureOfAnotherKind(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.d.joinWait, e.d.joinRefusedWait = 100*time.Millisecond, 10*time.Second
	_, done, _ := joinWhileRefused(t, e, iface, releasingError{})
	time.Sleep(250 * time.Millisecond)
	e.tunnels.config(iface).Notify(tunnel.Update{Err: errors.New("read udp: i/o timeout")})
	time.Sleep(100 * time.Millisecond)
	e.tunnels.config(iface).Notify(tunnel.Update{Err: &masque.StatusError{Code: http.StatusBadRequest}})
	select {
	case err := <-done:
		var apiErr *localapi.Error
		if !errors.As(err, &apiErr) || !strings.Contains(apiErr.Message, "refused") {
			t.Errorf("Join = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a 400 did not end the longer wait")
	}
}

func TestJoinAtTheDeadlineAnswersWithTheLastFailureWhenItIsNotRetryable(t *testing.T) {
	e, _, iface := locatorEnv(t)
	e.d.joinWait, e.d.joinRefusedWait = 100*time.Millisecond, 500*time.Millisecond
	_, done, _ := joinWhileRefused(t, e, iface, releasingError{})
	time.Sleep(200 * time.Millisecond) // past the ordinary wait, in the longer one
	e.tunnels.config(iface).Notify(tunnel.Update{Err: &masque.StatusError{Code: http.StatusNotFound}})

	var err error
	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the join did not end at its deadline")
	}
	var apiErr *localapi.Error
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadGateway {
		t.Fatalf("Join = %v, want a 502", err)
	}
	if !strings.Contains(apiErr.Message, "404") || strings.Contains(apiErr.Message, "still releasing") {
		t.Errorf("the message %q should carry the 404 and not the release text", apiErr.Message)
	}
}
