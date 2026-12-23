package daemon

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/masque"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
	"go.datum.net/connect-daemon/internal/tunnel"
)

// phase is where an attachment is in its life.
type phase int

const (
	// phaseAttaching: no session has come up yet under the current plan.
	phaseAttaching phase = iota
	// phaseAttached: the session is up and its network is on the host.
	phaseAttached
	// phaseDown: the last attempt failed and another follows.
	phaseDown
	// phaseWithdrawn: the control plane took the plan away. The attachment
	// keeps watching and comes back when the binding does.
	phaseWithdrawn
	// phaseSetupRequired: the helper holds no approval that covers the
	// network's plan. An administrator has to approve it.
	phaseSetupRequired
	// phaseHelperUnavailable: nothing serves the helper's socket, or the
	// helper is too old. An administrator has to install or upgrade it.
	phaseHelperUnavailable
)

// blocked reports whether the phase waits for an administrator to set up
// the helper.
func (p phase) blocked() bool { return p == phaseSetupRequired || p == phaseHelperUnavailable }

// Stages an attachment reports in last_error_stage.
const (
	stageBinding  = "binding"
	stageHelper   = "helper"
	stageApproval = "helper_approval"
	stageApply    = "apply"
	stageTunnel   = "tunnel"
	stageGateway  = "gateway_session"
)

// snapshot is an attachment's state at one moment.
type snapshot struct {
	phase phase
	// plan is the plan in use, or the last one before a withdrawal.
	plan *binding.Plan
	// network, transport and stats describe the session while attached.
	network   connect.Network
	transport string
	stats     func() connect.Stats
	// err and stage describe the last failure or the withdrawal.
	err   string
	stage string
	// cause is the error err describes, for the last failed attempt.
	cause error
	// attempts counts the failed attempts, so that a caller can tell a
	// failure that came after it woke the attachment from an older one.
	attempts uint64
	// warnings came with the last applied network.
	warnings []string
	// dns is the private DNS the helper's approval sets up for the
	// session, which may differ from the plan's, or nil. dnsKnown is false
	// when the daemon could not ask the helper.
	dns      *binding.DNS
	dnsKnown bool
	// site is the session's site routing, or nil.
	site *siteRouting
	// unreachable says why the gateway cannot be reached from this host,
	// when the locator found that neither the Location being served nor any
	// other Ready one answers. It is empty otherwise.
	unreachable string
	// refusal says how the gateway last refused the session, or none.
	refusal refusal
	// refusedFor is the delay a retryable refusal asked for.
	refusedFor time.Duration
	// pending is the plan the control plane moved the binding to while the
	// helper holds no approval for it. The session keeps running under plan
	// until an administrator approves pending.
	pending *binding.Plan
}

// refusal is how the gateway refused a session.
type refusal int

const (
	// refusalNone is no refusal: the session failed some other way.
	refusalNone refusal = iota
	// refusalRetryable is a refusal with a delay to wait, such as the 503
	// the gateway sends while it releases the device's previous admission.
	refusalRetryable
	// refusalDefinitive is a refusal that waiting does not change: a 400,
	// which says the request itself is wrong. Other statuses, such as a 404
	// while the gateway is still provisioning or a 429, are not: they end
	// a join at the first wait as any other failure does. A 429's
	// Retry-After is not read, because the client library exposes the delay
	// of a 503 only.
	refusalDefinitive
)

// classifyRefusal says how err refuses a session, and for a retryable
// refusal the delay it asked for.
func classifyRefusal(err error) (refusal, time.Duration) {
	var later interface{ RetryAfter() time.Duration }
	if errors.As(err, &later) && later.RetryAfter() > 0 {
		return refusalRetryable, later.RetryAfter()
	}
	var status *masque.StatusError
	if errors.As(err, &status) && status.Code == http.StatusBadRequest {
		return refusalDefinitive, 0
	}
	return refusalNone, 0
}

// stageError is a failed attempt and the step that failed.
type stageError struct {
	stage string
	err   error
}

func (e *stageError) Error() string { return e.err.Error() }
func (e *stageError) Unwrap() error { return e.err }

// attachment keeps one network attached. It owns one goroutine tree: run,
// the binding watch beside it, and under run one tunnel at a time, each with
// its own helper session, TUN device and connect-go client.
type attachment struct {
	d        *Daemon
	project  string
	network  string
	iface    string
	key      ed25519.PrivateKey
	resolver Resolver
	control  ControlPlane
	log      *slog.Logger
	// relocate nudges the locator: a Location of the gateway became Ready
	// or the tunnel went down. Its one slot coalesces nudges.
	relocate chan struct{}
	// placements counts the times a Location of the gateway became Ready.
	placements atomic.Uint64
	// recoveries counts the times the session came up.
	recoveries atomic.Uint64

	cancel context.CancelFunc
	// done is closed when run has returned and the host holds nothing of
	// the attachment.
	done chan struct{}
	// first is closed at the first outcome: attached, a failed attempt or
	// a withdrawal. firstState is the state at that moment.
	first      chan struct{}
	firstOnce  sync.Once
	firstState snapshot
	// retry cuts a wait between attempts short, after an administrator
	// set up the helper.
	retry chan struct{}

	// carried is a move that waited for an approval when its session
	// failed. run makes the move once the approval is there, and the next
	// session under the old plan keeps waiting for it meanwhile. Only
	// run's goroutine uses it.
	carried *binding.Event

	mu sync.Mutex
	st snapshot
	// changed is closed, and replaced, at each change of st, once someone
	// asked for it with changes.
	changed chan struct{}
}

// changes returns a channel that is closed at the next change of the
// attachment's state. Ask for it before reading the state, so that a change
// between the two is not missed.
func (a *attachment) changes() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.changed == nil {
		a.changed = make(chan struct{})
	}
	return a.changed
}

// wake makes a waiting attachment try again now.
func (a *attachment) wake() {
	select {
	case a.retry <- struct{}{}:
	default:
	}
}

func (a *attachment) id() string { return a.project + "/" + a.network }

func (a *attachment) snapshot() snapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.st
}

func (a *attachment) update(change func(*snapshot)) {
	a.mu.Lock()
	change(&a.st)
	if a.changed != nil {
		close(a.changed)
		a.changed = nil
	}
	a.mu.Unlock()
}

func (a *attachment) outcome() {
	a.firstOnce.Do(func() {
		a.firstState = a.snapshot()
		close(a.first)
	})
}

// stop ends the attachment and waits until its network, DNS and interface
// are gone from the host.
func (a *attachment) stop() {
	a.cancel()
	<-a.done
}

// run keeps the network attached until ctx ends. initial is the plan a join
// just resolved, or nil to wait for the watch's first read.
func (a *attachment) run(ctx context.Context, initial *binding.Plan) {
	defer close(a.done)

	// The watch reports into a one-slot mailbox that keeps the newest
	// event: an attachment only ever needs the current answer.
	events := make(chan binding.Event, 1)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		err := a.resolver.Watch(ctx, a.network, func(ev binding.Event) {
			select {
			case <-events:
			default:
			}
			events <- ev
		})
		if err != nil && ctx.Err() == nil {
			a.log.Error("the binding watch stopped", "err", err)
		}
	}()
	defer func() { <-watched }()

	var workers sync.WaitGroup
	defer workers.Wait()
	locating := false

	plan := initial
	delay := a.d.backoff.Initial
	for ctx.Err() == nil {
		if plan == nil {
			select {
			case <-ctx.Done():
				return
			case ev := <-events:
				plan = a.accept(ev)
			}
			continue
		}
		// A move that waited when the last session failed happens as soon
		// as the helper is known to hold its approval, even when the old
		// plan can no longer be opened.
		if a.carried != nil {
			if approved, err := a.approvalOf(ctx, a.carried.Plan); err == nil && approved {
				a.log.Info("the helper holds the approval for the moved binding; moving")
				plan = a.accept(*a.carried)
				delay = a.d.backoff.Initial
				continue
			}
		}
		a.update(func(s *snapshot) { s.plan = plan })
		a.startLocator(ctx, plan.Gateway, &workers, &locating)
		// A binding the daemon did not create, such as one an upgrade from
		// the Rust daemon brought along, chose a gateway too: keep it for
		// the next time the binding is created.
		a.d.rememberGateway(a.project, a.network, plan.Gateway)

		changed, attached, err := a.session(ctx, *plan, events)
		a.update(func(s *snapshot) {
			// A move that still waits stays in the status, so a join
			// still walks the administrator through its approval.
			if a.carried == nil {
				s.pending = nil
			}
			s.network, s.transport, s.warnings, s.site, s.dns, s.dnsKnown = connect.Network{}, "", nil, nil, nil, false
		})
		switch {
		case changed != nil:
			// The control plane changed the plan or withdrew it. Start
			// over at once with whatever it says now.
			a.log.Info("the binding's plan changed; restarting the attachment", "withdrawn", changed.Withdrawn())
			plan = a.accept(*changed)
			delay = a.d.backoff.Initial
			continue
		case err == nil:
			return // ctx ended it
		}
		a.fail(err)
		if attached {
			delay = a.d.backoff.Initial
		}
		// The gateway refusing the key may be the binding's doing. Ask the
		// watch to look now rather than at its next interval.
		a.resolver.Refresh()
		a.log.Warn("attachment failed; retrying", "retry_in", delay, "err", err)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-a.retry:
			timer.Stop()
			delay = a.d.backoff.Initial
			continue
		case ev := <-events:
			timer.Stop()
			plan = a.next(*plan, ev)
		}
		delay = min(2*delay, a.d.backoff.Max)
	}
}

// next takes a watch event that arrived between attempts under plan and
// returns the plan to attach with, or nil when the event withdraws it. While
// a move waits for an approval, a further location move replaces the
// waiting one and the attachment keeps reconnecting to plan; run makes the
// move once the helper holds the approval.
func (a *attachment) next(plan binding.Plan, ev binding.Event) *binding.Plan {
	if a.carried == nil || ev.Withdrawn() {
		return a.accept(ev)
	}
	if ev.Plan.SameAttachment(plan) {
		// The binding moved back.
		a.carried = nil
		next := ev.Plan
		a.update(func(s *snapshot) { s.plan, s.pending = &next, nil })
		return &next
	}
	if locationMove(plan, ev.Plan) && a.approvable(ev.Plan) {
		a.carried = &ev
		waiting := ev.Plan
		a.update(func(s *snapshot) { s.pending = &waiting })
		return &plan
	}
	return a.accept(ev)
}

// accept takes a watch event and returns the plan to attach with, or nil
// when the event withdraws it.
func (a *attachment) accept(ev binding.Event) *binding.Plan {
	if ev.Withdrawn() {
		a.carried = nil
		a.log.Warn("the binding was withdrawn; waiting for it to return", "err", ev.Err)
		a.update(func(s *snapshot) {
			s.phase, s.err, s.stage, s.pending = phaseWithdrawn, ev.Err.Error(), stageBinding, nil
		})
		a.outcome()
		return nil
	}
	a.carried = nil
	plan := ev.Plan
	a.update(func(s *snapshot) { s.phase, s.plan, s.err, s.stage, s.pending = phaseAttaching, &plan, "", "", nil })
	return &plan
}

// fail records a failed attempt in the status.
func (a *attachment) fail(err error) {
	stage := stageTunnel
	var staged *stageError
	if errors.As(err, &staged) {
		stage = staged.stage
	}
	next := phaseDown
	switch {
	case errors.Is(err, helper.ErrNotApproved):
		next, stage = phaseSetupRequired, stageApproval
	case errors.Is(err, helper.ErrUnreachable), errors.Is(err, helper.ErrVersion):
		next, stage = phaseHelperUnavailable, stageHelper
	case errors.Is(err, helper.ErrRefused), errors.Is(err, tunnel.ErrRouteNotAllowed):
		stage = stageApply
		// A refusal is the gateway's doing when the approval covers the
		// plan, and the approval's when it does not: then an administrator
		// has to widen it.
		if !a.approvalCovers() {
			next = phaseSetupRequired
		}
	}
	a.update(func(s *snapshot) {
		s.phase, s.err, s.stage, s.cause = next, err.Error(), stage, err
		s.attempts++
	})
	a.outcome()
	if stage == stageTunnel {
		a.nudgeLocate()
	}
}

// sessionRequest is the network an attachment's session asks the helper to
// open. It is the plan's approval, unless the helper holds an approval that
// covers the plan only without its resolver, as when private DNS settings
// appear after the join: then it is the plan without the resolver, so the
// device stays connected without private DNS until an administrator approves
// it. withheld is the resolver route left out, or invalid when none is.
func (a *attachment) sessionRequest(ctx context.Context, plan binding.Plan) (want *helper.Approval, withheld netip.Prefix) {
	want = openRequest(a.iface, plan, a.d.forwardNetworks, a.d.siteNetworks)
	stripped, route, ok := withoutResolver(plan)
	if want == nil || !ok {
		return want, netip.Prefix{}
	}
	inspectCtx, cancel := context.WithTimeout(ctx, a.d.helperTimeout)
	defer cancel()
	status, err := a.d.helper.Inspect(inspectCtx)
	if err != nil || joinApproved(status, *want, false) {
		return want, netip.Prefix{}
	}
	narrower := openRequest(a.iface, stripped, a.d.forwardNetworks, a.d.siteNetworks)
	if narrower == nil || !joinApproved(status, *narrower, false) {
		return want, netip.Prefix{}
	}
	a.log.Warn("the helper's approval does not cover the private DNS resolver; attaching without private DNS until an administrator approves it", "resolver", route)
	return narrower, route
}

// fullyApproved reports whether the helper holds an approval of all of plan,
// its resolver route included. It is false when the helper cannot be asked.
func (a *attachment) fullyApproved(ctx context.Context, plan binding.Plan) bool {
	want := openRequest(a.iface, plan, a.d.forwardNetworks, a.d.siteNetworks)
	if want == nil {
		return false
	}
	inspectCtx, cancel := context.WithTimeout(ctx, a.d.helperTimeout)
	defer cancel()
	status, err := a.d.helper.Inspect(inspectCtx)
	return err == nil && joinApproved(status, *want, false)
}

// approvalCovers reports whether the helper holds an approval that covers
// the attachment's plan. It answers true when it cannot tell.
func (a *attachment) approvalCovers() bool {
	s := a.snapshot()
	if s.plan == nil {
		return true
	}
	want, err := approvalFor(a.iface, *s.plan, a.d.forwardNetworks, a.d.siteNetworks)
	if err != nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, err := a.d.helper.Inspect(ctx)
	if err != nil {
		return true
	}
	return joinApproved(status, want, false)
}

// errUnapprovable reports a plan the helper could never be asked to
// approve, so waiting for its approval is pointless.
var errUnapprovable = errors.New("the plan cannot be approved")

// approvable reports whether the helper could be asked to approve plan.
func (a *attachment) approvable(plan binding.Plan) bool {
	_, err := approvalFor(a.iface, plan, a.d.forwardNetworks, a.d.siteNetworks)
	return err == nil
}

// approvalOf reports whether the helper holds an approval that would open
// plan. The error is errUnapprovable when the plan cannot be approved at
// all, or why the helper could not be inspected.
func (a *attachment) approvalOf(ctx context.Context, plan binding.Plan) (bool, error) {
	want, err := approvalFor(a.iface, plan, a.d.forwardNetworks, a.d.siteNetworks)
	if err != nil {
		return false, errUnapprovable
	}
	ctx, cancel := context.WithTimeout(ctx, approvalCheckTimeout)
	defer cancel()
	status, err := a.d.helper.Inspect(ctx)
	if err != nil {
		return false, err
	}
	return joinApproved(status, want, false), nil
}

// approvalCheckTimeout bounds a look at the helper's approvals from a
// running session, whose events wait meanwhile.
const approvalCheckTimeout = 2 * time.Second

// locationMove reports whether next only moves cur to another location of
// the same binding: the same VPC, connection policy and routes, at another
// gateway address or with another address claim. Only such a move waits
// for an approval. Any other change, such as another VPC, restarts the
// attachment at once, so the device never keeps access the control plane
// took away.
func locationMove(cur, next binding.Plan) bool {
	return cur.Binding == next.Binding && cur.VPC == next.VPC && cur.PolicyRevision == next.PolicyRevision &&
		slices.Equal(cur.AllowedRoutes, next.AllowedRoutes)
}

// pendingWarning is the status's warning for a move that waits for an
// administrator.
func pendingWarning(current, pending binding.Plan) string {
	return fmt.Sprintf("the binding moved to gateway %s with address %s; the device stays on %s until an administrator approves the new network for the helper (run join again)",
		pending.Authority, pending.AllowedAddress, current.Authority)
}

// errHelperLost reports that the helper's connection ended under a running
// attachment. The helper removes the interface when that happens.
var errHelperLost = errors.New("the network helper closed the session; the interface is gone")

// session runs one tunnel under plan: it opens a helper session, runs the
// tunnel on the session's device with the session as its host, and tears
// both down before it returns.
//
// It returns the event that ended it when the control plane changed the
// plan, an error when the attempt failed, and neither when ctx ended it.
// attached reports whether the session came up at all.
func (a *attachment) session(ctx context.Context, plan binding.Plan, events <-chan binding.Event) (changed *binding.Event, attached bool, err error) {
	// The gateway keeps one session per Connector. A second network of this
	// device on the same gateway would take the first one's session, and
	// the two would then replace each other forever.
	if holder, ok := a.d.claim(plan.Authority, a.id()); !ok {
		return nil, false, &stageError{stageGateway, fmt.Errorf(
			"gateway %s already carries this device's session for %s; a gateway keeps one session per Connector, so leave that network first",
			plan.Authority, holder)}
	}
	defer a.d.release(plan.Authority, a.id())

	want, withheld := a.sessionRequest(ctx, plan)
	openCtx, cancelOpen := context.WithTimeout(ctx, a.d.helperTimeout)
	sess, err := a.d.helper.Open(openCtx, a.iface, want)
	cancelOpen()
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, nil
		}
		return nil, false, &stageError{stageHelper, fmt.Errorf("open the network through the helper: %w", err)}
	}
	// Closing the session is what removes the interface, so it comes last,
	// after the tunnel has stopped and cleared its network.
	defer func() {
		if cerr := sess.Close(); cerr != nil {
			a.log.Debug("close the helper session", "err", cerr)
		}
	}()

	dns, dnsKnown := a.grantedDNS(ctx, want)
	a.update(func(s *snapshot) { s.dns, s.dnsKnown = dns, dnsKnown })

	// The site router sits between the interface and the tunnel. Losing it
	// costs site routing only: the attachment runs on the interface alone
	// and its status says why.
	device := sess.Device()
	host := &sessionHost{Session: sess, a: a, withheld: withheld}
	var tunnelHost tunnel.Host = host
	if routing := a.openSite(sess, plan); routing != nil {
		a.update(func(s *snapshot) { s.site = routing })
		if routing.router == nil {
			a.log.Warn("site routing is off", "err", routing.err)
		} else {
			device, tunnelHost = routing.router, &siteHost{sessionHost: host, site: routing}
			// The lists are read once before the tunnel starts, as the
			// Rust daemon does, and then followed.
			vpc := slices.Clone(plan.AllowedRoutes)
			routing.first(ctx, a.resolver, vpc, a.d.siteNetworks, a.log)
			siteCtx, stopSite := context.WithCancel(ctx)
			siteDone := make(chan struct{})
			go func() {
				defer close(siteDone)
				routing.run(siteCtx, a.resolver, vpc, a.d.siteNetworks, a.d.siteInterval, a.log)
			}()
			// The router stops after the tunnel and before the session
			// closes its devices.
			defer func() {
				stopSite()
				<-siteDone
			}()
		}
	}

	stopTicker := func() {}
	var mu sync.Mutex
	up := false
	tunnelCtx, stop := context.WithCancel(ctx)
	defer stop()
	cfg := tunnel.Config{
		Authority:        plan.Authority,
		VPC:              plan.VPC,
		Key:              a.key,
		Device:           device,
		Interface:        a.iface,
		Host:             tunnelHost,
		AllowedAddresses: []netip.Prefix{plan.AllowedAddress},
		AllowedRoutes:    plan.AllowedRoutes,
		HTTP:             httpFor(plan.Transports),
		Logger:           a.log,
		Notify: func(u tunnel.Update) {
			if !u.Attached {
				a.update(func(s *snapshot) {
					s.phase, s.stage = phaseDown, stageTunnel
					s.attempts++
					s.err = "the session to the gateway went down; reconnecting"
					if u.Err != nil {
						s.err = u.Err.Error()
					}
					s.network, s.transport = connect.Network{}, ""
					s.refusal, s.refusedFor = refusalNone, 0
					if u.Err != nil {
						s.refusal, s.refusedFor = classifyRefusal(u.Err)
					}
				})
				// The gateway may be one this host cannot reach: ask the
				// locator whether another Location would do.
				a.nudgeLocate()
				return
			}
			mu.Lock()
			up = true
			mu.Unlock()
			recovered := false
			a.update(func(s *snapshot) {
				recovered = s.phase != phaseAttached
				s.phase, s.err, s.stage, s.unreachable = phaseAttached, "", "", ""
				s.refusal, s.refusedFor = refusalNone, 0
				s.network, s.transport, s.stats = u.Network, u.Transport, u.Stats
			})
			a.outcome()
			if recovered {
				// A session that came up ends the outage: the locator
				// forgets what it learned during it.
				a.recoveries.Add(1)
				a.nudgeLocate()
			}
		},
	}
	result := make(chan error, 1)
	go func() { result <- a.d.runTunnel(tunnelCtx, cfg) }()
	wasUp := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return up
	}
	// halt stops the tunnel and waits for it, so its network is cleared
	// while the helper session is still open.
	halt := func() {
		stop()
		<-result
	}
	// pending is a new plan the helper holds no approval for. The session
	// keeps running under plan meanwhile, and the move happens once the
	// approval is there. recheck looks for it in case nothing wakes the
	// attachment.
	var pending *binding.Event
	var recheck <-chan time.Time
	startRecheck := func() {
		if recheck == nil {
			ticker := time.NewTicker(a.d.backoff.Max)
			stopTicker, recheck = ticker.Stop, ticker.C
		}
	}
	// dnsWait is a plan whose private DNS the helper's approval does not
	// set up yet. The session keeps its plan's other fields and its DNS,
	// and reopens once an approval sets up the new DNS. No binding event
	// announces that approval, so it is looked for like a pending move.
	var dnsWait *binding.Event
	if withheld.IsValid() {
		// The session opened without the resolver: look for the approval
		// that adds it, and reopen under the full plan then.
		full := binding.Event{Plan: plan}
		dnsWait = &full
		startRecheck()
	}
	dnsReady := func() bool {
		if dnsWait == nil {
			return false
		}
		// A resolver route the approval now covers reopens the session even
		// when the approval sets up no DNS.
		if withheld.IsValid() && a.fullyApproved(ctx, dnsWait.Plan) {
			return true
		}
		granted, ok := a.grantedDNS(ctx, openRequest(a.iface, dnsWait.Plan, a.d.forwardNetworks, a.d.siteNetworks))
		return ok && !samePlanDNS(granted, dns)
	}
	wait := func(ev binding.Event) {
		if pending == nil {
			a.log.Warn("the binding moved, and the helper holds no approval for the new network; staying attached until an administrator approves it",
				"authority", ev.Plan.Authority, "address", ev.Plan.AllowedAddress)
		}
		pending = &ev
		next := ev.Plan
		a.update(func(s *snapshot) { s.pending = &next })
		startRecheck()
	}
	// moveTo reports whether a plan change ends the session now. A
	// location move the helper is known to hold no approval for waits.
	moveTo := func(ev binding.Event) bool {
		if !locationMove(plan, ev.Plan) {
			return true
		}
		if pending != nil && ev.Plan.Equal(pending.Plan) {
			return false
		}
		approved, err := a.approvalOf(ctx, ev.Plan)
		if approved || errors.Is(err, errUnapprovable) {
			return true
		}
		// No approval, or a helper that cannot be reached: the working
		// session stays until the approval is known to be there.
		wait(ev)
		return false
	}
	// ready reports whether the waiting move may happen: only when the
	// helper is known to hold its approval, never on a failed look.
	ready := func() bool {
		if pending == nil {
			return false
		}
		approved, err := a.approvalOf(ctx, pending.Plan)
		return err == nil && approved
	}
	defer func() { stopTicker() }()
	// A move that was waiting when the last session failed waits on.
	if carried := a.carried; carried != nil {
		a.carried = nil
		wait(*carried)
	}
	// A failure keeps the waiting move for the next session.
	defer func() {
		if err != nil && pending != nil {
			a.carried = pending
		}
	}()
	clearPending := func() {
		pending, recheck = nil, nil
		stopTicker()
		a.update(func(s *snapshot) { s.pending = nil })
	}
	for {
		select {
		case <-a.retry:
			if ready() {
				halt()
				return pending, wasUp(), nil
			}
			if dnsReady() {
				halt()
				return dnsWait, wasUp(), nil
			}
		case <-recheck:
			if ready() {
				halt()
				return pending, wasUp(), nil
			}
			if dnsReady() {
				halt()
				return dnsWait, wasUp(), nil
			}
		case err := <-result:
			switch {
			case ctx.Err() != nil:
				return nil, wasUp(), nil
			case err == nil:
				err = errors.New("the tunnel stopped without a reason")
			}
			return nil, wasUp(), err
		case <-sess.Done():
			halt()
			if ctx.Err() != nil {
				return nil, wasUp(), nil
			}
			return nil, wasUp(), &stageError{stageHelper, errHelperLost}
		case ev := <-events:
			if !ev.Withdrawn() && ev.Plan.SameAttachment(plan) && a.sameSessionDNS(ctx, plan, ev.Plan, dns, dnsKnown) {
				// Only site or informational fields changed, or a DNS
				// change the helper's approval would not set up anyway, or
				// the binding came back from a move that was still waiting.
				// The session, its address and its routes stay as they are.
				clearPending()
				next := ev.Plan
				plan = next
				a.update(func(s *snapshot) { s.plan = &next })
				dnsWait = nil
				if (dnsKnown && !samePlanDNS(next.DNS, dns)) || withheld.IsValid() {
					dnsWait = &ev
					startRecheck()
				}
				continue
			}
			// A withdrawal ends the session at once. A move the helper has
			// no approval for leaves the working session in place, so an
			// unattended device stays connected until an administrator
			// approves the new network.
			if !ev.Withdrawn() && !moveTo(ev) {
				// The waiting move opens under the newest DNS too.
				dnsWait = nil
				continue
			}
			halt()
			return &ev, wasUp(), nil
		case <-ctx.Done():
			halt()
			return nil, wasUp(), nil
		}
	}
}

// sameSessionDNS reports whether a plan change leaves the session's
// private DNS as it is. The helper sets up DNS from the approval a session
// opened under, so a new resolver or suffix needs a new session, unless
// the approval the new plan would open under sets up the DNS the session
// has now: then a new session would change nothing but cut the traffic.
func (a *attachment) sameSessionDNS(ctx context.Context, plan, next binding.Plan, active *binding.DNS, known bool) bool {
	if samePlanDNS(plan.DNS, next.DNS) {
		return true
	}
	if !known {
		return false
	}
	granted, ok := a.grantedDNS(ctx, openRequest(a.iface, next, a.d.forwardNetworks, a.d.siteNetworks))
	return ok && samePlanDNS(granted, active)
}

// samePlanDNS reports whether two plans ask for the same private DNS. DNS
// without domains is no DNS.
func samePlanDNS(a, b *binding.DNS) bool {
	if a != nil && len(a.Domains) == 0 {
		a = nil
	}
	if b != nil && len(b.Domains) == 0 {
		b = nil
	}
	if a == nil || b == nil {
		return a == b
	}
	return a.Resolver == b.Resolver && slices.Equal(a.Domains, b.Domains)
}

// grantedDNS returns the private DNS the helper sets up for a session
// opened for want: that of the approval it grants, deciding as the helper
// does (helper.Config.Grant). The administrator's policy leaves out DNS it
// does not cover, and an exact approval keeps the DNS it was approved
// with, which can be an earlier plan's. ok is false when the helper could
// not be asked.
func (a *attachment) grantedDNS(ctx context.Context, want *helper.Approval) (dns *binding.DNS, ok bool) {
	inspectCtx, cancel := context.WithTimeout(ctx, a.d.helperTimeout)
	defer cancel()
	status, err := a.d.helper.Inspect(inspectCtx)
	if err != nil {
		a.log.Warn("the helper cannot be asked which private DNS it sets up", "err", err)
		return nil, false
	}
	cfg := helper.Config{Version: helper.ConfigVersion, AllowedUID: status.AllowedUID, Networks: status.Networks, Policy: status.Policy}
	granted, _, _, err := cfg.Grant(a.iface, want)
	if err != nil {
		a.log.Warn("the helper's approvals no longer grant the session", "err", err)
		return nil, false
	}
	if granted.DNS == nil {
		return nil, true
	}
	return &binding.DNS{Resolver: granted.DNS.Resolver, Domains: slices.Clone(granted.DNS.Domains)}, true
}

// resolverOf shows private DNS as the API's resolver, or nil.
func resolverOf(dns *binding.DNS) *localapi.Resolver {
	if dns == nil || len(dns.Domains) == 0 {
		return nil
	}
	return &localapi.Resolver{Host: netip.PrefixFrom(dns.Resolver, 128).String(), Suffix: dns.Domains[0]}
}

// sessionHost is the helper session as the tunnel's host. It carries the
// helper's warning about an applied network into the attachment's status.
type sessionHost struct {
	Session
	a *attachment
	// withheld is the route to the resolver the session opened without, or
	// invalid. The gateway advertises it, the helper's approval does not
	// cover it, so it is never applied.
	withheld netip.Prefix
}

// without returns nw less the withheld resolver route.
func (h *sessionHost) without(nw connect.Network) connect.Network {
	if h.withheld.IsValid() {
		nw.Routes = slices.DeleteFunc(slices.Clone(nw.Routes), func(r netip.Prefix) bool { return r == h.withheld })
	}
	return nw
}

func (h *sessionHost) Apply(nw connect.Network) error {
	if err := h.Session.Apply(h.without(nw)); err != nil {
		return err
	}
	var warnings []string
	if warning := h.Session.Warning(); warning != "" {
		warnings = []string{warning}
	}
	if h.withheld.IsValid() {
		warnings = append(warnings, "private DNS is not set up: the network helper's approval does not cover the resolver; run `datumctl connect join "+h.a.network+" --project "+h.a.project+"` to approve it")
	}
	h.a.update(func(s *snapshot) { s.warnings = warnings })
	return nil
}

func (h *sessionHost) Clear(nw connect.Network) error {
	h.a.update(func(s *snapshot) { s.warnings = nil })
	return h.Session.Clear(h.without(nw))
}

// httpFor maps the transports a binding publishes to the HTTP versions the
// tunnel may use: HTTP/3 alone, or HTTP/3 with a fallback to HTTP/2.
func httpFor(transports []string) masque.HTTP {
	for _, transport := range transports {
		if transport == "h2" {
			return masque.HTTPAuto
		}
	}
	return masque.HTTPH3
}

// status renders the attachment as an entry of the API's "networks".
func (a *attachment) status() localapi.Network {
	s := a.snapshot()
	n := localapi.Network{
		Network:         a.network,
		Project:         a.project,
		InterfaceName:   a.iface,
		DesiredAttached: true,
		Running:         true,
		State:           localapi.StateReconnecting,
		LastError:       s.err,
		LastErrorStage:  s.stage,
		Warnings:        s.warnings,
	}
	if s.plan != nil {
		n.BindingName = s.plan.Binding
		n.GatewayResource = s.plan.Gateway
		n.GatewayLocation = s.plan.Location
		n.Authority = s.plan.Authority
		n.MTU = uint16(s.plan.MTU)
	}
	switch s.phase {
	case phaseAttached:
		n.State, n.Connected = localapi.StateConnected, true
		n.AssignedAddress = s.network.Address.String()
		n.Transport = s.transport
		for _, route := range s.network.Routes {
			n.Routes = append(n.Routes, route.String())
		}
		if s.network.MTU != 0 {
			n.MTU = uint16(s.network.MTU)
		}
		if s.stats != nil {
			stats := s.stats()
			n.PacketsSent, n.PacketsReceived = stats.PacketsOut, stats.PacketsIn
		}
		a.dnsStatus(&n, s)
	case phaseWithdrawn:
		// Nothing of the network is on the host while it is withdrawn.
		n.State, n.Running = localapi.StateInactive, false
	case phaseSetupRequired:
		n.State = localapi.StateApprovalRequired
	case phaseHelperUnavailable:
		n.State = localapi.StateHelperUnavailable
	}
	if s.site != nil {
		n.Site = s.site.status()
	}
	if s.pending != nil && s.plan != nil {
		n.Warnings = append(slices.Clone(n.Warnings), pendingWarning(*s.plan, *s.pending))
	}
	return n
}

// dnsStatus fills an attached network's private DNS: the DNS the helper's
// approval sets up and, when the host does not have the binding's DNS, the
// binding's and a warning that says why. The helper's own warning, when it
// gave one, already says why.
func (a *attachment) dnsStatus(n *localapi.Network, s snapshot) {
	var want *binding.DNS
	if s.plan != nil {
		want = s.plan.DNS
	}
	if !s.dnsKnown {
		// Without the helper's answer the binding's DNS is the best guess.
		n.Resolver = resolverOf(want)
		if want != nil && len(want.Domains) > 0 {
			n.RequestedResolver = resolverOf(want)
			n.Warnings = append(slices.Clone(n.Warnings), fmt.Sprintf(
				"the network helper could not be asked whether it set up private DNS for %s", strings.Join(want.Domains, ", ")))
		}
		return
	}
	n.Resolver = resolverOf(s.dns)
	if samePlanDNS(s.dns, want) {
		if len(s.warnings) > 0 {
			n.RequestedResolver = resolverOf(want)
		}
		return
	}
	n.RequestedResolver = resolverOf(want)
	if len(s.warnings) > 0 {
		return
	}
	var warning string
	switch {
	case want == nil || len(want.Domains) == 0:
		warning = fmt.Sprintf("the binding asks for no private DNS, but the helper's approval sets up %s through [%s]:53; an administrator can remove it from the approval",
			strings.Join(s.dns.Domains, ", "), s.dns.Resolver)
	case !a.dnsRequestable(*s.plan):
		warning = fmt.Sprintf("private DNS for %s is not set up: the network helper would refuse the binding's resolver %s, for example because the network does not route it",
			strings.Join(want.Domains, ", "), want.Resolver)
	case s.dns == nil:
		warning = fmt.Sprintf("private DNS for %s is not set up: the helper's approval does not include it; an administrator has to approve it",
			strings.Join(want.Domains, ", "))
	default:
		warning = fmt.Sprintf("private DNS for %s is not set up: the helper's approval sets up %s through [%s]:53 instead; an administrator has to approve the new private DNS",
			strings.Join(want.Domains, ", "), strings.Join(s.dns.Domains, ", "), s.dns.Resolver)
	}
	n.Warnings = []string{warning}
}

// dnsRequestable reports whether the daemon asks the helper for the plan's
// private DNS: approvalFor leaves out DNS the helper would refuse.
func (a *attachment) dnsRequestable(plan binding.Plan) bool {
	want, err := approvalFor(a.iface, plan, a.d.forwardNetworks, a.d.siteNetworks)
	return err == nil && want.DNS != nil
}
