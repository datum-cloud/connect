package endpoints

import (
	"context"
	"fmt"
	"sync"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	// demandReachableFor is how long a passed external reachability check
	// stands before it is repeated; demandUnreachableRetry spaces the checks
	// of an endpoint whose last check failed.
	demandReachableFor     = 30 * time.Second
	demandUnreachableRetry = 10 * time.Second
	// demandUnreachableGrace is how long an endpoint that passed a check stays
	// reachable without passing another, the same two minutes the member's
	// not-serving reports need before records are withdrawn. The check runs
	// from the controller's network, so a short problem on that path, or a
	// check that never finishes, must not move every device off a gateway
	// they still reach. An endpoint that has never passed for its current
	// revision, certificate and addresses is not reachable (fail closed).
	demandUnreachableGrace = 2 * time.Minute
)

// demandProbeKey is what a reachability result is valid for. A new revision,
// certificate or address set needs its own passed check.
type demandProbeKey struct {
	hostname            string
	revision            int64
	certificateRevision string
	addresses           connect.EndpointAddresses
}

// demandProbe is the reachability state of one endpoint.
type demandProbe struct {
	key       demandProbeKey
	running   bool
	checkedAt time.Time // start of the last finished check
	err       error     // result of the last finished check
	passedAt  time.Time // start of the last passed check for key
}

// demandProbes holds the reachability state of every demand endpoint. Checks
// run off the sweep, so a filtered UDP 443 that makes a check wait out its
// timeout delays only that endpoint's result, never the sweep or other
// endpoints' readiness.
type demandProbes struct {
	mu       sync.Mutex
	entries  map[types.UID]*demandProbe
	inflight sync.WaitGroup
}

func (probes *demandProbes) forget(uid types.UID) {
	probes.mu.Lock()
	defer probes.mu.Unlock()
	delete(probes.entries, uid)
}

// next returns the endpoint's probe state for key and whether a check should
// start now; when it should, the probe is marked running.
func (probes *demandProbes) next(uid types.UID, key demandProbeKey, seed time.Time, now time.Time) (demandProbe, bool) {
	probes.mu.Lock()
	defer probes.mu.Unlock()
	if probes.entries == nil {
		probes.entries = map[types.UID]*demandProbe{}
	}
	probe := probes.entries[uid]
	if probe == nil || probe.key != key {
		probe = &demandProbe{key: key, passedAt: seed}
		probes.entries[uid] = probe
	}
	due := !probe.running && (probe.checkedAt.IsZero() || probe.checkedAt.After(now) ||
		(probe.err == nil && now.Sub(probe.checkedAt) >= demandReachableFor) ||
		(probe.err != nil && now.Sub(probe.checkedAt) >= demandUnreachableRetry))
	if due {
		probe.running = true
	}
	return *probe, due
}

// record stores a finished check's result, unless the endpoint moved to
// another key (or was forgotten) while it ran.
func (probes *demandProbes) record(uid types.UID, key demandProbeKey, started time.Time, err error) {
	probes.mu.Lock()
	defer probes.mu.Unlock()
	probe := probes.entries[uid]
	if probe == nil || probe.key != key {
		return
	}
	probe.running = false
	probe.checkedAt, probe.err = started, err
	if err == nil {
		probe.passedAt = started
	}
}

func (probes *demandProbes) get(uid types.UID) demandProbe {
	probes.mu.Lock()
	defer probes.mu.Unlock()
	if probe := probes.entries[uid]; probe != nil {
		return *probe
	}
	return demandProbe{}
}

// demandReachable reports whether the endpoint's public path is reachable for
// its current revision, certificate and addresses, starting a check when one
// is due. It never waits for a check.
func (s *Service) demandReachable(ctx context.Context, endpoint *connect.ConnectEndpoint, now time.Time) error {
	err := s.checkReachable(ctx, endpoint, now)
	if !s.ReachabilityDisabled && s.CheckReachability != nil {
		s.requeueForProbe(ctx, endpoint, now)
	}
	return err
}

// requeueForProbe asks for the endpoint to be reconciled when its next check
// is due. A running check wakes the endpoint when it finishes; the short wait
// covers a check that finishes without being able to say so.
func (s *Service) requeueForProbe(ctx context.Context, endpoint *connect.ConnectEndpoint, now time.Time) {
	probe := s.probes.get(endpoint.UID)
	switch {
	case probe.running:
		requeueIn(ctx, 2*time.Second)
	case probe.checkedAt.IsZero():
		// A check that has never finished and is not running was not
		// started; look again shortly rather than at the resync.
		requeueIn(ctx, waitRecheck)
	case probe.err == nil:
		requeueIn(ctx, demandReachableFor-now.Sub(probe.checkedAt))
	default:
		requeueIn(ctx, demandUnreachableRetry-now.Sub(probe.checkedAt))
	}
}

func (s *Service) checkReachable(ctx context.Context, endpoint *connect.ConnectEndpoint, now time.Time) error {
	if s.ReachabilityDisabled {
		return nil
	}
	if s.CheckReachability == nil {
		return fmt.Errorf("no external reachability check is configured")
	}
	key := demandProbeKey{hostname: endpoint.Spec.Hostname, revision: endpoint.Status.Revision, certificateRevision: endpoint.Status.CertificateRevision, addresses: endpoint.Spec.Assignment.Addresses}
	if _, due := s.probes.next(endpoint.UID, key, servingSince(endpoint, now), now); due {
		s.startReachabilityCheck(ctx, endpoint, key, now)
	}
	probe := s.probes.get(endpoint.UID)
	if probe.key != key {
		return fmt.Errorf("external reachability check pending")
	}
	if probe.passedAt.IsZero() {
		if probe.err != nil {
			return probe.err
		}
		return fmt.Errorf("external reachability check pending")
	}
	if probe.passedAt.After(now) || now.Sub(probe.passedAt) < demandUnreachableGrace {
		if probe.err != nil && probe.checkedAt.After(probe.passedAt) {
			log.FromContext(ctx).V(1).Info("gateway demand reachability check failing; still within the grace period", "endpoint", endpoint.Name, "lastPassed", probe.passedAt, "reason", probe.err.Error())
		}
		return nil
	}
	if probe.err != nil {
		return probe.err
	}
	return fmt.Errorf("no external reachability check passed in %s", demandUnreachableGrace)
}

func (s *Service) startReachabilityCheck(ctx context.Context, endpoint *connect.ConnectEndpoint, key demandProbeKey, started time.Time) {
	uid, name := endpoint.UID, endpoint.Name
	check := s.CheckReachability
	run := s.RunReachabilityCheck
	if run == nil {
		run = func(check func()) { go check() }
	}
	s.probes.inflight.Add(1)
	run(func() {
		defer s.probes.inflight.Done()
		s.probes.record(uid, key, started, check(ctx, key.hostname, key.certificateRevision, key.addresses))
		s.kick(name)
	})
}

// WaitReachabilityChecks waits for the reachability checks already started.
func (s *Service) WaitReachabilityChecks() {
	s.probes.inflight.Wait()
}

// servingSince returns when an endpoint this process has no reachability
// result for was last verified Serving, so a controller restart neither
// drops a serving gateway while its first check runs nor gives it more than
// demandUnreachableGrace from that verification. It is zero for an endpoint
// that is not Ready, including every new revision, which is how the first
// publish stays fail closed.
func servingSince(endpoint *connect.ConnectEndpoint, now time.Time) time.Time {
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	verified := endpoint.Status.VerifiedAt
	if condition == nil || condition.Status != metav1.ConditionTrue || condition.Reason != "Serving" || condition.ObservedGeneration != endpoint.Generation || verified == nil || verified.After(now) {
		return time.Time{}
	}
	return verified.Time
}
