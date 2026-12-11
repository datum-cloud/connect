package endpoints

import (
	"context"
	"fmt"
	"sync"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	// demandWithdrawAfter is how long the member must keep reporting, with
	// authenticated evidence no older than the capacity monitor's 60s window,
	// that it is not serving the current revision before the A/AAAA records
	// are withdrawn. Two evidence windows ride through a certificate rotation; a
	// reflection gap (no authentic evidence) never withdraws records.
	demandWithdrawAfter = 2 * time.Minute
	// demandDisableTimeout bounds how long cleanup waits for the member to
	// report the disabled revision before removing the hostname's records
	// anyway, so a vanished member cannot pin cleanup forever.
	demandDisableTimeout = 10 * time.Minute
	// demandVerifyRefresh keeps VerifiedAt inside Ready's 10s window without
	// writing status on every sweep.
	demandVerifyRefresh = 4 * time.Second
	// demandCarryFor is how long a new process may keep vouching for an
	// endpoint that was serving when the previous one stopped, while it has
	// no authenticated report it is allowed to count. It equals the evidence
	// window: the member rewrites its report at least every 30s, so a member
	// that is still serving reports again well inside it.
	demandCarryFor = time.Minute
	// demandCarriedReason marks Ready=True kept without a counted report. The
	// carry gate accepts only the reason Serving, which a real report writes.
	demandCarriedReason = "ServingCarried"
)

type demandTrack struct {
	epoch           placementEpoch
	since           time.Time
	notServingSince time.Time

	// The fields below are read from the sweep and from placement status
	// reconciles, so they are only touched through the tracker's lock.
	carryDecided bool
	carryUntil   time.Time
	observed     bool
}

// demandTracker is the sweep's process-local form of the capacity monitor
// (monitorCandidates): evidence counts only when observed after the current
// placement epoch was first seen.
type demandTracker struct {
	mu      sync.Mutex
	entries map[types.UID]*demandTrack
}

func (tracker *demandTracker) get(uid types.UID) *demandTrack {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.entries == nil {
		tracker.entries = map[types.UID]*demandTrack{}
	}
	if tracker.entries[uid] == nil {
		tracker.entries[uid] = &demandTrack{}
	}
	return tracker.entries[uid]
}

// carrying reports whether this process still vouches for an endpoint that
// the previous process had verified. The decision is taken once, the first
// time the process looks at the endpoint: the persisted Ready condition must
// then be Ready=True/Serving for the current generation and verified within
// demandCarryFor. It lasts until demandCarryFor after that verification, and ends for good at the
// first authenticated report this process counts (observed), so evidence
// that the endpoint is not serving takes effect at once. No such state is
// ever restored later in the process's life.
func (tracker *demandTracker) carrying(uid types.UID, endpoint *connect.ConnectEndpoint, now time.Time, margin time.Duration) bool {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.entries == nil {
		tracker.entries = map[types.UID]*demandTrack{}
	}
	track := tracker.entries[uid]
	if track == nil {
		track = &demandTrack{}
		tracker.entries[uid] = track
	}
	if !track.carryDecided {
		track.carryDecided = true
		condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
		verified := endpoint.Status.VerifiedAt
		if endpoint.Spec.Lifecycle == "Active" && condition != nil && condition.Status == metav1.ConditionTrue && condition.Reason == "Serving" && condition.ObservedGeneration == endpoint.Generation && endpoint.Status.Revision > 0 && endpoint.Status.CertificateRevision != "" && endpoint.Status.NotAfter != nil && endpoint.Status.NotAfter.After(now.Add(margin)) && verified != nil && !verified.After(now) && now.Sub(verified.Time) < demandCarryFor {
			track.carryUntil = verified.Add(demandCarryFor)
		}
	}
	return !track.observed && now.Before(track.carryUntil)
}

// observedEvidence ends the carry; a report for another revision ends it early on purpose (conservative).
func (tracker *demandTracker) observedEvidence(uid types.UID) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if track := tracker.entries[uid]; track != nil {
		track.observed = true
	}
}

func (tracker *demandTracker) forget(uid types.UID) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	delete(tracker.entries, uid)
}

// observeDemand resolves the request's single hub placement and returns the
// member's authenticated, fresh report, or nil during any gap. It also
// returns the cell Karmada placed the request on once that placement held
// since the previous sweep, and "" otherwise; the report is nil when that
// cell is not the assigned one.
func (s *Service) observeDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) (*reflectedState, string) {
	track := s.tracker.get(endpoint.UID)
	reset := func(err error) (*reflectedState, string) {
		log.FromContext(ctx).V(1).Info("gateway demand evidence unavailable", "endpoint", endpoint.Name, "reason", err.Error())
		track.epoch = placementEpoch{}
		return nil, ""
	}
	customer, err := s.Customer(ctx, endpoint.Spec.CustomerProject)
	if err != nil {
		return reset(err)
	}
	readers := capacityReaders{reservations: s.Reconciler.Project, locations: customer, hub: s.Demand.Karmada, deleting: true}
	snapshot, err := readers.read(ctx, client.ObjectKeyFromObject(endpoint))
	if err != nil {
		return reset(err)
	}
	if snapshot.endpoint.Generation != endpoint.Generation {
		return reset(fmt.Errorf("reservation changed during observation"))
	}
	now := s.now()
	if !track.epoch.continues(snapshot.epoch) {
		track.epoch, track.since = snapshot.epoch, now
		return nil, ""
	}
	snapshot.selected.CurrentSince = track.since.Add(time.Nanosecond)
	return verifyReflectedState(snapshot.endpoint, snapshot.source, snapshot.selected, snapshot.reflection, now), snapshot.selected.Cell
}

// staleAssignment names why the persisted assignment no longer describes
// where the request is served, or returns "". Either Karmada placed the
// request on another cell, or the assigned cell authentically reports a
// different listener or addresses. An unassigned endpoint is never stale.
func staleAssignment(assigned connect.EndpointAssignment, cell string, state *reflectedState) string {
	switch {
	case assigned.Cell == "":
		return ""
	case cell != "" && cell != assigned.Cell:
		return "CellChanged"
	case state != nil && state.Capacity != nil && state.Capacity.Assignment != assigned:
		return "ListenerChanged"
	}
	return ""
}

// reassignDemand releases a stale assignment. It withdraws the hostname's
// A/AAAA records first, since they name the old addresses, then moves the
// request to a higher revision and clears the assignment. The next Serving
// report for that revision sets the new assignment and republishes DNS.
func (s *Service) reassignDemand(ctx context.Context, endpoint *connect.ConnectEndpoint, reason string) error {
	if err := s.Demand.publishRoutes(ctx, endpoint, false); err != nil {
		return s.demandNotReady(ctx, endpoint, "DNSWithdrawalPending", err)
	}
	log.FromContext(ctx).Info("gateway demand assignment is stale; reassigning", "endpoint", endpoint.Name, "cell", endpoint.Spec.Assignment.Cell, "reason", reason)
	s.tracker.get(endpoint.UID).notServingSince = time.Time{}
	endpoint.Status.Revision++
	endpoint.Status.VerifiedAt = nil
	setReady(endpoint, false, "Reassigning")
	if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
		return err
	}
	endpoint.Spec.Assignment = connect.EndpointAssignment{}
	return s.Reconciler.Project.Update(ctx, endpoint)
}

// serveDemand advances an active reservation: hub request and policy, the
// service Project certificate, its content-addressed hub Secret, and then
// DNS and readiness from the member's reflected Serving report.
func (s *Service) serveDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	driver := s.Demand
	if err := driver.syncDemand(ctx, endpoint); err != nil {
		return err
	}
	if endpoint.Status.CertificateRef.Name == "" {
		endpoint.Status.CertificateRef.Name = endpoint.Name
		setReady(endpoint, false, "CertificatePending")
		return s.Reconciler.Project.Status().Update(ctx, endpoint)
	}
	now := s.now()
	certificate, certificateErr := driver.Certificate(ctx, endpoint)
	if certificateErr == nil && certificate.Revision != endpoint.Status.CertificateRevision && !certificate.NotAfter.After(now.Add(s.Reconciler.ExpiryMargin)) {
		certificateErr = fmt.Errorf("issued certificate is inside the expiry margin")
	}
	if certificateErr == nil {
		if err := s.pruneDemandSecrets(ctx, endpoint, certificate.Revision); err != nil {
			return err
		}
		if certificate.Revision != endpoint.Status.CertificateRevision {
			// The request moves to a new Secret only once Karmada placed that
			// Secret on the request's cluster; until then the current revision
			// keeps serving and is observed below.
			if advanced, err := s.deliverDemandCertificate(ctx, endpoint, certificate); err != nil || advanced {
				return err
			}
			certificateErr = fmt.Errorf("issued certificate is not yet placed with the request")
		}
	}
	if endpoint.Status.CertificateRevision == "" {
		return s.demandNotReady(ctx, endpoint, "CertificatePending", certificateErr)
	}
	if certificateErr != nil {
		// Renewal problems do not stop the delivered certificate; Ready
		// still lapses at its expiry margin.
		log.FromContext(ctx).V(1).Info("gateway demand certificate renewal pending", "endpoint", endpoint.Name, "reason", certificateErr.Error())
	}
	state, cell := s.observeDemand(ctx, endpoint)
	track := s.tracker.get(endpoint.UID)
	if state != nil {
		s.tracker.observedEvidence(endpoint.UID)
	}
	assigned := endpoint.Spec.Assignment
	if reason := staleAssignment(assigned, cell, state); reason != "" {
		return s.reassignDemand(ctx, endpoint, reason)
	}
	serving := state != nil && state.Serving != nil && state.Serving.Revision == endpoint.Status.Revision && state.Serving.CertificateRevision == endpoint.Status.CertificateRevision && (assigned.Cell == "" || assigned == state.Capacity.Assignment)
	if !serving && state == nil && s.carryingReady(endpoint) {
		// A new process has no report it may count yet, and nothing says the
		// member stopped serving. Keep what the previous process verified
		// instead of reporting a restart as an outage. This never touches
		// DNS: records are withdrawn only below, on an authenticated report
		// that the current revision is not serving.
		return s.refreshCarried(ctx, endpoint, now)
	}
	if !serving {
		reason := "ServingEvidencePending"
		if state != nil && state.Revision == endpoint.Status.Revision {
			reason = "NotServing"
			if state.Reason == ReasonCertificateMissing {
				// A Secret Karmada scheduled to another member reads as missing
				// on the request's member, which still serves the previous
				// certificate. That is a delivery fault: re-deliver, and never
				// count it toward withdrawing DNS.
				placed, err := s.currentSecretPlaced(ctx, endpoint, certificate, certificateErr)
				if err != nil || !placed {
					track.notServingSince = time.Time{}
					return s.demandNotReady(ctx, endpoint, "CertificatePlacementPending", err)
				}
			}
			if track.notServingSince.IsZero() {
				track.notServingSince = now
			}
			if now.Sub(track.notServingSince) >= demandWithdrawAfter {
				if err := driver.publishRoutes(ctx, endpoint, false); err != nil {
					return s.demandNotReady(ctx, endpoint, "DNSWithdrawalPending", err)
				}
			}
		} else {
			track.notServingSince = time.Time{}
		}
		return s.demandNotReadyMessage(ctx, endpoint, reason, notServingMessage(reason, state), nil)
	}
	track.notServingSince = time.Time{}
	if assigned.Cell == "" {
		// The assignment changes only through reassignDemand, which clears
		// it. Persisting it changes the reservation generation and so the
		// placement epoch: Ready waits for the next report observed after that.
		endpoint.Spec.Assignment = state.Capacity.Assignment
		return s.Reconciler.Project.Update(ctx, endpoint)
	}
	if err := driver.publishRoutes(ctx, endpoint, true); err != nil {
		return s.demandNotReady(ctx, endpoint, "DNSPending", err)
	}
	// In demand mode PreviousServing records the last revision the member
	// reported Serving; its Secret is kept through later rotations until a
	// newer revision serves.
	served := endpoint.Status.PreviousServing
	record := endpoint.Status.NotAfter != nil && (served == nil || served.Revision != endpoint.Status.Revision || served.CertificateRevision != endpoint.Status.CertificateRevision)
	if record {
		endpoint.Status.PreviousServing = &connect.ServingCertificate{Generation: endpoint.Generation, Revision: endpoint.Status.Revision, CertificateRevision: endpoint.Status.CertificateRevision, NotAfter: *endpoint.Status.NotAfter}
	}
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	fresh := condition != nil && condition.Status == metav1.ConditionTrue && condition.Reason == "Serving" && condition.ObservedGeneration == endpoint.Generation && endpoint.Status.VerifiedAt != nil && !endpoint.Status.VerifiedAt.After(now) && now.Sub(endpoint.Status.VerifiedAt.Time) < demandVerifyRefresh
	if !fresh || record {
		setReady(endpoint, true, "Serving")
		verified := metav1.NewTime(now)
		endpoint.Status.VerifiedAt = &verified
		if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
			return err
		}
	}
	return nil
}

// carryingReady reports whether the endpoint's persisted Ready state is being
// carried across a controller restart (see demandTracker.carrying).
func (s *Service) carryingReady(endpoint *connect.ConnectEndpoint) bool {
	return s.Demand != nil && s.tracker.carrying(endpoint.UID, endpoint, s.now(), s.Reconciler.ExpiryMargin)
}

// refreshCarried keeps a carried endpoint inside Ready's verification window.
// Ready stays True, so its transition time is unchanged, but its reason
// becomes ServingCarried: only a real report writes Serving, and only Serving
// can be carried by a later process, so restarts never extend the bound.
func (s *Service) refreshCarried(ctx context.Context, endpoint *connect.ConnectEndpoint, now time.Time) error {
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	if condition != nil && condition.Reason == demandCarriedReason && endpoint.Status.VerifiedAt != nil && now.Sub(endpoint.Status.VerifiedAt.Time) < demandVerifyRefresh {
		return nil
	}
	setReady(endpoint, true, demandCarriedReason)
	verified := metav1.NewTime(now)
	endpoint.Status.VerifiedAt = &verified
	return s.Reconciler.Project.Status().Update(ctx, endpoint)
}

// currentSecretPlaced checks, after the member reported the current Secret
// missing, that Karmada placed it with the request. A misplaced Secret is
// re-delivered when the issued certificate is still the current one.
func (s *Service) currentSecretPlaced(ctx context.Context, endpoint *connect.ConnectEndpoint, certificate Certificate, certificateErr error) (bool, error) {
	if certificateErr == nil && certificate.Revision == endpoint.Status.CertificateRevision {
		return s.Demand.deliverPlacedSecret(ctx, endpoint, certificate)
	}
	placement, err := s.Demand.secretPlacement(ctx, endpoint, DemandSecretName(endpoint.Name, endpoint.Status.CertificateRevision))
	return placement == placementMatched, err
}

// deliverDemandCertificate writes the issued certificate to the hub as an
// immutable, content-addressed Secret placed by the request's policy. Only
// once Karmada scheduled that Secret to exactly the request's cluster does it
// point the request at it under a higher revision, and report true.
func (s *Service) deliverDemandCertificate(ctx context.Context, endpoint *connect.ConnectEndpoint, certificate Certificate) (bool, error) {
	driver := s.Demand
	placed, err := driver.deliverPlacedSecret(ctx, endpoint, certificate)
	if err != nil || !placed {
		return false, err
	}
	endpoint.Status.Revision++
	endpoint.Status.CertificateRevision = certificate.Revision
	notAfter := metav1.NewTime(certificate.NotAfter)
	endpoint.Status.NotAfter = &notAfter
	endpoint.Status.VerifiedAt = nil
	setReady(endpoint, false, "ServingPending")
	if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
		return true, err
	}
	return true, driver.syncDemand(ctx, endpoint)
}

// pruneDemandSecrets keeps at most three certificate Secrets on the hub: the
// one the request points at, the newest issued candidate, and the last one
// reported Serving (or, before any report, the newest other one). Hub
// admission caps a policy at eight selectors, so repeated rotations that never
// serve must not accumulate Secrets.
func (s *Service) pruneDemandSecrets(ctx context.Context, endpoint *connect.ConnectEndpoint, candidate string) error {
	keep := map[string]bool{DemandSecretName(endpoint.Name, candidate): true}
	if endpoint.Status.CertificateRevision != "" {
		keep[DemandSecretName(endpoint.Name, endpoint.Status.CertificateRevision)] = true
	}
	served := endpoint.Status.PreviousServing
	if served != nil && served.CertificateRevision != "" && served.Revision <= endpoint.Status.Revision {
		keep[DemandSecretName(endpoint.Name, served.CertificateRevision)] = true
	} else {
		// secretNames lists the newest receipt first.
		for _, name := range secretNames(endpoint) {
			if !keep[name] {
				keep[name] = true
				break
			}
		}
	}
	removed := false
	for _, name := range secretNames(endpoint) {
		if keep[name] {
			continue
		}
		done, err := s.Demand.removeHubSecret(ctx, endpoint, hubSecret(s.Demand.RuntimeNamespace, name))
		if err != nil {
			return err
		}
		removed = removed || done
	}
	if !removed {
		return nil
	}
	// Drop the removed Secrets from the policy now, so the policy still
	// matches its receipt when evidence is read later in this sweep.
	return s.Demand.syncDemand(ctx, endpoint)
}

func (s *Service) demandNotReady(ctx context.Context, endpoint *connect.ConnectEndpoint, reason string, cause error) error {
	return s.demandNotReadyMessage(ctx, endpoint, reason, reason, cause)
}

// notServingMessage explains a NotServing endpoint with the cell's reason and
// the provider's message, so an error on the cell is not read as pending.
func notServingMessage(reason string, state *reflectedState) string {
	if reason != "NotServing" || state == nil || state.Reason == "" {
		return reason
	}
	if state.Message == "" {
		return fmt.Sprintf("the cell reports %s", state.Reason)
	}
	return fmt.Sprintf("the cell reports %s: %s", state.Reason, state.Message)
}

func (s *Service) demandNotReadyMessage(ctx context.Context, endpoint *connect.ConnectEndpoint, reason, message string, cause error) error {
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != reason || condition.Message != message || condition.ObservedGeneration != endpoint.Generation || endpoint.Status.VerifiedAt != nil {
		setReadyMessage(endpoint, false, reason, message)
		endpoint.Status.VerifiedAt = nil
		if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
			return err
		}
	}
	if cause != nil {
		return fmt.Errorf("%s: %w", reason, cause)
	}
	return nil
}

// drainDemand is the part of cleanup that precedes hub deletion: withdraw the
// certificate from the request under a higher revision so the member disables
// first, wait for its reflected report on that revision, then delete the
// hostname's A/AAAA records. It reports true once no route record remains.
func (s *Service) drainDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) (bool, error) {
	driver := s.Demand
	now := s.now()
	if endpoint.Status.CertificateRevision != "" {
		endpoint.Status.Revision++
		endpoint.Status.CertificateRevision = ""
		endpoint.Status.NotAfter = nil
		endpoint.Status.PreviousServing = nil
		started := metav1.NewTime(now)
		endpoint.Status.WithdrawnAt = &started
		endpoint.Status.VerifiedAt = nil
		setReady(endpoint, false, "CleanupPending")
		if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
			return false, err
		}
	} else if meta.IsStatusConditionTrue(endpoint.Status.Conditions, "Ready") || endpoint.Status.VerifiedAt != nil {
		if err := s.demandNotReady(ctx, endpoint, "CleanupPending", nil); err != nil {
			return false, err
		}
	}
	request, _ := demandChildren(endpoint, driver.RuntimeNamespace)
	current := request.DeepCopy()
	if err := driver.Karmada.Get(ctx, client.ObjectKeyFromObject(request), current); err == nil {
		if err := driver.reviseDemandChild(ctx, endpoint, request, current); err != nil {
			return false, err
		}
	} else if !apierrors.IsNotFound(err) {
		return false, err
	}
	routed := false
	for _, suffix := range []string{"route", "route-a", "route-aaaa"} {
		record := object(recordGVK, endpoint.Namespace, endpoint.Name+"-"+suffix)
		err := s.Reconciler.Project.Get(ctx, client.ObjectKeyFromObject(record), record)
		if err == nil && owned(endpoint, record) {
			routed = true
		} else if err != nil && !apierrors.IsNotFound(err) {
			return false, err
		}
	}
	if !routed {
		return true, nil
	}
	if endpoint.Status.WithdrawnAt == nil {
		started := metav1.NewTime(now)
		endpoint.Status.WithdrawnAt = &started
		if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
			return false, err
		}
	}
	state, _ := s.observeDemand(ctx, endpoint)
	disabled := state != nil && state.Revision == endpoint.Status.Revision && state.CertificateRef == nil && state.Serving == nil
	if !disabled && now.Sub(endpoint.Status.WithdrawnAt.Time) < demandDisableTimeout {
		return false, fmt.Errorf("waiting for the member to report revision %d disabled", endpoint.Status.Revision)
	}
	return false, driver.publishRoutes(ctx, endpoint, false)
}

func (s *Service) now() time.Time {
	if s.Reconciler.Now == nil {
		return time.Now()
	}
	return s.Reconciler.Now()
}
