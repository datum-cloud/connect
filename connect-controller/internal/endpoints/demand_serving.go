package endpoints

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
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
)

// ConditionDNSWithdrawn is True on an endpoint whose records were withdrawn
// because its member stayed not serving. It is kept apart from Ready, which
// other steps rewrite, and persisted, so neither a later Ready write nor a
// restart publishes the records again. Only the member reporting Serving
// clears it.
const ConditionDNSWithdrawn = "DNSWithdrawn"

// markWithdrawn records that the endpoint's records were withdrawn.
func (s *Service) markWithdrawn(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	if !meta.SetStatusCondition(&endpoint.Status.Conditions, metav1.Condition{Type: ConditionDNSWithdrawn, Status: metav1.ConditionTrue, Reason: "NotServing", Message: "the member stayed not serving; records stay withdrawn until it serves", ObservedGeneration: endpoint.Generation}) {
		return nil
	}
	return s.Reconciler.Project.Status().Update(ctx, endpoint)
}

type demandTrack struct {
	notServingSince time.Time
}

// demandTracker holds the one piece of process-local state the demand path
// keeps: when an endpoint's member was first seen not serving. A restart
// starts that window again, which only delays a withdrawal.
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

func (tracker *demandTracker) forget(uid types.UID) {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	delete(tracker.entries, uid)
}

// observeDemand resolves the request's single hub placement and returns the
// member's authenticated report, or nil during any gap. It also returns the
// cell Karmada placed the request on, and "" when the placement is unknown;
// the report is nil when that cell is not the assigned one.
//
// A report counts by identity, not by when it was observed: it must name the
// request's UID, location, hostname, binding, and the cell and assignment the
// reservation holds, and the hub request's current revision and certificate
// decide whether it shows Serving. The cell writes a report only for the
// request generation it observed, so a report cannot outlive a change to the
// request. What identity does not distinguish is a report left by an earlier
// member object of the same Work; the member's creation time must postdate the
// request's, and a new member replaces the Work's reflected status.
func (s *Service) observeDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) (*reflectedState, string) {
	reset := func(err error) (*reflectedState, string) {
		log.FromContext(ctx).V(1).Info("gateway demand evidence unavailable", "endpoint", endpoint.Name, "reason", err.Error())
		// The cell reports a change once, so a pass that could not read the
		// report has to run again by itself.
		if _, failed := errors.AsType[*evidenceReadError](err); failed {
			markUnwatched(ctx)
		}
		return nil, ""
	}
	readers := capacityReaders{reservations: s.Reconciler.Project, hub: s.Demand.Karmada, deleting: true, locations: func(ctx context.Context) (client.Reader, error) {
		return s.Customer(ctx, endpoint.Spec.CustomerProject)
	}, bindings: func(ctx context.Context) ([]bindingapi.ResourceBinding, error) {
		return s.Demand.listBindings(ctx, false)
	}}
	snapshot, err := readers.read(ctx, client.ObjectKeyFromObject(endpoint))
	if err != nil {
		return reset(err)
	}
	if snapshot.endpoint.Generation != endpoint.Generation {
		return reset(fmt.Errorf("reservation changed during observation"))
	}
	snapshot.selected.IdentityOnly = true
	return verifyReflectedState(snapshot.endpoint, snapshot.source, snapshot.selected, snapshot.reflection, s.now()), snapshot.selected.Cell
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
	// A request Karmada found no cluster for is retried here, and the
	// endpoint reports that instead of a pending certificate. A failed
	// binding read is "not known": the endpoint goes on as before.
	unscheduled := false
	if bindings, ok := s.requestBindings(ctx); ok {
		var err error
		if unscheduled, err = driver.retryUnscheduled(ctx, endpoint, bindings); err != nil {
			return err
		}
		s.unscheduled.set(endpoint.Name, unscheduled)
	}
	if endpoint.Status.CertificateRef.Name == "" {
		// NoClusterFit cannot replace the report: it is unknown on the first
		// pass, and a cluster can fit without the gateway stack.
		if state, _ := s.observeDemand(ctx, endpoint); state == nil {
			if unscheduled {
				return s.demandNotReadyMessage(ctx, endpoint, ReasonLocationNotServed, locationNotServedMessage, nil)
			}
			return s.demandNotReadyMessage(ctx, endpoint, ReasonCapacityPending, capacityPendingMessage, nil)
		}
		endpoint.Status.CertificateRef.Name = endpoint.Name
		setReady(endpoint, false, "CertificatePending")
		// The certificate request is created below in this pass; nothing
		// else wakes the endpoint for the status write.
		if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
			return err
		}
	}
	now := s.now()
	certificate, certificateErr := driver.Certificate(ctx, endpoint)
	if certificateErr == nil && certificate.Revision != endpoint.Status.CertificateRevision && !certificate.NotAfter.After(now.Add(s.Reconciler.ExpiryMargin)) {
		certificateErr = fmt.Errorf("issued certificate is inside the expiry margin")
	}
	s.ensureServingCopy(ctx, endpoint, certificate, certificateErr)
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
			certificateErr = waiting("issued certificate is not yet placed with the request")
			if unscheduled {
				certificateErr = waiting("issued certificate waits for the request, which Karmada scheduled to no cluster")
			}
		}
	}
	if endpoint.Status.CertificateRevision == "" {
		if unscheduled {
			// A request no cell serves has nothing behind the records an
			// earlier pass published from a cell's report, so they go until
			// a cell serves it again. An endpoint that served keeps its
			// records, as everywhere else.
			if !hasServed(endpoint) {
				if err := s.Demand.publishRoutes(ctx, endpoint, false); err != nil {
					return s.demandNotReady(ctx, endpoint, "DNSWithdrawalPending", err)
				}
			}
			return s.demandNotReadyMessage(ctx, endpoint, ReasonLocationNotServed, locationNotServedMessage, nil)
		}
		var refused *certificateRefused
		if errors.As(certificateErr, &refused) && !hasServed(endpoint) {
			// The certificates controller will not issue, so the records
			// published ahead of the certificate lead nowhere. They return
			// when the request is accepted again, which is an event on the
			// certificate request.
			if err := s.Demand.publishRoutes(ctx, endpoint, false); err != nil {
				return s.demandNotReady(ctx, endpoint, "DNSWithdrawalPending", err)
			}
			return s.demandNotReady(ctx, endpoint, "CertificateRefused", certificateErr)
		}
		// DNS does not wait for the certificate: the cell's authenticated
		// capacity report names the addresses before any certificate exists.
		// Ready still needs the certificate and Serving.
		if err := s.publishBeforeCertificate(ctx, endpoint); err != nil {
			return s.demandNotReady(ctx, endpoint, "DNSPending", err)
		}
		return s.demandNotReady(ctx, endpoint, "CertificatePending", certificateErr)
	}
	if certificateErr != nil {
		// Renewal problems do not stop the delivered certificate; Ready
		// still lapses at its expiry margin.
		log.FromContext(ctx).V(1).Info("gateway demand certificate renewal pending", "endpoint", endpoint.Name, "reason", certificateErr.Error())
	}
	// The certificate's expiry margin is a known deadline, so the endpoint
	// wakes once when it arrives. Inside the margin the endpoint is not Ready
	// until a renewed certificate is delivered; DNS, reassignment and
	// withdrawal follow the member's reports as before.
	expiring := false
	if endpoint.Status.NotAfter != nil {
		if until := endpoint.Status.NotAfter.Sub(now) - s.Reconciler.ExpiryMargin; until > 0 {
			requeueIn(ctx, until)
		} else {
			expiring = true
		}
	}
	state, cell := s.observeDemand(ctx, endpoint)
	track := s.tracker.get(endpoint.UID)
	if reason := staleAssignment(endpoint.Spec.Assignment, cell, state); reason != "" {
		return s.reassignDemand(ctx, endpoint, reason)
	}
	serving := state != nil && state.Serving != nil && state.Serving.Revision == endpoint.Status.Revision && state.Serving.CertificateRevision == endpoint.Status.CertificateRevision && (endpoint.Spec.Assignment.Cell == "" || endpoint.Spec.Assignment == state.Capacity.Assignment)
	if !serving && (state == nil || state.Revision != endpoint.Status.Revision) && programmed(endpoint) {
		// Once the endpoint has been programmed (a report showed it Serving
		// this generation and revision) a missing or stale report is not
		// evidence that it stopped: Ready is kept, across gaps and across a
		// controller restart alike. Only an authenticated report that the
		// current revision is not serving (below), a new revision or
		// generation, withdrawal or certificate expiry end it. DNS is never
		// touched here.
		track.notServingSince = time.Time{}
		if expiring {
			return s.demandNotReady(ctx, endpoint, "CertificateExpiring", certificateErr)
		}
		return nil
	}
	if endpoint.Spec.Assignment.Cell == "" && state != nil && state.Capacity != nil {
		// The cell's authenticated capacity report carries the listener
		// addresses whether or not it serves yet, so the hostname can be
		// published without waiting for Serving. The assignment changes only
		// through reassignDemand, which clears it. Persisting it changes the
		// reservation generation; the report that carried the assignment
		// still names it, so it stays evidence for it.
		endpoint.Spec.Assignment = state.Capacity.Assignment
		if err := s.Reconciler.Project.Update(ctx, endpoint); err != nil {
			return err
		}
	}
	assigned := endpoint.Spec.Assignment
	withdrawn := meta.IsStatusConditionTrue(endpoint.Status.Conditions, ConditionDNSWithdrawn)
	if !serving {
		reason := "ServingEvidencePending"
		withdraw := false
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
			if wait := demandWithdrawAfter - now.Sub(track.notServingSince); wait > 0 {
				requeueIn(ctx, wait)
			} else {
				withdraw = true
			}
		} else {
			track.notServingSince = time.Time{}
		}
		switch {
		case withdraw:
			if err := driver.publishRoutes(ctx, endpoint, false); err != nil {
				return s.demandNotReady(ctx, endpoint, "DNSWithdrawalPending", err)
			}
			if err := s.markWithdrawn(ctx, endpoint); err != nil {
				return err
			}
			withdrawn = true
		case withdrawn || hasServed(endpoint):
			// Records withdrawn for a not-serving member stay withdrawn, across
			// a restart too, until it serves again. An endpoint that served
			// before is not moved to new addresses until the member serves
			// them.
		case state != nil && state.Capacity != nil && assigned.Cell != "" && state.Capacity.Assignment == assigned:
			// A new endpoint's records name the addresses its cell reported,
			// and only an authentic report that names them publishes them.
			if err := driver.publishRoutes(ctx, endpoint, true); err != nil {
				return s.demandNotReady(ctx, endpoint, "DNSPending", err)
			}
		}
		return s.demandNotReadyMessage(ctx, endpoint, reason, notServingMessage(reason, state), nil)
	}
	track.notServingSince = time.Time{}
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
	// The records are published, so the withdrawal no longer stands, whether
	// or not the endpoint is Ready yet.
	cleared := meta.RemoveStatusCondition(&endpoint.Status.Conditions, ConditionDNSWithdrawn)
	if expiring {
		err := s.demandNotReady(ctx, endpoint, "CertificateExpiring", certificateErr)
		if cleared {
			if updateErr := s.Reconciler.Project.Status().Update(ctx, endpoint); updateErr != nil {
				return updateErr
			}
		}
		return err
	}
	// VerifiedAt marks when the endpoint began serving this revision and
	// certificate. It is written when Ready turns True or the serving
	// revision or certificate changes, never to refresh it.
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	current := condition != nil && condition.Status == metav1.ConditionTrue && condition.Reason == "Serving" && condition.ObservedGeneration == endpoint.Generation && endpoint.Status.VerifiedAt != nil
	if !current || record || cleared {
		setReady(endpoint, true, "Serving")
		verified := metav1.NewTime(now)
		endpoint.Status.VerifiedAt = &verified
		if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
			return err
		}
	}
	return nil
}

// publishBeforeCertificate publishes a new endpoint's A and AAAA records from
// the cell's authenticated capacity report while its first certificate is
// still pending, so DNS propagates while the certificate issues. It persists
// the assignment and publishes only the addresses an authentic report names,
// as the serving path does, and never for an endpoint whose records were
// withdrawn or that served before. A stale assignment is released first, so
// records never name addresses the cell no longer reports.
func (s *Service) publishBeforeCertificate(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	if hasServed(endpoint) || meta.IsStatusConditionTrue(endpoint.Status.Conditions, ConditionDNSWithdrawn) {
		return nil
	}
	state, cell := s.observeDemand(ctx, endpoint)
	if state == nil {
		// verifyReflectedState yields a state only for a report with
		// capacity, so state.Capacity is set below.
		return nil
	}
	if reason := staleAssignment(endpoint.Spec.Assignment, cell, state); reason != "" {
		return s.reassignDemand(ctx, endpoint, reason)
	}
	if endpoint.Spec.Assignment.Cell == "" {
		endpoint.Spec.Assignment = state.Capacity.Assignment
		if err := s.Reconciler.Project.Update(ctx, endpoint); err != nil {
			return err
		}
	}
	// The assignment now equals the report's: it was empty and is set from
	// it, or it matched, or staleAssignment released it above.
	return s.Demand.publishRoutes(ctx, endpoint, true)
}

// hasServed reports whether the member ever reported the endpoint Serving, so
// its records may have named other addresses before.
func hasServed(endpoint *connect.ConnectEndpoint) bool {
	return endpoint.Status.PreviousServing != nil || programmed(endpoint)
}

// CanServe reports whether a cell reported that it can serve the endpoint. An
// endpoint that served stays true while it has no assignment, as when it moves
// to another cell; one that never served does not.
func CanServe(endpoint *connect.ConnectEndpoint) bool {
	return endpoint.Spec.Assignment.Cell != "" || hasServed(endpoint)
}

// programmed reports whether the endpoint's persisted Ready=True/Serving
// was written for its current generation: the controller saw Serving evidence
// for the current revision and certificate.
func programmed(endpoint *connect.ConnectEndpoint) bool {
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	return condition != nil && condition.Status == metav1.ConditionTrue && condition.Reason == "Serving" && condition.ObservedGeneration == endpoint.Generation
}

// currentSecretPlaced checks, after the member reported the current Secret
// missing, that Karmada placed it with the request. A misplaced Secret is
// re-delivered when the issued certificate is still the current one.
func (s *Service) currentSecretPlaced(ctx context.Context, endpoint *connect.ConnectEndpoint, certificate Certificate, certificateErr error) (bool, error) {
	if certificateErr == nil && certificate.Revision == endpoint.Status.CertificateRevision {
		return s.Demand.deliverPlacedSecret(ctx, endpoint, certificate)
	}
	placement, err := s.Demand.secretPlacement(ctx, endpoint, DemandSecretName(endpoint.Name, endpoint.Status.CertificateRevision), false)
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

// ensureServingCopy makes sure the Secret the request already names is also
// in the serving namespace. It is how an endpoint that was served before the
// serving namespace was configured gets its current Secret there; every later
// revision is written there by deliverDemandCertificate. It runs on the first
// reconcile after the controller starts with the option set, and once a
// Secret is recorded there it does nothing, with no read.
//
// A copy that fails must not hold up the rest of the reconcile (serving
// evidence, DNS, reassignment, readiness): the endpoint is served from the
// old Secret meanwhile. The failure is logged and the copy tried again after
// a capped backoff, or sooner when something else wakes the endpoint. The
// first time an endpoint is found without a copy it is logged, and again when
// the copy is made, so the operator can tell when no endpoint lacks one and
// the cell agent may read the new namespace.
func (s *Service) ensureServingCopy(ctx context.Context, endpoint *connect.ConnectEndpoint, certificate Certificate, certificateErr error) {
	driver := s.Demand
	if driver.ServingNamespace == "" || driver.ServingNamespace == driver.RuntimeNamespace || endpoint.Status.CertificateRevision == "" {
		return
	}
	name := DemandSecretName(endpoint.Name, endpoint.Status.CertificateRevision)
	if receipt := deliveryReceipt(endpoint, hubSecret(driver.ServingNamespace, name)); receipt != nil && receipt.State == "Created" {
		return
	}
	logger := log.FromContext(ctx).WithValues("endpoint", endpoint.Name, "namespace", driver.ServingNamespace)
	if _, logged := driver.copyPending.LoadOrStore(endpoint.Name, true); !logged {
		logger.Info("endpoint has no certificate Secret in the serving namespace yet")
	}
	if !driver.copyRetries.due(endpoint.Name, driver.Now()) {
		requeueIn(ctx, driver.copyRetries.until(endpoint.Name, driver.Now()))
		return
	}
	if err := driver.copyServingSecret(ctx, endpoint, certificate, certificateErr); err != nil {
		logger.Error(err, "copying the current certificate Secret to the serving namespace failed; the endpoint keeps serving from the old one")
		requeueIn(ctx, driver.copyRetries.until(endpoint.Name, driver.Now()))
		return
	}
	driver.copyRetries.reset(endpoint.Name)
	driver.copyPending.Delete(endpoint.Name)
	logger.Info("copied the current certificate Secret to the serving namespace")
}

// copyServingSecret writes the Secret the request names into the serving
// namespace. The Secret the member serves from, in the runtime namespace, is
// the source, so a certificate the store has since renewed is no obstacle.
// Without it the store's certificate is used when it is still the one the
// request names. The old copy is not touched.
func (d *KubernetesDriver) copyServingSecret(ctx context.Context, endpoint *connect.ConnectEndpoint, certificate Certificate, certificateErr error) error {
	revision := endpoint.Status.CertificateRevision
	name := DemandSecretName(endpoint.Name, revision)
	live := hubSecret(d.RuntimeNamespace, name)
	if receipt := deliveryReceipt(endpoint, live); receipt != nil && receipt.State == "Created" && receipt.UID != "" {
		err := d.Karmada.Get(ctx, client.ObjectKeyFromObject(live), live)
		switch {
		case err == nil:
			if string(live.UID) != receipt.UID || live.DeletionTimestamp != nil || live.Type != corev1.SecretTypeTLS || live.Annotations[certificateRevisionAnnotation] != revision || len(live.Data[corev1.TLSCertKey]) == 0 || len(live.Data[corev1.TLSPrivateKeyKey]) == 0 {
				return fmt.Errorf("the Secret in the runtime namespace is not the one delivered for this endpoint")
			}
			secret := hubSecret(d.ServingNamespace, name)
			secret.Annotations = map[string]string{certificateRevisionAnnotation: revision}
			secret.Type = corev1.SecretTypeTLS
			secret.Data = map[string][]byte{corev1.TLSCertKey: live.Data[corev1.TLSCertKey], corev1.TLSPrivateKeyKey: live.Data[corev1.TLSPrivateKeyKey]}
			return d.ensureDeliverySecret(ctx, endpoint, secret)
		case !apierrors.IsNotFound(err):
			return err
		}
	}
	if certificateErr == nil && certificate.Revision == revision {
		_, err := d.deliverPlacedSecret(ctx, endpoint, certificate)
		return err
	}
	return fmt.Errorf("the Secret in the runtime namespace is gone and the stored certificate has been renewed")
}

// pruneDemandSecrets keeps at most three certificate Secrets on the hub: the
// one the request points at, the newest issued candidate, and the last one
// reported Serving (or, before any report, the newest other one). Hub
// admission caps a policy at eight selectors, so repeated rotations that never
// serve must not accumulate Secrets.
func (s *Service) pruneDemandSecrets(ctx context.Context, endpoint *connect.ConnectEndpoint, candidate string) error {
	// Only the namespace new Secrets go to is pruned. Copies an earlier
	// configuration left in another namespace stay until removed separately,
	// or until the endpoint is deleted.
	namespace := s.Demand.secretNamespace()
	keep := map[string]bool{DemandSecretName(endpoint.Name, candidate): true}
	if endpoint.Status.CertificateRevision != "" {
		keep[DemandSecretName(endpoint.Name, endpoint.Status.CertificateRevision)] = true
	}
	served := endpoint.Status.PreviousServing
	if served != nil && served.CertificateRevision != "" && served.Revision <= endpoint.Status.Revision {
		keep[DemandSecretName(endpoint.Name, served.CertificateRevision)] = true
	} else {
		// secretsIn lists the newest receipt first.
		for _, name := range secretsIn(endpoint, namespace) {
			if !keep[name] {
				keep[name] = true
				break
			}
		}
	}
	removed := false
	for _, name := range secretsIn(endpoint, namespace) {
		if keep[name] {
			continue
		}
		done, err := s.Demand.removeHubSecret(ctx, endpoint, hubSecret(namespace, name))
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
		return notServingPrefix + state.Reason
	}
	return fmt.Sprintf("%s%s: %s", notServingPrefix, state.Reason, state.Message)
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
		err := driver.liveReader().Get(ctx, client.ObjectKeyFromObject(record), record)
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
		// The member's report arrives through the request's binding; the
		// deadline is the one wake that report does not cover.
		requeueIn(ctx, demandDisableTimeout-now.Sub(endpoint.Status.WithdrawnAt.Time))
		return false, waiting("waiting for the member to report revision %d disabled", endpoint.Status.Revision)
	}
	return false, driver.publishRoutes(ctx, endpoint, false)
}

func (s *Service) now() time.Time {
	if s.Reconciler.Now == nil {
		return time.Now()
	}
	return s.Reconciler.Now()
}
