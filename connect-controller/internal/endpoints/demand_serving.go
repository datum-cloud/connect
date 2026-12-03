package endpoints

import (
	"context"
	"fmt"
	"sync"
	"time"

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
	// authenticated evidence no older than the 60s window #83's monitor uses,
	// that it is not serving the current revision before the A/AAAA records are
	// withdrawn. Two evidence windows ride through a certificate rotation; a
	// reflection gap (no authentic evidence) never withdraws records.
	demandWithdrawAfter = 2 * time.Minute
	// demandDisableTimeout bounds how long cleanup waits for the member to
	// report the disabled revision before removing the hostname's records
	// anyway, so a vanished member cannot pin cleanup forever.
	demandDisableTimeout = 10 * time.Minute
	// demandVerifyRefresh keeps VerifiedAt inside Ready's 10s window without
	// writing status on every sweep.
	demandVerifyRefresh = 4 * time.Second
)

type demandTrack struct {
	epoch           placementEpoch
	since           time.Time
	notServingSince time.Time
}

// demandTracker is the sweep's process-local form of #83's monitor: evidence
// counts only when observed after the current placement epoch was first seen.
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
// member's authenticated, fresh report, or nil during any gap.
func (s *Service) observeDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) *reflectedState {
	track := s.tracker.get(endpoint.UID)
	reset := func(err error) *reflectedState {
		log.FromContext(ctx).V(1).Info("gateway demand evidence unavailable", "endpoint", endpoint.Name, "reason", err.Error())
		track.epoch = placementEpoch{}
		return nil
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
	if snapshot.epoch != track.epoch {
		track.epoch, track.since = snapshot.epoch, now
		return nil
	}
	snapshot.selected.CurrentSince = track.since.Add(time.Nanosecond)
	return verifyReflectedState(snapshot.endpoint, snapshot.source, snapshot.selected, snapshot.reflection, now)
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
	if certificateErr == nil && certificate.Revision != endpoint.Status.CertificateRevision {
		if certificate.NotAfter.After(now.Add(s.Reconciler.ExpiryMargin)) {
			return s.deliverDemandCertificate(ctx, endpoint, certificate)
		}
		certificateErr = fmt.Errorf("issued certificate is inside the expiry margin")
	}
	if endpoint.Status.CertificateRevision == "" {
		return s.demandNotReady(ctx, endpoint, "CertificatePending", certificateErr)
	}
	if certificateErr != nil {
		// Renewal problems do not stop the delivered certificate; Ready
		// still lapses at its expiry margin.
		log.FromContext(ctx).V(1).Info("gateway demand certificate renewal pending", "endpoint", endpoint.Name, "reason", certificateErr.Error())
	}
	state := s.observeDemand(ctx, endpoint)
	track := s.tracker.get(endpoint.UID)
	assigned := endpoint.Spec.Assignment
	serving := state != nil && state.Serving != nil && state.Serving.Revision == endpoint.Status.Revision && state.Serving.CertificateRevision == endpoint.Status.CertificateRevision && (assigned.Cell == "" || assigned == state.Capacity.Assignment)
	if !serving {
		reason := "ServingEvidencePending"
		if state != nil && state.Revision == endpoint.Status.Revision {
			reason = "NotServing"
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
		return s.demandNotReady(ctx, endpoint, reason, nil)
	}
	track.notServingSince = time.Time{}
	if assigned.Cell == "" {
		// The assignment is immutable once set. Persisting it changes the
		// reservation generation and so the placement epoch: Ready waits for
		// the next report observed after that.
		endpoint.Spec.Assignment = state.Capacity.Assignment
		return s.Reconciler.Project.Update(ctx, endpoint)
	}
	if err := driver.publishRoutes(ctx, endpoint, true); err != nil {
		return s.demandNotReady(ctx, endpoint, "DNSPending", err)
	}
	pruneErr := s.pruneDemandSecrets(ctx, endpoint)
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	fresh := condition != nil && condition.Status == metav1.ConditionTrue && condition.ObservedGeneration == endpoint.Generation && endpoint.Status.VerifiedAt != nil && !endpoint.Status.VerifiedAt.After(now) && now.Sub(endpoint.Status.VerifiedAt.Time) < demandVerifyRefresh
	if !fresh {
		setReady(endpoint, true, "Serving")
		verified := metav1.NewTime(now)
		endpoint.Status.VerifiedAt = &verified
		if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
			return err
		}
	}
	return pruneErr
}

// deliverDemandCertificate writes the issued certificate to the hub as an
// immutable, content-addressed Secret placed by the request's policy, then
// points the request at it under a higher revision.
func (s *Service) deliverDemandCertificate(ctx context.Context, endpoint *connect.ConnectEndpoint, certificate Certificate) error {
	driver := s.Demand
	stored, _, err := driver.storedCertificate(ctx, endpoint, certificate.Revision)
	if err != nil {
		return err
	}
	secret := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{Name: DemandSecretName(endpoint.Name, certificate.Revision), Namespace: driver.RuntimeNamespace, Annotations: map[string]string{certificateRevisionAnnotation: certificate.Revision}}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: stored.Data[corev1.TLSCertKey], corev1.TLSPrivateKeyKey: stored.Data[corev1.TLSPrivateKeyKey]}}
	if err := driver.ensureDeliverySecret(ctx, endpoint, secret); err != nil {
		return err
	}
	endpoint.Status.Revision++
	endpoint.Status.CertificateRevision = certificate.Revision
	notAfter := metav1.NewTime(certificate.NotAfter)
	endpoint.Status.NotAfter = &notAfter
	endpoint.Status.VerifiedAt = nil
	setReady(endpoint, false, "ServingPending")
	if err := s.Reconciler.Project.Status().Update(ctx, endpoint); err != nil {
		return err
	}
	return driver.syncDemand(ctx, endpoint)
}

// pruneDemandSecrets removes superseded certificate Secrets from the hub once
// the current revision is reflected as Serving; the next sweep drops them
// from the policy.
func (s *Service) pruneDemandSecrets(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	current := DemandSecretName(endpoint.Name, endpoint.Status.CertificateRevision)
	for _, name := range secretNames(endpoint) {
		if name == current {
			continue
		}
		secret := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{Namespace: s.Demand.RuntimeNamespace, Name: name}}
		if _, err := s.Demand.removeHubSecret(ctx, endpoint, secret); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) demandNotReady(ctx context.Context, endpoint *connect.ConnectEndpoint, reason string, cause error) error {
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != reason || condition.ObservedGeneration != endpoint.Generation || endpoint.Status.VerifiedAt != nil {
		setReady(endpoint, false, reason)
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
	state := s.observeDemand(ctx, endpoint)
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
