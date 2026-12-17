package endpoints

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const OwnerLabel = "connect.datumapis.com/endpoint-uid"

type Certificate struct {
	Revision string
	NotAfter time.Time
}

type Driver interface {
	Certificate(context.Context, *connect.ConnectEndpoint) (Certificate, error)
	Apply(context.Context, *connect.ConnectEndpoint, bool) error
	Applied(context.Context, *connect.ConnectEndpoint, bool) error
	Route(context.Context, *connect.ConnectEndpoint, bool) error
	Probe(context.Context, *connect.ConnectEndpoint) error
	ProbePrevious(context.Context, *connect.ConnectEndpoint) error
	Prune(context.Context, *connect.ConnectEndpoint) error
	RemoveDelivery(context.Context, *connect.ConnectEndpoint) (bool, error)
	RemoveCertificate(context.Context, *connect.ConnectEndpoint) (bool, error)
}

type Reconciler struct {
	Project           client.Client
	Driver            Driver
	Now               func() time.Time
	ExpiryMargin      time.Duration
	DNSDrain          time.Duration
	ObserveWithdrawal func(context.Context, *connect.ConnectEndpoint) (WithdrawalObservation, error)
}

func Name(projectUID, gatewayUID, metro string) string {
	sum := sha256.Sum256([]byte(projectUID + "\x00" + gatewayUID + "\x00" + metro))
	return "ce-" + hex.EncodeToString(sum[:20])
}

const allocationScopeAnnotation = "connect.datum.net/allocation-scope"
const locationScope = "location-v1"

// inMode reports whether the endpoint belongs to the controller's mode: gateway
// demand when demand is true, managed endpoints otherwise. Sync, the endpoint
// reconcile and Release each act only on the endpoints of their mode.
func inMode(endpoint *connect.ConnectEndpoint, demand bool) bool {
	return (endpoint.Annotations[allocationScopeAnnotation] == demandScope) == demand
}

func Reserve(ctx context.Context, project client.Client, namespace, domain string, spec connect.ConnectEndpointSpec) (*connect.ConnectEndpoint, error) {
	return reserve(ctx, project, namespace, domain, spec, locationScope)
}

func reserve(ctx context.Context, project client.Client, namespace, domain string, spec connect.ConnectEndpointSpec, scope string) (*connect.ConnectEndpoint, error) {
	if spec.CustomerProjectUID == "" || spec.GatewayUID == "" || spec.Metro == "" || domain == "" {
		return nil, fmt.Errorf("reservation requires project UID, gateway UID, metro and domain")
	}
	name := Name(spec.CustomerProjectUID, spec.GatewayUID, spec.Metro)
	label := make([]byte, 20)
	if _, err := rand.Read(label); err != nil {
		return nil, err
	}
	spec.Hostname = "gw-" + hex.EncodeToString(label) + "." + strings.TrimSuffix(domain, ".")
	spec.Lifecycle = "Active"
	endpoint := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Annotations: map[string]string{allocationScopeAnnotation: scope}}, Spec: spec}
	if err := project.Create(ctx, endpoint); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return nil, err
		}
		if err := project.Get(ctx, client.ObjectKeyFromObject(endpoint), endpoint); err != nil {
			return nil, err
		}
		if endpoint.Annotations[allocationScopeAnnotation] != scope || endpoint.Spec.CustomerProjectUID != spec.CustomerProjectUID || endpoint.Spec.GatewayUID != spec.GatewayUID || endpoint.Spec.Metro != spec.Metro || !strings.HasSuffix(endpoint.Spec.Hostname, "."+strings.TrimSuffix(domain, ".")) {
			return nil, fmt.Errorf("reservation identity collision")
		}
		if endpoint.Spec.Lifecycle != "Active" {
			return nil, fmt.Errorf("reservation is retired or draining")
		}
	}
	return endpoint, nil
}

func locationKeys(locations map[string]string) ([]string, error) {
	result := make([]string, 0, len(locations))
	for location, key := range locations {
		if location == "" || location != key {
			return nil, fmt.Errorf("endpoint key must match the selected Location name")
		}
		result = append(result, location)
	}
	sort.Strings(result)
	return result, nil
}

func (r *Reconciler) Reconcile(ctx context.Context, key types.NamespacedName) error {
	endpoint := &connect.ConnectEndpoint{}
	if err := r.Project.Get(ctx, key, endpoint); err != nil {
		return client.IgnoreNotFound(err)
	}
	if endpoint.Spec.Lifecycle == "Retired" {
		return nil
	}
	if endpoint.Spec.Lifecycle != "Active" || !endpoint.DeletionTimestamp.IsZero() {
		return r.cleanup(ctx, endpoint)
	}
	if endpoint.Status.CleanupStep == "Retired" {
		drained, err := r.dnsDrained(ctx, endpoint)
		if err != nil || !drained {
			return err
		}
		endpoint.Status = connect.ConnectEndpointStatus{Revision: endpoint.Status.Revision, DeliveryReceipts: endpoint.Status.DeliveryReceipts, DeliveredSecrets: endpoint.Status.DeliveredSecrets}
	}
	if endpoint.Status.CertificateRef.Name == "" {
		endpoint.Status.ActivationRevision = endpoint.Status.Revision + 1
		endpoint.Status.CertificateRef.Name = endpoint.Name
		setReady(endpoint, false, "CertificatePending")
		return r.Project.Status().Update(ctx, endpoint)
	}
	if endpoint.Status.NotAfter != nil && !endpoint.Status.NotAfter.After(r.Now().Add(r.ExpiryMargin)) && !r.priorStillServing(ctx, endpoint) {
		if err := r.Driver.Route(ctx, endpoint, false); err != nil {
			return r.blocked(ctx, endpoint, "DNSWithdrawalPending", err)
		}
	}
	certificate, err := r.Driver.Certificate(ctx, endpoint)
	if err != nil {
		if endpoint.Status.PreviousServing != nil {
			return r.rotationPending(ctx, endpoint, "CertificatePending", err)
		}
		return r.blocked(ctx, endpoint, "CertificatePending", err)
	}
	if !certificate.NotAfter.After(r.Now().Add(r.ExpiryMargin)) {
		if certificate.Revision != endpoint.Status.CertificateRevision && r.currentStillServing(ctx, endpoint) || r.priorStillServing(ctx, endpoint) {
			return r.blocked(ctx, endpoint, "CertificateExpiring", fmt.Errorf("replacement certificate inside expiry margin"))
		}
		if err := r.Driver.Route(ctx, endpoint, false); err != nil {
			return r.blocked(ctx, endpoint, "DNSWithdrawalPending", err)
		}
		return r.blocked(ctx, endpoint, "CertificateExpiring", fmt.Errorf("certificate inside expiry margin"))
	}
	if certificate.Revision != endpoint.Status.CertificateRevision {
		if r.currentStillServing(ctx, endpoint) {
			endpoint.Status.PreviousServing = &connect.ServingCertificate{Generation: endpoint.Generation, Revision: endpoint.Status.Revision, CertificateRevision: endpoint.Status.CertificateRevision, NotAfter: *endpoint.Status.NotAfter}
		} else if endpoint.Status.Revision > 0 && !r.priorStillServing(ctx, endpoint) {
			if err := r.Driver.Route(ctx, endpoint, false); err != nil {
				return r.blocked(ctx, endpoint, "DNSWithdrawalPending", err)
			}
			endpoint.Status.PreviousServing = nil
		}
		setReady(endpoint, false, "ListenerPending")
		endpoint.Status.VerifiedAt = nil
		endpoint.Status.Revision++
		endpoint.Status.CertificateRevision = certificate.Revision
		expires := metav1.NewTime(certificate.NotAfter)
		endpoint.Status.NotAfter = &expires
		return r.Project.Status().Update(ctx, endpoint)
	}
	if err := r.Driver.Apply(ctx, endpoint, true); err != nil {
		if endpoint.Status.PreviousServing != nil {
			return r.rotationPending(ctx, endpoint, "DistributionPending", err)
		}
		return r.blocked(ctx, endpoint, "DistributionPending", err)
	}
	if err := r.Driver.Applied(ctx, endpoint, true); err != nil {
		return r.rotationPending(ctx, endpoint, "ListenerPending", err)
	}
	if err := r.Driver.Route(ctx, endpoint, true); err != nil {
		return r.blocked(ctx, endpoint, "DNSPending", err)
	}
	if err := r.Driver.Probe(ctx, endpoint); err != nil {
		if endpoint.Status.PreviousServing != nil {
			return r.rotationPending(ctx, endpoint, "ProbePending", err)
		}
		return r.blocked(ctx, endpoint, "ProbePending", err)
	}
	if err := r.Driver.Prune(ctx, endpoint); err != nil {
		return r.blocked(ctx, endpoint, "PreviousCertificateCleanupPending", err)
	}
	setReady(endpoint, true, "Ready")
	endpoint.Status.PreviousServing = nil
	verified := metav1.NewTime(r.Now())
	endpoint.Status.VerifiedAt = &verified
	return r.Project.Status().Update(ctx, endpoint)
}

func (r *Reconciler) priorStillServing(ctx context.Context, endpoint *connect.ConnectEndpoint) bool {
	prior := endpoint.Status.PreviousServing
	if prior == nil || prior.Revision <= 0 || prior.CertificateRevision == "" || !prior.NotAfter.After(r.Now().Add(r.ExpiryMargin)) {
		return false
	}
	return r.Driver.ProbePrevious(ctx, endpoint) == nil && prior.NotAfter.After(r.Now().Add(r.ExpiryMargin))
}

func (r *Reconciler) currentStillServing(ctx context.Context, endpoint *connect.ConnectEndpoint) bool {
	status := &endpoint.Status
	return status.Revision > 0 && status.CertificateRevision != "" && status.NotAfter != nil && status.NotAfter.After(r.Now().Add(r.ExpiryMargin)) && r.Driver.Applied(ctx, endpoint, true) == nil && r.Driver.Probe(ctx, endpoint) == nil && status.NotAfter.After(r.Now().Add(r.ExpiryMargin))
}

func (r *Reconciler) rotationPending(ctx context.Context, endpoint *connect.ConnectEndpoint, reason string, cause error) error {
	if !r.priorStillServing(ctx, endpoint) {
		if err := r.Driver.Route(ctx, endpoint, false); err != nil {
			return r.blocked(ctx, endpoint, "DNSWithdrawalPending", err)
		}
	}
	return r.blocked(ctx, endpoint, reason, cause)
}

func (r *Reconciler) blocked(ctx context.Context, endpoint *connect.ConnectEndpoint, reason string, cause error) error {
	setReady(endpoint, false, reason)
	endpoint.Status.VerifiedAt = nil
	if err := r.Project.Status().Update(ctx, endpoint); err != nil {
		return err
	}
	return fmt.Errorf("%s: %w", reason, cause)
}

func (r *Reconciler) cleanup(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	setReady(endpoint, false, "CleanupPending")
	endpoint.Status.VerifiedAt = nil
	if endpoint.Status.CleanupStep == "" {
		endpoint.Status.Revision++
		endpoint.Status.CleanupStep = "Disable"
		if endpoint.Spec.Assignment.Cell == "" {
			endpoint.Status.CleanupStep = "Withdraw"
		}
		return r.Project.Status().Update(ctx, endpoint)
	}
	switch endpoint.Status.CleanupStep {
	case "Withdraw", "Drain", "Delivery", "Certificate", "Retired":
		ready, err := r.dnsDrained(ctx, endpoint)
		if err != nil || !ready {
			return err
		}
	}
	switch endpoint.Status.CleanupStep {
	case "Disable":
		if err := r.Driver.Apply(ctx, endpoint, false); err != nil {
			return err
		}
		if err := r.Driver.Applied(ctx, endpoint, false); err != nil {
			return err
		}
		endpoint.Status.CleanupStep = "Withdraw"
	case "Withdraw", "Drain":
		endpoint.Status.CleanupStep = "Delivery"
		if endpoint.Spec.Assignment.Cell == "" {
			endpoint.Status.CleanupStep = "Certificate"
		}
	case "Delivery":
		done, err := r.Driver.RemoveDelivery(ctx, endpoint)
		if err != nil || !done {
			return err
		}
		endpoint.Status.CleanupStep = "Certificate"
	case "Certificate":
		done, err := r.Driver.RemoveCertificate(ctx, endpoint)
		if err != nil || !done {
			return err
		}
		endpoint.Status.CleanupStep = "Retired"
	case "Retired":
		var grants connect.ConnectGrantList
		if err := r.Project.List(ctx, &grants, client.InNamespace(endpoint.Namespace)); err != nil {
			return err
		}
		for _, grant := range grants.Items {
			if grant.Spec.EndpointUID == string(endpoint.UID) && grant.Status.EffectiveState() != "Retired" {
				return nil
			}
		}
		setReady(endpoint, false, "Retired")
		if err := r.Project.Status().Update(ctx, endpoint); err != nil {
			return err
		}
		endpoint.Spec.Lifecycle = "Retired"
		return r.Project.Update(ctx, endpoint)
	default:
		return fmt.Errorf("unknown cleanup step")
	}
	return r.Project.Status().Update(ctx, endpoint)
}

func setReady(endpoint *connect.ConnectEndpoint, ready bool, reason string) {
	setReadyMessage(endpoint, ready, reason, reason)
}

// setReadyMessage sets the Ready condition with a message that explains the
// reason, such as the one the cell's provider reported.
func setReadyMessage(endpoint *connect.ConnectEndpoint, ready bool, reason, message string) {
	status := metav1.ConditionFalse
	if ready {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&endpoint.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: message, ObservedGeneration: endpoint.Generation})
	endpoint.Status.Phase = ""
	endpoint.Status.Ready = false
	endpoint.Status.Reason = ""
}

func Ready(endpoint *connect.ConnectEndpoint, now time.Time, margin time.Duration) bool {
	return ready(endpoint, now, margin, true)
}

// ServingReady is Ready for consumers that act on an endpoint (placement
// status, credential minting, binding resolve). A demand-mode endpoint is
// ready once it has been programmed: the sweep wrote Ready=True for its
// current generation, it is assigned to a cell and holds a delivered
// certificate beyond the expiry margin. Nothing ages it out, so a slow sweep
// or a restart cannot make a programmed endpoint look not ready. A new
// generation or revision, withdrawal, or the expiry margin ends it. Other
// endpoints keep Ready's 10s verification window.
func ServingReady(endpoint *connect.ConnectEndpoint, now time.Time, margin time.Duration) bool {
	return ready(endpoint, now, margin, endpoint.Annotations[allocationScopeAnnotation] != demandScope)
}

func ready(endpoint *connect.ConnectEndpoint, now time.Time, margin time.Duration, verified bool) bool {
	if !verified {
		return endpoint.Spec.Assignment.Cell != "" && readyCondition(endpoint, now, margin)
	}
	return endpoint.Status.VerifiedAt != nil && !endpoint.Status.VerifiedAt.After(now) && now.Sub(endpoint.Status.VerifiedAt.Time) <= 10*time.Second && readyCondition(endpoint, now, margin)
}

func readyCondition(endpoint *connect.ConnectEndpoint, now time.Time, margin time.Duration) bool {
	condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready")
	return endpoint.Spec.Lifecycle == "Active" && endpoint.DeletionTimestamp.IsZero() && condition != nil && condition.Status == metav1.ConditionTrue && condition.ObservedGeneration == endpoint.Generation && endpoint.Status.Revision > 0 && endpoint.Status.CertificateRevision != "" && endpoint.Status.NotAfter != nil && endpoint.Status.NotAfter.After(now.Add(margin))
}
