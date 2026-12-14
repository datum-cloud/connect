package endpoints

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"reflect"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	galactic "go.datum.net/galactic/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// CellNamespace is the only namespace the cell agent reads requests from and
// writes endpoints to; Karmada delivers requests and their Secrets here.
const CellNamespace = "masque-system"

// cellAgentFinalizer keeps a demand MASQUEEndpoint until its provider has
// acknowledged the disabled revision, so request deletion (and the garbage
// collection that follows) cannot skip the disable step the managed path takes.
const cellAgentFinalizer = "connect.datumapis.com/cell-agent-disable"

const certificateRevisionAnnotation = "masque.galactic.datumapis.com/certificate-revision"

// Reasons reported while a request carrying a certificateRef is not Serving.
const (
	ReasonCertificateRefInvalid = "CertificateRefInvalid"
	ReasonCertificateMissing    = "CertificateMissing"
	ReasonCertificateInvalid    = "CertificateInvalid"
	ReasonEndpointConflict      = "EndpointConflict"
	ReasonEndpointPending       = "EndpointPending"
	ReasonCapacityUnavailable   = "CapacityUnavailable"
	ReasonProviderPending       = "ProviderPending"
	ReasonProviderError         = "ProviderError"
)

// maxDemandMessage bounds the provider message a request's status carries.
const maxDemandMessage = 1024

var cellRequestName = regexp.MustCompile(`^ce-[a-f0-9]{40}$`)
var certificateRevisionPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DemandCertificateRef names the kubernetes.io/tls Secret, delivered into the
// request's namespace, that the cell should serve. Revision is the lowercase
// hex SHA-256 of the leaf certificate DER.
type DemandCertificateRef struct {
	Name     string `json:"name"`
	Revision string `json:"revision"`
}

// DemandSpec is the GatewayProvisioningRequest spec.
type DemandSpec struct {
	Location       string                `json:"location"`
	Hostname       string                `json:"hostname"`
	Revision       int64                 `json:"revision,omitempty"`
	CertificateRef *DemandCertificateRef `json:"certificateRef,omitempty"`
}

// DemandServing is the status evidence that the cell's provider applied the
// request's current revision and certificate.
type DemandServing struct {
	Revision            int64  `json:"revision"`
	CertificateRevision string `json:"certificateRevision"`
}

// DemandSecretName is the only Secret name a request may reference: the
// content-addressed convention the managed path uses for delivered Secrets.
func DemandSecretName(request, certificateRevision string) string {
	return request + "-" + certificateRevision
}

// localDemand reports whether the request is one this cell serves. A request
// created a moment ahead of this clock (up to providerClockSkew) counts.
func localDemand(request *unstructured.Unstructured, metro string, at time.Time) bool {
	location, _, _ := unstructured.NestedString(request.Object, "spec", "location")
	hostname, _, _ := unstructured.NestedString(request.Object, "spec", "hostname")
	created := request.GetCreationTimestamp()
	return !created.IsZero() && !created.After(at.Add(providerClockSkew)) && request.GetNamespace() == CellNamespace && request.GetUID() != "" && request.GetResourceVersion() != "" && request.GetGeneration() > 0 && request.GetDeletionTimestamp() == nil && cellRequestName.MatchString(request.GetName()) && location == metro && len(validation.IsDNS1123Subdomain(hostname)) == 0
}

// ReconcileCell runs one agent round: it observes shared capacity, serves each
// local request that carries a certificateRef, reports status, and disables
// then removes endpoints whose request no longer wants them.
func ReconcileCell(ctx context.Context, cell client.Client, config Capacity) error {
	return reconcileCell(ctx, cell, config, time.Now)
}

// retirementShare is the part of a round reserved for retirement: serving
// stops early enough that withdrawn endpoints are still disabled and removed
// when there are more requests than one round can serve.
const retirementShare = 3

func reconcileCell(ctx context.Context, cell client.Client, config Capacity, now func() time.Time) error {
	_, err := reconcileCellPlanned(ctx, cell, config, now)
	return err
}

// roundPlan collects what a round learned about when to run again.
type roundPlan struct {
	// retry is set by a failure only a retry can fix: a write or read that
	// failed without failing the round.
	retry bool
	// wake is the delay until a one-shot wake the round computed from what it
	// read, or zero.
	wake time.Duration
	// ack and renew are, per provider instance, the time an acknowledgment or
	// a lease renewal must be after for evidence the round rejected on that
	// ground alone; see cellWaiting.
	ack, renew map[string]time.Time
}

// wakeIn asks for a single wake after delay, the earliest asked for.
func (p *roundPlan) wakeIn(delay time.Duration) {
	delay = max(delay, time.Millisecond)
	if p.wake == 0 || delay < p.wake {
		p.wake = delay
	}
}

func awaitAfter(waits *map[string]time.Time, instance string, after time.Time) {
	if *waits == nil {
		*waits = map[string]time.Time{}
	}
	if current, ok := (*waits)[instance]; !ok || after.Before(current) {
		(*waits)[instance] = after
	}
}

func (p *roundPlan) awaitAck(instance string, after time.Time) { awaitAfter(&p.ack, instance, after) }
func (p *roundPlan) awaitRenew(instance string, after time.Time) {
	awaitAfter(&p.renew, instance, after)
}

// wakeAtFunc turns a time the round should run again at into a one-shot wake.
func (p *roundPlan) wakeAtFunc(now func() time.Time) func(time.Time) {
	return func(at time.Time) { p.wakeIn(at.Sub(now()) + wakeSlack) }
}

// wakeSlack puts a one-shot wake just after the time it waits for.
const wakeSlack = 100 * time.Millisecond

// reconcileCellPlanned runs one round and reports whether the caller should
// run another after a backoff, because the round failed or left a failed write
// behind. A clean round never asks: only a watched change starts the next.
func reconcileCellPlanned(ctx context.Context, cell client.Client, config Capacity, now func() time.Time) (bool, error) {
	plan := &roundPlan{}
	err := reconcileCellWithPlan(ctx, cell, config, now, plan)
	return plan.retry || err != nil, err
}

func reconcileCellWithPlan(ctx context.Context, cell client.Client, config Capacity, now func() time.Time, plan *roundPlan) error {
	return reconcileCellRound(ctx, cell, config, now, plan)
}

func reconcileCellRound(ctx context.Context, cell client.Client, config Capacity, now func() time.Time, plan *roundPlan) error {
	cell = newRoundReader(cell, now)
	requests := &unstructured.UnstructuredList{}
	requests.SetGroupVersionKind(demandGVK.GroupVersion().WithKind(demandGVK.Kind + "List"))
	if err := cell.List(ctx, requests, client.InNamespace(CellNamespace)); err != nil {
		return err
	}
	at := now().UTC()
	var valid []*unstructured.Unstructured
	specs := map[types.UID]DemandSpec{}
	wanted := map[types.UID]bool{}
	revisions := map[types.UID]int64{}
	for index := range requests.Items {
		request := &requests.Items[index]
		if !localDemand(request, config.Metro, at) {
			// Created further ahead of this clock than the skew allows: it
			// counts once its creation time has come, and no object changes
			// to say so.
			if created := request.GetCreationTimestamp(); created.After(at.Add(providerClockSkew)) {
				plan.wakeIn(created.Sub(at) - providerClockSkew + wakeSlack)
			}
			continue
		}
		valid = append(valid, request)
		spec := DemandSpec{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(nestedMap(request.Object, "spec"), &spec); err != nil {
			spec.CertificateRef = &DemandCertificateRef{}
		}
		specs[request.GetUID()] = spec
		revisions[request.GetUID()] = spec.Revision
		wanted[request.GetUID()] = spec.CertificateRef != nil
	}
	serving, stop := servingBudget(ctx)
	defer stop()
	serveErr := serveRequests(serving, cell, config, valid, specs, at, now, plan)
	return errors.Join(serveErr, retireDemandEndpoints(ctx, cell, wanted, revisions, config.Assignment, now))
}

// servingBudget derives the context for serving requests, leaving
// 1/retirementShare of the round's remaining time to retirement.
func servingBudget(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	remaining := time.Until(deadline)
	return context.WithTimeout(ctx, remaining-remaining/retirementShare)
}

func serveRequests(ctx context.Context, cell client.Client, config Capacity, valid []*unstructured.Unstructured, specs map[types.UID]DemandSpec, at time.Time, now func() time.Time, plan *roundPlan) error {
	if len(valid) == 0 {
		return nil
	}
	observation, observeErr := observeCellCapacity(ctx, cell, CellNamespace, config.Assignment, now, plan.awaitRenew, plan.wakeAtFunc(now))
	assignment, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&config.Assignment)
	if err != nil {
		return err
	}
	var writeErr error
	for served, request := range valid {
		if ctx.Err() != nil {
			return errors.Join(observeErr, writeErr, fmt.Errorf("serving budget exhausted with %d of %d requests not served: %w", len(valid)-served, len(valid), ctx.Err()))
		}
		status := map[string]any{"observedRequestUID": string(request.GetUID()), "observedGeneration": request.GetGeneration(), "observedAt": at.Format(time.RFC3339Nano), "phase": "Pending"}
		if observeErr == nil {
			status["phase"] = "CapacityVerified"
			status["capacity"] = map[string]any{"assignment": assignment, "listenerGeneration": observation.Generation, "listenerResourceVersion": observation.ResourceVersion}
		}
		spec := specs[request.GetUID()]
		if spec.CertificateRef != nil {
			reason, message := serveDemand(ctx, cell, request, spec, config.Assignment, config.secretNamespace(), now, plan)
			if reason == "" && observeErr != nil {
				reason = ReasonCapacityUnavailable
			}
			if reason == "" {
				status["phase"] = "Serving"
				status["serving"] = map[string]any{"revision": spec.Revision, "certificateRevision": spec.CertificateRef.Revision}
			} else {
				status["reason"] = reason
				if message != "" {
					status["message"] = truncateMessage(message)
				}
			}
		}
		// A status is written when its content changes, never to say the agent
		// is alive: observedAt records when the content was produced.
		if statusUnchanged(request, status) {
			continue
		}
		request.Object["status"] = status
		if err := cell.Status().Update(ctx, request); err != nil {
			writeErr = errors.Join(writeErr, err)
			continue
		}
	}
	return errors.Join(observeErr, writeErr)
}

func nestedMap(object map[string]any, field string) map[string]any {
	value, _ := object[field].(map[string]any)
	return value
}

// statusUnchanged reports whether the request already carries the desired
// status, ignoring when it was observed.
func statusUnchanged(request *unstructured.Unstructured, desired map[string]any) bool {
	prior, ok := request.Object["status"].(map[string]any)
	if !ok || len(prior) != len(desired) {
		return false
	}
	for key, value := range desired {
		if key != "observedAt" && !reflect.DeepEqual(value, prior[key]) {
			return false
		}
	}
	_, observed := prior["observedAt"]
	return observed
}

// truncateMessage keeps a provider message within the request status bound.
func truncateMessage(message string) string {
	if len(message) <= maxDemandMessage {
		return message
	}
	cut := maxDemandMessage
	for cut > 0 && !utf8.RuneStart(message[cut]) {
		cut--
	}
	return message[:cut]
}

// serveDemand verifies the delivered certificate, converges the request's
// MASQUEEndpoint and returns no reason only when every live provider instance
// has acknowledged the request's revision and certificate. With
// ProviderPending or ProviderError it also returns the provider's message.
func serveDemand(ctx context.Context, cell client.Client, request *unstructured.Unstructured, spec DemandSpec, assignment connect.EndpointAssignment, secretNamespace string, now func() time.Time, plan *roundPlan) (string, string) {
	reason := func(reason string) (string, string) { return reason, "" }
	ref := spec.CertificateRef
	if spec.Revision <= 0 || !certificateRevisionPattern.MatchString(ref.Revision) || ref.Name != DemandSecretName(request.GetName(), ref.Revision) {
		return reason(ReasonCertificateRefInvalid)
	}
	secret := &corev1.Secret{}
	if err := cell.Get(ctx, client.ObjectKey{Namespace: secretNamespace, Name: ref.Name}, secret); err != nil {
		if !apierrors.IsNotFound(err) {
			// A timeout, a server error or a refusal says nothing about the
			// Secret, and no watch will announce its recovery.
			log.Printf("request %s: read certificate: %v", request.GetName(), err)
			plan.retry = true
		}
		return reason(ReasonCertificateMissing)
	}
	if secret.Annotations[certificateRevisionAnnotation] != ref.Revision || secret.DeletionTimestamp != nil {
		return reason(ReasonCertificateInvalid)
	}
	// The certificate may be issued a moment ahead of this clock, so judge it
	// providerClockSkew early.
	if leaf, err := ValidateCertificate(secret, spec.Hostname, ref.Revision, now().Add(providerClockSkew)); err != nil {
		log.Printf("request %s: %v", request.GetName(), err)
		if leaf == nil {
			leaf = certificateLeaf(secret)
		}
		if leaf != nil && now().Add(providerClockSkew).Before(leaf.NotBefore) {
			plan.wakeIn(leaf.NotBefore.Sub(now()) - providerClockSkew + wakeSlack)
		}
		return reason(ReasonCertificateInvalid)
	}
	// Nothing changes when the certificate expires, so wake once for it. The
	// check above judges providerClockSkew early, so wake that much early.
	if leaf := certificateLeaf(secret); leaf != nil {
		plan.wakeIn(leaf.NotAfter.Sub(now()) - providerClockSkew + wakeSlack)
	}
	desired := masqueEndpointSpec(galactic.MASQUEEndpointSpec{Provider: assignment.Provider, Hostname: spec.Hostname, Enabled: true, Revision: spec.Revision, CertificateRef: galactic.MASQUEEndpointCertificateReference{Name: ref.Name, Revision: ref.Revision}})
	endpoint := object(registrationGVK, CellNamespace, request.GetName())
	err := cell.Get(ctx, client.ObjectKeyFromObject(endpoint), endpoint)
	switch {
	case apierrors.IsNotFound(err):
		endpoint.Object["spec"] = desired
		endpoint.SetFinalizers([]string{cellAgentFinalizer})
		endpoint.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: demandGVK.GroupVersion().String(), Kind: demandGVK.Kind, Name: request.GetName(), UID: request.GetUID(), Controller: new(true)}})
		if err := cell.Create(ctx, endpoint); err != nil {
			log.Printf("request %s: create endpoint: %v", request.GetName(), err)
			plan.retry = true
			return reason(ReasonEndpointPending)
		}
	case err != nil:
		log.Printf("request %s: read endpoint: %v", request.GetName(), err)
		plan.retry = true
		return reason(ReasonEndpointPending)
	default:
		if owner := metav1.GetControllerOf(endpoint); owner == nil || owner.UID != request.GetUID() || owner.Kind != demandGVK.Kind || owner.APIVersion != demandGVK.GroupVersion().String() {
			return reason(ReasonEndpointConflict)
		}
		if endpoint.GetDeletionTimestamp() != nil {
			return reason(ReasonEndpointPending)
		}
		matches := ownedSpecMatches(nestedMap(endpoint.Object, "spec"), desired)
		if !matches || !slices.Contains(endpoint.GetFinalizers(), cellAgentFinalizer) {
			if revision, _, _ := unstructured.NestedInt64(endpoint.Object, "spec", "revision"); revision > spec.Revision || (revision == spec.Revision && !matches) {
				return reason(ReasonEndpointConflict)
			}
			current := nestedMap(endpoint.Object, "spec")
			if current == nil {
				current = map[string]any{}
			}
			for field, value := range desired {
				current[field] = value
			}
			endpoint.Object["spec"] = current
			if !slices.Contains(endpoint.GetFinalizers(), cellAgentFinalizer) {
				endpoint.SetFinalizers(append(endpoint.GetFinalizers(), cellAgentFinalizer))
			}
			if err := cell.Update(ctx, endpoint); err != nil {
				log.Printf("request %s: update endpoint: %v", request.GetName(), err)
				plan.retry = true
				return reason(ReasonEndpointPending)
			}
		}
	}
	view := endpointView(request.GetName(), spec.Hostname, assignment, spec.Revision, ref.Revision)
	driver := cellDriver(cell, assignment, now)
	driver.Awaiting = plan.awaitAck
	driver.AwaitingRenewal = plan.awaitRenew
	driver.WakeAt = plan.wakeAtFunc(now)
	if err := driver.applied(ctx, view, view, true); err != nil {
		log.Printf("request %s: not serving: %v", request.GetName(), err)
		var failed *ProviderError
		if errors.As(err, &failed) {
			return ReasonProviderError, err.Error()
		}
		return ReasonProviderPending, err.Error()
	}
	return "", ""
}

// retireDemandEndpoints disables every agent-owned endpoint whose request is
// gone, deleting, non-local or without a certificateRef, and removes it only
// after the provider acknowledges that forwarding stopped at that revision.
func retireDemandEndpoints(ctx context.Context, cell client.Client, wanted map[types.UID]bool, revisions map[types.UID]int64, assignment connect.EndpointAssignment, now func() time.Time) error {
	endpoints := &unstructured.UnstructuredList{}
	endpoints.SetGroupVersionKind(registrationGVK.GroupVersion().WithKind(registrationGVK.Kind + "List"))
	if err := cell.List(ctx, endpoints, client.InNamespace(CellNamespace)); err != nil {
		return err
	}
	var result error
	for index := range endpoints.Items {
		endpoint := &endpoints.Items[index]
		owner := metav1.GetControllerOf(endpoint)
		if owner == nil || owner.Kind != demandGVK.Kind || owner.APIVersion != demandGVK.GroupVersion().String() {
			continue
		}
		if wanted[owner.UID] && endpoint.GetDeletionTimestamp() == nil {
			continue
		}
		revision, _, _ := unstructured.NestedInt64(endpoint.Object, "spec", "revision")
		if enabled, _, _ := unstructured.NestedBool(endpoint.Object, "spec", "enabled"); enabled {
			_ = unstructured.SetNestedField(endpoint.Object, false, "spec", "enabled")
			_ = unstructured.SetNestedField(endpoint.Object, max(revision+1, revisions[owner.UID]), "spec", "revision")
			result = errors.Join(result, cell.Update(ctx, endpoint))
			continue
		}
		hostname, _, _ := unstructured.NestedString(endpoint.Object, "spec", "hostname")
		certificate, _, _ := unstructured.NestedString(endpoint.Object, "spec", "certificateRef", "revision")
		view := endpointView(endpoint.GetName(), hostname, assignment, revision, certificate)
		if err := cellDriver(cell, assignment, now).applied(ctx, view, view, false); err != nil {
			result = errors.Join(result, fmt.Errorf("endpoint %s disable not acknowledged: %w", endpoint.GetName(), err))
			continue
		}
		if slices.Contains(endpoint.GetFinalizers(), cellAgentFinalizer) {
			endpoint.SetFinalizers(slices.DeleteFunc(endpoint.GetFinalizers(), func(name string) bool { return name == cellAgentFinalizer }))
			if err := cell.Update(ctx, endpoint); err != nil {
				result = errors.Join(result, err)
				continue
			}
		}
		if endpoint.GetDeletionTimestamp() == nil {
			// Pin the delete to the disabled state just acknowledged: a
			// concurrent re-enable changes the resourceVersion and fails it.
			uid, version := endpoint.GetUID(), endpoint.GetResourceVersion()
			result = errors.Join(result, client.IgnoreNotFound(cell.Delete(ctx, endpoint, client.Preconditions{UID: &uid, ResourceVersion: &version})))
		}
	}
	return result
}

// ownedSpecMatches compares only the fields the agent writes, so server-side
// defaults on the provider's CRD do not read as drift.
func ownedSpecMatches(current, desired map[string]any) bool {
	if current == nil {
		return false
	}
	for field, value := range desired {
		if !reflect.DeepEqual(current[field], value) {
			return false
		}
	}
	return true
}

func cellDriver(cell client.Client, assignment connect.EndpointAssignment, now func() time.Time) *KubernetesDriver {
	return &KubernetesDriver{Cells: map[string]client.Client{assignment.Cell: cell}, RuntimeNamespace: CellNamespace, Now: now, TrustReportedState: true}
}

// endpointView adapts a request to the ConnectEndpoint shape the managed
// path's readiness checks consume.
func endpointView(name, hostname string, assignment connect.EndpointAssignment, revision int64, certificateRevision string) *connect.ConnectEndpoint {
	return &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: connect.ConnectEndpointSpec{Hostname: hostname, Assignment: assignment}, Status: connect.ConnectEndpointStatus{Revision: revision, CertificateRevision: certificateRevision}}
}

// certificateLeaf parses the leaf of a Secret's key pair without judging it,
// or returns nil.
func certificateLeaf(secret *corev1.Secret) *x509.Certificate {
	pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil || len(pair.Certificate) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil
	}
	return leaf
}
