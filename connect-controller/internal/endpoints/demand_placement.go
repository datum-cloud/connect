package endpoints

import (
	"context"
	"reflect"
	"slices"
	"sync"
	"time"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// secretPlacement is where Karmada scheduled a certificate Secret relative to
// its request. Karmada schedules every object a policy selects separately, so
// a single-cluster spread does not by itself put both on the same member.
type secretPlacement int

const (
	// placementPending: a binding is missing, not yet scheduled for its
	// current generation, or the Secret has no live recorded incarnation.
	placementPending secretPlacement = iota
	placementMatched
	placementMismatched
)

func hubSecret(namespace, name string) *corev1.Secret {
	return &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name}}
}

// scheduledClusters returns the object's own ResourceBinding and the clusters
// scheduled for it, and false while that binding is absent, ambiguous, owned
// by another incarnation, deleting, or not yet scheduled at its generation.
func scheduledClusters(bindings []bindingapi.ResourceBinding, apiVersion, kind, namespace, name string, uid types.UID) (*bindingapi.ResourceBinding, []string, bool) {
	var found *bindingapi.ResourceBinding
	for index := range bindings {
		item := &bindings[index]
		ref := item.Spec.Resource
		if ref.APIVersion != apiVersion || ref.Kind != kind || ref.Namespace != namespace || ref.Name != name {
			continue
		}
		if found != nil {
			return nil, nil, false
		}
		found = item
	}
	if found == nil || uid == "" || found.Spec.Resource.UID != uid || found.DeletionTimestamp != nil || found.Generation <= 0 || found.Status.SchedulerObservedGeneration != found.Generation || !uniqueTrueCondition(found.Status.Conditions, bindingapi.Scheduled) {
		return nil, nil, false
	}
	if owner := metav1.GetControllerOf(found); owner == nil || owner.UID != uid {
		return nil, nil, false
	}
	clusters := make([]string, 0, len(found.Spec.Clusters))
	for _, cluster := range found.Spec.Clusters {
		clusters = append(clusters, cluster.Name)
	}
	slices.Sort(clusters)
	return found, clusters, true
}

// ReasonLocationNotServed is the placement Ready reason for a Location where
// Karmada found no eligible gateway cluster for the gateway request. It
// clears on its own when one becomes eligible.
const ReasonLocationNotServed = "LocationNotServed"

// ReasonHostnameRetired is the placement Ready reason for a Location whose
// hostname for this gateway was certified and then retired. It never clears:
// only a new gateway gets a new hostname there.
const ReasonHostnameRetired = "HostnameRetired"

// ReasonCapacityPending is the endpoint Ready reason until the Location's
// cell reports that it can serve the gateway. No certificate is ordered
// before that.
const ReasonCapacityPending = "CapacityPending"

const capacityPendingMessage = "waiting for the Location to report that it can serve the gateway"

// requestUnscheduled reports true only when the request's own ResourceBinding,
// among the runtime namespace's bindings, belongs to the delivered request,
// carries the current policy's placement, and holds Scheduled=False, reason
// NoClusterFit, and no cluster. Karmada records schedulerObservedGeneration
// only when it schedules a binding, so a NoClusterFit result cannot be tied to
// a generation. A missing binding, a SchedulerError or Unschedulable result,
// and a failed read (no bindings) all mean "not known", never "no eligible
// cluster".
func (d *KubernetesDriver) requestUnscheduled(endpoint *connect.ConnectEndpoint, bindings []bindingapi.ResourceBinding) bool {
	request, policy := demandChildren(endpoint, d.RuntimeNamespace)
	receipt := deliveryReceipt(endpoint, request)
	if receipt == nil || receipt.State != "Created" || receipt.UID == "" {
		return false
	}
	var found *bindingapi.ResourceBinding
	for index := range bindings {
		ref := bindings[index].Spec.Resource
		if ref.APIVersion != request.GetAPIVersion() || ref.Kind != request.GetKind() || ref.Namespace != request.GetNamespace() || ref.Name != request.GetName() {
			continue
		}
		if found != nil {
			return false
		}
		found = &bindings[index]
	}
	if found == nil || found.Spec.Resource.UID != types.UID(receipt.UID) || found.DeletionTimestamp != nil || len(found.Spec.Clusters) != 0 {
		return false
	}
	var scheduled *metav1.Condition
	for index := range found.Status.Conditions {
		if found.Status.Conditions[index].Type != bindingapi.Scheduled {
			continue
		}
		if scheduled != nil {
			return false
		}
		scheduled = &found.Status.Conditions[index]
	}
	if scheduled == nil || scheduled.Status != metav1.ConditionFalse || scheduled.Reason != bindingapi.BindingReasonNoClusterFit {
		return false
	}
	var authorized policyapi.PropagationSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(policy.Object["spec"].(map[string]any), &authorized); err != nil || !reflect.DeepEqual(found.Spec.Placement, &authorized.Placement) {
		return false
	}
	return true
}

// locationNotServedMessage explains ReasonLocationNotServed on a placement
// and on its endpoint.
const locationNotServedMessage = "no eligible gateway cluster is available for this Location yet"

// retryUnscheduled asks Karmada to schedule the endpoint's request again
// while requestUnscheduled holds, and reports whether it holds. Karmada
// records NoClusterFit once and does not look again when a cluster later
// fits, for example a cell that installs the request type after the request
// was created. Only a change to the request template makes it schedule the
// binding again, and the hub admission policy lets the controller change
// only the request's revision and certificate reference. So each attempt
// raises the endpoint's revision, which syncDemand writes to the request.
// Attempts back off from 5 seconds to 5 minutes per request, and the backoff
// resets once the request is scheduled.
func (d *KubernetesDriver) retryUnscheduled(ctx context.Context, endpoint *connect.ConnectEndpoint, bindings []bindingapi.ResourceBinding) (bool, error) {
	if !d.requestUnscheduled(endpoint, bindings) {
		request, _ := demandChildren(endpoint, d.RuntimeNamespace)
		if receipt := deliveryReceipt(endpoint, request); receipt != nil && receipt.State == "Created" {
			if _, _, scheduled := scheduledClusters(bindings, demandGVK.GroupVersion().String(), demandGVK.Kind, d.RuntimeNamespace, request.GetName(), types.UID(receipt.UID)); scheduled {
				d.scheduleRetries.reset(endpoint.Name)
			}
		}
		return false, nil
	}
	if !d.scheduleRetries.due(endpoint.Name, d.Now()) {
		requeueIn(ctx, d.scheduleRetries.until(endpoint.Name, d.Now()))
		return true, nil
	}
	// The attempt below raises the revision; if Karmada still finds no
	// cluster, the next attempt is due when its backoff ends.
	requeueIn(ctx, d.scheduleRetries.until(endpoint.Name, d.Now()))
	endpoint.Status.Revision++
	if err := d.Project.Status().Update(ctx, endpoint); err != nil {
		return true, err
	}
	requestScheduleRetries.Inc()
	log.FromContext(ctx).Info("gateway request has no cluster that fits; asking Karmada to schedule it again", "endpoint", endpoint.Name, "revision", endpoint.Status.Revision)
	return true, d.syncDemand(ctx, endpoint)
}

// secretPlacement compares the Secret's binding with the request's. Matched
// means the Secret binding names exactly the request's single cluster.
func (d *KubernetesDriver) secretPlacement(ctx context.Context, endpoint *connect.ConnectEndpoint, name string, live bool) (secretPlacement, error) {
	namespace := d.secretNamespace()
	receipt := deliveryReceipt(endpoint, hubSecret(namespace, name))
	if receipt == nil || receipt.State != "Created" {
		return placementPending, nil
	}
	bindings, err := d.listBindings(ctx, live)
	if err != nil {
		return placementPending, err
	}
	placement, _, _ := d.placedWithRequest(endpoint, bindings, "v1", "Secret", namespace, name, types.UID(receipt.UID))
	return placement, nil
}

// placedWithRequest compares the binding of a hub object the endpoint
// delivered with its request's binding. It returns the object's binding and
// the request's single cluster when both are scheduled.
func (d *KubernetesDriver) placedWithRequest(endpoint *connect.ConnectEndpoint, bindings []bindingapi.ResourceBinding, apiVersion, kind, namespace, name string, uid types.UID) (secretPlacement, *bindingapi.ResourceBinding, string) {
	request, _ := demandChildren(endpoint, d.RuntimeNamespace)
	receipt := deliveryReceipt(endpoint, request)
	if receipt == nil || receipt.State != "Created" {
		return placementPending, nil, ""
	}
	_, requestClusters, ok := scheduledClusters(bindings, demandGVK.GroupVersion().String(), demandGVK.Kind, d.RuntimeNamespace, request.GetName(), types.UID(receipt.UID))
	if !ok || len(requestClusters) != 1 || requestClusters[0] == "" {
		return placementPending, nil, ""
	}
	binding, clusters, ok := scheduledClusters(bindings, apiVersion, kind, namespace, name, uid)
	if !ok {
		return placementPending, nil, requestClusters[0]
	}
	if !slices.Equal(clusters, requestClusters) {
		return placementMismatched, binding, requestClusters[0]
	}
	return placementMatched, binding, requestClusters[0]
}

// deliverPlacedSecret makes sure the certificate's content-addressed Secret
// exists on the hub and reports whether Karmada scheduled it to exactly the
// request's cluster. A Secret scheduled elsewhere is re-delivered: Secrets are
// create-only and immutable, so it is deleted (with UID and resourceVersion
// preconditions) and created again, and Karmada schedules the new one afresh.
// Re-delivery of one Secret backs off from 5 seconds to 5 minutes.
func (d *KubernetesDriver) deliverPlacedSecret(ctx context.Context, endpoint *connect.ConnectEndpoint, certificate Certificate) (bool, error) {
	name := DemandSecretName(endpoint.Name, certificate.Revision)
	namespace := d.secretNamespace()
	// A delete confirmed in an earlier round leaves a Created receipt for an
	// absent Secret; close it so the Secret can be created again.
	if receipt := deliveryReceipt(endpoint, hubSecret(namespace, name)); receipt != nil && receipt.State == "Created" {
		err := d.Karmada.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, hubSecret(namespace, name))
		if apierrors.IsNotFound(err) {
			err = d.markRemoved(ctx, endpoint, hubSecret(namespace, name))
		}
		if err != nil {
			return false, err
		}
	}
	stored, _, err := d.storedCertificate(ctx, endpoint, certificate.Revision)
	if err != nil {
		return false, err
	}
	secret := hubSecret(namespace, name)
	secret.Annotations = map[string]string{certificateRevisionAnnotation: certificate.Revision}
	secret.Type = corev1.SecretTypeTLS
	secret.Data = map[string][]byte{corev1.TLSCertKey: stored.Data[corev1.TLSCertKey], corev1.TLSPrivateKeyKey: stored.Data[corev1.TLSPrivateKeyKey]}
	if err := d.ensureDeliverySecret(ctx, endpoint, secret); err != nil {
		return false, err
	}
	placement, err := d.secretPlacement(ctx, endpoint, name, false)
	if err != nil || placement == placementPending {
		return false, err
	}
	if placement == placementMismatched {
		// The Secret is about to be deleted and sent again, so a cache that
		// has not caught up with its binding must not be what says so.
		if placement, err = d.secretPlacement(ctx, endpoint, name, true); err != nil || placement == placementPending {
			return false, err
		}
	}
	if placement == placementMatched {
		d.secretRetries.reset(name)
		return true, nil
	}
	// Re-delivery resends the private key and Karmada may choose the same
	// cluster again, so each Secret is re-delivered on a capped backoff. Until
	// then the misplaced Secret stays where it is, unused.
	requeueIn(ctx, d.secretRetries.until(name, d.Now()))
	if !d.secretRetries.due(name, d.Now()) {
		return false, nil
	}
	requeueIn(ctx, d.secretRetries.until(name, d.Now()))
	// The Secret has no finalizer, so the second pass normally confirms the
	// delete and closes the receipt in this round.
	for range 2 {
		done, err := d.removeHubSecret(ctx, endpoint, hubSecret(namespace, name))
		if err != nil {
			return false, err
		}
		if done {
			// Drop it from the policy now so the policy still matches its
			// receipt; the next round creates it again.
			return false, d.syncDemand(ctx, endpoint)
		}
	}
	return false, nil
}

const (
	retryBase = 5 * time.Second
	retryCap  = 5 * time.Minute
)

// retryBackoff is a process-local backoff per name, from 5 seconds doubling
// to a 5 minute cap. It paces re-delivering Secrets that Karmada scheduled
// away from their request, and asking Karmada to schedule a request again. A
// restart only makes the next attempt immediate. The zero value is ready to
// use.
type retryBackoff struct {
	mu    sync.Mutex
	state map[string]retryAttempt
}

type retryAttempt struct {
	attempts int
	next     time.Time
}

// due reports whether the named attempt may run now and, if so, schedules the
// attempt after it.
func (retries *retryBackoff) due(name string, now time.Time) bool {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	retry := retries.state[name]
	if now.Before(retry.next) {
		return false
	}
	delay := retryCap
	if retry.attempts < 6 {
		delay = retryBase << retry.attempts
	}
	if retries.state == nil {
		retries.state = map[string]retryAttempt{}
	}
	retries.state[name] = retryAttempt{attempts: retry.attempts + 1, next: now.Add(delay)}
	return true
}

// until returns how long until the named attempt may run, or zero when it may
// run now or has no recorded attempt.
func (retries *retryBackoff) until(name string, now time.Time) time.Duration {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	return max(retries.state[name].next.Sub(now), 0)
}

func (retries *retryBackoff) reset(name string) {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	delete(retries.state, name)
}
