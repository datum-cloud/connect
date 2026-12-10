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
// Karmada has no member cluster that can serve the gateway request.
const ReasonLocationNotServed = "LocationNotServed"

// requestUnscheduled reports true only when the request's own ResourceBinding
// belongs to the delivered request, carries the current policy's placement,
// and Karmada's scheduler finished at the binding's current generation with
// Scheduled=False, reason NoClusterFit, and no cluster. A missing or stale
// binding, a SchedulerError or Unschedulable result, and a failed read all
// mean "not known", never "not served".
func (d *KubernetesDriver) requestUnscheduled(ctx context.Context, endpoint *connect.ConnectEndpoint) (bool, error) {
	request, policy := demandChildren(endpoint, d.RuntimeNamespace)
	receipt := deliveryReceipt(endpoint, request)
	if receipt == nil || receipt.State != "Created" || receipt.UID == "" {
		return false, nil
	}
	bindings := new(bindingapi.ResourceBindingList)
	if err := d.Karmada.List(ctx, bindings, client.InNamespace(d.RuntimeNamespace)); err != nil {
		return false, err
	}
	var found *bindingapi.ResourceBinding
	for index := range bindings.Items {
		ref := bindings.Items[index].Spec.Resource
		if ref.APIVersion != request.GetAPIVersion() || ref.Kind != request.GetKind() || ref.Namespace != request.GetNamespace() || ref.Name != request.GetName() {
			continue
		}
		if found != nil {
			return false, nil
		}
		found = &bindings.Items[index]
	}
	if found == nil || found.Spec.Resource.UID != types.UID(receipt.UID) || found.DeletionTimestamp != nil || found.Generation <= 0 || found.Status.SchedulerObservedGeneration != found.Generation || len(found.Spec.Clusters) != 0 {
		return false, nil
	}
	var scheduled *metav1.Condition
	for index := range found.Status.Conditions {
		if found.Status.Conditions[index].Type != bindingapi.Scheduled {
			continue
		}
		if scheduled != nil {
			return false, nil
		}
		scheduled = &found.Status.Conditions[index]
	}
	if scheduled == nil || scheduled.Status != metav1.ConditionFalse || scheduled.Reason != bindingapi.BindingReasonNoClusterFit {
		return false, nil
	}
	var authorized policyapi.PropagationSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(policy.Object["spec"].(map[string]any), &authorized); err != nil || !reflect.DeepEqual(found.Spec.Placement, &authorized.Placement) {
		return false, nil
	}
	return true, nil
}

// secretPlacement compares the Secret's binding with the request's. Matched
// means the Secret binding names exactly the request's single cluster.
func (d *KubernetesDriver) secretPlacement(ctx context.Context, endpoint *connect.ConnectEndpoint, name string) (secretPlacement, error) {
	receipt := deliveryReceipt(endpoint, hubSecret(d.RuntimeNamespace, name))
	if receipt == nil || receipt.State != "Created" {
		return placementPending, nil
	}
	bindings := new(bindingapi.ResourceBindingList)
	if err := d.Karmada.List(ctx, bindings, client.InNamespace(d.RuntimeNamespace)); err != nil {
		return placementPending, err
	}
	placement, _, _ := d.placedWithRequest(endpoint, bindings.Items, "v1", "Secret", name, types.UID(receipt.UID))
	return placement, nil
}

// placedWithRequest compares the binding of a hub object the endpoint
// delivered with its request's binding. It returns the object's binding and
// the request's single cluster when both are scheduled.
func (d *KubernetesDriver) placedWithRequest(endpoint *connect.ConnectEndpoint, bindings []bindingapi.ResourceBinding, apiVersion, kind, name string, uid types.UID) (secretPlacement, *bindingapi.ResourceBinding, string) {
	request, _ := demandChildren(endpoint, d.RuntimeNamespace)
	receipt := deliveryReceipt(endpoint, request)
	if receipt == nil || receipt.State != "Created" {
		return placementPending, nil, ""
	}
	_, requestClusters, ok := scheduledClusters(bindings, demandGVK.GroupVersion().String(), demandGVK.Kind, d.RuntimeNamespace, request.GetName(), types.UID(receipt.UID))
	if !ok || len(requestClusters) != 1 || requestClusters[0] == "" {
		return placementPending, nil, ""
	}
	binding, clusters, ok := scheduledClusters(bindings, apiVersion, kind, d.RuntimeNamespace, name, uid)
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
	// A delete confirmed in an earlier round leaves a Created receipt for an
	// absent Secret; close it so the Secret can be created again.
	if receipt := deliveryReceipt(endpoint, hubSecret(d.RuntimeNamespace, name)); receipt != nil && receipt.State == "Created" {
		err := d.Karmada.Get(ctx, client.ObjectKey{Namespace: d.RuntimeNamespace, Name: name}, hubSecret(d.RuntimeNamespace, name))
		if apierrors.IsNotFound(err) {
			err = d.markRemoved(ctx, endpoint, hubSecret(d.RuntimeNamespace, name))
		}
		if err != nil {
			return false, err
		}
	}
	stored, _, err := d.storedCertificate(ctx, endpoint, certificate.Revision)
	if err != nil {
		return false, err
	}
	secret := hubSecret(d.RuntimeNamespace, name)
	secret.Annotations = map[string]string{certificateRevisionAnnotation: certificate.Revision}
	secret.Type = corev1.SecretTypeTLS
	secret.Data = map[string][]byte{corev1.TLSCertKey: stored.Data[corev1.TLSCertKey], corev1.TLSPrivateKeyKey: stored.Data[corev1.TLSPrivateKeyKey]}
	if err := d.ensureDeliverySecret(ctx, endpoint, secret); err != nil {
		return false, err
	}
	placement, err := d.secretPlacement(ctx, endpoint, name)
	if err != nil || placement == placementPending {
		return false, err
	}
	if placement == placementMatched {
		d.secretRetries.reset(name)
		return true, nil
	}
	// Re-delivery resends the private key and Karmada may choose the same
	// cluster again, so each Secret is re-delivered on a capped backoff. Until
	// then the misplaced Secret stays where it is, unused.
	if !d.secretRetries.due(name, d.Now()) {
		return false, nil
	}
	// The Secret has no finalizer, so the second pass normally confirms the
	// delete and closes the receipt in this round.
	for range 2 {
		done, err := d.removeHubSecret(ctx, endpoint, hubSecret(d.RuntimeNamespace, name))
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
	secretRetryBase = 5 * time.Second
	secretRetryCap  = 5 * time.Minute
)

// secretRetries is the process-local backoff for re-delivering Secrets that
// Karmada scheduled away from their request. A restart only makes the next
// re-delivery immediate. The zero value is ready to use.
type secretRetries struct {
	mu    sync.Mutex
	state map[string]secretRetry
}

type secretRetry struct {
	attempts int
	next     time.Time
}

// due reports whether the named Secret may be re-delivered now and, if so,
// schedules the attempt after it.
func (retries *secretRetries) due(name string, now time.Time) bool {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	retry := retries.state[name]
	if now.Before(retry.next) {
		return false
	}
	delay := secretRetryCap
	if retry.attempts < 6 {
		delay = secretRetryBase << retry.attempts
	}
	if retries.state == nil {
		retries.state = map[string]secretRetry{}
	}
	retries.state[name] = secretRetry{attempts: retry.attempts + 1, next: now.Add(delay)}
	return true
}

func (retries *secretRetries) reset(name string) {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	delete(retries.state, name)
}
