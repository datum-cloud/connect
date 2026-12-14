package endpoints

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const demandScope = "location-demand-v1"
const demandNonceAnnotation = "connect.datumapis.com/create-attempt"

var demandGVK = schema.GroupVersionKind{Group: "connect.datumapis.com", Version: "v1alpha1", Kind: "GatewayProvisioningRequest"}

func demandUIDAnnotation(child *unstructured.Unstructured) string {
	return "connect.datumapis.com/created-" + strings.ToLower(child.GetKind()) + "-uid"
}

// uidAnnotation is the annotation that records the UID of a child this
// controller created, so a crash between the create and its receipt can be
// recovered. Every child keeps the plain key that live endpoints already
// carry, except a policy outside the runtime namespace: the serving
// namespace's policy has the same kind and name as the runtime namespace's,
// so its key includes the namespace.
func (driver *KubernetesDriver) uidAnnotation(child *unstructured.Unstructured) string {
	if child.GroupVersionKind() != policyGVK || child.GetNamespace() == driver.RuntimeNamespace || child.GetNamespace() == "" {
		return demandUIDAnnotation(child)
	}
	sum := sha256.Sum256([]byte(child.GetNamespace()))
	return demandUIDAnnotation(child) + "-" + hex.EncodeToString(sum[:6])
}

// demandLocation returns the Location a hub request or policy targets. Hub
// admission cannot read the request while admitting its policy, so the
// controller ties the two to the endpoint's Location itself.
func demandLocation(child *unstructured.Unstructured) (string, bool) {
	switch child.GroupVersionKind() {
	case demandGVK:
		location, found, err := unstructured.NestedString(child.Object, "spec", "location")
		return location, found && err == nil
	case policyGVK:
		location, found, err := unstructured.NestedString(child.Object, "spec", "placement", "clusterAffinity", "labelSelector", "matchLabels", "topology.datum.net/location")
		return location, found && err == nil
	}
	return "", false
}

func (driver *KubernetesDriver) verifyDemandChild(ctx context.Context, endpoint *connect.ConnectEndpoint, desired, current *unstructured.Unstructured) error {
	if kind := desired.GroupVersionKind(); kind == demandGVK || kind == policyGVK {
		if location, ok := demandLocation(current); !ok || location != endpoint.Spec.Metro {
			return fmt.Errorf("hub %s %s targets Location %q, not %q", desired.GetKind(), desired.GetName(), location, endpoint.Spec.Metro)
		}
	}
	receipt := deliveryReceipt(endpoint, desired)
	digest, err := deliveryDigest(current)
	want, wantErr := deliveryDigest(desired)
	if err != nil || wantErr != nil || digest != want || receipt == nil || receipt.ContentDigest != digest || desired.GroupVersionKind() != current.GroupVersionKind() || client.ObjectKeyFromObject(current) != client.ObjectKeyFromObject(desired) || current.GetUID() == "" || current.GetResourceVersion() == "" || len(current.GetOwnerReferences()) != 0 {
		return fmt.Errorf("unverified or changed hub %s %s", desired.GetKind(), desired.GetName())
	}
	switch receipt.State {
	case "Planned":
		knownUID := endpoint.Annotations[driver.uidAnnotation(current)]
		if endpoint.Annotations[allocationScopeAnnotation] != demandScope || receipt.UID != "" || (knownUID != "" && knownUID != string(current.GetUID())) || (knownUID == "" && receipt.AttemptNonce == "") || (receipt.AttemptNonce != "" && receipt.AttemptNonce != current.GetAnnotations()[demandNonceAnnotation]) {
			return fmt.Errorf("pending hub %s has no matching creation evidence", current.GetKind())
		}
	case "Created":
		if receipt.UID != string(current.GetUID()) {
			return fmt.Errorf("hub %s incarnation changed", current.GetKind())
		}
	default:
		return fmt.Errorf("unexpected hub %s receipt state %q", current.GetKind(), receipt.State)
	}
	return driver.rememberDelivery(ctx, endpoint, current)
}

func (driver *KubernetesDriver) ensureDemandChild(ctx context.Context, endpoint *connect.ConnectEndpoint, desired *unstructured.Unstructured) error {
	current := object(desired.GroupVersionKind(), desired.GetNamespace(), desired.GetName())
	fromCache, err := driver.getHubChild(ctx, current)
	if apierrors.IsNotFound(err) {
		uidKey := driver.uidAnnotation(desired)
		if previous := deliveryReceipt(endpoint, desired); previous != nil && previous.State == "Removed" && previous.UID != "" && previous.UID == endpoint.Annotations[uidKey] {
			updated := endpoint.DeepCopy()
			delete(updated.Annotations, uidKey)
			if err := driver.Project.Update(ctx, updated); err != nil {
				return err
			}
			*endpoint = *updated
		}
		nonce := rand.Text()
		if err := driver.prepareDeliveryAttempt(ctx, endpoint, desired, nonce); err != nil {
			return err
		}
		if persisted := deliveryReceipt(endpoint, desired); persisted == nil || persisted.AttemptNonce != nonce {
			return fmt.Errorf("hub create attempt was not persisted")
		}
		created := desired.DeepCopy()
		annotations := created.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[demandNonceAnnotation] = nonce
		created.SetAnnotations(annotations)
		if err := driver.Karmada.Create(ctx, created); err != nil {
			return err
		}
		uid, version := created.GetUID(), created.GetResourceVersion()
		if uid == "" || version == "" {
			return fmt.Errorf("hub create returned incomplete identity")
		}
		updated := endpoint.DeepCopy()
		if updated.Annotations == nil {
			updated.Annotations = map[string]string{}
		}
		updated.Annotations[driver.uidAnnotation(created)] = string(created.GetUID())
		if err := driver.Project.Update(ctx, updated); err != nil {
			rollback := driver.Karmada.Delete(ctx, created, client.Preconditions{UID: &uid, ResourceVersion: &version})
			return errors.Join(err, client.IgnoreNotFound(rollback))
		}
		*endpoint = *updated
		return driver.verifyDemandChild(ctx, endpoint, desired, created)
	}
	if err != nil {
		return err
	}
	return driver.settleHubChild(ctx, current, fromCache, func(current *unstructured.Unstructured) error {
		if err := driver.reviseDemandChild(ctx, endpoint, desired, current); err != nil {
			return err
		}
		return driver.verifyDemandChild(ctx, endpoint, desired, current)
	})
}

// reviseDemandChild moves a created, receipted request or policy to the
// desired spec. The receipt digest is advanced first, so an interrupted update
// is completed rather than read as foreign drift; the UID and the optimistic
// resourceVersion pin the write to the incarnation this endpoint created.
func (driver *KubernetesDriver) reviseDemandChild(ctx context.Context, endpoint *connect.ConnectEndpoint, desired, current *unstructured.Unstructured) error {
	receipt := deliveryReceipt(endpoint, desired)
	if (desired.GroupVersionKind() != demandGVK && desired.GroupVersionKind() != policyGVK) || receipt == nil || receipt.State != "Created" || receipt.UID == "" || receipt.UID != string(current.GetUID()) || reflect.DeepEqual(current.Object["spec"], desired.Object["spec"]) {
		return nil
	}
	if current.GetDeletionTimestamp() != nil || len(current.GetOwnerReferences()) != 0 || current.GetResourceVersion() == "" {
		return fmt.Errorf("hub %s %s cannot be revised", current.GetKind(), current.GetName())
	}
	if desired.GroupVersionKind() == demandGVK {
		for _, field := range []string{"location", "hostname"} {
			have, _, _ := unstructured.NestedString(current.Object, "spec", field)
			want, _, _ := unstructured.NestedString(desired.Object, "spec", field)
			if have != want {
				return fmt.Errorf("hub request identity changed")
			}
		}
		have, _, _ := unstructured.NestedInt64(current.Object, "spec", "revision")
		want, _, _ := unstructured.NestedInt64(desired.Object, "spec", "revision")
		if have > want {
			return fmt.Errorf("hub request revision is ahead of the reservation")
		}
	}
	digest, err := deliveryDigest(desired)
	if err != nil {
		return err
	}
	if receipt.ContentDigest != digest {
		updated := endpoint.DeepCopy()
		deliveryReceipt(updated, desired).ContentDigest = digest
		if err := driver.Project.Status().Update(ctx, updated); err != nil {
			return err
		}
		*endpoint = *updated
	}
	current.Object["spec"] = desired.Object["spec"]
	return driver.Karmada.Update(ctx, current)
}

func (driver *KubernetesDriver) syncDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	if endpoint.UID == "" || endpoint.Annotations[allocationScopeAnnotation] != demandScope || endpoint.Name != Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro) {
		return fmt.Errorf("not a gateway demand reservation")
	}
	request, policy := demandChildren(endpoint, driver.RuntimeNamespace)
	switch endpoint.Spec.Lifecycle {
	case "Active":
		if err := driver.ensureDemandChild(ctx, endpoint, request); err != nil {
			return err
		}
		if err := driver.ensureDemandChild(ctx, endpoint, policy); err != nil {
			return err
		}
		// A serving namespace's policy follows its Secrets. With none left
		// it stays as it is until the endpoint is deleted: it selects only
		// names, so it places nothing, and the next Secret revises it.
		for _, namespace := range driver.servingNamespaces(endpoint) {
			if servingPolicy, ok := servingPolicy(endpoint, namespace); ok {
				if err := driver.ensureDemandChild(ctx, endpoint, servingPolicy); err != nil {
					return err
				}
			}
		}
		return nil
	case "Deleting":
		// Authorized keys and their policies go first, since they name the
		// endpoint. The request follows so the member disables and releases
		// its endpoint; certificate Secrets follow, and the policy that
		// places them goes last.
		if done, err := driver.removeAuthorizedKeys(ctx, endpoint, nil); err != nil || !done {
			return err
		}
		if done, err := driver.removeDemandChild(ctx, endpoint, request); err != nil || !done {
			return err
		}
		for _, ref := range liveSecrets(endpoint) {
			if done, err := driver.removeHubSecret(ctx, endpoint, hubSecret(ref.Namespace, ref.Name)); err != nil || !done {
				return err
			}
		}
		for _, namespace := range driver.servingNamespaces(endpoint) {
			if done, err := driver.removeServingPolicy(ctx, endpoint, namespace); err != nil || !done {
				return err
			}
		}
		if done, err := driver.removeDemandChild(ctx, endpoint, policy); err != nil || !done {
			return err
		}
		for _, receipt := range endpoint.Status.DeliveryReceipts {
			if receipt.Kind == placementGVK.Kind && receipt.State != "Removed" {
				return waiting("hub placement cleanup pending")
			}
		}
		if endpoint.Status.CertificateRef.Name != "" {
			if driver.Certificates == nil {
				return fmt.Errorf("certificate store unavailable for cleanup")
			}
			done, err := driver.RemoveCertificate(ctx, endpoint)
			if err != nil {
				return err
			}
			if !done {
				return waitingUnwatched("certificate removal pending")
			}
		}
		if endpoint.Status.CleanupStep != "Retired" {
			endpoint.Status.CleanupStep = "Retired"
			setReady(endpoint, false, "DemandRemoved")
			endpoint.Status.VerifiedAt = nil
			if err := driver.Project.Status().Update(ctx, endpoint); err != nil {
				return err
			}
		}
		endpoint.Spec.Lifecycle = "Retired"
		return driver.Project.Update(ctx, endpoint)
	default:
		return fmt.Errorf("unexpected demand lifecycle %q", endpoint.Spec.Lifecycle)
	}
}

// removeDemandChild deletes the receipted hub child with UID and
// resourceVersion preconditions and reports done only once it is absent.
func (driver *KubernetesDriver) removeDemandChild(ctx context.Context, endpoint *connect.ConnectEndpoint, child *unstructured.Unstructured) (bool, error) {
	current := child.DeepCopy()
	err := driver.Karmada.Get(ctx, client.ObjectKeyFromObject(child), current)
	if apierrors.IsNotFound(err) {
		return true, driver.markRemoved(ctx, endpoint, child)
	}
	if err != nil {
		return false, err
	}
	// Removed Secrets shrink the policy's desired selectors; bring the owned
	// policy to that spec so its receipt still verifies before deletion.
	if err := driver.reviseDemandChild(ctx, endpoint, child, current); err != nil {
		return false, err
	}
	if err := driver.verifyDemandChild(ctx, endpoint, child, current); err != nil {
		return false, err
	}
	_, err = driver.deleteRecordedDelivery(ctx, deliveryReceipt(endpoint, current), current)
	return false, err
}

// removeHubSecret deletes a delivered certificate Secret from the hub only.
// Karmada removes the member copy; the member is never read directly.
func (driver *KubernetesDriver) removeHubSecret(ctx context.Context, endpoint *connect.ConnectEndpoint, secret *corev1.Secret) (bool, error) {
	done, err := driver.removeDeliveryResource(ctx, endpoint, secret)
	if err != nil || !done {
		return false, err
	}
	return true, driver.markRemoved(ctx, endpoint, secret)
}

// demandChildren derives the hub request and policy from the reservation.
// The request carries the current revision and, while a certificate is being
// served, its content-addressed Secret; the policy places the request and every
// Secret still inventoried for it on the same single member.
func demandChildren(endpoint *connect.ConnectEndpoint, namespace string) (*unstructured.Unstructured, *unstructured.Unstructured) {
	request := object(demandGVK, namespace, endpoint.Name)
	spec := map[string]interface{}{"location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname}
	if endpoint.Status.Revision > 0 {
		spec["revision"] = endpoint.Status.Revision
	}
	if endpoint.Status.CertificateRevision != "" {
		spec["certificateRef"] = map[string]interface{}{"name": DemandSecretName(endpoint.Name, endpoint.Status.CertificateRevision), "revision": endpoint.Status.CertificateRevision}
	}
	request.Object["spec"] = spec
	selectors := []interface{}{map[string]interface{}{"apiVersion": demandGVK.GroupVersion().String(), "kind": demandGVK.Kind, "namespace": namespace, "name": endpoint.Name}}
	selectors = append(selectors, secretSelectors(endpoint, namespace)...)
	policy := object(policyGVK, namespace, endpoint.Name)
	policy.Object["spec"] = demandPolicySpec(endpoint, selectors)
	return request, policy
}

// secretSelectors selects the endpoint's live Secrets in one namespace.
func secretSelectors(endpoint *connect.ConnectEndpoint, namespace string) []interface{} {
	secrets := slices.Clone(secretsIn(endpoint, namespace))
	slices.Sort(secrets)
	var selectors []interface{}
	for _, name := range secrets {
		selectors = append(selectors, map[string]interface{}{"apiVersion": "v1", "kind": "Secret", "namespace": namespace, "name": name})
	}
	return selectors
}

// demandPolicySpec places the selected objects on the single member serving
// the endpoint's Location.
func demandPolicySpec(endpoint *connect.ConnectEndpoint, selectors []interface{}) map[string]interface{} {
	return map[string]interface{}{
		"priority": int64(0), "preemption": "Never", "schedulerName": "default-scheduler", "conflictResolution": "Abort",
		"resourceSelectors": selectors,
		"placement": map[string]interface{}{
			"clusterAffinity":   map[string]interface{}{"labelSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"topology.datum.net/location": endpoint.Spec.Metro, "infra.datum.net/gateways": "enabled"}}},
			"spreadConstraints": []interface{}{map[string]interface{}{"spreadByField": "cluster", "minGroups": int64(1), "maxGroups": int64(1)}},
		},
	}
}

// servingPolicy places the endpoint's certificate Secrets that live in a
// namespace other than the runtime namespace. A policy only selects objects
// of its own namespace, and one with no selectors would select everything in
// it, so there is no policy while no live Secret is recorded there.
func servingPolicy(endpoint *connect.ConnectEndpoint, namespace string) (*unstructured.Unstructured, bool) {
	selectors := secretSelectors(endpoint, namespace)
	if len(selectors) == 0 {
		return nil, false
	}
	policy := object(policyGVK, namespace, endpoint.Name)
	policy.Object["spec"] = demandPolicySpec(endpoint, selectors)
	return policy, true
}

// servingNamespaces are the namespaces other than the runtime namespace in
// which the endpoint has recorded Secrets or a placement policy.
func (driver *KubernetesDriver) servingNamespaces(endpoint *connect.ConnectEndpoint) []string {
	var namespaces []string
	for _, receipt := range endpoint.Status.DeliveryReceipts {
		secret := receipt.APIVersion == "v1" && receipt.Kind == "Secret"
		policy := receipt.APIVersion == policyGVK.GroupVersion().String() && receipt.Kind == policyGVK.Kind
		if (secret || policy) && receipt.Namespace != driver.RuntimeNamespace && receipt.State != "Removed" && !slices.Contains(namespaces, receipt.Namespace) {
			namespaces = append(namespaces, receipt.Namespace)
		}
	}
	slices.Sort(namespaces)
	return namespaces
}

// servingPolicyIsOurs reports whether a live policy is the incarnation the
// endpoint's receipt names, targeting the endpoint's Location, with no owner.
func servingPolicyIsOurs(endpoint *connect.ConnectEndpoint, current *unstructured.Unstructured) bool {
	receipt := deliveryReceipt(endpoint, current)
	location, found := demandLocation(current)
	return receipt != nil && receipt.State == "Created" && receipt.UID != "" && receipt.UID == string(current.GetUID()) && found && location == endpoint.Spec.Metro && len(current.GetOwnerReferences()) == 0
}

// removeServingPolicy deletes the endpoint's placement policy in a serving
// namespace once nothing in that namespace needs it. While Secrets remain it
// first completes an interrupted revision, as removeDemandChild does, so the
// receipt still verifies. With none left it does not revise: a policy with no
// selector selects everything in the namespace. The receipt is then trusted
// for the UID alone, which the delete is pinned to, since the spec of a policy
// that is going away does not matter.
func (driver *KubernetesDriver) removeServingPolicy(ctx context.Context, endpoint *connect.ConnectEndpoint, namespace string) (bool, error) {
	current := object(policyGVK, namespace, endpoint.Name)
	err := driver.Karmada.Get(ctx, client.ObjectKeyFromObject(current), current)
	if apierrors.IsNotFound(err) {
		return true, driver.markRemoved(ctx, endpoint, current)
	}
	if err != nil {
		return false, err
	}
	if desired, ok := servingPolicy(endpoint, namespace); ok {
		if err := driver.reviseDemandChild(ctx, endpoint, desired, current); err != nil {
			return false, err
		}
		if err := driver.verifyDemandChild(ctx, endpoint, desired, current); err != nil {
			return false, err
		}
	} else if !servingPolicyIsOurs(endpoint, current) {
		if err := driver.verifyDemandChild(ctx, endpoint, current.DeepCopy(), current); err != nil {
			return false, err
		}
	}
	_, err = driver.deleteRecordedDelivery(ctx, deliveryReceipt(endpoint, current), current)
	return false, err
}
