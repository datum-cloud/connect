package endpoints

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
		knownUID := endpoint.Annotations[demandUIDAnnotation(current)]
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
		uidKey := demandUIDAnnotation(desired)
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
		updated.Annotations[demandUIDAnnotation(created)] = string(created.GetUID())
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
		return driver.ensureDemandChild(ctx, endpoint, policy)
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
		for _, name := range secretNames(endpoint) {
			secret := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}, ObjectMeta: metav1.ObjectMeta{Namespace: driver.RuntimeNamespace, Name: name}}
			if done, err := driver.removeHubSecret(ctx, endpoint, secret); err != nil || !done {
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
	var secrets []string
	for _, receipt := range endpoint.Status.DeliveryReceipts {
		if receipt.APIVersion == "v1" && receipt.Kind == "Secret" && receipt.Namespace == namespace && receipt.State != "Removed" && !slices.Contains(secrets, receipt.Name) {
			secrets = append(secrets, receipt.Name)
		}
	}
	slices.Sort(secrets)
	for _, name := range secrets {
		selectors = append(selectors, map[string]interface{}{"apiVersion": "v1", "kind": "Secret", "namespace": namespace, "name": name})
	}
	policy := object(policyGVK, namespace, endpoint.Name)
	policy.Object["spec"] = map[string]interface{}{
		"priority": int64(0), "preemption": "Never", "schedulerName": "default-scheduler", "conflictResolution": "Abort",
		"resourceSelectors": selectors,
		"placement": map[string]interface{}{
			"clusterAffinity":   map[string]interface{}{"labelSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"topology.datum.net/location": endpoint.Spec.Metro, "infra.datum.net/gateways": "enabled"}}},
			"spreadConstraints": []interface{}{map[string]interface{}{"spreadByField": "cluster", "minGroups": int64(1), "maxGroups": int64(1)}},
		},
	}
	return request, policy
}
