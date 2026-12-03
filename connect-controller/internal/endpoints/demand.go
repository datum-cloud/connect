package endpoints

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	connect "go.datum.net/connect-controller/api/v1alpha1"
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
	err := driver.Karmada.Get(ctx, client.ObjectKeyFromObject(current), current)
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
	return driver.verifyDemandChild(ctx, endpoint, desired, current)
}

func (driver *KubernetesDriver) syncDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	if endpoint.UID == "" || endpoint.Annotations[allocationScopeAnnotation] != demandScope || endpoint.Spec.Assignment.Cell != "" || endpoint.Status.CertificateRef.Name != "" || endpoint.Name != Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro) {
		return fmt.Errorf("not an unassigned gateway demand")
	}
	request, policy := demandChildren(endpoint, driver.RuntimeNamespace)
	switch endpoint.Spec.Lifecycle {
	case "Active":
		if err := driver.ensureDemandChild(ctx, endpoint, request); err != nil {
			return err
		}
		return driver.ensureDemandChild(ctx, endpoint, policy)
	case "Deleting":
		for _, child := range []*unstructured.Unstructured{request, policy} {
			current := child.DeepCopy()
			err := driver.Karmada.Get(ctx, client.ObjectKeyFromObject(child), current)
			if err == nil {
				if err := driver.verifyDemandChild(ctx, endpoint, child, current); err != nil {
					return err
				}
				_, err := driver.deleteRecordedDelivery(ctx, deliveryReceipt(endpoint, current), current)
				return err
			}
			if !apierrors.IsNotFound(err) {
				return err
			}
			if err := driver.markRemoved(ctx, endpoint, child); err != nil {
				return err
			}
		}
		for _, receipt := range endpoint.Status.DeliveryReceipts {
			if receipt.Kind == placementGVK.Kind && receipt.State != "Removed" {
				return fmt.Errorf("hub placement cleanup pending")
			}
		}
		if endpoint.Status.CleanupStep != "Retired" {
			endpoint.Status.CleanupStep = "Retired"
			setReady(endpoint, false, "DemandRemoved")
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

func demandChildren(endpoint *connect.ConnectEndpoint, namespace string) (*unstructured.Unstructured, *unstructured.Unstructured) {
	request := object(demandGVK, namespace, endpoint.Name)
	request.Object["spec"] = map[string]interface{}{"location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname}
	policy := object(policyGVK, namespace, endpoint.Name)
	policy.Object["spec"] = map[string]interface{}{
		"priority": int64(0), "preemption": "Never", "schedulerName": "default-scheduler", "conflictResolution": "Abort",
		"resourceSelectors": []interface{}{map[string]interface{}{"apiVersion": demandGVK.GroupVersion().String(), "kind": demandGVK.Kind, "namespace": namespace, "name": endpoint.Name}},
		"placement": map[string]interface{}{
			"clusterAffinity":   map[string]interface{}{"labelSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"topology.datum.net/location": endpoint.Spec.Metro, "infra.datum.net/gateways": "enabled"}}},
			"spreadConstraints": []interface{}{map[string]interface{}{"spreadByField": "cluster", "minGroups": int64(1), "maxGroups": int64(1)}},
		},
	}
	return request, policy
}
