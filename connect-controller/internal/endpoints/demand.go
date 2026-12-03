package endpoints

import (
	"context"
	"fmt"
	"reflect"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const demandScope = "location-demand-v1"

var demandGVK = schema.GroupVersionKind{Group: "connect.datumapis.com", Version: "v1alpha1", Kind: "GatewayProvisioningRequest"}

func (driver *KubernetesDriver) ensureDemandChild(ctx context.Context, endpoint *connect.ConnectEndpoint, desired *unstructured.Unstructured) error {
	current := object(desired.GroupVersionKind(), desired.GetNamespace(), desired.GetName())
	err := driver.Karmada.Get(ctx, client.ObjectKeyFromObject(current), current)
	if apierrors.IsNotFound(err) {
		if err := driver.prepareDelivery(ctx, endpoint, desired); err != nil {
			return err
		}
		if err := driver.Karmada.Create(ctx, desired); err != nil {
			return err
		}
		return driver.rememberDelivery(ctx, endpoint, desired)
	}
	if err != nil {
		return err
	}
	receipt := deliveryReceipt(endpoint, current)
	if receipt == nil || receipt.State != "Created" || receipt.UID == "" || receipt.UID != string(current.GetUID()) || current.GetDeletionTimestamp() != nil || !reflect.DeepEqual(current.Object["spec"], desired.Object["spec"]) {
		return fmt.Errorf("unverified or changed hub %s %s", current.GetKind(), current.GetName())
	}
	return nil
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
			if receipt := deliveryReceipt(endpoint, child); receipt != nil && receipt.State == "Planned" {
				return fmt.Errorf("delivery has no confirmed creation UID")
			}
			gone, err := driver.removeDeliveryResource(ctx, endpoint, child)
			if err != nil || !gone {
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
