package endpoints

import (
	"context"
	"fmt"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const demandScope = "location-demand-v1"

var demandGVK = schema.GroupVersionKind{Group: "connect.datumapis.com", Version: "v1alpha1", Kind: "GatewayProvisioningRequest"}

func (driver *KubernetesDriver) syncDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	if endpoint.UID == "" || endpoint.Annotations[allocationScopeAnnotation] != demandScope || endpoint.Spec.Assignment.Cell != "" || endpoint.Status.CertificateRef.Name != "" || endpoint.Name != Name(endpoint.Spec.CustomerProjectUID, endpoint.Spec.GatewayUID, endpoint.Spec.Metro) {
		return fmt.Errorf("not an unassigned gateway demand")
	}
	request := object(demandGVK, driver.RuntimeNamespace, endpoint.Name)
	request.Object["spec"] = map[string]interface{}{"location": endpoint.Spec.Metro, "hostname": endpoint.Spec.Hostname}
	policy := object(policyGVK, driver.RuntimeNamespace, endpoint.Name)
	policy.Object["spec"] = map[string]interface{}{
		"priority": int64(0), "preemption": "Never", "schedulerName": "default-scheduler", "conflictResolution": "Abort",
		"resourceSelectors": []interface{}{map[string]interface{}{"apiVersion": demandGVK.GroupVersion().String(), "kind": demandGVK.Kind, "namespace": driver.RuntimeNamespace, "name": endpoint.Name}},
		"placement": map[string]interface{}{
			"clusterAffinity":   map[string]interface{}{"labelSelector": map[string]interface{}{"matchLabels": map[string]interface{}{"topology.datum.net/location": endpoint.Spec.Metro, "infra.datum.net/gateways": "enabled"}}},
			"spreadConstraints": []interface{}{map[string]interface{}{"spreadByField": "cluster", "minGroups": int64(1), "maxGroups": int64(1)}},
		},
	}
	switch endpoint.Spec.Lifecycle {
	case "Active":
		if err := driver.ensureDelivery(ctx, endpoint, request); err != nil {
			return err
		}
		return driver.ensureDelivery(ctx, endpoint, policy)
	case "Deleting":
		for _, child := range []*unstructured.Unstructured{request, policy} {
			gone, err := driver.removeDeliveryResource(ctx, endpoint, child)
			if err != nil || !gone {
				return err
			}
			if err := driver.markRemoved(ctx, endpoint, child); err != nil {
				return err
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
