package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

func OwnsPlacement(gateway *ConnectGateway, placement *ConnectGatewayPlacement) bool {
	owner := metav1.GetControllerOf(placement)
	return gateway.UID != "" && placement.Namespace == gateway.Namespace && placement.Spec.GatewayRef == gateway.Name && owner != nil && owner.UID == gateway.UID && owner.Name == gateway.Name && owner.Kind == "ConnectGateway" && owner.APIVersion == GroupVersion.String()
}
