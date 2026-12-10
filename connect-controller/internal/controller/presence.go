package controller

import (
	"context"
	"fmt"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func GatewayPresenceNetworks(ctx context.Context, project client.Client, gateway *connect.ConnectGateway) (map[string]string, error) {
	var policies connect.ConnectConnectionPolicyList
	if err := project.List(ctx, &policies, client.InNamespace(gateway.Namespace)); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	if gateway.Spec.NetworkRef != "" {
		names[gateway.Spec.NetworkRef] = true
	}
	for index := range policies.Items {
		policy := &policies.Items[index]
		if policy.DeletionTimestamp != nil {
			continue
		}
		matches, err := resolvePolicyGateways(policy, []connect.ConnectGateway{*gateway})
		if err != nil || len(matches) == 0 {
			continue
		}
		for _, ref := range policy.Spec.NetworkRefs {
			if ref.Name != "" {
				names[ref.Name] = true
			}
		}
	}
	result := map[string]string{}
	for name := range names {
		network := &unstructured.Unstructured{}
		network.SetGroupVersionKind(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"})
		if err := project.Get(ctx, client.ObjectKey{Namespace: gateway.Namespace, Name: name}, network); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return nil, err
		}
		if network.GetDeletionTimestamp() != nil {
			continue
		}
		if network.GetUID() == "" {
			return nil, fmt.Errorf("network %s has no UID", name)
		}
		result[name] = string(network.GetUID())
	}
	return result, nil
}
