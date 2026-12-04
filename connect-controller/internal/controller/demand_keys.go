package controller

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/credentials"
	"go.datum.net/connect-controller/internal/endpoints"
)

// demandGrant is a binding the customer project currently authorizes on one
// demand endpoint: the key Connect pushes to the cell and what the client is
// told once the cell reports it Ready.
type demandGrant struct {
	endpoint  *connectv1alpha1.ConnectEndpoint
	placement string
	revision  string
	key       endpoints.AuthorizedKey
}

// resolveDemandBinding performs the managed resolver's authorization checks
// without cell credentials. A nil grant carries the reason the binding is not
// authorized; an error is a failed read and must never revoke anything.
func resolveDemandBinding(ctx context.Context, c client.Client, service *endpoints.Service, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway) (*demandGrant, string, string, error) {
	if !binding.DeletionTimestamp.IsZero() {
		return nil, "Deleting", "binding is being deleted", nil
	}
	if gateway.UID == "" || !gateway.DeletionTimestamp.IsZero() || effectiveGatewayContract(gateway.Spec) != managedGatewayContract {
		return nil, "GatewayUnavailable", "the gateway is not an active managed gateway", nil
	}
	networkName := managedBindingNetwork(binding, gateway)
	if networkName == "" {
		return nil, "NetworkNotReady", "binding must identify a network compatible with its gateway", nil
	}
	connector := &connectv1alpha1.Connector{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: binding.Namespace, Name: binding.Spec.ConnectorRef}, connector); apierrors.IsNotFound(err) {
		return nil, "ConnectorNotFound", "referenced Connector does not exist", nil
	} else if err != nil {
		return nil, "", "", err
	}
	if !connector.DeletionTimestamp.IsZero() || !meta.IsStatusConditionTrue(connector.Status.Conditions, "Ready") {
		return nil, "ConnectorNotReady", "referenced Connector is not Ready", nil
	}
	publicKey := strings.ToLower(connector.Spec.PublicKey)
	if raw, err := hex.DecodeString(publicKey); err != nil || len(raw) != 32 {
		return nil, "ConnectorKeyInvalid", "referenced Connector has no 32-byte hex public key", nil
	}
	prefix, err := networkPrefix(ctx, c, binding.Namespace, networkName)
	if err != nil {
		var status apierrors.APIStatus
		if errors.As(err, &status) && !apierrors.IsNotFound(err) {
			return nil, "", "", err
		}
		return nil, "NetworkNotReady", err.Error(), nil
	}
	var policies connectv1alpha1.ConnectConnectionPolicyList
	if err := c.List(ctx, &policies, client.InNamespace(binding.Namespace)); err != nil {
		return nil, "", "", err
	}
	revision, count, err := effectivePolicyRevision(policies.Items, connector, gateway, prefix, networkName)
	if err != nil {
		return nil, "PolicyInvalid", err.Error(), nil
	}
	if count == 0 {
		return nil, "PolicyDenied", "no applicable connection policy grants access", nil
	}
	placement, err := selectDemandPlacement(ctx, c, binding, gateway)
	if err != nil {
		return nil, "", "", err
	}
	if placement == nil {
		return nil, "NoReadyPlacement", "logical gateway has no ready placement", nil
	}
	endpoint, err := demandEndpoint(ctx, service, gateway, placement.Status.Metro)
	if err != nil {
		return nil, "", "", err
	}
	if endpoint == nil {
		return nil, "NoReadyPlacement", "the placement has no active gateway endpoint", nil
	}
	vpc, err := service.DemandVPC(ctx, endpoint, networkName)
	if err != nil {
		return nil, "", "", err
	}
	return &demandGrant{endpoint: endpoint, placement: placement.Name, revision: revision, key: endpoints.AuthorizedKey{PublicKey: publicKey, VPC: vpc, Routes: []string{prefix}}}, "", "", nil
}

// selectDemandPlacement keeps a binding on its previously selected placement
// while that one is Ready, moves to the first Ready one otherwise, and keeps
// the previous one when none is Ready, so a brief gateway outage does not
// revoke and re-push every key.
func selectDemandPlacement(ctx context.Context, c client.Client, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway) (*connectv1alpha1.ConnectGatewayPlacement, error) {
	var placements connectv1alpha1.ConnectGatewayPlacementList
	if err := c.List(ctx, &placements, client.InNamespace(binding.Namespace), client.MatchingLabels{"connect.datum.net/gateway": gateway.Name}); err != nil {
		return nil, err
	}
	sort.Slice(placements.Items, func(i, j int) bool {
		return placements.Items[i].Spec.LocationRef < placements.Items[j].Spec.LocationRef
	})
	var previous, ready *connectv1alpha1.ConnectGatewayPlacement
	for index := range placements.Items {
		placement := &placements.Items[index]
		if !connectv1alpha1.OwnsPlacement(gateway, placement) || !placement.DeletionTimestamp.IsZero() || placement.Status.Metro == "" {
			continue
		}
		if placement.Name == binding.Status.SelectedPlacementRef {
			previous = placement
		}
		if ready == nil && meta.IsStatusConditionTrue(placement.Status.Conditions, "Ready") {
			ready = placement
		}
	}
	if previous != nil && meta.IsStatusConditionTrue(previous.Status.Conditions, "Ready") {
		return previous, nil
	}
	if ready != nil {
		return ready, nil
	}
	return previous, nil
}

// demandEndpoint returns the active demand reservation serving the gateway in
// metro, or nil when there is none.
func demandEndpoint(ctx context.Context, service *endpoints.Service, gateway *connectv1alpha1.ConnectGateway, metro string) (*connectv1alpha1.ConnectEndpoint, error) {
	var reservations connectv1alpha1.ConnectEndpointList
	if err := service.Reconciler.Project.List(ctx, &reservations, client.InNamespace(service.Namespace)); err != nil {
		return nil, err
	}
	var selected *connectv1alpha1.ConnectEndpoint
	for index := range reservations.Items {
		endpoint := &reservations.Items[index]
		if endpoint.Spec.GatewayUID != string(gateway.UID) || endpoint.Spec.GatewayName != gateway.Name || endpoint.Spec.GatewayNamespace != gateway.Namespace || endpoint.Spec.Metro != metro {
			continue
		}
		if selected != nil {
			return nil, fmt.Errorf("ambiguous endpoint reservation for %s", metro)
		}
		selected = endpoint
	}
	if selected == nil || selected.Spec.Lifecycle != "Active" || !selected.DeletionTimestamp.IsZero() || selected.Name != endpoints.Name(selected.Spec.CustomerProjectUID, selected.Spec.GatewayUID, selected.Spec.Metro) {
		return nil, nil
	}
	return selected, nil
}

// DemandAuthorizedKeys lists the keys the customer project authorizes on a
// demand endpoint: one per Connector key and VPC, so bindings that share a
// Connector and Network share one hub object.
func DemandAuthorizedKeys(ctx context.Context, customer client.Client, service *endpoints.Service, endpoint *connectv1alpha1.ConnectEndpoint) ([]endpoints.AuthorizedKey, error) {
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := customer.Get(ctx, client.ObjectKey{Namespace: endpoint.Spec.GatewayNamespace, Name: endpoint.Spec.GatewayName}, gateway); apierrors.IsNotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if string(gateway.UID) != endpoint.Spec.GatewayUID {
		return nil, nil
	}
	var bindings connectv1alpha1.ConnectNetworkBindingList
	if err := customer.List(ctx, &bindings, client.InNamespace(gateway.Namespace)); err != nil {
		return nil, err
	}
	keys := map[string]endpoints.AuthorizedKey{}
	for index := range bindings.Items {
		binding := &bindings.Items[index]
		if binding.Spec.GatewayRef != gateway.Name {
			continue
		}
		grant, _, _, err := resolveDemandBinding(ctx, customer, service, binding, gateway)
		if err != nil {
			return nil, err
		}
		if grant == nil || grant.endpoint.UID != endpoint.UID {
			continue
		}
		name := endpoints.AuthorizedKeyName(endpoint.Name, grant.key)
		if existing, ok := keys[name]; ok {
			grant.key.Routes = mergeRoutes(existing.Routes, grant.key.Routes)
		}
		keys[name] = grant.key
	}
	names := make([]string, 0, len(keys))
	for name := range keys {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]endpoints.AuthorizedKey, 0, len(names))
	for _, name := range names {
		result = append(result, keys[name])
	}
	return result, nil
}

func mergeRoutes(left, right []string) []string {
	seen := map[string]bool{}
	var merged []string
	for _, route := range append(append([]string{}, left...), right...) {
		if !seen[route] {
			seen[route] = true
			merged = append(merged, route)
		}
	}
	sort.Strings(merged)
	return merged
}

// reconcileDemandNetworkBinding publishes, once the cell reports the binding's
// key Ready for its current generation, everything a client needs to connect
// except a credential: the client signs its own token with its Connector key.
func reconcileDemandNetworkBinding(ctx context.Context, c client.Client, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway, service *endpoints.Service) error {
	setCondition := func(status metav1.ConditionStatus, reason, message string) error {
		binding.Status.ObservedGeneration = binding.Generation
		meta.SetStatusCondition(&binding.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: message, ObservedGeneration: binding.Generation})
		return c.Status().Update(ctx, binding)
	}
	binding.Status.NetworkPlan = nil
	binding.Status.Transport = nil
	grant, reason, message, err := resolveDemandBinding(ctx, c, service, binding, gateway)
	if err != nil {
		return err
	}
	if grant == nil {
		binding.Status.SelectedPlacementRef = ""
		binding.Status.EffectivePolicyRevision = ""
		return setCondition(metav1.ConditionFalse, reason, message)
	}
	binding.Status.SelectedPlacementRef = grant.placement
	binding.Status.EffectivePolicyRevision = grant.revision
	state, err := service.AuthorizedKeyState(ctx, grant.endpoint, grant.key)
	if err != nil {
		return err
	}
	if !state.Ready {
		return setCondition(metav1.ConditionFalse, state.Reason, state.Message)
	}
	binding.Status.NetworkPlan = &connectv1alpha1.ConnectNetworkPlanSummary{ExpectedPrefix: state.Prefix, DestinationPrefixes: grant.key.Routes, MTU: 1280}
	binding.Status.Transport = &connectv1alpha1.ConnectTransportSummary{Type: credentials.TransportType, Authority: grant.endpoint.Spec.Hostname, VPCSelector: grant.key.VPC.Selector(), Transports: []string{"h3", "h2"}}
	return setCondition(metav1.ConditionTrue, "Authorized", "the gateway accepts this Connector's key for the network")
}
