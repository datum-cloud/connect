package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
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

// demandGrant is a binding's key on one demand endpoint: the key Connect
// pushes to the cell and what the client is told once the cell reports it
// Ready.
type demandGrant struct {
	endpoint  *connectv1alpha1.ConnectEndpoint
	placement string
	revision  string
	key       endpoints.AuthorizedKey
}

// connectorKey returns the Connector's normalized public key when the
// Connector may hold a key on the project's gateways, or the reason it may
// not.
func connectorKey(connector *connectv1alpha1.Connector) (string, string, string) {
	if !connector.DeletionTimestamp.IsZero() || !meta.IsStatusConditionTrue(connector.Status.Conditions, "Ready") {
		return "", "ConnectorNotReady", "referenced Connector is not Ready"
	}
	publicKey := strings.ToLower(connector.Spec.PublicKey)
	if raw, err := hex.DecodeString(publicKey); err != nil || len(raw) != 32 {
		return "", "ConnectorKeyInvalid", "referenced Connector has no 32-byte hex public key"
	}
	return publicKey, "", ""
}

// demandGatewayNetwork returns the gateway's own Network and its prefix, or
// the reason it has none. Demand keys always target this Network's VPC.
func demandGatewayNetwork(ctx context.Context, c client.Client, gateway *connectv1alpha1.ConnectGateway) (string, string, string, string, error) {
	if gateway.UID == "" || !gateway.DeletionTimestamp.IsZero() || effectiveGatewayContract(gateway.Spec) != managedGatewayContract {
		return "", "", "GatewayUnavailable", "the gateway is not an active managed gateway", nil
	}
	if gateway.Spec.NetworkRef == "" {
		return "", "", "NetworkNotReady", "the gateway names no Network", nil
	}
	prefix, err := networkPrefix(ctx, c, gateway.Namespace, gateway.Spec.NetworkRef)
	if err != nil {
		// Only a Network that is absent or was read in an unusable state
		// counts as not ready. A failed read must not revoke keys.
		var state networkStateError
		if !apierrors.IsNotFound(err) && !errors.As(err, &state) {
			return "", "", "", "", err
		}
		return "", "", "NetworkNotReady", err.Error(), nil
	}
	return gateway.Spec.NetworkRef, prefix, "", "", nil
}

// demandAccessRevision stands in for the connection policy revision the
// client contract requires. It changes whenever the authorized key's VPC or
// routes change.
func demandAccessRevision(key endpoints.AuthorizedKey) string {
	sum := sha256.Sum256([]byte(key.VPC.Selector() + "\x00" + strings.Join(key.Routes, ",")))
	return "project-connectors-" + hex.EncodeToString(sum[:8])
}

// resolveDemandBinding finds the key a binding's Connector holds on the
// gateway's selected placement. A nil grant carries the reason the binding is
// not Ready; an error is a failed read and must never revoke anything.
func resolveDemandBinding(ctx context.Context, c client.Client, service *endpoints.Service, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway) (*demandGrant, string, string, error) {
	if !binding.DeletionTimestamp.IsZero() {
		return nil, "Deleting", "binding is being deleted", nil
	}
	networkName, prefix, reason, message, err := demandGatewayNetwork(ctx, c, gateway)
	if err != nil || reason != "" {
		return nil, reason, message, err
	}
	if managedBindingNetwork(binding, gateway) != networkName {
		return nil, "NetworkNotReady", "binding must identify the gateway's network", nil
	}
	connector := &connectv1alpha1.Connector{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: binding.Namespace, Name: binding.Spec.ConnectorRef}, connector); apierrors.IsNotFound(err) {
		return nil, "ConnectorNotFound", "referenced Connector does not exist", nil
	} else if err != nil {
		return nil, "", "", err
	}
	publicKey, reason, message := connectorKey(connector)
	if reason != "" {
		return nil, reason, message, nil
	}
	// Demand mode authorizes every Ready Connector in the project on all of
	// its gateways. Selective access through ConnectConnectionPolicy returns
	// in a follow-up; the managed path still enforces it.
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
	if owner, err := demandKeyOwner(ctx, c, service, endpoint); err != nil {
		return nil, "", "", err
	} else if owner != nil {
		return nil, "KeyConflict", fmt.Sprintf("gateway %s/%s already authorizes this project's Connectors on Network %s in the same cell", owner.Spec.GatewayNamespace, owner.Spec.GatewayName, networkName), nil
	}
	vpc, err := service.DemandVPC(ctx, endpoint, networkName)
	if err != nil {
		return nil, "", "", err
	}
	key := endpoints.AuthorizedKey{PublicKey: publicKey, VPC: vpc, Routes: []string{prefix}}
	return &demandGrant{endpoint: endpoint, placement: placement.Name, revision: demandAccessRevision(key), key: key}, "", "", nil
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

// demandKeyOwner returns another active demand endpoint of the same project
// that targets the same VPC on the same cell and was reserved first. Galactic
// allows one key per public key and VPC on a cell, so only that endpoint
// pushes keys; this one reports KeyConflict. Nothing is shared across
// endpoints.
func demandKeyOwner(ctx context.Context, customer client.Client, service *endpoints.Service, endpoint *connectv1alpha1.ConnectEndpoint) (*connectv1alpha1.ConnectEndpoint, error) {
	if endpoint.Spec.Assignment.Cell == "" {
		return nil, nil
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := customer.Get(ctx, client.ObjectKey{Namespace: endpoint.Spec.GatewayNamespace, Name: endpoint.Spec.GatewayName}, gateway); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	var reservations connectv1alpha1.ConnectEndpointList
	if err := service.Reconciler.Project.List(ctx, &reservations, client.InNamespace(service.Namespace)); err != nil {
		return nil, err
	}
	var owner *connectv1alpha1.ConnectEndpoint
	for index := range reservations.Items {
		other := &reservations.Items[index]
		if other.UID == endpoint.UID || other.Spec.CustomerProjectUID != endpoint.Spec.CustomerProjectUID || other.Spec.GatewayUID == endpoint.Spec.GatewayUID || other.Spec.Lifecycle != "Active" || !other.DeletionTimestamp.IsZero() || other.Spec.Metro != endpoint.Spec.Metro || other.Spec.Assignment.Cell != endpoint.Spec.Assignment.Cell || other.Spec.GatewayNamespace != endpoint.Spec.GatewayNamespace {
			continue
		}
		earlier := other.CreationTimestamp.Before(&endpoint.CreationTimestamp) || (other.CreationTimestamp.Equal(&endpoint.CreationTimestamp) && other.Name < endpoint.Name)
		if !earlier {
			continue
		}
		peer := &connectv1alpha1.ConnectGateway{}
		if err := customer.Get(ctx, client.ObjectKey{Namespace: other.Spec.GatewayNamespace, Name: other.Spec.GatewayName}, peer); apierrors.IsNotFound(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		if string(peer.UID) == other.Spec.GatewayUID && peer.DeletionTimestamp.IsZero() && peer.Spec.NetworkRef == gateway.Spec.NetworkRef && (owner == nil || other.CreationTimestamp.Before(&owner.CreationTimestamp)) {
			owner = other
		}
	}
	return owner, nil
}

// DemandAuthorizedKeys lists the keys pushed for a demand endpoint: one for
// each Ready Connector with a valid public key anywhere in the gateway's
// project, on the gateway's own Network at the endpoint's Location. No
// binding or connection policy is involved.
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
	networkName, prefix, reason, _, err := demandGatewayNetwork(ctx, customer, gateway)
	if err != nil || reason != "" {
		return nil, err
	}
	if owner, err := demandKeyOwner(ctx, customer, service, endpoint); err != nil || owner != nil {
		return nil, err
	}
	vpc, err := service.DemandVPC(ctx, endpoint, networkName)
	if err != nil {
		return nil, err
	}
	var connectors connectv1alpha1.ConnectorList
	if err := customer.List(ctx, &connectors); err != nil {
		return nil, err
	}
	keys := map[string]endpoints.AuthorizedKey{}
	for index := range connectors.Items {
		publicKey, reason, _ := connectorKey(&connectors.Items[index])
		if reason != "" {
			continue
		}
		key := endpoints.AuthorizedKey{PublicKey: publicKey, VPC: vpc, Routes: []string{prefix}}
		keys[endpoints.AuthorizedKeyName(endpoint.Name, key)] = key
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

// reconcileDemandNetworkBinding publishes, once the cell reports the binding's
// key Ready for its current generation, everything a client needs to connect
// except a credential: the client signs its own token with its Connector key.
func reconcileDemandNetworkBinding(ctx context.Context, c client.Client, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway, service *endpoints.Service) error {
	before := binding.Status.DeepCopy()
	setCondition := func(status metav1.ConditionStatus, reason, message string) error {
		binding.Status.ObservedGeneration = binding.Generation
		meta.SetStatusCondition(&binding.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: message, ObservedGeneration: binding.Generation})
		if reflect.DeepEqual(before, &binding.Status) {
			return nil
		}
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
