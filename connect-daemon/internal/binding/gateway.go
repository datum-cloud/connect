package binding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// gatewayKind is the TypeMeta kind of the gateway the Writer creates.
	gatewayKind = "ConnectGateway"
	// regionKey is the Location topology key the gateway's placement selects
	// on: the gateway runs in every Location that has it.
	regionKey = "topology.datum.net/region"
	// maxGatewayName is the longest name GatewayName returns, the longest DNS
	// label.
	maxGatewayName = 63
)

// GatewaySetupRequiredError reports that the project has no managed gateway
// for the network and the call did not say to create one. Creating a
// gateway counts against the project's quota and every Ready Connector in
// the project may use it, so the user decides.
type GatewaySetupRequiredError struct {
	Network string
	// Gateway is the name the gateway would be created under.
	Gateway string
}

func (e *GatewaySetupRequiredError) Error() string {
	return fmt.Sprintf("binding: the project has no managed ConnectGateway for network %q; one can be created as %q",
		e.Network, e.Gateway)
}

// GatewayProvisioningError reports that the wait for the binding ran out
// while the gateway it attaches through is not Ready yet. The join is
// idempotent: running it again continues where this one stopped.
type GatewayProvisioningError struct {
	Network string
	Gateway string
	Binding string
	// Err is the binding's condition that says why it is not Ready.
	Err error
}

func (e *GatewayProvisioningError) Error() string {
	return fmt.Sprintf("binding: ConnectGateway %s for network %q is still being set up (ConnectNetworkBinding %s is not Ready: %s)",
		e.Gateway, e.Network, e.Binding, conditionSummary(e.Err))
}
func (e *GatewayProvisioningError) Unwrap() error { return e.Err }

// GatewayName returns the name of the gateway a join creates for network.
// There is one gateway per network, so the name is the network's own, which
// is already a valid resource name, when it has at most 63 characters, the
// longest DNS label. A longer network name has its dots replaced by hyphens,
// is cut to 54 characters with trailing hyphens dropped, and gets a hyphen and
// the first 8 hex digits of the SHA-256 of the network, which makes it at
// most 63 characters. The name is deterministic, so a retry or a second
// device converges on the same object; if another object already holds it,
// createGateway's 409 check refuses it.
func GatewayName(network string) string {
	if len(network) <= maxGatewayName {
		return network
	}
	sum := sha256.Sum256([]byte(network))
	stem := strings.TrimRight(strings.ReplaceAll(network, ".", "-")[:maxGatewayName-9], "-")
	return stem + "-" + hex.EncodeToString(sum[:])[:8]
}

// The types below are the gateway the Writer creates, ConnectGatewaySpec of
// a managed gateway; TestAPITypesMatchController checks their JSON names.

type gatewaySpec struct {
	ContractVersion string            `json:"contractVersion"`
	NetworkRef      string            `json:"networkRef"`
	Placement       *gatewayPlacement `json:"placement"`
}

type gatewayPlacement struct {
	LocationSelector gatewaySelector     `json:"locationSelector"`
	Availability     gatewayAvailability `json:"availability"`
}

type gatewayAvailability struct {
	MinReady int32 `json:"minReady"`
}

// gatewaySelector is a metav1.LabelSelector with expressions only.
type gatewaySelector struct {
	MatchExpressions []gatewayExpression `json:"matchExpressions"`
}

type gatewayExpression struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

type newGateway struct {
	APIVersion string      `json:"apiVersion"`
	Kind       string      `json:"kind"`
	Metadata   objectMeta  `json:"metadata"`
	Spec       gatewaySpec `json:"spec"`
}

// setUpGateway makes the managed gateway for a network that has none. Unless
// create is set it only returns a *GatewaySetupRequiredError: nothing is
// created without the user's say.
func (w *Writer) setUpGateway(ctx context.Context, network string, create bool) (gatewayItem, error) {
	if !create {
		return gatewayItem{}, &GatewaySetupRequiredError{Network: network, Gateway: GatewayName(network)}
	}
	return w.createGateway(ctx, network)
}

// createGateway creates the managed gateway for network. It runs in every
// Location that has a region, and needs one of them Ready. The name is
// GatewayName's, so a gateway that exists already, the API's 409, is read and
// used when it is a managed gateway for this network. Another object of the
// name is an *OwnershipError and is left alone.
func (w *Writer) createGateway(ctx context.Context, network string) (gatewayItem, error) {
	name := GatewayName(network)
	desired := newGateway{
		APIVersion: connectAPI,
		Kind:       gatewayKind,
		Metadata:   objectMeta{Name: name},
		Spec: gatewaySpec{
			ContractVersion: managedContract,
			NetworkRef:      network,
			Placement: &gatewayPlacement{
				LocationSelector: gatewaySelector{MatchExpressions: []gatewayExpression{
					{Key: regionKey, Operator: "Exists"},
				}},
				Availability: gatewayAvailability{MinReady: 1},
			},
		},
	}
	w.log.Info("creating the ConnectGateway", "network", network, "gateway", name, "stage", "gateway_create")
	var out gatewayItem
	created, err := w.create(ctx, "connectgateways", name, desired, &out)
	if err != nil {
		return gatewayItem{}, err
	}
	if !created && !servesNetwork(out, network) {
		return gatewayItem{}, &OwnershipError{Resource: "connectgateways/" + name,
			Reason: fmt.Sprintf("a gateway of that name exists and is not a managed gateway for network %q", network)}
	}
	if out.Metadata.Name == "" {
		out.Metadata.Name = name
	}
	return out, nil
}

// servesNetwork reports whether the gateway is a managed gateway that can
// serve network.
func servesNetwork(g gatewayItem, network string) bool {
	return g.Spec.ContractVersion == managedContract && (g.Spec.NetworkRef == "" || g.Spec.NetworkRef == network)
}

// gatewayStalled reports why the gateway can never become Ready as it is:
// its placement selector matches no Location. It is empty while the gateway
// may still come up. A condition the controller reported for an earlier
// generation does not count.
func gatewayStalled(g gatewayItem) string {
	fresh := func(c *condition) bool {
		return c != nil && (c.ObservedGeneration == 0 || c.ObservedGeneration == g.Metadata.Generation)
	}
	if c := find(g.Status.Conditions, "Degraded"); fresh(c) && c.Status == "True" && c.Reason == "NoMatchingLocations" {
		return "the platform has no location available for it yet (Degraded, NoMatchingLocations)"
	}
	if c := find(g.Status.Conditions, "SelectorResolved"); fresh(c) && c.Status == "False" {
		return "the platform has no location available for it yet (SelectorResolved is False)"
	}
	return ""
}
