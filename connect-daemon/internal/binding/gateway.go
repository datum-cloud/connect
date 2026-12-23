package binding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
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
	// Progress counts the gateway's placements; nil when they could not be
	// listed.
	Progress *GatewayProgress
}

// GatewayProgress counts a gateway's placements, one per Location it runs
// in: all of them, and the ones that are Ready.
type GatewayProgress struct {
	Matched int
	Ready   int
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
// It reports whether this call created the gateway.
func (w *Writer) setUpGateway(ctx context.Context, network string, create bool) (gatewayItem, bool, error) {
	if !create {
		return gatewayItem{}, false, &GatewaySetupRequiredError{Network: network, Gateway: GatewayName(network)}
	}
	return w.createGateway(ctx, network)
}

// GatewayPermissionError reports that the account may not create gateways in
// the project. Err is the *APIError, so it still matches ErrRefused.
type GatewayPermissionError struct{ Err error }

func (e *GatewayPermissionError) Error() string { return e.Err.Error() }
func (e *GatewayPermissionError) Unwrap() error { return e.Err }

// createGateway creates the managed gateway for network. It runs in every
// Location that has a region, and needs one of them Ready. The name is
// GatewayName's, so a gateway that exists already, the API's 409, is read and
// used when it is a managed gateway for this network. Another object of the
// name is an *OwnershipError and is left alone. Quota admission runs before
// the name check, so at the project's limit a second device sees a quota
// refusal although the first just created the gateway: on one, the gateways
// are listed once more and a managed gateway for the network is used. It
// reports whether this call created the gateway.
func (w *Writer) createGateway(ctx context.Context, network string) (gatewayItem, bool, error) {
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
	var quota *QuotaError
	var api *APIError
	switch {
	case errors.As(err, &quota):
		var list gatewayList
		if _, listErr := w.api.get(ctx, resource("connectgateways", ""), &list); listErr == nil {
			for _, g := range list.Items {
				if servesNetwork(g, network) {
					return g, false, nil
				}
			}
		}
		return gatewayItem{}, false, err
	case errors.As(err, &api) && api.Status == http.StatusForbidden:
		return gatewayItem{}, false, &GatewayPermissionError{Err: err}
	case err != nil:
		return gatewayItem{}, false, err
	}
	if !created && !servesNetwork(out, network) {
		return gatewayItem{}, false, &OwnershipError{Resource: "connectgateways/" + name,
			Reason: fmt.Sprintf("ConnectGateway %q exists and is not a managed gateway for network %q. Delete it, or ask an administrator to create a managed gateway for this network under another name; join will then use that one", name, network)}
	}
	if out.Metadata.Name == "" {
		out.Metadata.Name = name
	}
	return out, created, nil
}

// servesNetwork reports whether the gateway is a managed gateway that can
// serve network: its networkRef must name it. The controller serves a
// device's keys only on a gateway that names its Network, and refuses a
// binding to one that names none with NetworkNotReady, so such a gateway
// serves no network.
func servesNetwork(g gatewayItem, network string) bool {
	return g.Spec.ContractVersion == managedContract && network != "" && g.Spec.NetworkRef == network
}

// DefaultGatewayLabel is the label an administrator sets to "true" on one
// managed ConnectGateway to make it the one a join picks when several serve
// the network and the user named none. It is under the policy prefix, which
// the control plane's connect-policy-labels admission policy lets only an
// identity with connectgateways.updatepolicylabels write.
const DefaultGatewayLabel = "policy.connect.datum.net/default-gateway"

// defaultGateways returns the gateways labelled DefaultGatewayLabel=true. Any
// other value of the label does not mark a default.
func defaultGateways(gateways []gatewayItem) []gatewayItem {
	var defaults []gatewayItem
	for _, g := range gateways {
		if g.Metadata.Labels[DefaultGatewayLabel] == "true" {
			defaults = append(defaults, g)
		}
	}
	return defaults
}

// ambiguous returns the error for several managed gateways and no way to
// pick one. defaults are named only when more than one is marked.
func ambiguous(network string, managed, defaults []gatewayItem) *AmbiguousGatewayError {
	names := func(gateways []gatewayItem) []string {
		out := make([]string, 0, len(gateways))
		for _, g := range gateways {
			out = append(out, g.Metadata.Name)
		}
		slices.Sort(out)
		return out
	}
	e := &AmbiguousGatewayError{Network: network, Gateways: names(managed)}
	if len(defaults) > 1 {
		e.Defaults = names(defaults)
	}
	return e
}

// freshCondition returns the gateway's condition of the type when the
// controller reported it for the gateway's current generation. A condition
// with no observedGeneration is not fresh.
func freshCondition(g gatewayItem, kind string) *condition {
	c := find(g.Status.Conditions, kind)
	if c == nil || g.Metadata.Generation <= 0 || c.ObservedGeneration != g.Metadata.Generation {
		return nil
	}
	return c
}

// gatewayStalled reports why the gateway has no location to run in yet: its
// placement matches none. It is empty otherwise. A location can appear
// later, so this is not final.
func gatewayStalled(g gatewayItem) string {
	if c := freshCondition(g, "Degraded"); c != nil && c.Status == "True" && c.Reason == "NoMatchingLocations" {
		return "Degraded, NoMatchingLocations"
	}
	if c := freshCondition(g, "SelectorResolved"); c != nil && c.Status == "False" {
		return "SelectorResolved is False"
	}
	return ""
}

// gatewayProgressing reports whether the gateway's status shows it coming
// up at its current generation: Progressing is True, or Ready is False
// because too few placements are ready yet.
func gatewayProgressing(g gatewayItem) bool {
	if c := freshCondition(g, "Progressing"); c != nil && c.Status == "True" {
		return true
	}
	c := freshCondition(g, "Ready")
	return c != nil && c.Status == "False" && c.Reason == "InsufficientReady"
}
