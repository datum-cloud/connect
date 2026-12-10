package binding

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// DuplicateBindingError reports that the Connector has more than one
// ConnectNetworkBinding for the network, so nothing tells which one to use.
// It matches ErrNotOwned: none of them is used.
type DuplicateBindingError struct {
	// Network is the network that was asked for.
	Network string
	// Bindings are the names of the bindings, sorted.
	Bindings []string
}

func (e *DuplicateBindingError) Error() string {
	return fmt.Sprintf("binding: this Connector has %d ConnectNetworkBindings for network %q: %s; delete all but one",
		len(e.Bindings), e.Network, strings.Join(e.Bindings, ", "))
}

// Is makes the error match ErrNotOwned.
func (e *DuplicateBindingError) Is(target error) bool { return target == ErrNotOwned }

// GatewayChoice is the gateway a new binding for a network attaches
// through. An existing binding keeps the gateway it names.
type GatewayChoice struct {
	// Name is the ConnectGateway's name. Empty means the project's only
	// managed gateway for the network.
	Name string
	// Explicit is set when the user named the gateway for this join. A
	// gateway so named that cannot serve the network is an error. One that
	// is not explicit, such as the choice the daemon saved from an earlier
	// join, is passed over when it can no longer serve it.
	Explicit bool
	// Create is the user's consent to create the managed gateway for the
	// network when the project has none. False means never create: a
	// project without a gateway then gets a *GatewaySetupRequiredError. It
	// has no effect when a managed gateway exists or the binding does.
	Create bool
	// NoMeasure makes the call neither measure the gateway's Locations nor
	// change the binding's preferredLocation. A call that only prepares a
	// join, as the setup plan does, sets it; the join measures.
	NoMeasure bool
}

// GatewayNotFoundError reports that the gateway the user chose is not a
// managed gateway that can serve the network.
type GatewayNotFoundError struct {
	Network string
	Gateway string
	// Candidates are the managed gateways that can, sorted.
	Candidates []string
}

func (e *GatewayNotFoundError) Error() string {
	if len(e.Candidates) == 0 {
		return fmt.Sprintf("binding: ConnectGateway %q is not a managed gateway (contract managed-network-v1) for network %q, and the project has none",
			e.Gateway, e.Network)
	}
	return fmt.Sprintf("binding: ConnectGateway %q is not a managed gateway (contract managed-network-v1) for network %q; choose one of: %s",
		e.Gateway, e.Network, strings.Join(e.Candidates, ", "))
}

// GatewayConflictError reports that the Connector's binding for the network
// attaches through another gateway than the one the user chose.
type GatewayConflictError struct {
	Network string
	Binding string
	// Gateway is the gateway the binding names, and Chosen the one asked for.
	Gateway, Chosen string
}

func (e *GatewayConflictError) Error() string {
	return fmt.Sprintf("binding: ConnectNetworkBinding %s already attaches network %q through ConnectGateway %s, not %s. To choose another gateway, remove the binding with `datumctl connect leave %s --remove-binding`, then join again with --gateway",
		e.Binding, e.Network, e.Gateway, e.Chosen, e.Network)
}

type bindingList struct {
	Items []bindingObject `json:"items"`
}

// foundBinding is the Connector's binding for a network.
type foundBinding struct {
	name   string
	object bindingObject
}

// owns reports whether a binding attaches connector to network. A binding
// without a networkRef counts only under the name the daemon gives its own
// bindings, as before bindings were looked up by their fields.
func owns(b *bindingObject, name, network, connector string) bool {
	if b.Spec.ConnectorRef != connector {
		return false
	}
	return b.Spec.NetworkRef == network || (b.Spec.NetworkRef == "" && name == Name(network, connector))
}

// findBinding returns the binding that attaches connector to network,
// whatever its name: an administrator may have created it by hand, under
// another name, to choose a gateway. The name Name gives is read first; when
// that is not the Connector's binding, the project's bindings are listed and
// the one whose connectorRef and networkRef match is used.
//
// It reports false when there is none. More than one is a
// *DuplicateBindingError. When there is none but the name Name gives is
// another Connector's binding, the error matches ErrNotOwned. A binding of
// another Connector is never returned.
//
// hint is a name found earlier, tried before Name's; it may be empty.
func findBinding(ctx context.Context, api *client, connector, network, hint string) (foundBinding, bool, error) {
	own := Name(network, connector)
	names := []string{own}
	if hint != "" && hint != own {
		names = []string{hint, own}
	}
	foreign := false
	for _, name := range names {
		var object bindingObject
		found, err := api.get(ctx, resource("connectnetworkbindings", name), &object)
		if err != nil {
			return foundBinding{}, false, err
		}
		if !found {
			continue
		}
		if owns(&object, name, network, connector) {
			return foundBinding{name: name, object: object}, true, nil
		}
		if name == own {
			foreign = true
		}
	}
	var list bindingList
	found, err := api.get(ctx, resource("connectnetworkbindings", ""), &list)
	if err != nil {
		return foundBinding{}, false, err
	}
	var matches []foundBinding
	if found {
		for _, item := range list.Items {
			if item.Spec.ConnectorRef == connector && item.Spec.NetworkRef == network {
				matches = append(matches, foundBinding{name: item.Metadata.Name, object: item})
			}
		}
	}
	switch len(matches) {
	case 0:
		if foreign {
			return foundBinding{}, false, fmt.Errorf("%w: %s", ErrNotOwned, own)
		}
		return foundBinding{}, false, nil
	case 1:
		return matches[0], true, nil
	}
	duplicates := make([]string, 0, len(matches))
	for _, m := range matches {
		duplicates = append(duplicates, m.name)
	}
	slices.Sort(duplicates)
	return foundBinding{}, false, &DuplicateBindingError{Network: network, Bindings: duplicates}
}
