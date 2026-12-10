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
	// locationsAPIPath lists the project's Locations, which are cluster
	// scoped.
	locationsAPIPath = "/apis/locations.miloapis.com/v1alpha1/locations"
	// regionKey is the Location topology key a gateway's placement selects
	// on, and the key a Location needs to be eligible.
	regionKey = "topology.datum.net/region"
	cityKey   = "topology.datum.net/city"
	cityCode  = "topology.datum.net/city-code"
	countryCd = "topology.datum.net/country-code"
	// maxGatewayName is the longest DNS label.
	maxGatewayName = 63
)

// GatewayLocation is a Location a gateway can be created in.
type GatewayLocation struct {
	// Name is the Location's resource name.
	Name string
	// Region is its topology.datum.net/region value, which the gateway's
	// placement selects on.
	Region string
	// City, CityCode and CountryCode are its topology values, when set.
	City        string
	CityCode    string
	CountryCode string
	// Latitude and Longitude are its coordinates as the API holds them, as
	// strings. Empty when the Location has none.
	Latitude  string
	Longitude string
}

// GatewaySetupRequiredError reports that the project has no managed gateway
// for the network and the call did not say to create one. Creating a
// gateway counts against the project's quota and every Ready Connector in
// the project may use it, so the user decides, and picks a location.
type GatewaySetupRequiredError struct {
	Network string
	// Locations are the eligible Locations, sorted by name.
	Locations []GatewayLocation
}

func (e *GatewaySetupRequiredError) Error() string {
	names := make([]string, 0, len(e.Locations))
	for _, l := range e.Locations {
		names = append(names, l.Name)
	}
	return fmt.Sprintf("binding: the project has no managed ConnectGateway for network %q; one can be created in: %s",
		e.Network, strings.Join(names, ", "))
}

// LocationNotEligibleError reports that the location a gateway was to be
// created in is not one of the eligible Locations.
type LocationNotEligibleError struct {
	Network  string
	Location string
	// Candidates are the eligible Locations, sorted by name.
	Candidates []GatewayLocation
}

func (e *LocationNotEligibleError) Error() string {
	names := make([]string, 0, len(e.Candidates))
	for _, l := range e.Candidates {
		names = append(names, l.Name)
	}
	return fmt.Sprintf("binding: location %q is not a Ready Location with a region in this project; choose one of: %s",
		e.Location, strings.Join(names, ", "))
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

// GatewayName returns the name of the gateway a join creates for network in
// the Location location. It is deterministic, so a retry or a second device
// converges on the same object.
//
// The name is the network with its dots replaced by hyphens, a hyphen and
// the location, the same way. A name longer than 63 characters, the longest
// DNS label, is cut to 54 characters, trailing hyphens dropped, and gets a
// hyphen and the first 8 hex digits of the SHA-256 of the network, a zero
// byte and the location, which makes it at most 63 characters and keeps two
// long names apart. Two different networks can still give the same short
// name ("a-b" and "c" against "a" and "b-c"); the 409 check then refuses the
// gateway of the other network (see Writer.createGateway).
func GatewayName(network, location string) string {
	name := strings.ReplaceAll(network, ".", "-") + "-" + strings.ReplaceAll(location, ".", "-")
	if len(name) <= maxGatewayName {
		return name
	}
	sum := sha256.Sum256([]byte(network + "\x00" + location))
	stem := strings.TrimRight(name[:maxGatewayName-9], "-")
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
	Values   []string `json:"values"`
}

type newGateway struct {
	APIVersion string      `json:"apiVersion"`
	Kind       string      `json:"kind"`
	Metadata   objectMeta  `json:"metadata"`
	Spec       gatewaySpec `json:"spec"`
}

type locationList struct {
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			Topology    map[string]string `json:"topology"`
			Coordinates struct {
				Latitude  string `json:"latitude"`
				Longitude string `json:"longitude"`
			} `json:"coordinates"`
		} `json:"spec"`
		Status struct {
			Conditions []condition `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

// gatewayLocations lists the Locations a gateway can be created in: Ready
// ones with a topology.datum.net/region value, sorted by name. Being
// forbidden to list them is an *UnavailableError, like having none.
func (w *Writer) gatewayLocations(ctx context.Context, network string) ([]GatewayLocation, error) {
	noGateway := fmt.Sprintf("the project has no managed ConnectGateway (contract managed-network-v1) for network %q, and ", network)
	var list locationList
	found, err := w.api.get(ctx, locationsAPIPath, &list)
	var api *APIError
	switch {
	case errors.As(err, &api) && api.Status == http.StatusForbidden:
		return nil, &UnavailableError{Err: err, Message: noGateway +
			"you may not list the project's Locations to pick one for a new gateway; an administrator must create the gateway"}
	case err != nil:
		return nil, err
	}
	var out []GatewayLocation
	if found {
		for _, item := range list.Items {
			region := item.Spec.Topology[regionKey]
			ready := find(item.Status.Conditions, "Ready")
			if region == "" || ready == nil || ready.Status != "True" || !validName(item.Metadata.Name) {
				continue
			}
			out = append(out, GatewayLocation{
				Name: item.Metadata.Name, Region: region,
				City: item.Spec.Topology[cityKey], CityCode: item.Spec.Topology[cityCode], CountryCode: item.Spec.Topology[countryCd],
				Latitude: item.Spec.Coordinates.Latitude, Longitude: item.Spec.Coordinates.Longitude,
			})
		}
	}
	if len(out) == 0 {
		return nil, &UnavailableError{Message: noGateway +
			"no Location is Ready with a region to create one in; an administrator must create the gateway"}
	}
	slices.SortFunc(out, func(a, b GatewayLocation) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// setUpGateway makes the managed gateway for a network that has none. With no
// location it only lists the eligible ones and returns a
// *GatewaySetupRequiredError: nothing is created without the user's say.
func (w *Writer) setUpGateway(ctx context.Context, network, location string) (gatewayItem, error) {
	locations, err := w.gatewayLocations(ctx, network)
	if err != nil {
		return gatewayItem{}, err
	}
	if location == "" {
		return gatewayItem{}, &GatewaySetupRequiredError{Network: network, Locations: locations}
	}
	i := slices.IndexFunc(locations, func(l GatewayLocation) bool { return l.Name == location })
	if i < 0 {
		return gatewayItem{}, &LocationNotEligibleError{Network: network, Location: location, Candidates: locations}
	}
	return w.createGateway(ctx, network, locations[i])
}

// createGateway creates the managed gateway for network in location. The
// name is GatewayName's, so a gateway that exists already, the API's 409, is
// read and used when it is a managed gateway for this network. Another
// object of the name is an *OwnershipError and is left alone.
func (w *Writer) createGateway(ctx context.Context, network string, location GatewayLocation) (gatewayItem, error) {
	name := GatewayName(network, location.Name)
	desired := newGateway{
		APIVersion: connectAPI,
		Kind:       gatewayKind,
		Metadata:   objectMeta{Name: name},
		Spec: gatewaySpec{
			ContractVersion: managedContract,
			NetworkRef:      network,
			Placement: &gatewayPlacement{
				LocationSelector: gatewaySelector{MatchExpressions: []gatewayExpression{
					{Key: regionKey, Operator: "In", Values: []string{location.Region}},
				}},
				Availability: gatewayAvailability{MinReady: 1},
			},
		},
	}
	w.log.Info("creating the ConnectGateway", "network", network, "gateway", name, "location", location.Name, "stage", "gateway_create")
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
		return "its placement matches no Location (Degraded, NoMatchingLocations)"
	}
	if c := find(g.Status.Conditions, "SelectorResolved"); fresh(c) && c.Status == "False" {
		return "its placement selector did not resolve (SelectorResolved is False)"
	}
	return ""
}
