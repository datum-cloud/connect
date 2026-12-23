// Package binding learns from the Datum API what a Connector may attach to.
//
// A Connector's attachment to a project network is a ConnectNetworkBinding
// in the project's control plane. Once the gateway accepts the Connector's
// device key, the binding's status publishes everything a client needs to
// connect except a credential. Resolve reads that status into a Plan, and
// Watch re-reads it and reports when the Plan changes or is withdrawn.
//
// A Resolver only reads. A Writer creates this device's Connector and its
// bindings, and deletes a binding when a leave asks it to remove the
// binding. Neither creates a gateway, allocates an address or asks
// the credential broker for a credential: the control plane assigns
// addresses, and the device signs its own key token.
package binding

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"go.datum.net/connect-daemon/keytoken"
)

const (
	// TransportType is the only transport the daemon speaks.
	TransportType = "masque.connect.datum.net/v1"
	// MTU is the only tunnel MTU a network plan may name.
	MTU = 1280
	// managedContract marks a gateway that serves managed networks.
	managedContract = "managed-network-v1"
)

var (
	// ErrBindingNotFound reports that the project has no ConnectNetworkBinding
	// for the network and the Connector.
	ErrBindingNotFound = errors.New("binding: no ConnectNetworkBinding for this network and Connector")
	// ErrNotOwned reports that the binding under the expected name names
	// another Connector or another network.
	ErrNotOwned = errors.New("binding: the ConnectNetworkBinding belongs to another Connector or network")
	// ErrUnsupported reports a Ready binding that publishes no transport. Its
	// control plane expects the client to ask the credential broker, which
	// this daemon does not do.
	ErrUnsupported = errors.New("binding: the ConnectNetworkBinding publishes no transport")
	// ErrInvalidStatus reports a Ready binding whose published connection
	// details are incomplete or not ones the daemon may act on.
	ErrInvalidStatus = errors.New("binding: the ConnectNetworkBinding status is invalid")
)

// NotReadyError reports a binding the control plane has not made Ready, or
// has stopped authorizing. It carries the condition that says why.
type NotReadyError struct {
	// Binding is the binding's name.
	Binding string
	// Condition is the type of the condition reported here: Ready, or
	// Accepted when that is the one that says why. It is empty when the
	// control plane has reported no condition yet.
	Condition string
	// Status is the condition's status: True, False or Unknown.
	Status string
	// Reason is the condition's machine-readable reason, such as
	// PolicyDenied, ConnectorNotFound or NoReadyPlacement.
	Reason string
	// Message is the condition's human-readable message.
	Message string
	// Stale is set when the condition was reported for an earlier generation
	// of the binding. A True condition that is stale does not count.
	Stale bool
}

func (e *NotReadyError) Error() string {
	if e.Condition == "" {
		return fmt.Sprintf("binding: ConnectNetworkBinding %s is not ready: no Ready condition reported yet", e.Binding)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "binding: ConnectNetworkBinding %s is not ready: %s=%s, reason %s", e.Binding, e.Condition, e.Status, e.Reason)
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	if e.Stale {
		b.WriteString(" (reported for an earlier generation)")
	}
	return b.String()
}

// AmbiguousGatewayError reports that the Connector has no binding for the
// network and the project has more than one managed gateway that could serve
// it, so nothing picks one. Joining with a chosen gateway, or a binding an
// administrator creates with an explicit gatewayRef, resolves it. It matches
// ErrBindingNotFound.
type AmbiguousGatewayError struct {
	// Network is the network that was asked for.
	Network string
	// Gateways are the names of the candidate ConnectGateways, sorted.
	Gateways []string
	// Defaults are the candidates marked as the project's default, sorted.
	// It is set only when more than one is, and none of them then wins.
	Defaults []string
}

func (e *AmbiguousGatewayError) Error() string {
	if len(e.Defaults) > 1 {
		return fmt.Sprintf("binding: more than one managed ConnectGateway can serve network %q: %s; %s are all marked %s=true, so none is the default; choose one with `datumctl connect join %s --gateway GATEWAY`",
			e.Network, strings.Join(e.Gateways, ", "), strings.Join(e.Defaults, ", "), DefaultGatewayLabel, e.Network)
	}
	return fmt.Sprintf("binding: more than one managed ConnectGateway can serve network %q: %s; choose one with `datumctl connect join %s --gateway GATEWAY`, or have an administrator label one %s=true",
		e.Network, strings.Join(e.Gateways, ", "), e.Network, DefaultGatewayLabel)
}

// Is makes the error match ErrBindingNotFound: there is no binding either way.
func (e *AmbiguousGatewayError) Is(target error) bool { return target == ErrBindingNotFound }

// Plan is everything the daemon needs for one network attachment. Resolve
// returns it validated and in a canonical order, so two Plans read from the
// same status are equal.
type Plan struct {
	// Network is the project network's name.
	Network string `json:"network"`
	// Connector is the Connector's resource name.
	Connector string `json:"connector"`
	// Binding is the ConnectNetworkBinding's name.
	Binding string `json:"binding"`
	// Gateway is the ConnectGateway the binding names.
	Gateway string `json:"gateway"`
	// Placement is the gateway placement the control plane selected. It is
	// informational.
	Placement string `json:"placement,omitempty"`
	// Location is the Location the binding is served from, which the
	// control plane reports in the binding's status. It is informational,
	// and empty when the control plane does not report it.
	Location string `json:"location,omitempty"`
	// PolicyRevision identifies the connection policy the plan was made
	// under. It changes when the policy does.
	PolicyRevision string `json:"policyRevision"`

	// Authority is the gateway's authority. It is also where to dial: the
	// status publishes no separate endpoint, so the port is 443 unless the
	// authority names one.
	Authority string `json:"authority"`
	// VPC is the VPC selector, the exact Galactic-VPC header value.
	VPC string `json:"vpc"`
	// Transports lists the HTTP versions the gateway serves, in the order to
	// try them: h3, then h2 if present.
	Transports []string `json:"transports"`

	// AllowedAddress is the /96 assigned to the Connector. The gateway must
	// assign exactly this prefix.
	AllowedAddress netip.Prefix `json:"allowedAddress"`
	// AllowedRoutes are the prefixes the gateway routes to the Connector,
	// sorted. They include the DNS resolver's /128 when there is one. The
	// gateway must advertise exactly this set.
	AllowedRoutes []netip.Prefix `json:"allowedRoutes"`
	// MTU is the tunnel MTU, always 1280.
	MTU int `json:"mtu"`

	// DNS is the network's private DNS, or nil when the network has none or
	// the published resolver did not pass the checks.
	DNS *DNS `json:"dns,omitempty"`
	// Site is what the project's ConnectorAdvertisements say about LAN
	// forwarding and site-to-site routes. It is nil unless Config.Site is
	// set.
	Site *Site `json:"site,omitempty"`
}

// DNS is a network's private DNS resolver.
type DNS struct {
	// Resolver is the resolver's address inside the network. It is one of
	// the Plan's AllowedRoutes as a /128.
	Resolver netip.Addr `json:"resolver"`
	// Domains are the suffixes the resolver answers for.
	Domains []string `json:"domains"`
}

// Site is the control plane's view of LAN forwarding for an attachment. The
// operator's own permission still applies: the caller decides which of these
// the machine is allowed to forward to or route to.
type Site struct {
	// Networks are the IPv4 networks behind this Connector that the control
	// plane accepted for forwarding, sorted.
	Networks []netip.Prefix `json:"networks,omitempty"`
	// Routes are the networks behind the project's other Connectors whose
	// range lies inside one of the Plan's AllowedRoutes, sorted.
	Routes []SiteRoute `json:"routes,omitempty"`
}

// SiteRoute is one IPv4 network behind another Connector and the IPv6 range
// inside the VPC that reaches it.
type SiteRoute struct {
	// Connector is the Connector the network is behind.
	Connector string `json:"connector"`
	// Network is the advertised IPv4 network.
	Network netip.Prefix `json:"network"`
	// Prefix is the IPv6 range inside the VPC that maps to Network.
	Prefix netip.Prefix `json:"prefix"`
}

// Fingerprint identifies the Plan's whole content. Two Plans have the same
// fingerprint exactly when every field matches.
func (p Plan) Fingerprint() string {
	data, err := json.Marshal(p)
	if err != nil {
		// Every field is a string, a number or a netip value.
		panic("binding: marshal plan: " + err.Error())
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Equal reports whether two Plans have the same content.
func (p Plan) Equal(other Plan) bool { return p.Fingerprint() == other.Fingerprint() }

// SameAttachment reports whether two Plans describe the same gateway session:
// the same binding, gateway address, VPC, assigned prefix and routes. Plans
// that differ only in DNS, site networking or the informational fields can
// share a tunnel.
func (p Plan) SameAttachment(other Plan) bool {
	return p.Binding == other.Binding && p.Authority == other.Authority && p.VPC == other.VPC &&
		p.PolicyRevision == other.PolicyRevision && p.AllowedAddress == other.AllowedAddress &&
		p.MTU == other.MTU && slices.Equal(p.Transports, other.Transports) &&
		slices.Equal(p.AllowedRoutes, other.AllowedRoutes)
}

// Config configures a Resolver. APIURL, Project, Connector and Tokens are
// required.
type Config struct {
	// APIURL is the Datum API's base URL, such as https://api.datum.net.
	APIURL string
	// Project is the project ID.
	Project string
	// Connector is the Connector's resource name. See ConnectorName for the
	// name a Connector gets when it is not given one.
	Connector string
	// Tokens supplies the bearer token for the Datum API.
	Tokens TokenSource
	// Site makes Resolve also read the project's ConnectorAdvertisements
	// into Plan.Site. A failed read then fails Resolve.
	Site bool
	// HTTPClient replaces the default client, which has a 30 second timeout
	// and follows no redirects.
	HTTPClient *http.Client
	// Logger receives the resolver's logs. Nil means slog.Default.
	Logger *slog.Logger

	// Interval is how often Watch re-reads the binding. Zero means 30
	// seconds.
	Interval time.Duration
	// MaxBackoff caps the delay between re-reads while they keep failing.
	// Zero means 10 minutes.
	MaxBackoff time.Duration
	// StaleAfter is how many re-reads in a row may fail before Watch reports
	// the Plan withdrawn. Zero means 4.
	StaleAfter int
}

// Resolver reads one Connector's bindings from one project.
type Resolver struct {
	api       *client
	connector string
	site      bool
	log       *slog.Logger

	interval   time.Duration
	maxBackoff time.Duration
	staleAfter int
	// nudgeGap is the least time between two re-reads that Refresh asked for.
	nudgeGap time.Duration
	nudge    chan struct{}

	// names maps a network to the name of the binding last found for it,
	// which Resolve reads first. mu guards it.
	mu    sync.Mutex
	names map[string]string
}

// New returns a Resolver. It makes no request.
func New(cfg Config) (*Resolver, error) {
	api, err := newClient(cfg.APIURL, cfg.Project, cfg.Tokens, cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	if !validName(cfg.Connector) {
		return nil, errors.New("binding: the Connector name is not a valid resource name")
	}
	r := &Resolver{
		api:        api,
		connector:  cfg.Connector,
		site:       cfg.Site,
		log:        cfg.Logger,
		interval:   cfg.Interval,
		maxBackoff: cfg.MaxBackoff,
		staleAfter: cfg.StaleAfter,
		nudgeGap:   5 * time.Second,
		nudge:      make(chan struct{}, 1),
		names:      map[string]string{},
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	if r.interval <= 0 {
		r.interval = 30 * time.Second
	}
	if r.maxBackoff <= 0 {
		r.maxBackoff = 10 * time.Minute
	}
	if r.staleAfter <= 0 {
		r.staleAfter = 4
	}
	return r, nil
}

// Name returns the name of the ConnectNetworkBinding that attaches connector
// to network: "binding-" and the first 16 hex digits of the SHA-256 of the
// network name, a zero byte and the Connector name. It is the Rust daemon's
// derivation. The gateway is left out on purpose: a Connector holds one
// binding per network, whichever gateway serves it, so the name must not
// change when the gateway does. A binding found under another name is
// reused under that name (findBinding); this name is only what a new one
// is created as.
func Name(network, connector string) string {
	sum := sha256.Sum256([]byte(network + "\x00" + connector))
	return "binding-" + hex.EncodeToString(sum[:8])
}

// ConnectorName returns the resource name a Connector has when it was not
// given one: "connect-" and the first 40 hex digits of its public key, as
// the Rust daemon derives it. A Connector of that name that holds another
// key is refused, never renamed or suffixed.
func ConnectorName(key ed25519.PublicKey) string {
	return "connect-" + hex.EncodeToString(key)[:40]
}

// The types below hold the parts of the Connect API objects the daemon
// reads. Other members are ignored so the control plane can add to them.

type objectMeta struct {
	Name            string `json:"name"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
	Generation      int64  `json:"generation,omitempty"`
	// Labels are read from gateways, where an administrator marks the
	// project's default (see DefaultGatewayLabel). The daemon writes none.
	Labels map[string]string `json:"labels,omitempty"`
}

type condition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason"`
	Message            string `json:"message"`
	ObservedGeneration int64  `json:"observedGeneration"`
}

type bindingObject struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		NetworkRef   string `json:"networkRef"`
		GatewayRef   string `json:"gatewayRef"`
		ConnectorRef string `json:"connectorRef"`
		// PreferredLocation is the Location the binding asks to be served
		// from. It is empty on a control plane that does not know the field.
		PreferredLocation string `json:"preferredLocation"`
	} `json:"spec"`
	Status struct {
		Conditions           []condition `json:"conditions"`
		SelectedPlacementRef string      `json:"selectedPlacementRef"`
		// Location is the Location the binding is served from.
		Location string `json:"location"`
		// PolicyRevision is the credential broker descriptor's name for the
		// revision. The controller sets EffectivePolicyRevision.
		PolicyRevision          string `json:"policyRevision"`
		EffectivePolicyRevision string `json:"effectivePolicyRevision"`
		NetworkPlan             *struct {
			ResolverIntent      *resolverIntent `json:"resolverIntent"`
			ExpectedPrefix      string          `json:"expectedPrefix"`
			DestinationPrefixes []string        `json:"destinationPrefixes"`
			MTU                 int             `json:"mtu"`
		} `json:"networkPlan"`
		Transport *struct {
			Type        string   `json:"type"`
			Authority   string   `json:"authority"`
			VPCSelector string   `json:"vpcSelector"`
			Transports  []string `json:"transports"`
		} `json:"transport"`
	} `json:"status"`
}

type resolverIntent struct {
	Project        string `json:"project"`
	Network        string `json:"network"`
	Binding        string `json:"binding"`
	PolicyRevision string `json:"policyRevision"`
	VPCSelector    string `json:"vpcSelector"`
	Authority      string `json:"authority"`
	Host           string `json:"host"`
	Suffix         string `json:"suffix"`
}

// placementList is the project's ConnectGatewayPlacements: one per Location a
// gateway runs in.
type placementList struct {
	Items []struct {
		Metadata struct {
			Name       string            `json:"name"`
			Generation int64             `json:"generation"`
			Labels     map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			GatewayRef  string `json:"gatewayRef"`
			LocationRef string `json:"locationRef"`
		} `json:"spec"`
		Status struct {
			// Hostname is the gateway's name in this Location. The
			// control plane sets it before the placement is Ready.
			Hostname           string      `json:"hostname"`
			ObservedGeneration int64       `json:"observedGeneration"`
			Conditions         []condition `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

type gatewayList struct {
	Items []gatewayItem `json:"items"`
}

type gatewayItem struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		ContractVersion string `json:"contractVersion"`
		NetworkRef      string `json:"networkRef"`
	} `json:"spec"`
	Status struct {
		Conditions []condition `json:"conditions"`
	} `json:"status"`
}

type advertisementList struct {
	Items []struct {
		// Generation is a pointer so a missing generation never matches.
		Metadata struct {
			Generation *int64 `json:"generation"`
		} `json:"metadata"`
		Spec struct {
			ConnectorRef string   `json:"connectorRef"`
			Networks     []string `json:"networks"`
		} `json:"spec"`
		Status struct {
			ObservedGeneration int64       `json:"observedGeneration"`
			Conditions         []condition `json:"conditions"`
			Routes             []struct {
				Network string `json:"network"`
				Prefix  string `json:"prefix"`
			} `json:"routes"`
		} `json:"status"`
	} `json:"items"`
}

// Resolve reads the binding that attaches the Connector to network and
// returns its Plan. The binding is the one whose connectorRef and
// networkRef name them, whatever its name (see findBinding).
//
// The error matches ErrBindingNotFound when there is no binding, and is an
// *AmbiguousGatewayError when in addition more than one managed gateway
// could serve the network. It is a *NotReadyError when the control plane has
// not made the binding Ready for its current generation. It matches
// ErrNotOwned, ErrUnsupported or ErrInvalidStatus when the binding cannot be
// used, a *DuplicateBindingError among them, and ErrRefused when the API
// refuses the credential. Any other error is a failure to reach or read the
// API.
func (r *Resolver) Resolve(ctx context.Context, network string) (Plan, error) {
	if !validName(network) {
		return Plan{}, errors.New("binding: the network name is not a valid resource name")
	}
	r.mu.Lock()
	hint := r.names[network]
	r.mu.Unlock()
	found, ok, err := findBinding(ctx, r.api, r.connector, network, hint)
	if err != nil {
		return Plan{}, err
	}
	if !ok {
		return Plan{}, r.notFound(ctx, network, Name(network, r.connector))
	}
	r.mu.Lock()
	r.names[network] = found.name
	r.mu.Unlock()
	name, object := found.name, found.object
	if err := ready(name, object.Metadata.Generation, object.Status.Conditions); err != nil {
		return Plan{}, err
	}
	plan, err := planFromStatus(network, r.connector, name, &object)
	if err != nil {
		return Plan{}, err
	}
	if r.site {
		if plan.Site, err = r.readSite(ctx, plan.AllowedRoutes); err != nil {
			return Plan{}, err
		}
	}
	return plan, nil
}

// notFound returns the error for a missing binding. It looks at the
// project's gateways to tell an ambiguous choice from a plain absence. A
// failure to list them leaves the plain answer.
func (r *Resolver) notFound(ctx context.Context, network, name string) error {
	var gateways gatewayList
	found, err := r.api.get(ctx, resource("connectgateways", ""), &gateways)
	if err != nil || !found {
		if err != nil {
			r.log.Debug("could not list ConnectGateways for a missing binding", "network", network, "err", err)
		}
		return fmt.Errorf("%w: %s", ErrBindingNotFound, name)
	}
	var managed []gatewayItem
	for _, gateway := range gateways.Items {
		if servesNetwork(gateway, network) {
			managed = append(managed, gateway)
		}
	}
	if len(managed) > 1 {
		// A join picks the one default among several, as EnsureBinding
		// does, so only no default or several of them is ambiguous.
		defaults := defaultGateways(managed)
		if len(defaults) != 1 {
			return ambiguous(network, managed, defaults)
		}
	}
	return fmt.Errorf("%w: %s", ErrBindingNotFound, name)
}

// ready returns nil when the Ready condition is True for the binding's
// current generation, and a NotReadyError that says why otherwise.
func ready(name string, generation int64, conditions []condition) error {
	find := func(kind string) *condition {
		for i := range conditions {
			if conditions[i].Type == kind {
				return &conditions[i]
			}
		}
		return nil
	}
	describe := func(c *condition) error {
		return &NotReadyError{
			Binding: name, Condition: c.Type, Status: c.Status, Reason: c.Reason, Message: c.Message,
			Stale: c.ObservedGeneration != generation,
		}
	}
	readyCond := find("Ready")
	if readyCond != nil && readyCond.Status == "True" && generation > 0 && readyCond.ObservedGeneration == generation {
		return nil
	}
	if readyCond != nil && readyCond.Status != "True" {
		return describe(readyCond)
	}
	// Ready is missing or True for an earlier generation. A refusal under
	// Accepted says more than that does.
	if accepted := find("Accepted"); accepted != nil && accepted.Status == "False" {
		return describe(accepted)
	}
	if readyCond != nil {
		return describe(readyCond)
	}
	return &NotReadyError{Binding: name}
}

// planFromStatus turns a Ready binding's published status into a Plan and
// refuses anything the daemon must not act on.
func planFromStatus(network, connector, name string, object *bindingObject) (Plan, error) {
	invalid := func(format string, args ...any) (Plan, error) {
		return Plan{}, fmt.Errorf("%w: %s: %s", ErrInvalidStatus, name, fmt.Sprintf(format, args...))
	}
	status := &object.Status
	transport, networkPlan := status.Transport, status.NetworkPlan
	if transport == nil {
		return Plan{}, fmt.Errorf("%w: %s", ErrUnsupported, name)
	}
	if networkPlan == nil {
		return invalid("it publishes a transport but no networkPlan")
	}
	revision := status.PolicyRevision
	if revision == "" {
		revision = status.EffectivePolicyRevision
	}
	if revision == "" {
		return invalid("it publishes a transport but no effectivePolicyRevision")
	}
	if transport.Type != TransportType {
		return invalid("unsupported transport type %q", transport.Type)
	}
	if len(transport.Transports) == 0 || transport.Transports[0] != "h3" ||
		slices.ContainsFunc(transport.Transports, func(t string) bool { return t != "h3" && t != "h2" }) {
		return invalid("transports must be h3, optionally followed by h2")
	}
	if _, err := keytoken.Audience(transport.Authority); err != nil || transport.VPCSelector == "" {
		return invalid("the gateway authority or VPC selector cannot be named in a Connector key token")
	}
	address, err := parsePrefix6(networkPlan.ExpectedPrefix)
	if err != nil || address.Bits() != 96 {
		return invalid("expectedPrefix must be an IPv6 /96")
	}
	if networkPlan.MTU != MTU {
		return invalid("mtu must be %d", MTU)
	}
	if len(networkPlan.DestinationPrefixes) == 0 {
		return invalid("destinationPrefixes is empty")
	}
	routes := make([]netip.Prefix, 0, len(networkPlan.DestinationPrefixes))
	for _, text := range networkPlan.DestinationPrefixes {
		route, err := parsePrefix6(text)
		if err != nil || route.Bits() == 0 {
			return invalid("destinationPrefixes must hold IPv6 prefixes other than ::/0")
		}
		routes = append(routes, route)
	}
	slices.SortFunc(routes, comparePrefixes)
	routes = slices.Compact(routes)

	plan := Plan{
		Network:        network,
		Connector:      connector,
		Binding:        name,
		Gateway:        object.Spec.GatewayRef,
		Placement:      status.SelectedPlacementRef,
		Location:       status.Location,
		PolicyRevision: revision,
		Authority:      transport.Authority,
		VPC:            transport.VPCSelector,
		Transports:     slices.Clone(transport.Transports),
		AllowedAddress: address,
		AllowedRoutes:  routes,
		MTU:            MTU,
	}
	plan.DNS = dnsFromIntent(networkPlan.ResolverIntent, plan)
	return plan, nil
}

// dnsFromIntent returns the private DNS a resolver intent describes, or nil
// when there is none or it fails a check. A resolver that fails is left out
// and the attachment goes ahead without private DNS.
//
// The intent must be scoped to this exact attachment, and its host must be a
// routable /128 that the plan already routes.
func dnsFromIntent(intent *resolverIntent, plan Plan) *DNS {
	if intent == nil {
		return nil
	}
	host, err := parsePrefix6(intent.Host)
	if err != nil {
		return nil
	}
	addr := host.Addr()
	if intent.Binding != plan.Binding || intent.Authority != plan.Authority ||
		intent.VPCSelector != plan.VPC || intent.PolicyRevision != plan.PolicyRevision ||
		intent.Project == "" || intent.Network == "" ||
		host.Bits() != 128 || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || !slices.Contains(plan.AllowedRoutes, host) ||
		len(intent.Suffix) > 253 {
		return nil
	}
	for label := range strings.SplitSeq(intent.Suffix, ".") {
		if !validLabel(label) {
			return nil
		}
	}
	return &DNS{Resolver: addr, Domains: []string{intent.Suffix}}
}

// Site reads the project's ConnectorAdvertisements into a Site: the
// networks this Connector advertises, and the routes to other Connectors'
// networks whose range lies inside vpc. A site router calls it periodically
// to keep what it forwards current. The error wraps ErrRefused when the API
// refuses the credential.
func (r *Resolver) Site(ctx context.Context, vpc []netip.Prefix) (*Site, error) {
	return r.readSite(ctx, vpc)
}

// readSite reads the project's ConnectorAdvertisements. Only advertisements
// the controller accepted at their current generation count.
func (r *Resolver) readSite(ctx context.Context, vpc []netip.Prefix) (*Site, error) {
	var list advertisementList
	found, err := r.api.get(ctx, resource("connectoradvertisements", ""), &list)
	if err != nil {
		return nil, err
	}
	site := &Site{}
	if !found {
		return site, nil
	}
	for _, item := range list.Items {
		accepted := item.Metadata.Generation != nil && item.Status.ObservedGeneration == *item.Metadata.Generation &&
			slices.ContainsFunc(item.Status.Conditions, func(c condition) bool {
				return c.Type == "Accepted" && c.Status == "True"
			})
		if !accepted {
			continue
		}
		if item.Spec.ConnectorRef == r.connector {
			for _, text := range item.Spec.Networks {
				if network, err := parsePrefix4(text); err == nil {
					site.Networks = append(site.Networks, network)
				}
			}
			continue
		}
		for _, route := range item.Status.Routes {
			network, err4 := parsePrefix4(route.Network)
			prefix, err6 := parsePrefix6(route.Prefix)
			if err4 != nil || err6 != nil || !slices.ContainsFunc(vpc, func(p netip.Prefix) bool {
				return p.Bits() <= prefix.Bits() && p.Contains(prefix.Addr())
			}) {
				continue
			}
			site.Routes = append(site.Routes, SiteRoute{Connector: item.Spec.ConnectorRef, Network: network, Prefix: prefix})
		}
	}
	slices.SortFunc(site.Networks, comparePrefixes)
	site.Networks = slices.Compact(site.Networks)
	slices.SortFunc(site.Routes, func(a, b SiteRoute) int {
		if c := strings.Compare(a.Connector, b.Connector); c != 0 {
			return c
		}
		if c := comparePrefixes(a.Network, b.Network); c != 0 {
			return c
		}
		return comparePrefixes(a.Prefix, b.Prefix)
	})
	site.Routes = slices.Compact(site.Routes)
	return site, nil
}

// parsePrefix6 parses an IPv6 prefix and masks it. IPv4-mapped addresses are
// refused.
func parsePrefix6(text string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		return netip.Prefix{}, errors.New("not an IPv6 prefix")
	}
	return prefix.Masked(), nil
}

// parsePrefix4 parses an IPv4 prefix and masks it.
func parsePrefix4(text string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, errors.New("not an IPv4 prefix")
	}
	return prefix.Masked(), nil
}

func comparePrefixes(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}
