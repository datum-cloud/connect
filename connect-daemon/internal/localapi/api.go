// Package localapi serves the daemon's local HTTP API, the one the
// `datumctl connect` plugin drives. It keeps the wire contract of the Rust
// daemon of earlier releases for the managed-gateway commands: health,
// status, up, down, join, leave and the join setup plan.
//
// The transport is plain HTTP on a loopback TCP port, 127.0.0.1:47780 by
// default. Every endpoint but /v1/health needs the setup token as a bearer
// token. The daemon writes that token to daemon_auth/setup.token under its
// state directory with mode 0600, which is where the plugin reads it.
//
// The package holds no attachment logic. It decodes and validates requests,
// calls a Backend, and encodes what the Backend returns.
package localapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
)

// DefaultPort is the loopback port the plugin expects the daemon on.
const DefaultPort = 47780

// TransportType names the managed gateway transport in a network's status.
const TransportType = "masque.connect.datum.net/v1"

// Error codes the plugin acts on. The plugin reads them from the "code" field
// of an error response.
const (
	// CodeNetworkSetupRequired makes an interactive `join` fetch the setup
	// plan and ask an administrator to approve it.
	CodeNetworkSetupRequired = "network_setup_required"
	// CodeProjectDown tells the user to run `connect up`.
	CodeProjectDown = "project_down"
	// CodeProjectNotConfigured tells the user to set the project up.
	CodeProjectNotConfigured = "project_not_configured"
	// CodeCredentialsRequired makes an interactive `up` start a login.
	CodeCredentialsRequired = "credentials_required"
	// CodeNetworkNotFound points the user at `datumctl get networks`.
	CodeNetworkNotFound = "network_not_found"
	// CodeQuotaExceeded reports that project quota refused to create the
	// Connector or a binding. The Rust daemon backs off on it.
	CodeQuotaExceeded = "quota_exceeded"
	// CodeNetworkNotConfigured is the code of a setup request for a network
	// the daemon has no plan for.
	CodeNetworkNotConfigured = "network_not_configured"
	// CodeNotSupported is the code of an endpoint this daemon does not
	// implement. The Rust daemon has no such code.
	CodeNotSupported = "not_supported"
	// CodeGatewayRequired is the code of a join that more than one managed
	// gateway could serve: the message names them and the --gateway flag
	// that chooses one. The Rust daemon has no such code.
	CodeGatewayRequired = "gateway_required"
	// CodeGatewayNotFound is the code of a join whose chosen gateway cannot
	// serve the network. The message names the ones that can.
	CodeGatewayNotFound = "gateway_not_found"
	// CodeGatewayConflict: the network's binding attaches through another
	// gateway than the one asked for. Removing the binding frees the choice.
	CodeGatewayConflict = "gateway_conflict"
	// CodeGatewaySetupRequired is the code of a join for a network the
	// project has no managed gateway for, when the join did not say to
	// create one. The error's details hold the network and the Locations a
	// gateway can be created in, for the caller to ask the user; joining
	// again with JoinOptions.GatewayLocation creates it. The Rust daemon has
	// no such code.
	CodeGatewaySetupRequired = "gateway_setup_required"
	// CodeGatewayLocationNotFound is the code of a join whose gateway
	// location is not one a gateway can be created in. The details hold the
	// ones that are.
	CodeGatewayLocationNotFound = "gateway_location_not_found"
	// CodeGatewayProvisioning is the code of a join that gave up waiting
	// because the gateway it attaches through is still being set up. Joining
	// again continues where it stopped.
	CodeGatewayProvisioning = "gateway_provisioning"
)

// States a network reports in its "state" field. The plugin words its status
// line from them.
const (
	StateConnected        = "connected"
	StateInactive         = "inactive"
	StateReconnecting     = "reconnecting"
	StateApprovalRequired = "approval_required"
	// StateHelperUnavailable: the network helper is not running or is too
	// old for this daemon. An administrator has to install or upgrade it.
	StateHelperUnavailable = "helper_unavailable"
)

// Actions a setup plan reports in "approval_action". The plugin picks its
// confirmation question from them.
const (
	// ActionInstall means the privileged helper is not installed.
	ActionInstall = "install"
	// ActionUpgrade means the installed helper is too old to inspect.
	ActionUpgrade = "upgrade"
	// ActionAdd means the helper is installed and has no managed policy yet.
	ActionAdd = "add"
	// ActionReplace means the helper holds a different approval.
	ActionReplace = "replace"
	// ActionUnchanged means the helper already holds this approval.
	ActionUnchanged = "unchanged"
)

// Backend is the daemon core the API drives. The handler serializes Up, Down,
// Join and Leave: at most one of them runs at a time. Status and Setup may run
// concurrently with them and with each other.
//
// A Backend reports a failure the caller can act on as an *Error, which sets
// the status code, the code and the message of the response. Any other error
// becomes a 500 whose message is the error's text.
type Backend interface {
	// Status reports a project's state. A project the daemon does not know
	// has the zero ProjectStatus.
	Status(ctx context.Context, project string) (ProjectStatus, error)
	// Up enrolls the device in a project, creating its Connector when it is
	// new, connects it and restores its attachments.
	Up(ctx context.Context, request UpRequest) (ProjectStatus, error)
	// Down disconnects the project and keeps its saved intent.
	Down(ctx context.Context, project string) (ProjectStatus, error)
	// Setup returns what joining the network installs on the host and what
	// the privileged helper still has to be told to approve. Like Join it
	// creates the network's binding when there is none; it changes nothing
	// on the host.
	// Gateway is the ConnectGateway a binding the call creates attaches
	// through, or empty to use the one saved or the only one.
	Setup(ctx context.Context, project, network, gateway string) (SetupPlan, error)
	// Join creates the network's binding when there is none, waits until it
	// is Ready and attaches the device to the network. When the helper has
	// not approved the attachment, it returns SetupRequired.
	Join(ctx context.Context, project, network string, options JoinOptions) (Network, error)
	// Leave detaches the device and clears the saved intent to attach. It
	// leaves the network's binding in place unless RemoveBinding is set.
	Leave(ctx context.Context, project, network string, options LeaveOptions) (LeaveResult, error)
}

// JoinOptions are the choices of a join besides the network.
type JoinOptions struct {
	// Interactive is true when the caller can walk an administrator through
	// an approval.
	Interactive bool
	// Gateway is the ConnectGateway to attach through when the join creates
	// the network's binding, or empty to use the one saved for the network
	// or the project's only managed gateway for it.
	Gateway string
	// GatewayLocation is the name of a Location to create a managed gateway
	// in when the project has none for the network and the join has to
	// create the binding. It is the user's consent: without it the join
	// answers CodeGatewaySetupRequired and creates nothing. It has no effect
	// when a gateway or the binding exists.
	GatewayLocation string
}

// LeaveOptions are the choices of a leave besides the network.
type LeaveOptions struct {
	// RemoveBinding also deletes the device's ConnectNetworkBinding for the
	// network. Without it the binding stays, and a later join reuses it.
	RemoveBinding bool
}

// Error is a failure with a place in the wire contract.
type Error struct {
	// Status is the HTTP status code.
	Status int
	// Code is the machine-readable code. Empty is sent as null.
	Code string
	// Message is shown to the user.
	Message string
	// Details is extra, machine-readable context for the code, sent as the
	// body's "details" member, which is left out when nil. It is a
	// *GatewaySetupDetails or a *GatewayProvisioningDetails.
	Details any
}

// GatewayLocation is a Location a gateway can be created in, as the details
// of CodeGatewaySetupRequired and CodeGatewayLocationNotFound list it.
type GatewayLocation struct {
	Name        string `json:"name"`
	Region      string `json:"region"`
	City        string `json:"city,omitempty"`
	CityCode    string `json:"city_code,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	// Latitude and Longitude are decimal degrees as strings, as the control
	// plane holds them, and left out when the Location has none.
	Latitude  string `json:"latitude,omitempty"`
	Longitude string `json:"longitude,omitempty"`
}

// GatewaySetupDetails are the details of CodeGatewaySetupRequired and
// CodeGatewayLocationNotFound.
type GatewaySetupDetails struct {
	Network string `json:"network"`
	// Locations are sorted by name.
	Locations []GatewayLocation `json:"locations"`
}

// GatewayProvisioningDetails are the details of CodeGatewayProvisioning.
type GatewayProvisioningDetails struct {
	Network string `json:"network"`
	Gateway string `json:"gateway"`
}

func (e *Error) Error() string { return e.Message }

// NewError returns an *Error. Code may be empty.
func NewError(status int, code, message string) *Error {
	return &Error{Status: status, Code: code, Message: message}
}

// SetupRequired is the error Join returns when an administrator has to
// approve the attachment first. The text is the Rust daemon's.
func SetupRequired() *Error {
	return NewError(http.StatusConflict, CodeNetworkSetupRequired,
		"One-time administrator approval is required for managed VPC networking. Run connect join interactively on this device; later compliant VPC joins will not prompt.")
}

// ProjectDown is the error Join returns when the project is not connected.
func ProjectDown() *Error {
	return NewError(http.StatusConflict, CodeProjectDown, "Project must be connected before joining a network")
}

// ProjectNotConfigured is the error for a project the daemon was never set up
// for.
func ProjectNotConfigured() *Error {
	return NewError(http.StatusNotFound, CodeProjectNotConfigured, "Connect is not set up for this project")
}

// ProjectStatus is the body of /v1/status, /v1/up and /v1/down.
type ProjectStatus struct {
	// DesiredUp is whether the user asked for the project to be connected.
	DesiredUp bool
	// Running is whether the project is connected now.
	Running bool
	// Enrolled is whether the device has a Connector in the project.
	Enrolled bool
	// CredentialConfigured is whether the daemon holds a way to authenticate.
	CredentialConfigured bool
	// Authentication says where the credentials came from. Nil is sent as
	// null.
	Authentication *Authentication
	// Connector is the device's Connector. Nil is sent as null.
	Connector *Connector
	// Networks are the project's managed networks.
	Networks []Network
	// Transport is free-form diagnostics for `status --output json`. Nil is
	// sent as null.
	Transport json.RawMessage
	// LastError and LastErrorStage describe the project's last failure.
	// Empty is sent as null.
	LastError      string
	LastErrorStage string
	// RustImportFailure says why this daemon could not import the earlier
	// Rust daemon's state when it started, so projects and networks that
	// daemon held may be missing. It concerns the whole daemon, not only
	// this project. Empty is left out.
	RustImportFailure string
	// Notices say what the daemon could not do although the project
	// works, such as saving the credentials file's token endpoint, and
	// that it keeps trying. Empty is left out.
	Notices []string
}

// Authentication is the provenance of the daemon's credentials.
type Authentication struct {
	// Kind is "oidc" or "credential_file".
	Kind string `json:"kind"`
	// Session is the datumctl session name of an "oidc" login.
	Session string `json:"session,omitempty"`
}

// Connector identifies the device in the project.
type Connector struct {
	Name      string `json:"name"`
	UID       string `json:"uid"`
	PublicKey string `json:"public_key"`
}

// Network is one managed network: an entry of a status's "networks" and the
// body of a join. The handler adds the fields every managed network shares:
// mode "gateway", managed_gateway and persistent true, ephemeral false.
type Network struct {
	// Network is the network's name.
	Network string
	// Project is the project the attachment belongs to.
	Project string
	// BindingName is the ConnectNetworkBinding's name.
	BindingName string
	// GatewayResource and GatewayLocation name the gateway and its location.
	// Empty leaves the field out.
	GatewayResource string
	GatewayLocation string
	// Authority is the gateway authority the session connects to.
	Authority string
	// Transport is the HTTP version of the session: "h3", "h2" or empty.
	Transport string
	// AssignedAddress is the device's address in the network.
	AssignedAddress string
	// Routes are the prefixes routed through the gateway.
	Routes []string
	// InterfaceName is the TUN interface.
	InterfaceName string
	// MTU is the interface MTU.
	MTU uint16
	// Resolver is the private DNS resolver the attachment may use. Nil is
	// sent as null.
	Resolver *Resolver
	// DesiredAttached is whether the daemon reattaches after a restart.
	DesiredAttached bool
	// Running is whether an attachment exists locally.
	Running bool
	// Connected is whether its session to the gateway is up.
	Connected bool
	// State is one of the State constants.
	State string
	// PacketsSent and PacketsReceived count packets through the session.
	PacketsSent     uint64
	PacketsReceived uint64
	// LastError is the attachment's last failure. Empty is sent as null.
	LastError string
	// LastErrorStage names the step that failed. Empty leaves the field out.
	LastErrorStage string
	// Warnings say what is not set up although the attachment works, such
	// as private DNS on a host the helper cannot configure, with what to do
	// by hand. Empty leaves the field out. The Rust daemon has no such
	// field.
	Warnings []string
	// Site is the attachment's site routing. Nil, when this machine is no
	// site router, leaves its fields out.
	Site *SiteStatus
}

// SiteStatus is an attachment's site routing: forwarding from the project
// network to hosts behind this Connector, and from those hosts to other
// sites.
type SiteStatus struct {
	// InterfaceName is the site interface. Empty while it is not open.
	InterfaceName string
	// ForwardedNetworks are the networks behind this Connector the project
	// network reaches now: advertised, and permitted on this machine.
	ForwardedNetworks []string
	// SiteNetworks are the networks behind other Connectors this site's
	// hosts reach now.
	SiteNetworks []string
	// Error is why site routing is not working, or empty.
	Error string
	// Counters count what the site router did with packets.
	Counters SiteCounters
}

// SiteCounters are the site router's packet counters. The Rust daemon has
// only the two drop counts.
type SiteCounters struct {
	ToHost      uint64 `json:"to_host"`
	ToLAN       uint64 `json:"to_lan"`
	FromLAN     uint64 `json:"from_lan"`
	ToSite      uint64 `json:"to_site"`
	FromSite    uint64 `json:"from_site"`
	Dropped     uint64 `json:"dropped"`
	SiteDropped uint64 `json:"site_dropped"`
	// NATFlows are the connections the project network has open to hosts
	// behind this Connector.
	NATFlows int `json:"nat_flows"`
}

// Resolver is a private DNS resolver an attachment authorizes.
type Resolver struct {
	// Host is the resolver's address as a /128.
	Host string `json:"host"`
	// Suffix is the DNS suffix it answers for.
	Suffix string `json:"suffix"`
}

// UpRequest is the body of /v1/up.
type UpRequest struct {
	// Project is the project to connect to.
	Project string
	// Name is the Connector name the user chose. Empty means none.
	Name string
	// NameHint is a name derived from the hostname, used on first enrollment
	// when Name is empty.
	NameHint string
	// CredentialsFile is an absolute path to credentials to import.
	CredentialsFile string
	// Auth is "auto", "oidc" or "stored".
	Auth string
	// Session is the caller's datumctl session, when it has one.
	Session *DatumctlSession
}

// DatumctlSession is a datumctl login the daemon may bind to.
type DatumctlSession struct {
	HelperPath  string
	Session     string
	APIEndpoint string
}

// SetupPlan is the body of /v1/networks/{network}/setup: what a join installs
// and what the administrator is asked to approve. The handler sends Approval
// twice, as "managed_approval" and as the displayed "binding", because the
// plugin refuses a plan in which the two differ.
type SetupPlan struct {
	// Network is the network's name. The plugin refuses a plan for a
	// different network than it asked about.
	Network string
	// GatewayResource and GatewayLocation name the gateway. Empty is sent as
	// null.
	GatewayResource string
	GatewayLocation string
	// Approval is the interface, address and routes the join installs.
	// AdvertiseRoutes must be empty.
	Approval InterfaceApproval
	// SiteApproval is the site router's IPv4 interface, when this machine
	// routes between its LAN and other sites: Routes are the other sites'
	// networks and AdvertiseRoutes this site's. The handler sends it as
	// "site_approval" and as the one entry of helper_config's "approvals",
	// as the plugin requires. Nil is sent as null.
	SiteApproval *InterfaceApproval
	// HelperSocket is the path of the privileged helper's socket.
	HelperSocket string
	// HelperConfig is the configuration the plugin installs for the helper
	// once the administrator agrees.
	HelperConfig HelperConfig
	// ApprovalAction is one of the Action constants.
	ApprovalAction string
	// ApprovalChanges names what differs from the approval the helper holds,
	// in words for the user.
	ApprovalChanges []string
	// HelperApproval is the approval this daemon's own root helper needs for
	// the network, as the JSON document `connect-network-helper approve`
	// reads on its standard input. Nil leaves the field out. The Rust daemon
	// has no such field: its helper is configured from HelperConfig.
	HelperApproval json.RawMessage
}

// InterfaceApproval is one interface the helper may create, in the helper's
// own configuration format.
type InterfaceApproval struct {
	InterfaceName   string         `json:"interface_name"`
	AssignedAddress netip.Prefix   `json:"assigned_address"`
	PeerAddress     netip.Prefix   `json:"peer_address"`
	MTU             uint16         `json:"mtu"`
	Routes          []netip.Prefix `json:"routes"`
	AdvertiseRoutes []netip.Prefix `json:"advertise_routes"`
}

// HelperConfig is the privileged helper's configuration for a managed
// attachment: who may use it and the policy that bounds what they may ask for.
// Its "approvals" list holds the plan's SiteApproval, or nothing.
type HelperConfig struct {
	// AllowedUID is the user the helper serves.
	AllowedUID uint32
	// ManagedPolicy bounds managed attachments.
	ManagedPolicy ManagedPolicy
}

// ManagedPolicy is the helper's policy for managed VPC clients.
type ManagedPolicy struct {
	ClientOnly                 bool           `json:"client_only"`
	AddressRanges              []netip.Prefix `json:"address_ranges"`
	RouteRanges                []netip.Prefix `json:"route_ranges"`
	MinimumRoutePrefix         uint8          `json:"minimum_route_prefix"`
	MinimumMTU                 uint16         `json:"minimum_mtu"`
	MaximumMTU                 uint16         `json:"maximum_mtu"`
	InterfacePrefix            string         `json:"interface_prefix"`
	InterfaceBehavior          string         `json:"interface_behavior"`
	MaximumActiveAttachments   uint8          `json:"maximum_active_attachments"`
	MaximumRoutesPerAttachment uint8          `json:"maximum_routes_per_attachment"`
	DenyConnectRouteOverlap    bool           `json:"deny_connect_route_overlap"`
}

// LeaveResult is the body of a leave.
type LeaveResult struct {
	// BindingRemoved is whether the ConnectNetworkBinding was deleted.
	BindingRemoved bool
	// BindingNotRemoved says why the binding was kept although the leave
	// asked to remove it. It is empty when the binding was removed, when
	// there was none, and when removal was not asked for.
	BindingNotRemoved string
	// BindingKept is whether a leave that was not asked to remove the
	// binding left one in place: the attachment had read the binding and
	// the control plane had not withdrawn it, or, with no attachment that
	// read one, the connected control plane has it Ready. The binding
	// still grants the Connector its address and gateway access for the
	// network.
	BindingKept bool
	// IntentCleared is whether the daemon held a saved intent to attach.
	// False leaves the field out.
	IntentCleared bool
}
