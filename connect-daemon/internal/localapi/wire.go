package localapi

import (
	"encoding/json"
	"net/netip"
)

// The types in this file are the JSON the Rust daemon sends. Rust structs
// serialize in declaration order, and its json! objects serialize with their
// keys sorted, so the field order here follows whichever the Rust side uses.

// wireError is ApiError's body: json!({"error", "code"}). Details is this
// daemon's addition, sent only by the codes that document it, so a client
// that reads "error" and "code" sees no difference.
type wireError struct {
	Code    *string `json:"code"`
	Error   string  `json:"error"`
	Details any     `json:"details,omitempty"`
}

// wireStatus is a project's status, in the form the Rust daemon gave it.
// Services and dials are always empty: this daemon publishes no services and
// opens no dials.
type wireStatus struct {
	Networking           wireNetworking  `json:"networking"`
	Transport            json.RawMessage `json:"transport"`
	Project              string          `json:"project"`
	DesiredUp            bool            `json:"desired_up"`
	Running              bool            `json:"running"`
	Enrolled             bool            `json:"enrolled"`
	CredentialConfigured bool            `json:"credential_configured"`
	Authentication       *Authentication `json:"authentication"`
	Connector            *Connector      `json:"connector"`
	Services             []struct{}      `json:"services"`
	Dials                []struct{}      `json:"dials"`
	Networks             []wireNetwork   `json:"networks"`
	LastError            *string         `json:"last_error"`
	LastErrorStage       *string         `json:"last_error_stage"`
	// RustImportError is ProjectStatus.RustImportFailure. The Rust daemon
	// has no such field, so it is left out when empty.
	RustImportError string `json:"rust_import_error,omitempty"`
	// Notices is ProjectStatus.Notices. The Rust daemon has no such
	// field, so it is left out when empty.
	Notices []string `json:"notices,omitempty"`
}

// wireNetworking is the helper summary for saved direct-peer attachments. A
// project without any reports "not_required", which is every project here.
type wireNetworking struct {
	State string `json:"state"`
}

// wireNetwork is a managed attachment's status, a json! object.
type wireNetwork struct {
	AssignedAddress    string    `json:"assigned_address"`
	AttachmentResolver *Resolver `json:"attachment_resolver"`
	Authority          string    `json:"authority"`
	BindingName        string    `json:"binding_name"`
	Connected          bool      `json:"connected"`
	DesiredAttached    bool      `json:"desired_attached"`
	Ephemeral          bool      `json:"ephemeral"`
	GatewayLocation    string    `json:"gateway_location,omitempty"`
	GatewayResource    string    `json:"gateway_resource,omitempty"`
	GatewaySelectedBy  string    `json:"gateway_selected_by,omitempty"`
	InterfaceName      string    `json:"interface_name"`
	LastError          *string   `json:"last_error"`
	LastErrorStage     string    `json:"last_error_stage,omitempty"`
	ManagedGateway     bool      `json:"managed_gateway"`
	Mode               string    `json:"mode"`
	MTU                uint16    `json:"mtu"`
	Network            string    `json:"network"`
	PacketsReceived    uint64    `json:"packets_received"`
	PacketsSent        uint64    `json:"packets_sent"`
	Persistent         bool      `json:"persistent"`
	Project            string    `json:"project"`
	RequestedResolver  *Resolver `json:"requested_resolver,omitempty"`
	Routes             []string  `json:"routes"`
	Running            bool      `json:"running"`
	State              string    `json:"state"`
	Transport          string    `json:"transport"`
	TransportType      string    `json:"transport_type"`
	Warnings           []string  `json:"warnings,omitempty"`
	// The site fields, present only for a site router. They follow the
	// others rather than in key order.
	*wireSite
}

// wireSite is the site routing part of a network's status: the Rust
// daemon's fields, and site_counters, which it lacked.
type wireSite struct {
	ForwardedNetworks       []string     `json:"forwarded_networks"`
	ForwarderPacketsDropped uint64       `json:"forwarder_packets_dropped"`
	SiteCounters            SiteCounters `json:"site_counters"`
	SiteError               *string      `json:"site_error"`
	SiteInterfaceName       *string      `json:"site_interface_name"`
	SiteNetworks            []string     `json:"site_networks"`
	SitePacketsDropped      uint64       `json:"site_packets_dropped"`
}

// wirePlan is a network's managed setup plan, in the form the Rust daemon
// gave it, with approval_action and approval_changes.
type wirePlan struct {
	ApprovalAction  string             `json:"approval_action"`
	ApprovalChanges []string           `json:"approval_changes"`
	Binding         wireBinding        `json:"binding"`
	GatewayLocation *string            `json:"gateway_location"`
	GatewayResource *string            `json:"gateway_resource"`
	HelperApproval  json.RawMessage    `json:"helper_approval,omitempty"`
	HelperConfig    wireHelperConfig   `json:"helper_config"`
	HelperSocket    string             `json:"helper_socket"`
	ManagedApproval InterfaceApproval  `json:"managed_approval"`
	ManagedGateway  bool               `json:"managed_gateway"`
	Network         string             `json:"network"`
	SiteApproval    *InterfaceApproval `json:"site_approval"`
}

type wireBinding struct {
	AdvertiseRoutes []netip.Prefix `json:"advertise_routes"`
	AssignedAddress netip.Prefix   `json:"assigned_address"`
	InterfaceName   string         `json:"interface_name"`
	MTU             uint16         `json:"mtu"`
	PeerAddress     netip.Prefix   `json:"peer_address"`
	Routes          []netip.Prefix `json:"routes"`
}

// wireHelperConfig is the helper configuration of a setup plan, in the form
// the Rust network helper took it.
type wireHelperConfig struct {
	AllowedUID    uint32              `json:"allowed_uid"`
	Approvals     []InterfaceApproval `json:"approvals"`
	ManagedPolicy ManagedPolicy       `json:"managed_policy"`
}

type wireLeave struct {
	// ControlPlaneBindingNotRemovedReason is LeaveResult.BindingNotRemoved.
	// The Rust daemon has no such field, so it is left out when empty.
	ControlPlaneBindingNotRemovedReason string `json:"control_plane_binding_not_removed_reason,omitempty"`
	ControlPlaneBindingRemoved          bool   `json:"control_plane_binding_removed"`
	// ControlPlaneBindingKept is LeaveResult.BindingKept. The Rust daemon,
	// which deletes the binding on every leave, has no such field, so it
	// is left out when false.
	ControlPlaneBindingKept bool   `json:"control_plane_binding_kept,omitempty"`
	Left                    bool   `json:"left"`
	Network                 string `json:"network"`
	PersistentIntentCleared bool   `json:"persistent_intent_cleared,omitempty"`
}

func optional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func prefixes(values []netip.Prefix) []netip.Prefix {
	if values == nil {
		return []netip.Prefix{}
	}
	return values
}

func statusBody(project string, status ProjectStatus) wireStatus {
	networks := make([]wireNetwork, 0, len(status.Networks))
	for _, network := range status.Networks {
		networks = append(networks, networkBody(network))
	}
	return wireStatus{
		Networking:           wireNetworking{State: "not_required"},
		Transport:            status.Transport,
		Project:              project,
		DesiredUp:            status.DesiredUp,
		Running:              status.Running,
		Enrolled:             status.Enrolled,
		CredentialConfigured: status.CredentialConfigured,
		Authentication:       status.Authentication,
		Connector:            status.Connector,
		Services:             []struct{}{},
		Dials:                []struct{}{},
		Networks:             networks,
		LastError:            optional(status.LastError),
		LastErrorStage:       optional(status.LastErrorStage),
		RustImportError:      status.RustImportFailure,
		Notices:              status.Notices,
	}
}

func networkBody(network Network) wireNetwork {
	routes := network.Routes
	if routes == nil {
		routes = []string{}
	}
	return wireNetwork{
		AssignedAddress:    network.AssignedAddress,
		AttachmentResolver: network.Resolver,
		Authority:          network.Authority,
		BindingName:        network.BindingName,
		Connected:          network.Connected,
		DesiredAttached:    network.DesiredAttached,
		Ephemeral:          false,
		GatewayLocation:    network.GatewayLocation,
		GatewayResource:    network.GatewayResource,
		GatewaySelectedBy:  network.GatewaySelectedBy,
		InterfaceName:      network.InterfaceName,
		LastError:          optional(network.LastError),
		LastErrorStage:     network.LastErrorStage,
		ManagedGateway:     true,
		Mode:               "gateway",
		MTU:                network.MTU,
		Network:            network.Network,
		PacketsReceived:    network.PacketsReceived,
		PacketsSent:        network.PacketsSent,
		Persistent:         true,
		Project:            network.Project,
		RequestedResolver:  network.RequestedResolver,
		Routes:             routes,
		Running:            network.Running,
		State:              network.State,
		Transport:          network.Transport,
		TransportType:      TransportType,
		Warnings:           network.Warnings,
		wireSite:           siteBody(network.Site),
	}
}

func siteBody(site *SiteStatus) *wireSite {
	if site == nil {
		return nil
	}
	strings := func(values []string) []string {
		if values == nil {
			return []string{}
		}
		return values
	}
	return &wireSite{
		ForwardedNetworks:       strings(site.ForwardedNetworks),
		ForwarderPacketsDropped: site.Counters.Dropped,
		SiteCounters:            site.Counters,
		SiteError:               optional(site.Error),
		SiteInterfaceName:       optional(site.InterfaceName),
		SiteNetworks:            strings(site.SiteNetworks),
		SitePacketsDropped:      site.Counters.SiteDropped,
	}
}

func planBody(plan SetupPlan) wirePlan {
	approval := plan.Approval
	approval.Routes = prefixes(approval.Routes)
	approval.AdvertiseRoutes = prefixes(approval.AdvertiseRoutes)
	policy := plan.HelperConfig.ManagedPolicy
	policy.AddressRanges = prefixes(policy.AddressRanges)
	policy.RouteRanges = prefixes(policy.RouteRanges)
	changes := plan.ApprovalChanges
	if changes == nil {
		changes = []string{}
	}
	approvals := []InterfaceApproval{}
	var site *InterfaceApproval
	if plan.SiteApproval != nil {
		copied := *plan.SiteApproval
		copied.Routes = prefixes(copied.Routes)
		copied.AdvertiseRoutes = prefixes(copied.AdvertiseRoutes)
		site = &copied
		approvals = append(approvals, copied)
	}
	return wirePlan{
		ApprovalAction:  plan.ApprovalAction,
		ApprovalChanges: changes,
		Binding: wireBinding{
			AdvertiseRoutes: approval.AdvertiseRoutes,
			AssignedAddress: approval.AssignedAddress,
			InterfaceName:   approval.InterfaceName,
			MTU:             approval.MTU,
			PeerAddress:     approval.PeerAddress,
			Routes:          approval.Routes,
		},
		GatewayLocation: optional(plan.GatewayLocation),
		GatewayResource: optional(plan.GatewayResource),
		HelperApproval:  plan.HelperApproval,
		HelperConfig: wireHelperConfig{
			AllowedUID:    plan.HelperConfig.AllowedUID,
			Approvals:     approvals,
			ManagedPolicy: policy,
		},
		HelperSocket:    plan.HelperSocket,
		ManagedApproval: approval,
		ManagedGateway:  true,
		Network:         plan.Network,
		SiteApproval:    site,
	}
}
