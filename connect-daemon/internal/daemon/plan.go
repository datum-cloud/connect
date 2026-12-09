package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
	"go.datum.net/connect-daemon/internal/site"
)

// InterfaceName returns the TUN interface of a project network: "dc" and
// the first 10 hex digits of the SHA-256 of the project ID, a zero byte and
// the network name. It is the Rust daemon's derivation
// (connect-lib/daemon/src/runtime.rs), so the name, and with it the helper's
// approval, is the same for a network on every start and under either
// daemon.
func InterfaceName(project, network string) string {
	sum := sha256.Sum256([]byte(project + "\x00" + network))
	return "dc" + hex.EncodeToString(sum[:5])
}

// approvalFor returns the approval the root helper needs to carry the plan:
// exactly the plan's interface, assigned prefix, routes, MTU and private
// DNS, and nothing wider. With local networks it adds the site interface the
// operator permits: local are the networks behind this machine and
// permitted the other sites' networks.
//
// DNS and site routing are each left out when the helper would refuse them,
// for example a resolver suffix of a single label or overlapping networks,
// so the network itself can still be approved.
func approvalFor(iface string, plan binding.Plan, local, permitted []netip.Prefix) (helper.Approval, error) {
	approval := helper.Approval{
		Interface:       iface,
		AddressPrefixes: []netip.Prefix{plan.AllowedAddress},
		Routes:          slices.Clone(plan.AllowedRoutes),
		MTU:             plan.MTU,
	}
	if err := approval.Validate(); err != nil {
		return helper.Approval{}, err
	}
	if plan.DNS != nil {
		withDNS := approval
		withDNS.DNS = &helper.DNS{Resolver: plan.DNS.Resolver, Domains: slices.Clone(plan.DNS.Domains)}
		if withDNS.Validate() == nil {
			approval = withDNS
		}
	}
	if s, ok := siteInterface(iface, plan.MTU, local, permitted); ok {
		withSite := approval
		withSite.Site = &helper.SiteApproval{
			Interface:      s.Name,
			LocalNetworks:  s.Local,
			RemoteNetworks: s.Routes,
			MTU:            s.MTU,
		}
		if withSite.Validate() == nil {
			approval = withSite
		}
	}
	return approval, nil
}

// siteCovered reports whether the held approval lets the session open the
// site interface the plan's approval asks for: the same interface and MTU,
// and each network inside one of the held approval's. A plan without site
// routing is satisfied by any approval.
func siteCovered(held, want helper.Approval) bool {
	if want.Site == nil {
		return true
	}
	if held.Site == nil || held.Site.Interface != want.Site.Interface || held.Site.MTU != want.Site.MTU {
		return false
	}
	inside := func(outer []netip.Prefix, inner netip.Prefix) bool {
		return slices.ContainsFunc(outer, func(p netip.Prefix) bool { return p.Bits() <= inner.Bits() && p.Contains(inner.Addr()) })
	}
	for _, n := range want.Site.LocalNetworks {
		if !inside(held.Site.LocalNetworks, n) {
			return false
		}
	}
	for _, n := range want.Site.RemoteNetworks {
		if !inside(held.Site.RemoteNetworks, n) {
			return false
		}
	}
	return true
}

// approvalGap compares the approval the helper holds with the one a plan
// needs and names what the held one lacks, in words for the user. An empty
// result means the held approval covers the plan.
func approvalGap(held, want helper.Approval) []string {
	covered := func(outer []netip.Prefix, inner netip.Prefix) bool {
		return slices.ContainsFunc(outer, func(p netip.Prefix) bool {
			return p.Bits() <= inner.Bits() && p.Contains(inner.Addr())
		})
	}
	var gap []string
	if slices.ContainsFunc(want.AddressPrefixes, func(p netip.Prefix) bool { return !covered(held.AddressPrefixes, p) }) {
		gap = append(gap, "local address")
	}
	if slices.ContainsFunc(want.Routes, func(p netip.Prefix) bool { return !covered(held.Routes, p) }) {
		gap = append(gap, "routes")
	}
	if held.MTU < want.MTU {
		gap = append(gap, "MTU")
	}
	return gap
}

// sameDNS reports whether the held approval sets up exactly the DNS the plan
// asks for. A plan without DNS is satisfied by any approval.
func sameDNS(held, want helper.Approval) bool {
	if want.DNS == nil {
		return true
	}
	return held.DNS != nil && held.DNS.Resolver == want.DNS.Resolver && slices.Equal(held.DNS.Domains, want.DNS.Domains)
}

func lookupApproval(status helper.Status, iface string) (helper.Approval, bool) {
	for _, approval := range status.Networks {
		if approval.Interface == iface {
			return approval, true
		}
	}
	return helper.Approval{}, false
}

// peerSentinel is the address the Rust daemon shows as an attachment's
// gateway side (helper_peer_address in connect-lib/daemon/src/
// galactic_masque.rs): the first fcXX::1 or fdXX::1 outside the assigned
// prefix and every route. The Go helper configures no peer address; the
// value only fills the field the plugin displays.
func peerSentinel(plan binding.Plan) netip.Prefix {
	for segment := 0xfc00; segment <= 0xfdff; segment++ {
		var raw [16]byte
		raw[0], raw[1], raw[15] = byte(segment>>8), byte(segment), 1
		candidate := netip.AddrFrom16(raw)
		if !plan.AllowedAddress.Contains(candidate) &&
			!slices.ContainsFunc(plan.AllowedRoutes, func(r netip.Prefix) bool { return r.Contains(candidate) }) {
			return netip.PrefixFrom(candidate, 128)
		}
	}
	return netip.Prefix{}
}

// rustManagedPolicy is ManagedPolicy::managed_vpc_default of the Rust helper
// (connect-lib/ip-adapter/src/helper.rs). The plugin refuses a managed plan
// without a policy, so the plan carries it, but the Go helper does not read
// it: it works from exact approvals.
func rustManagedPolicy() localapi.ManagedPolicy {
	ula := []netip.Prefix{netip.MustParsePrefix("fc00::/7")}
	return localapi.ManagedPolicy{
		ClientOnly: true, AddressRanges: ula, RouteRanges: ula,
		MinimumRoutePrefix: 16, MinimumMTU: 1280, MaximumMTU: 1500,
		InterfacePrefix: "dc", InterfaceBehavior: "ephemeral_exclusive",
		MaximumActiveAttachments: 8, MaximumRoutesPerAttachment: 32, DenyConnectRouteOverlap: true,
	}
}

// setupPlan builds the plan of a setup request from the binding's plan and
// what the helper holds. inspectErr is why the helper could not be asked.
func setupPlan(iface string, plan binding.Plan, local, permitted []netip.Prefix, uid uint32, socket string, status helper.Status, inspectErr error) (localapi.SetupPlan, error) {
	want, err := approvalFor(iface, plan, local, permitted)
	if err != nil {
		return localapi.SetupPlan{}, localapi.NewError(http.StatusBadRequest, "",
			fmt.Sprintf("Network %s cannot be approved for the network helper: %v", plan.Network, err))
	}
	document, err := json.Marshal(helper.Config{Version: helper.ConfigVersion, AllowedUID: uid, Networks: []helper.Approval{want}})
	if err != nil {
		return localapi.SetupPlan{}, fmt.Errorf("daemon: encode the helper approval: %w", err)
	}
	result := localapi.SetupPlan{
		Network:         plan.Network,
		GatewayResource: plan.Gateway,
		Approval: localapi.InterfaceApproval{
			InterfaceName:   iface,
			AssignedAddress: plan.AllowedAddress,
			PeerAddress:     peerSentinel(plan),
			MTU:             uint16(plan.MTU),
			Routes:          slices.Clone(plan.AllowedRoutes),
		},
		HelperSocket:   socket,
		HelperConfig:   localapi.HelperConfig{AllowedUID: uid, ManagedPolicy: rustManagedPolicy()},
		HelperApproval: document,
	}
	// The plugin shows a site approval only with networks on both sides,
	// as the Rust daemon built one only then. One for this site's networks
	// alone is in HelperApproval.
	if s := want.Site; s != nil && len(s.LocalNetworks) > 0 && len(s.RemoteNetworks) > 0 {
		result.SiteApproval = &localapi.InterfaceApproval{
			InterfaceName:   s.Interface,
			AssignedAddress: site.InterfaceAddress,
			PeerAddress:     site.InterfacePeer,
			MTU:             uint16(s.MTU),
			Routes:          slices.Clone(s.RemoteNetworks),
			AdvertiseRoutes: slices.Clone(s.LocalNetworks),
		}
	}
	held, ok := lookupApproval(status, iface)
	switch {
	case errors.Is(inspectErr, helper.ErrVersion):
		result.ApprovalAction = localapi.ActionUpgrade
	case inspectErr != nil:
		result.ApprovalAction = localapi.ActionInstall
	case !ok:
		result.ApprovalAction = localapi.ActionAdd
	default:
		changes := approvalGap(held, want)
		if !sameDNS(held, want) {
			changes = append(changes, "private DNS")
		}
		if !siteCovered(held, want) {
			changes = append(changes, "site routing")
		}
		result.ApprovalAction = localapi.ActionUnchanged
		if len(changes) > 0 {
			result.ApprovalAction = localapi.ActionReplace
			result.ApprovalChanges = changes
		}
	}
	return result, nil
}

// resolveError turns a failure to read the binding into the API error the
// plugin shows.
func resolveError(project, network, connector string, err error) error {
	var notReady *binding.NotReadyError
	var ambiguous *binding.AmbiguousGatewayError
	switch {
	case errors.As(err, &ambiguous):
		return localapi.NewError(http.StatusNotImplemented, "", strings.TrimPrefix(ambiguous.Error(), "binding: "))
	case errors.Is(err, binding.ErrBindingNotFound):
		// The binding was made Ready a moment ago, so it was deleted since.
		return localapi.NewError(http.StatusNotFound, localapi.CodeNetworkNotFound,
			fmt.Sprintf("Connector %s has no ConnectNetworkBinding %s for network %s in project %s any more; it was deleted during the join. Join again to create it.",
				connector, binding.Name(network, connector), network, project))
	case errors.As(err, &notReady), errors.Is(err, binding.ErrNotOwned),
		errors.Is(err, binding.ErrUnsupported), errors.Is(err, binding.ErrInvalidStatus):
		return localapi.NewError(http.StatusConflict, "", err.Error())
	case errors.Is(err, binding.ErrRefused):
		return localapi.NewError(http.StatusForbidden, localapi.CodeCredentialsRequired,
			"The Datum API refused the saved datumctl login session. Run `datumctl login`, then `datumctl connect up`.")
	}
	return localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf("Could not read the network's binding from the Datum API: %v", err))
}

// upError turns a failure to enroll or re-read the device's Connector into
// the API error the plugin shows. The texts of a name conflict are the Rust
// daemon's.
func upError(project, connector string, enrolled bool, err error) error {
	var owned *binding.OwnershipError
	switch {
	case errors.As(err, &owned) && !enrolled:
		return localapi.NewError(http.StatusConflict, "",
			fmt.Sprintf("Device name %s is already owned by another Connector. Nothing was adopted. Choose a different name with datumctl connect up --name YOUR-DEVICE --project %s.", connector, project))
	case errors.As(err, &owned):
		return localapi.NewError(http.StatusConflict, "", "persisted Connector identity no longer matches the control plane")
	case errors.Is(err, binding.ErrConnectorNotFound):
		return localapi.NewError(http.StatusBadGateway, "",
			fmt.Sprintf("Connector %s of this device no longer exists in project %s. Deleting a Connector revokes the device, so it is not created again.", connector, project))
	}
	return controlError(project, "", connector, err)
}

// controlError turns a failure to create or delete the device's objects into
// the API error the plugin shows. The status codes are the Rust daemon's
// (cloud_error in connect-lib/daemon/src/runtime.rs): 403 quota_exceeded for
// a quota denial, 404 network_not_found for a missing Network, 409 for an
// object that is not this device's, 501 for a project that cannot serve the
// request as it is set up, and 502 for any other refusal or failure.
func controlError(project, network, connector string, err error) error {
	var (
		quota       *binding.QuotaError
		owned       *binding.OwnershipError
		unavailable *binding.UnavailableError
		ambiguous   *binding.AmbiguousGatewayError
		invalid     *binding.ValidationError
		api         *binding.APIError
	)
	switch {
	case errors.As(err, &quota):
		return localapi.NewError(http.StatusForbidden, localapi.CodeQuotaExceeded, quota.Error())
	case errors.Is(err, binding.ErrNetworkNotFound):
		return localapi.NewError(http.StatusNotFound, localapi.CodeNetworkNotFound,
			fmt.Sprintf("Network %q was not found in this project.", network))
	case errors.As(err, &owned):
		return localapi.NewError(http.StatusConflict, "", strings.TrimPrefix(owned.Error(), "binding: "))
	case errors.As(err, &ambiguous):
		return localapi.NewError(http.StatusNotImplemented, "", strings.TrimPrefix(ambiguous.Error(), "binding: "))
	case errors.As(err, &unavailable):
		return localapi.NewError(http.StatusNotImplemented, "", unavailable.Message)
	case errors.Is(err, binding.ErrBindingChanged):
		return localapi.NewError(http.StatusBadGateway, "",
			fmt.Sprintf("The ConnectNetworkBinding %s changed while it was being deleted, so it was not deleted. Run leave again.", binding.Name(network, connector)))
	case errors.As(err, &invalid):
		return localapi.NewError(http.StatusBadGateway, "", invalid.Error())
	case errors.As(err, &api) && api.Status == http.StatusUnauthorized:
		return localapi.NewError(http.StatusForbidden, localapi.CodeCredentialsRequired,
			"The Datum API refused the saved datumctl login session. Run `datumctl login`, then `datumctl connect up`.")
	case errors.As(err, &api) && api.Status == http.StatusForbidden:
		return localapi.NewError(http.StatusBadGateway, "",
			fmt.Sprintf("The Datum API denied the request for %s (HTTP 403): the datumctl login session lacks permission for it in project %s.", api.Resource, project))
	case errors.As(err, &api):
		return localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf("control plane rejected the request for %s (HTTP %d)", api.Resource, api.Status))
	}
	return localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf("Could not update the project's control plane: %v", err))
}
