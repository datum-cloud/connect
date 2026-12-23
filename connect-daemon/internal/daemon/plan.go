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
// the network name. It is the Rust daemon's derivation, so the name, and
// with it the helper's approval, is the same for a network on every start
// and across the upgrade from the Rust daemon.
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

// peerSentinel is the address the Rust daemon showed as an attachment's
// gateway side: the first fcXX::1 or fdXX::1 outside the assigned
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

// heldFor returns the approval the helper would open the network under,
// deciding as the helper does (helper.Config.Grant): an exact approval that
// covers want, else the administrator's policy, else any exact approval of
// the interface. byPolicy says the policy granted it. ok is false when
// nothing would.
func heldFor(status helper.Status, want helper.Approval) (held helper.Approval, byPolicy, ok bool) {
	cfg := helper.Config{Version: helper.ConfigVersion, AllowedUID: status.AllowedUID, Networks: status.Networks, Policy: status.Policy}
	held, byPolicy, _, err := cfg.Grant(want.Interface, &want)
	return held, byPolicy, err == nil
}

// joinApproved reports whether the helper holds what a join of want needs:
// an approval, exact or by policy, of the address, routes and MTU. A caller
// that can walk an administrator through an approval also needs the
// approved DNS and site routing to be the plan's; the policy never grants
// site routing.
func joinApproved(status helper.Status, want helper.Approval, interactive bool) bool {
	held, _, ok := heldFor(status, want)
	if !ok || len(approvalGap(held, want)) > 0 {
		return false
	}
	return !interactive || (sameDNS(held, want) && siteCovered(held, want))
}

// openRequest is the network an attachment asks the helper to open: the
// plan's approval, for the administrator's policy to grant when no exact
// approval covers it. Nil, when the plan cannot be approved at all, opens
// by the interface name alone.
func openRequest(iface string, plan binding.Plan, local, permitted []netip.Prefix) *helper.Approval {
	want, err := approvalFor(iface, plan, local, permitted)
	if err != nil {
		return nil
	}
	return &want
}

// withoutResolver returns plan with its private DNS and the route to the
// resolver left out, and that route. ok is false when the plan has no DNS or
// does not route its resolver as a /128.
func withoutResolver(plan binding.Plan) (stripped binding.Plan, route netip.Prefix, ok bool) {
	if plan.DNS == nil {
		return plan, netip.Prefix{}, false
	}
	route = netip.PrefixFrom(plan.DNS.Resolver, 128)
	if !slices.Contains(plan.AllowedRoutes, route) {
		return plan, netip.Prefix{}, false
	}
	stripped = plan
	stripped.DNS = nil
	stripped.AllowedRoutes = slices.DeleteFunc(slices.Clone(plan.AllowedRoutes), func(r netip.Prefix) bool { return r == route })
	return stripped, route, true
}

// proposedPolicy is the policy a plan asks an administrator for, and
// whether there is one. With no policy held it is helper.NetworkPolicy:
// the ranges of this network alone, never all of the unique local range.
// With a held policy that does not grant the network, it is the held
// policy widened by exactly this network's ranges, so approving it keeps
// every network the held one grants. It proposes nothing when the held
// policy grants the network already, when an exact approval of the
// interface is the one to change, for site routing, which a policy never
// grants, and when even the widened policy would not grant the network,
// for example for its MTU. Those cases ask for an exact approval, as
// before.
//
// The error is a *helper.PolicyFullError when the widened policy would hold
// more ranges than a policy may.
func proposedPolicy(want helper.Approval, held *helper.Policy, exact bool) (helper.Policy, bool, error) {
	if held == nil {
		p := helper.NetworkPolicy(want)
		return p, p.Validate() == nil, nil
	}
	if _, _, err := held.Grant(want); err == nil || exact || want.Site != nil {
		return helper.Policy{}, false, nil
	}
	wider, err := held.WithNetwork(want)
	if err != nil {
		return helper.Policy{}, false, err
	}
	if _, _, err := wider.Grant(want); err != nil {
		return helper.Policy{}, false, nil
	}
	return wider, true, nil
}

// policyChanges names, for the user, what a widened policy changes in the
// held one.
func policyChanges(held, wider helper.Policy) []string {
	var changes []string
	if !slices.Equal(held.AddressRanges, wider.AddressRanges) {
		changes = append(changes, "policy address ranges")
	}
	if !slices.Equal(held.RouteRanges, wider.RouteRanges) || held.MinRouteBits != wider.MinRouteBits {
		changes = append(changes, "policy route ranges")
	}
	if !slices.Equal(held.DNSDomains, wider.DNSDomains) {
		changes = append(changes, "policy DNS domains")
	}
	return changes
}

// managedPolicy shows a policy in the Rust helper's ManagedPolicy shape,
// which the plugin displays and checks.
func managedPolicy(p helper.Policy) localapi.ManagedPolicy {
	return localapi.ManagedPolicy{
		ClientOnly:                 true,
		AddressRanges:              slices.Clone(p.AddressRanges),
		RouteRanges:                slices.Clone(p.RouteRanges),
		MinimumRoutePrefix:         uint8(p.MinRouteBits),
		MinimumMTU:                 uint16(p.MinMTU),
		MaximumMTU:                 uint16(p.MaxMTU),
		InterfacePrefix:            "dc",
		InterfaceBehavior:          "ephemeral_exclusive",
		MaximumActiveAttachments:   uint8(p.MaxActive),
		MaximumRoutesPerAttachment: uint8(p.MaxRoutes),
		DenyConnectRouteOverlap:    true,
	}
}

// helperDocument is what the plan asks the administrator to approve, as
// `connect-network-helper approve` reads it: the proposed policy, if there
// is one (see proposedPolicy), and the network itself when the policy, held
// or proposed, does not grant all of it. Site routing and private DNS
// outside the policy's domains are such cases. policy is the policy in
// force once the document is approved, the zero Policy when there is none,
// and widened says the document replaces a held policy with a wider one.
// When the helper cannot be asked the document holds the network alone and
// no policy.
func helperDocument(uid uint32, want helper.Approval, status helper.Status, inspectErr error) (doc helper.Config, policy helper.Policy, widened bool, err error) {
	doc = helper.Config{Version: helper.ConfigVersion, AllowedUID: uid, Networks: []helper.Approval{}}
	var held *helper.Policy
	exact := false
	if inspectErr == nil {
		held = status.Policy
		_, exact = lookupApproval(status, want.Interface)
	}
	if inspectErr != nil {
		// The helper cannot be asked, as before it is installed or while
		// an older one runs, so what it holds is unknown. A policy proposed
		// now could differ from one it has saved, and approving it would
		// fail or replace that one. Ask for this network alone, which is
		// added beside whatever is saved.
		doc.Networks = append(doc.Networks, want)
		return doc, helper.Policy{}, false, nil
	}
	proposed, ok, err := proposedPolicy(want, held, exact)
	if err != nil {
		return helper.Config{}, helper.Policy{}, false, err
	}
	switch {
	case ok:
		policy = proposed
		doc.Policy = &proposed
		widened = held != nil
	case held != nil:
		policy = *held
	}
	if _, withheld, err := policy.Grant(want); err != nil || withheld != "" || want.Site != nil {
		doc.Networks = append(doc.Networks, want)
	}
	return doc, policy, widened, nil
}

// setupPlan builds the plan of a setup request from the binding's plan and
// what the helper holds. inspectErr is why the helper could not be asked.
func setupPlan(iface string, plan binding.Plan, local, permitted []netip.Prefix, uid uint32, socket string, status helper.Status, inspectErr error) (localapi.SetupPlan, error) {
	want, err := approvalFor(iface, plan, local, permitted)
	if err != nil {
		return localapi.SetupPlan{}, localapi.NewError(http.StatusBadRequest, "",
			fmt.Sprintf("Network %s cannot be approved for the network helper: %v", plan.Network, err))
	}
	doc, policy, widened, err := helperDocument(uid, want, status, inspectErr)
	var full *helper.PolicyFullError
	if errors.As(err, &full) {
		return localapi.SetupPlan{}, localapi.NewError(http.StatusConflict, "",
			fmt.Sprintf("Network %s is outside the administrator's networking policy, and the policy widened by its ranges would hold %d address ranges and %d route ranges, more than the %d of each a policy may hold. Nothing was proposed or changed. "+
				"An administrator can approve this network exactly with `connect-network-helper approve`, or prune the policy: `connect-network-helper revoke -policy` removes it, "+
				"the next join then proposes a policy for that network alone, and the other networks ask again on their next join.",
				plan.Network, full.AddressRanges, full.RouteRanges, helper.MaxPolicyRanges))
	}
	if err != nil {
		return localapi.SetupPlan{}, err
	}
	document, err := json.Marshal(doc)
	if err != nil {
		return localapi.SetupPlan{}, fmt.Errorf("daemon: encode the helper approval: %w", err)
	}
	result := localapi.SetupPlan{
		Network:         plan.Network,
		GatewayResource: plan.Gateway,
		GatewayLocation: plan.Location,
		Approval: localapi.InterfaceApproval{
			InterfaceName:   iface,
			AssignedAddress: plan.AllowedAddress,
			PeerAddress:     peerSentinel(plan),
			MTU:             uint16(plan.MTU),
			Routes:          slices.Clone(plan.AllowedRoutes),
		},
		HelperSocket:   socket,
		HelperConfig:   localapi.HelperConfig{AllowedUID: uid, ManagedPolicy: managedPolicy(policy)},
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
	held, _, ok := heldFor(status, want)
	_, exact := lookupApproval(status, iface)
	switch {
	case errors.Is(inspectErr, helper.ErrVersion):
		result.ApprovalAction = localapi.ActionUpgrade
	case inspectErr != nil:
		result.ApprovalAction = localapi.ActionInstall
	case widened:
		// The held policy is replaced by one that keeps all it grants,
		// which `approve` takes only with -replace.
		result.ApprovalAction = localapi.ActionReplace
		result.ApprovalChanges = policyChanges(*status.Policy, policy)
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
		switch {
		case len(changes) == 0:
		case exact:
			result.ApprovalAction = localapi.ActionReplace
			result.ApprovalChanges = changes
		default:
			// The policy covers the network but not all of it, and the
			// helper holds no approval of the network to replace.
			result.ApprovalAction = localapi.ActionAdd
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
		return localapi.NewError(http.StatusConflict, localapi.CodeGatewayRequired, strings.TrimPrefix(ambiguous.Error(), "binding: "))
	case errors.Is(err, binding.ErrBindingNotFound):
		// The binding was made Ready a moment ago, so it was deleted since.
		return localapi.NewError(http.StatusNotFound, localapi.CodeNetworkNotFound,
			fmt.Sprintf("Connector %s has no ConnectNetworkBinding %s for network %s in project %s any more; it was deleted during the join. Join again to create it.",
				connector, binding.Name(network, connector), network, project))
	case errors.As(err, &notReady), errors.Is(err, binding.ErrNotOwned),
		errors.Is(err, binding.ErrUnsupported), errors.Is(err, binding.ErrInvalidStatus):
		return localapi.NewError(http.StatusConflict, "", err.Error())
	case errors.Is(err, binding.ErrCredentialsFile), errors.Is(err, binding.ErrCredentialsRefused):
		return credentialsError(err)
	case errors.Is(err, binding.ErrRefused):
		return localapi.NewError(http.StatusForbidden, localapi.CodeCredentialsRequired,
			"The Datum API refused the daemon's credential. Run `datumctl login`, then `datumctl connect up`, or for a credentials file check what the file's identity may do in the project.")
	}
	return localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf("Could not read the network's binding from the Datum API: %v", err))
}

// credentialsError turns a credentials file the daemon cannot use, or one
// the token endpoint refuses, into the API error the plugin shows. Neither
// carries any part of the file or of the endpoint's answer.
func credentialsError(err error) error {
	switch {
	case errors.Is(err, binding.ErrCredentialsFile):
		return localapi.NewError(http.StatusBadRequest, "", strings.TrimPrefix(err.Error(), "binding: "))
	case errors.Is(err, binding.ErrCredentialsRefused):
		return localapi.NewError(http.StatusForbidden, localapi.CodeCredentialsRequired,
			strings.TrimPrefix(err.Error(), "binding: ")+". Check the file, or replace it with a current credential; the daemon reads it again on the next attempt.")
	}
	return localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf("Could not exchange the credentials file for a Datum API token: %v", err))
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
// the API error the plugin shows. The status codes are the Rust daemon's:
// 403 quota_exceeded for a quota denial, 404 network_not_found for a missing
// Network, 409 for an object that is not this device's, 501 for a project
// that cannot serve the request as it is set up, and 502 for any other
// refusal or failure. Unlike
// the Rust daemon's 501, a network that several managed gateways could serve
// is 409 gateway_required, and a chosen gateway that cannot serve it 400
// gateway_not_found: the user can resolve both with --gateway.
func controlError(project, network, connector string, err error) error {
	var (
		quota       *binding.QuotaError
		owned       *binding.OwnershipError
		unavailable *binding.UnavailableError
		ambiguous   *binding.AmbiguousGatewayError
		missing     *binding.GatewayNotFoundError
		conflict    *binding.GatewayConflictError
		duplicate   *binding.DuplicateBindingError
		setup       *binding.GatewaySetupRequiredError
		provisional *binding.GatewayProvisioningError
		denied      *binding.GatewayPermissionError
		invalid     *binding.ValidationError
		api         *binding.APIError
	)
	switch {
	case errors.Is(err, binding.ErrCredentialsFile), errors.Is(err, binding.ErrCredentialsRefused):
		return credentialsError(err)
	case errors.As(err, &quota):
		return localapi.NewError(http.StatusForbidden, localapi.CodeQuotaExceeded, quota.Error())
	case errors.Is(err, binding.ErrNetworkNotFound):
		return localapi.NewError(http.StatusNotFound, localapi.CodeNetworkNotFound,
			fmt.Sprintf("Network %q was not found in this project.", network))
	case errors.As(err, &owned):
		return localapi.NewError(http.StatusConflict, "", strings.TrimPrefix(owned.Error(), "binding: "))
	case errors.As(err, &ambiguous):
		// The user chooses: a conflict the plugin shows with the flag that
		// resolves it, not a limit of the daemon.
		return localapi.NewError(http.StatusConflict, localapi.CodeGatewayRequired, strings.TrimPrefix(ambiguous.Error(), "binding: "))
	case errors.As(err, &missing):
		return localapi.NewError(http.StatusBadRequest, localapi.CodeGatewayNotFound, strings.TrimPrefix(missing.Error(), "binding: "))
	case errors.As(err, &conflict):
		return localapi.NewError(http.StatusConflict, localapi.CodeGatewayConflict, strings.TrimPrefix(conflict.Error(), "binding: "))
	case errors.As(err, &duplicate):
		return localapi.NewError(http.StatusConflict, "", strings.TrimPrefix(duplicate.Error(), "binding: "))
	case errors.As(err, &setup):
		// Nothing was created: the project has no gateway for the network,
		// and making one counts against the project's quota and is usable by
		// every device in it, so the user is asked first.
		e := localapi.NewError(http.StatusConflict, localapi.CodeGatewaySetupRequired,
			fmt.Sprintf("The project has no gateway for network %q. Connect can create one named %q. It runs in every available location, counts against the project's gateway quota, and every device connected to the project can use it. Join again with create_gateway to create it.",
				setup.Network, setup.Gateway))
		e.Details = &localapi.GatewaySetupDetails{Network: setup.Network, Gateway: setup.Gateway}
		return e
	case errors.As(err, &provisional):
		e := localapi.NewError(http.StatusServiceUnavailable, localapi.CodeGatewayProvisioning,
			fmt.Sprintf("ConnectGateway %s for network %q is still being set up, which can take a few minutes. Run the same join again to continue where it left off.",
				provisional.Gateway, provisional.Network))
		details := &localapi.GatewayProvisioningDetails{Network: provisional.Network, Gateway: provisional.Gateway}
		if p := provisional.Progress; p != nil {
			details.Progress = &localapi.GatewayProgress{Matched: p.Matched, Ready: p.Ready}
		}
		e.Details = details
		return e
	case errors.As(err, &unavailable):
		return localapi.NewError(http.StatusNotImplemented, "", unavailable.Message)
	case errors.Is(err, binding.ErrBindingChanged):
		return localapi.NewError(http.StatusBadGateway, "",
			fmt.Sprintf("The ConnectNetworkBinding %s changed while it was being deleted, so it was not deleted. Run leave again.", binding.Name(network, connector)))
	case errors.As(err, &invalid):
		return localapi.NewError(http.StatusBadGateway, "", invalid.Error())
	case errors.As(err, &api) && api.Status == http.StatusUnauthorized:
		return localapi.NewError(http.StatusForbidden, localapi.CodeCredentialsRequired,
			"The Datum API refused the daemon's credential. Run `datumctl login`, then `datumctl connect up`, or for a credentials file check the file.")
	case errors.As(err, &denied):
		resource := "gateways"
		if errors.As(denied.Err, &api) {
			resource = api.Resource
		}
		return localapi.NewError(http.StatusBadGateway, "",
			fmt.Sprintf("The Datum API denied the request to create a gateway for %s (HTTP 403): the daemon's login session or credentials file lacks permission for it in project %s. This account may not create gateways: an administrator can create the gateway, or grant the Connect admin role.", resource, project))
	case errors.As(err, &api) && api.Status == http.StatusForbidden:
		return localapi.NewError(http.StatusBadGateway, "",
			fmt.Sprintf("The Datum API denied the request for %s (HTTP 403): the daemon's login session or credentials file lacks permission for it in project %s.", api.Resource, project))
	case errors.As(err, &api):
		return localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf("control plane rejected the request for %s (HTTP %d)", api.Resource, api.Status))
	}
	return localapi.NewError(http.StatusBadGateway, "", fmt.Sprintf("Could not update the project's control plane: %v", err))
}
