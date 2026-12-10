package commands

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
	"go.datum.net/datumctl-plugins/connect/internal/daemonservice"
)

var (
	ensureNetworking      = daemonservice.EnsureNetworking
	ensureGoNetworking    = daemonservice.EnsureGoNetworking
	goHelperManualCommand = daemonservice.GoHelperManualCommand
)

type networkPlan struct {
	Network         string                           `json:"network"`
	ManagedGateway  bool                             `json:"managed_gateway"`
	Gateway         string                           `json:"gateway_resource"`
	GatewayLocation string                           `json:"gateway_location"`
	ApprovalAction  string                           `json:"approval_action"`
	ApprovalChanges []string                         `json:"approval_changes"`
	HelperConfig    daemonservice.HelperApprovals    `json:"helper_config"`
	ManagedApproval *daemonservice.InterfaceApproval `json:"managed_approval,omitempty"`
	SiteApproval    *daemonservice.InterfaceApproval `json:"site_approval,omitempty"`
	// HelperApproval is the Go daemon's approval document for its own
	// helper, which `connect-network-helper approve` reads. The Rust daemon
	// sends none.
	HelperApproval json.RawMessage `json:"helper_approval,omitempty"`
	HelperSocket   string          `json:"helper_socket"`
	Binding        struct {
		Peer            string        `json:"peer"`
		Address         string        `json:"assigned_address"`
		PeerAddress     string        `json:"peer_address"`
		Interface       string        `json:"interface_name"`
		MTU             uint16        `json:"mtu"`
		Inbound         []networkRule `json:"allow_inbound"`
		Outbound        []networkRule `json:"allow_outbound"`
		Routes          []string      `json:"routes"`
		AdvertiseRoutes []string      `json:"advertise_routes"`
	} `json:"binding"`
}

const defaultJoinRequestTimeout = 4 * time.Minute

// An on-demand gateway and its ConnectNetworkBinding can take several minutes
// to provision and reconcile on the first join.
// Keep the ordinary commands snappy, but don't let the global 30-second
// default make a fresh join appear to fail while the controller is still
// approving it. An explicitly supplied --timeout remains authoritative.
func joinRequestTimeout(cmd *cobra.Command, opts *options) time.Duration {
	if timeoutFlag := cmd.Root().PersistentFlags().Lookup("timeout"); timeoutFlag != nil && timeoutFlag.Changed {
		return opts.timeout
	}
	if opts.timeout < defaultJoinRequestTimeout {
		return defaultJoinRequestTimeout
	}
	return opts.timeout
}

type networkRule struct {
	Protocol string   `json:"protocol"`
	Ports    []uint16 `json:"ports,omitempty"`
}

func formatNetworkRules(rules []networkRule) string {
	var text []string
	for _, rule := range rules {
		if rule.Protocol == "icmp_echo" {
			text = append(text, "ping")
			continue
		}
		var ports []string
		for _, port := range rule.Ports {
			ports = append(ports, strconv.Itoa(int(port)))
		}
		text = append(text, strings.ToUpper(rule.Protocol)+" "+strings.Join(ports, ","))
	}
	if len(text) == 0 {
		return "deny all"
	}
	return strings.Join(text, ", ")
}

func displayPeer(peer string) string {
	peer = strings.TrimSpace(peer)
	if peer == "" {
		return ""
	}
	if len(peer) > 24 && len(peer)%2 == 0 {
		if _, err := hex.DecodeString(peer); err == nil {
			return peer[:12] + "…" + peer[len(peer)-6:]
		}
	}
	return peer
}

func writeNetworkApproval(out io.Writer, plan networkPlan, peer string) {
	fmt.Fprintln(out, "\nNetwork access")
	fmt.Fprintf(out, "  Network: %s\n", plan.Network)
	peerLabel := displayPeer(peer)
	if peerLabel == "" {
		peerLabel = displayPeer(plan.Binding.Peer)
	}
	if peerLabel != "" {
		label := "Peer"
		if plan.ManagedGateway {
			label = "Gateway"
		}
		fmt.Fprintf(out, "  %s: %s\n", label, peerLabel)
	}
	if plan.ManagedGateway {
		if plan.Gateway != "" && plan.GatewayLocation != "" {
			fmt.Fprintf(out, "  VPC gateway: %s (%s)\n", plan.Gateway, plan.GatewayLocation)
		}
		if len(plan.Binding.Routes) > 0 {
			fmt.Fprintln(out, "  Routes through the VPC gateway:")
			for _, route := range plan.Binding.Routes {
				fmt.Fprintf(out, "    - %s\n", route)
			}
		}
		policy := plan.HelperConfig.ManagedPolicy
		if policy != nil {
			fmt.Fprintln(out, "\nOne-time managed VPC networking approval:")
			fmt.Fprintf(out, "  User: current user (uid %d)\n", plan.HelperConfig.AllowedUID)
			fmt.Fprintf(out, "  Addresses: %s\n", strings.Join(policy.AddressRanges, ", "))
			fmt.Fprintf(out, "  Routes: %s (/%d or narrower)\n", strings.Join(policy.RouteRanges, ", "), policy.MinimumRoutePrefix)
			fmt.Fprintf(out, "  MTU: %d-%d; active VPCs: up to %d\n", policy.MinimumMTU, policy.MaximumMTU, policy.MaximumActiveAttachments)
			fmt.Fprintln(out, "  Interfaces: ephemeral Datum-managed clients; no route advertisement")
			fmt.Fprintln(out, "Later compliant managed VPC joins will not ask for an administrator password.")
		}
		fmt.Fprintln(out, "  VPC firewall rules still control access to workloads.")
		if site := plan.SiteApproval; site != nil {
			fmt.Fprintln(out, "\nSite routing approval:")
			fmt.Fprintf(out, "  Hosts on this network may send: %s\n", strings.Join(site.AdvertiseRoutes, ", "))
			fmt.Fprintf(out, "  To networks behind other Connectors: %s\n", strings.Join(site.Routes, ", "))
			fmt.Fprintln(out, "  This device becomes a router for them. Turn on IPv4 forwarding and")
			fmt.Fprintln(out, "  route those networks to this device yourself; Connect changes neither.")
			if plan.ApprovalAction == "replace" {
				fmt.Fprintln(out, "  This replaces the site routing approval this device holds now.")
			}
		}
		writeApprovalChange(out, plan)
		return
	}
	if len(plan.Binding.Routes) > 0 {
		fmt.Fprintf(out, "  Route via peer: %s\n", strings.Join(plan.Binding.Routes, ", "))
		fmt.Fprintf(out, "  Traffic to peer: %s\n", formatNetworkRules(plan.Binding.Outbound))
	}
	if len(plan.Binding.AdvertiseRoutes) > 0 {
		fmt.Fprintf(out, "  Route shared with peer: %s\n", strings.Join(plan.Binding.AdvertiseRoutes, ", "))
		fmt.Fprintf(out, "  Traffic from peer: %s\n", formatNetworkRules(plan.Binding.Inbound))
		fmt.Fprintln(out, "  Forwarding must already be configured on this device.")
	}
	if len(plan.Binding.Routes) == 0 && len(plan.Binding.AdvertiseRoutes) == 0 {
		fmt.Fprintf(out, "  Traffic to peer: %s\n", formatNetworkRules(plan.Binding.Outbound))
	}
	writeApprovalChange(out, plan)
}

// goDaemon reports whether the plan is the Go daemon's, whose helper is
// set up from HelperApproval.
func (plan networkPlan) goDaemon() bool { return len(plan.HelperApproval) > 0 }

// validateGoPlan checks the Go daemon's plan before anything is shown or
// elevated: the network asked about, an approval document for this user,
// and an exact approval, if any, of the displayed interface only.
func validateGoPlan(plan networkPlan, network string) (daemonservice.GoHelperDocument, error) {
	if plan.Network != network {
		return daemonservice.GoHelperDocument{}, fmt.Errorf("daemon returned an ambiguous networking approval plan")
	}
	doc, err := daemonservice.ParseGoHelperDocument(plan.HelperApproval, uint32(os.Geteuid()))
	if err != nil {
		return doc, err
	}
	if doc.AllowedUID != plan.HelperConfig.AllowedUID {
		return doc, fmt.Errorf("daemon returned an approval for another user; nothing was elevated")
	}
	for _, network := range doc.Networks {
		if network.InterfaceName != plan.Binding.Interface {
			return doc, fmt.Errorf("daemon approval differs from displayed attachment; nothing was elevated")
		}
	}
	return doc, nil
}

// hostOS is the system the daemon and its helper run on, the plugin's own.
var hostOS = runtime.GOOS

// writeHostDNSNote says, on macOS, that the helper does not set up the
// host's resolver for the private DNS names it approves.
func writeHostDNSNote(out io.Writer) {
	if hostOS == "darwin" {
		fmt.Fprintln(out, "    On macOS the host's DNS is not set up for these names: the resolver is")
		fmt.Fprintln(out, "    reachable through the network, but you must query it or configure it yourself.")
	}
}

// writeGoNetworkApproval shows the administrator everything the document
// approves, read from the document itself.
func writeGoNetworkApproval(out io.Writer, plan networkPlan, doc daemonservice.GoHelperDocument) {
	fmt.Fprintln(out, "\nNetwork access")
	fmt.Fprintf(out, "  Network: %s\n", plan.Network)
	if plan.Gateway != "" {
		fmt.Fprintf(out, "  VPC gateway: %s\n", plan.Gateway)
	}
	if len(plan.Binding.Routes) > 0 {
		fmt.Fprintln(out, "  Routes through the VPC gateway:")
		for _, route := range plan.Binding.Routes {
			fmt.Fprintf(out, "    - %s\n", route)
		}
	}
	if p := doc.Policy; p != nil {
		if plan.ApprovalAction == "replace" {
			// The daemon widens the held policy by this network's ranges
			// and keeps every range it held.
			fmt.Fprintln(out, "\nWider networking policy for this user, replacing the one it holds:")
			fmt.Fprintln(out, "  It keeps every range of the current policy and adds this network's.")
			fmt.Fprintln(out, "  The shortest route and the DNS names below apply to every range, the current ones included.")
		} else {
			fmt.Fprintln(out, "\nOne-time networking policy for this user:")
		}
		fmt.Fprintf(out, "  User: current user (uid %d)\n", doc.AllowedUID)
		fmt.Fprintf(out, "  Addresses: %s (/%d or narrower for each network)\n", strings.Join(p.AddressRanges, ", "), p.MinAddressBits)
		fmt.Fprintf(out, "  Routes: %s (/%d or narrower, up to %d for each network)\n", strings.Join(p.RouteRanges, ", "), p.MinRouteBits, p.MaxRoutes)
		fmt.Fprintf(out, "  MTU: %d-%d; networks at once: up to %d\n", p.MinMTU, p.MaxMTU, p.MaxActive)
		if len(p.DNSDomains) > 0 {
			fmt.Fprintf(out, "  Private DNS: names under %s, through a resolver the network routes\n", strings.Join(p.DNSDomains, ", "))
			writeHostDNSNote(out)
		} else {
			fmt.Fprintln(out, "  Private DNS: none")
		}
		fmt.Fprintln(out, "  Interfaces: one per network, removed when it leaves; never site routing")
		fmt.Fprintln(out, "Later joins inside this policy will not ask for an administrator password.")
	}
	for _, network := range doc.Networks {
		fmt.Fprintln(out, "\nApproval for this network only:")
		fmt.Fprintf(out, "  Interface: %s\n", network.InterfaceName)
		fmt.Fprintf(out, "  Addresses: %s\n", strings.Join(network.AddressPrefixes, ", "))
		if len(network.Routes) > 0 {
			fmt.Fprintf(out, "  Routes: %s\n", strings.Join(network.Routes, ", "))
		}
		fmt.Fprintf(out, "  MTU: up to %d\n", network.MTU)
		if network.DNS != nil {
			fmt.Fprintf(out, "  Private DNS: names under %s through %s\n", strings.Join(network.DNS.Domains, ", "), network.DNS.Resolver)
			writeHostDNSNote(out)
		}
		if site := network.Site; site != nil {
			fmt.Fprintln(out, "  Site routing:")
			fmt.Fprintf(out, "    Hosts on this device's networks: %s\n", strings.Join(site.LocalNetworks, ", "))
			if len(site.RemoteNetworks) > 0 {
				fmt.Fprintf(out, "    May reach networks behind other Connectors: %s\n", strings.Join(site.RemoteNetworks, ", "))
			}
			fmt.Fprintln(out, "    This device becomes a router for them. Connect turns on IPv4 forwarding")
			fmt.Fprintln(out, "    for the site interface and the interfaces that reach those hosts, and")
			fmt.Fprintln(out, "    turns it back off when the network leaves. Your firewall must still let")
			fmt.Fprintln(out, "    the forwarded traffic through, and the other networks must be routed")
			fmt.Fprintln(out, "    to this device.")
		}
	}
	fmt.Fprintln(out, "  VPC firewall rules still control access to workloads.")
	writeApprovalChange(out, plan)
}

// scriptedSetupError is what a join that may not prompt says when the Go
// daemon's helper needs an approval: the exact command an administrator
// runs, when there is one, or how to get one.
func scriptedSetupError(cmd *cobra.Command, opts *options, client *connectapi.Client, project, network, gateway, executable string, replaceApproval bool) error {
	refused := fmt.Errorf("networking needs local administrator approval. Run this join interactively on the daemon's device; scripts and remote API clients never elevate")
	if !localDaemonURL(opts.baseURL) || os.Geteuid() <= 0 {
		return refused
	}
	data, err := client.Request(cmd.Context(), http.MethodPost, setupPath(network, gateway), project, nil)
	if err != nil {
		return refused
	}
	var plan networkPlan
	if json.Unmarshal(data, &plan) != nil || !plan.goDaemon() {
		return refused
	}
	if _, err := validateGoPlan(plan, network); err != nil {
		return err
	}
	current := plan.ApprovalAction == "add" || plan.ApprovalAction == "replace"
	command := goHelperManualCommand(plan.HelperConfig.AllowedUID, plan.HelperApproval, executable, replaceApproval || plan.ApprovalAction == "replace", current)
	if command == "" {
		return fmt.Errorf("networking for %s needs administrator approval on this device, and this join may not prompt, so nothing was changed.\nRun `datumctl connect join %s` once in a terminal on this device: it installs the network helper and asks for the administrator password once. Or rerun this join with --helper-executable PATH to print the exact command", network, network)
	}
	return fmt.Errorf("networking for %s needs administrator approval on this device, and this join may not prompt, so nothing was changed.\nReview what it approves, then run as an administrator and retry the join:\n\n%s", network, command)
}

// joinHelp is the join command's help. Direct Connector attachments,
// --peer and the traffic flags, need the Windows daemon; the macOS and
// Linux daemon joins managed networks only.
func joinHelp(goos string) (string, string) {
	long := "Join NETWORK, a project network. The daemon uses this device's ConnectNetworkBinding for the network, whatever its name, or creates one through the project's managed gateway, and attaches through the gateway the binding names; it creates no gateway. When more than one managed gateway can serve the network, choose one with --gateway; the daemon remembers the choice for later joins of the network.\n\nThe first join asks for administrator approval of a networking policy for your user that covers that network's assigned addresses and routes, and nothing else. Later joins of networks inside that policy do not prompt. A network outside the policy asks again, for the policy widened by that network's ranges; approving it keeps the networks joined already. A network that makes this device a site router for its LAN asks for an approval of its own. Site routing is never covered by the policy.\n\nJoined networks reconnect when the daemon or project resumes. Scripts never prompt or elevate: when an approval is needed, they print the exact command for an administrator to run."
	example := "  datumctl connect join staging-vpc\n  datumctl connect join staging-vpc --gateway GATEWAY"
	if goos == "windows" {
		long += "\n\n--peer and the traffic flags set up a direct Connector attachment, which needs a daemon that supports direct peers."
		example += "\n  datumctl connect join friend --peer laptop --allow-tcp 22"
	}
	return long, example
}

// helperReplaceAdvice is how the network helper's approve tells its own
// user to replace an approval that differs: with its -replace flag.
const helperReplaceAdvice = "approve again with -replace"

// pluginReplaceAdvice rewrites the helper's advice to pass -replace into
// the join a plugin user runs. The helper answers that way when the daemon
// could not ask it what it holds, as before it is installed or while an
// older one runs, so the plan did not ask for the replacement.
func pluginReplaceAdvice(err error, network string) error {
	message := err.Error()
	if !strings.Contains(message, helperReplaceAdvice) {
		return err
	}
	return errors.New(strings.Replace(message, helperReplaceAdvice,
		"rerun `datumctl connect join "+shellArg(network)+" --replace-helper-approval`", 1))
}

// setupPath is the daemon's setup plan endpoint for network, asking for a
// binding through gateway when one is chosen.
func setupPath(network, gateway string) string {
	path := "/v1/networks/" + url.PathEscape(network) + "/setup"
	if gateway != "" {
		path += "?gateway=" + url.QueryEscape(gateway)
	}
	return path
}

func writeApprovalChange(out io.Writer, plan networkPlan) {
	if plan.ApprovalAction != "replace" {
		return
	}
	if len(plan.ApprovalChanges) == 0 {
		fmt.Fprintln(out, "  Approval: update required")
		return
	}
	fmt.Fprintf(out, "  Approval: update required (%s changed)\n", strings.Join(plan.ApprovalChanges, ", "))
}

func waitForPeer(ctx context.Context, client *connectapi.Client, project, network string, timeout time.Duration) (json.RawMessage, bool, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		data, err := client.Request(ctx, http.MethodGet, "/v1/status", project, nil)
		if err != nil {
			return nil, false, err
		}
		var status struct {
			Networks []json.RawMessage `json:"networks"`
		}
		if err := json.Unmarshal(data, &status); err != nil {
			return nil, false, err
		}
		for _, attachment := range status.Networks {
			var value networkDisplay
			if err := json.Unmarshal(attachment, &value); err != nil {
				return nil, false, err
			}
			if value.Network == network {
				if value.Connected != nil && *value.Connected {
					return attachment, true, nil
				}
				break
			}
		}
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-deadline.C:
			return nil, false, nil
		case <-ticker.C:
		}
	}
}

func validateNetworkPlan(plan networkPlan, network string) error {
	if plan.Network != network {
		return fmt.Errorf("daemon returned an ambiguous networking approval plan")
	}
	if plan.ManagedGateway {
		if plan.HelperConfig.ManagedPolicy == nil || plan.ManagedApproval == nil {
			return fmt.Errorf("daemon returned an ambiguous managed networking policy")
		}
		// The only exact approval a managed plan may carry is the site
		// router's, and only the one that is displayed.
		switch {
		case plan.SiteApproval == nil && len(plan.HelperConfig.Approvals) != 0,
			plan.SiteApproval != nil && (len(plan.HelperConfig.Approvals) != 1 || !sameInterfaceApproval(plan.HelperConfig.Approvals[0], *plan.SiteApproval)):
			return fmt.Errorf("daemon returned an approval that is not displayed; nothing was elevated")
		}
		if plan.SiteApproval != nil {
			if err := validateSiteApproval(*plan.SiteApproval, plan.Binding.Interface, plan.Binding.MTU); err != nil {
				return err
			}
		}
		approval := *plan.ManagedApproval
		if approval.InterfaceName != plan.Binding.Interface || approval.AssignedAddress != plan.Binding.Address || approval.PeerAddress != plan.Binding.PeerAddress || approval.MTU != plan.Binding.MTU || !slices.Equal(approval.Routes, plan.Binding.Routes) || len(approval.AdvertiseRoutes) != 0 {
			return fmt.Errorf("daemon managed approval differs from displayed attachment; nothing was elevated")
		}
		return nil
	}
	if len(plan.HelperConfig.Approvals) != 1 || plan.HelperConfig.ManagedPolicy != nil {
		return fmt.Errorf("daemon returned an ambiguous networking approval plan")
	}
	approval := plan.HelperConfig.Approvals[0]
	if approval.InterfaceName != plan.Binding.Interface || approval.AssignedAddress != plan.Binding.Address || approval.PeerAddress != plan.Binding.PeerAddress || approval.MTU != plan.Binding.MTU || !slices.Equal(approval.Routes, plan.Binding.Routes) || !slices.Equal(approval.AdvertiseRoutes, plan.Binding.AdvertiseRoutes) {
		return fmt.Errorf("daemon approval differs from displayed attachment; nothing was elevated")
	}
	return nil
}

func sameInterfaceApproval(a, b daemonservice.InterfaceApproval) bool {
	return a.InterfaceName == b.InterfaceName && a.AssignedAddress == b.AssignedAddress && a.PeerAddress == b.PeerAddress && a.MTU == b.MTU && slices.Equal(a.Routes, b.Routes) && slices.Equal(a.AdvertiseRoutes, b.AdvertiseRoutes)
}

// validateSiteApproval accepts only the IPv4 interface of a site router that
// belongs to the displayed attachment: its name, the tunnel addresses, an MTU
// that fits the attachment's, and IPv4 networks on both sides that do not
// overlap. Everything the administrator approves is in the two lists shown.
func validateSiteApproval(approval daemonservice.InterfaceApproval, attachment string, mtu uint16) error {
	invalid := fmt.Errorf("daemon returned an invalid site routing approval; nothing was elevated")
	// The helper would refuse anything else, but only after the password
	// prompt. These are its rules, applied before elevating.
	if !managedInterface.MatchString(attachment) || approval.InterfaceName != "ds"+strings.TrimPrefix(attachment, "dc") ||
		approval.AssignedAddress != siteAddress.String() || approval.PeerAddress != sitePeer.String() ||
		mtu < 1280 || mtu > 1500 || approval.MTU != mtu-20 ||
		len(approval.Routes) == 0 || len(approval.AdvertiseRoutes) == 0 || len(approval.Routes)+len(approval.AdvertiseRoutes) > 32 {
		return invalid
	}
	var networks []netip.Prefix
	for _, value := range append(append([]string{}, approval.Routes...), approval.AdvertiseRoutes...) {
		network, err := netip.ParsePrefix(value)
		if err != nil || !network.Addr().Is4() || network != network.Masked() || network.Bits() < 8 ||
			!unicastIPv4(network.Addr()) || !unicastIPv4(lastAddress(network)) ||
			network.Overlaps(siteAddress) || network.Overlaps(sitePeer) {
			return invalid
		}
		for _, other := range networks {
			if other.Overlaps(network) {
				return invalid
			}
		}
		networks = append(networks, network)
	}
	return nil
}

var (
	managedInterface = regexp.MustCompile(`^dc[0-9a-f]{10}$`)
	siteAddress      = netip.MustParsePrefix("192.0.0.2/32")
	sitePeer         = netip.MustParsePrefix("192.0.0.1/32")
)

// unicastIPv4 is the helper's rule for an address a route may start or end on.
func unicastIPv4(address netip.Addr) bool {
	first := address.As4()[0]
	return first != 0 && first < 224 && !address.IsLoopback() && !address.IsLinkLocalUnicast()
}

func lastAddress(network netip.Prefix) netip.Addr {
	bytes := network.Addr().As4()
	for bit := network.Bits(); bit < 32; bit++ {
		bytes[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom4(bytes)
}

func shouldWaitForJoin(wait, noWait bool, network networkDisplay) bool {
	if noWait {
		return false
	}
	// Routed attachments are useful only after their peer session is live. Wait
	// by default so a following curl does not race the tunnel handshake.
	return wait || (network.Mode == "peer" && hasSubnetRoutes(network))
}

func hasSubnetRoutes(network networkDisplay) bool {
	for _, route := range network.Routes {
		if route != network.PeerAddress {
			return true
		}
	}
	return false
}

func newJoin(opts *options) *cobra.Command {
	joinLong, joinExample := joinHelp(runtime.GOOS)
	var peer, executable, gateway string
	var tcp, udp []string
	var routes, advertise []string
	var ping, upgrade, replaceApproval, wait, noWait bool
	var waitTimeout time.Duration
	cmd := &cobra.Command{Use: "join NETWORK", Short: "Join a VPC gateway or direct Connector", Long: joinLong, Example: joinExample, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if wait && noWait {
			return fmt.Errorf("choose either --wait or --no-wait")
		}
		if peer == "" && (len(tcp) > 0 || len(udp) > 0 || ping || len(routes) > 0 || len(advertise) > 0) {
			return fmt.Errorf("traffic flags require --peer on first-time setup; saved permissions are not silently changed")
		}
		if len(routes) > 0 && len(advertise) > 0 {
			return fmt.Errorf("choose --routes on the client or --advertise-routes on the router, not both")
		}
		for _, route := range append(append([]string{}, routes...), advertise...) {
			prefix, err := netip.ParsePrefix(route)
			if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Bits() < 16 || prefix != prefix.Masked() {
				return fmt.Errorf("guided subnet setup requires canonical IPv6 prefixes of /16 or narrower; invalid route %q", route)
			}
		}
		rules := []networkRule{}
		for _, item := range []struct {
			protocol string
			ports    []string
		}{{"tcp", tcp}, {"udp", udp}} {
			if len(item.ports) == 0 {
				continue
			}
			rule := networkRule{Protocol: item.protocol}
			for _, value := range item.ports {
				port, err := parsePort(value)
				if err != nil {
					return err
				}
				rule.Ports = append(rule.Ports, port)
			}
			rules = append(rules, rule)
		}
		if ping {
			rules = append(rules, networkRule{Protocol: "icmp_echo"})
		}
		if gateway != "" && peer != "" {
			return fmt.Errorf("--gateway chooses a managed VPC gateway; it cannot be combined with --peer")
		}
		if peer != "" && len(rules) == 0 {
			return fmt.Errorf("choose permitted traffic with --allow-tcp PORT, --allow-udp PORT, or --allow-ping; IP access is not granted implicitly")
		}
		if handled, err := prepareServe(cmd, opts); handled || err != nil {
			return err
		}
		project, err := project(cmd)
		if err != nil {
			return err
		}
		joinOpts := *opts
		joinOpts.timeout = joinRequestTimeout(cmd, opts)
		client, err := joinOpts.client(cmd, true)
		if err != nil {
			return err
		}
		if peer != "" {
			inbound, outbound := rules, rules
			if len(routes) > 0 {
				inbound = []networkRule{}
			}
			if len(advertise) > 0 {
				outbound = []networkRule{}
			}
			body := map[string]any{"network": args[0], "peer": peer, "allow_inbound": inbound, "allow_outbound": outbound}
			if len(routes) > 0 {
				body["routes"] = routes
			}
			if len(advertise) > 0 {
				body["advertise_routes"] = advertise
			}
			_, err = client.Request(cmd.Context(), http.MethodPost, "/v1/networks/prepare", project, body)
			if err != nil {
				return friendlyError(cmd, opts, project, err)
			}
		}
		join := func() (json.RawMessage, error) {
			// An interactive join is told about an approval the daemon would
			// otherwise do without, such as a site router's.
			body := map[string]any{"network": args[0], "interactive": guidedSetupEnabled(cmd, opts)}
			if gateway != "" {
				body["gateway"] = gateway
			}
			return client.Request(cmd.Context(), http.MethodPost, "/v1/networks", project, body)
		}
		var result json.RawMessage
		if !upgrade {
			result, err = join()
		}
		var apiError *connectapi.HTTPError
		needsSetup := errors.As(err, &apiError) && apiError.Code == "network_setup_required"
		if upgrade || needsSetup {
			if !guidedSetupEnabled(cmd, opts) {
				return scriptedSetupError(cmd, opts, client, project, args[0], gateway, executable, replaceApproval)
			}
			data, planErr := client.Request(cmd.Context(), http.MethodPost, setupPath(args[0], gateway), project, nil)
			if planErr != nil {
				return friendlyError(cmd, opts, project, planErr)
			}
			var plan networkPlan
			if err := json.Unmarshal(data, &plan); err != nil {
				return err
			}
			var goDocument daemonservice.GoHelperDocument
			if plan.goDaemon() {
				if goDocument, err = validateGoPlan(plan, args[0]); err != nil {
					return err
				}
				writeGoNetworkApproval(cmd.ErrOrStderr(), plan, goDocument)
			} else {
				if err := validateNetworkPlan(plan, args[0]); err != nil {
					return err
				}
				writeNetworkApproval(cmd.ErrOrStderr(), plan, peer)
			}
			replaceRequested := replaceApproval || plan.ApprovalAction == "replace"
			upgradeRequested := upgrade || plan.ApprovalAction == "upgrade"
			question := "Install the privileged helper and approve managed VPC networking for this user?"
			if !plan.ManagedGateway {
				question = "Install the privileged helper and approve this exact attachment?"
			}
			if plan.goDaemon() && goDocument.Policy == nil {
				question = "Install the privileged helper and approve this network?"
			}
			if upgradeRequested {
				question = "Upgrade the helper? Active IP attachments will disconnect; services and local ports stay running."
			} else if plan.goDaemon() && goDocument.Policy != nil && plan.ApprovalAction == "replace" {
				question = "Widen the networking policy to cover this network? Networks already joined stay connected."
			} else if replaceRequested {
				question = "Approve this updated network access? The current IP attachment will reconnect; services and local ports stay running."
			} else if plan.ApprovalAction == "add" {
				question = "Approve this network access?"
			}
			if err := confirmSetup(cmd, question); err != nil {
				return err
			}
			attempts := 30
			if plan.goDaemon() {
				if err := ensureGoNetworking(cmd, cmd.Root().Version, executable, plan.HelperConfig.AllowedUID, plan.HelperApproval, upgradeRequested, replaceRequested); err != nil {
					return pluginReplaceAdvice(err, args[0])
				}
				// systemd starts the helper after sudo returns.
				attempts = 100
			} else if err := ensureNetworking(cmd, cmd.Root().Version, executable, plan.HelperConfig, upgradeRequested, replaceRequested); err != nil {
				return err
			}
			// launchd/systemd acknowledging Start is not yet helper readiness.
			for attempt := 0; attempt < attempts; attempt++ {
				result, err = join()
				if err == nil || !errors.As(err, &apiError) || apiError.Code != "network_setup_required" {
					break
				}
				select {
				case <-cmd.Context().Done():
					return cmd.Context().Err()
				case <-time.After(100 * time.Millisecond):
				}
			}
		}
		if err != nil {
			return friendlyError(cmd, opts, project, err)
		}
		if waitTimeout > 0 {
			var joined networkDisplay
			if json.Unmarshal(result, &joined) == nil && shouldWaitForJoin(wait, noWait, joined) && joined.Mode == "peer" && (joined.Connected == nil || !*joined.Connected) {
				if hasSubnetRoutes(joined) {
					fmt.Fprintf(cmd.ErrOrStderr(), "Waiting for the VPC connection to become ready (up to %s; Ctrl+C stops waiting, not the attachment)…\n", waitTimeout)
				} else {
					fmt.Fprintf(cmd.ErrOrStderr(), "Waiting for the peer to connect (up to %s; Ctrl+C stops waiting, not the attachment)…\n", waitTimeout)
				}
				connected, ok, waitErr := waitForPeer(cmd.Context(), client, project, args[0], waitTimeout)
				if waitErr != nil {
					return waitErr
				}
				if ok {
					result = connected
				} else {
					return fmt.Errorf("network %q is still waiting for its peer after %s; the attachment remains active. Retry `datumctl connect join %s` when the peer is available, or use `datumctl connect status` to inspect it", args[0], waitTimeout, args[0])
				}
			}
		}
		return writeJSON(cmd, result)
	}}
	cmd.Flags().StringVar(&peer, "peer", "", "Connector name or public key for first-time direct IP setup")
	cmd.Flags().StringSliceVar(&routes, "routes", nil, "Approved IPv6 destinations reached through this peer (client role)")
	cmd.Flags().StringSliceVar(&advertise, "advertise-routes", nil, "Approved IPv6 destinations forwarded for this peer (router role; forwarding/NAT configured separately)")
	cmd.Flags().StringSliceVar(&tcp, "allow-tcp", nil, "Approved destination TCP ports (subnet mode: client to subnet; host mode: both directions)")
	cmd.Flags().StringSliceVar(&udp, "allow-udp", nil, "Approved destination UDP ports (subnet mode: client to subnet; host mode: both directions)")
	cmd.Flags().BoolVar(&ping, "allow-ping", false, "Permit ping (subnet mode: client to subnet; host mode: both directions)")
	cmd.Flags().StringVar(&executable, "helper-executable", "", "Explicit local helper build instead of downloading this plugin's release")
	cmd.Flags().StringVar(&gateway, "gateway", "", "Managed ConnectGateway to join through when more than one can serve the network; the daemon remembers it for later joins")
	cmd.Flags().BoolVar(&upgrade, "upgrade-helper", false, "Approve matching-helper upgrade; active IP attachments disconnect")
	cmd.Flags().BoolVar(&replaceApproval, "replace-helper-approval", false, "Replace a changed administrator approval for this network; active IP attachments disconnect")
	cmd.Flags().BoolVar(&wait, "wait", false, "Wait for the peer to connect after joining")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return immediately even if a routed peer is not connected yet")
	cmd.Flags().DurationVar(&waitTimeout, "wait-timeout", 5*time.Minute, "Maximum time to wait with --wait (for example 30s or 5m)")
	return cmd
}

func newDoctor(opts *options) *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: "Check daemon and networking-helper health without changing anything", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		project, err := project(cmd)
		if err != nil {
			return err
		}
		return runRequest(cmd, opts, true, http.MethodGet, "/v1/status", project, nil)
	}}
}
