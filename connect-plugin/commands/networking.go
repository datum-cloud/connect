package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
	"go.datum.net/datumctl-plugins/connect/internal/daemonservice"
)

var (
	ensureGoNetworking    = daemonservice.EnsureGoNetworking
	goHelperManualCommand = daemonservice.GoHelperManualCommand
)

// networkPlan is the daemon's setup plan for joining a network: what it
// asks the administrator to approve.
type networkPlan struct {
	Network         string   `json:"network"`
	Gateway         string   `json:"gateway_resource"`
	ApprovalAction  string   `json:"approval_action"`
	ApprovalChanges []string `json:"approval_changes"`
	HelperConfig    struct {
		AllowedUID uint32 `json:"allowed_uid"`
	} `json:"helper_config"`
	// HelperApproval is the approval document for the network helper,
	// which `connect-network-helper approve` reads.
	HelperApproval json.RawMessage `json:"helper_approval,omitempty"`
	Binding        struct {
		Interface string   `json:"interface_name"`
		Routes    []string `json:"routes"`
	} `json:"binding"`
}

// joinPollInterval is the wait between joins after a setup, and
// planRereadEvery is how many polls pass between reads of the setup plan.
var joinPollInterval = 100 * time.Millisecond

const planRereadEvery = 10

// daemonJoinRefusedWait is the longest the daemon keeps waiting, after its
// ordinary wait, while the gateway only asks it to wait, as
// Options.JoinRefusedWait in the daemon module says (2 minutes).
const daemonJoinRefusedWait = 2 * time.Minute

// defaultJoinRequestTimeout covers the daemon's join budget, then its longer
// wait, and 30 seconds of margin.
const defaultJoinRequestTimeout = daemonJoinBudget + daemonJoinRefusedWait + 30*time.Second

// daemonJoinBudget is the longest the daemon's join takes, as
// binding.DefaultJoinBudget in the daemon module says. It must stay well
// under defaultJoinRequestTimeout, or this client gives up before the daemon
// can answer gateway_provisioning.
const daemonJoinBudget = 200 * time.Second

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

// validateGoPlan checks the daemon's plan before anything is shown or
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

// writeHostDNSNote says, on macOS, that the helper does not set up the
// host's resolver for the private DNS names it approves.
func writeHostDNSNote(out io.Writer) {
	if platform == "darwin" {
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

// scriptedSetupError is what a join that may not prompt says when the
// network helper needs an approval: the exact command an administrator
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
	if json.Unmarshal(data, &plan) != nil {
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

// joinLong and joinExample are the join command's help.
const (
	joinLong    = "Join NETWORK, a project network. The daemon uses this device's ConnectNetworkBinding for the network, whatever its name, or creates one through the project's managed gateway, and attaches through the gateway the binding names. When more than one managed gateway can serve the network, choose one with --gateway; the daemon remembers the choice for later joins of the network.\n\nWhen the project has no managed gateway for the network, join can create one, with your consent. An interactive join explains what that means and asks; a script passes --create-gateway, which creates one ConnectGateway for the network, named after it, and has no effect when a gateway exists. The gateway runs in every available location. It counts against the project's gateway quota, and every device connected to the project can use it. Leaving the network does not delete it; delete it yourself with datumctl delete connectgateway NAME. A new gateway can take a few minutes to come up: join waits until it is ready and prints when it is still being set up. It stops when the join succeeds, on any other error, when you press Ctrl-C, or when --wait-timeout passes. Without --wait-timeout, a join whose standard input is not a terminal stops after 15 minutes and one reading from a terminal has no limit; --wait-timeout 0 removes the limit. Ctrl-C and the timeout exit with status 1. Then run the same command again to continue where it left off.\n\nWhen the gateway runs in several locations, join measures the connection time to each ready location with a short TCP connect to its gateway address, which sends no credentials, and asks to be served from the fastest. This happens at join: a device that moves is served from the nearest location the next time it joins. When join cannot measure, the platform chooses the location.\n\nThe first join asks for administrator approval of a networking policy for your user that covers that network's assigned addresses and routes, and nothing else. Later joins of networks inside that policy do not prompt. A network outside the policy asks again, for the policy widened by that network's ranges; approving it keeps the networks joined already. A network that makes this device a site router for its LAN asks for an approval of its own. Site routing is never covered by the policy.\n\nJoined networks reconnect when the daemon or project resumes. Scripts never prompt or elevate: when an approval is needed, they print the exact command for an administrator to run."
	joinExample = "  datumctl connect join NETWORK\n  datumctl connect join NETWORK --gateway GATEWAY\n  datumctl connect join NETWORK --create-gateway"
)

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

func newJoin(opts *options) *cobra.Command {
	var executable, gateway string
	var upgrade, replaceApproval, createGateway bool
	var waitTimeout time.Duration
	cmd := &cobra.Command{Use: "join NETWORK", Short: "Join a project VPC network", Long: joinLong, Example: joinExample, Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if handled, err := prepareProject(cmd, opts); handled || err != nil {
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
		// The join, from its first request, ends when --wait-timeout passes.
		// Signals are captured only while a request waits on the daemon (see
		// captureSignals), so Ctrl-C at a prompt or during the helper install
		// ends the process as usual.
		joinCtx := cmd.Context()
		limit := joinWaitLimit(cmd, waitTimeout)
		if limit > 0 {
			var cancel context.CancelFunc
			joinCtx, cancel = context.WithTimeout(joinCtx, limit)
			defer cancel()
		}
		joinWith := func(ctx context.Context) (json.RawMessage, error) {
			// An interactive join is told about an approval the daemon would
			// otherwise do without, such as a site router's.
			body := map[string]any{"network": args[0], "interactive": guidedSetupEnabled(cmd, opts)}
			if gateway != "" {
				body["gateway"] = gateway
			}
			if createGateway {
				body["create_gateway"] = true
			}
			requestCtx, stop := captureSignals(ctx)
			defer stop()
			result, err := client.Request(requestCtx, http.MethodPost, "/v1/networks", project, body)
			if err != nil && requestCtx.Err() != nil && ctx.Err() == nil {
				err = &interruptedError{err}
			}
			return result, err
		}
		join := func() (json.RawMessage, error) { return joinWith(joinCtx) }
		// The clock for the elapsed time in progress lines starts with the
		// join, not with the first answer.
		waiting := &gatewayWait{started: time.Now()}
		wait := func(result json.RawMessage, err error) (json.RawMessage, error) {
			if cutOff(joinCtx, err) {
				return nil, joinStopped(joinCtx, err, project, args[0], limit)
			}
			return waitForGateway(cmd, joinCtx, joinWith, result, err, project, args[0], limit, waiting)
		}
		var result json.RawMessage
		if !upgrade {
			result, err = join()
		}
		var apiError *connectapi.HTTPError
		if errors.As(err, &apiError) && apiError.Code == "gateway_setup_required" && !createGateway && guidedSetupEnabled(cmd, opts) {
			// The project has no gateway for the network. Only a terminal
			// the user is at may ask: a script gets the error that names
			// --create-gateway, below.
			details := parseGatewayDetails(apiError.Details)
			if askErr := confirmGatewayCreation(cmd, args[0], details.Gateway); askErr != nil {
				return askErr
			}
			createGateway = true
			// The daemon holds the create request open for a few seconds
			// before it answers, so say now what happens next.
			name := details.Gateway
			if name == "" {
				name = args[0]
			}
			waiting.announce(cmd, fmt.Sprintf("Creating gateway %q for network %q. It is being set up and can take a few minutes. Press Ctrl-C to stop; running the same command again continues.", name, args[0]))
			result, err = join()
		}
		// A new gateway answers gateway_provisioning before anything else,
		// and the setup the join needs, if any, is answered after the wait.
		result, err = wait(result, err)
		var waited *codedError
		if errors.As(err, &waited) {
			return err
		}
		needsSetup := errors.As(err, &apiError) && apiError.Code == "network_setup_required"
		if upgrade || needsSetup {
			if !guidedSetupEnabled(cmd, opts) {
				return scriptedSetupError(cmd, opts, client, project, args[0], gateway, executable, replaceApproval)
			}
			// readPlan asks the daemon what the helper must be approved
			// for now. The control plane can change a network's plan, such
			// as by adding private DNS, between two joins.
			readPlan := func() (networkPlan, daemonservice.GoHelperDocument, error) {
				var plan networkPlan
				data, planErr := client.Request(cmd.Context(), http.MethodPost, setupPath(args[0], gateway), project, nil)
				if planErr != nil {
					return plan, daemonservice.GoHelperDocument{}, friendlyError(cmd, opts, project, planErr)
				}
				if err := json.Unmarshal(data, &plan); err != nil {
					return plan, daemonservice.GoHelperDocument{}, err
				}
				document, planErr := validateGoPlan(plan, args[0])
				return plan, document, planErr
			}
			approve := func(plan networkPlan, document daemonservice.GoHelperDocument, first bool) error {
				writeGoNetworkApproval(cmd.ErrOrStderr(), plan, document)
				replaceRequested := (first && replaceApproval) || plan.ApprovalAction == "replace"
				upgradeRequested := (first && upgrade) || plan.ApprovalAction == "upgrade"
				question := "Install the privileged helper and approve this network?"
				if document.Policy != nil {
					question = "Install the privileged helper and approve managed VPC networking for this user?"
				}
				if upgradeRequested {
					question = "Upgrade the helper? Active IP attachments will disconnect."
				} else if document.Policy != nil && plan.ApprovalAction == "replace" {
					question = "Widen the networking policy to cover this network? Networks already joined stay connected."
				} else if replaceRequested {
					question = "Approve this updated network access? The current IP attachment will reconnect."
				} else if plan.ApprovalAction == "add" {
					question = "Approve this network access?"
				}
				if err := confirmSetup(cmd, question); err != nil {
					return err
				}
				if err := ensureGoNetworking(cmd, cmd.Root().Version, executable, plan.HelperConfig.AllowedUID, plan.HelperApproval, upgradeRequested, replaceRequested); err != nil {
					return pluginReplaceAdvice(err, args[0])
				}
				return nil
			}
			plan, document, planErr := readPlan()
			if planErr != nil {
				return planErr
			}
			if err := approve(plan, document, true); err != nil {
				return err
			}
			// The service manager acknowledging a start is not yet helper
			// readiness, and systemd starts the helper after sudo returns.
			// A join that still needs setup is also what the daemon answers
			// when the plan changed after the approval. That is told apart
			// by the plan: the same approval means the helper is not ready,
			// a different one is shown and approved once more. This happens
			// at most once, so a plan that keeps changing is an error.
			widened := false
			for attempt := 0; attempt < 100; attempt++ {
				result, err = join()
				if err == nil || !errors.As(err, &apiError) || apiError.Code != "network_setup_required" {
					break
				}
				// The setup endpoint is read after the first 409 and then
				// every planRereadEvery polls, not on every one. Only a
				// plan that adds to or replaces what the helper holds is a
				// widened approval: while the helper cannot be inspected
				// the daemon proposes an install, which is not.
				if !widened && attempt%planRereadEvery == 0 {
					next, nextDocument, nextErr := readPlan()
					if nextErr == nil && (next.ApprovalAction == "replace" || next.ApprovalAction == "add") && !bytes.Equal(next.HelperApproval, plan.HelperApproval) {
						widened = true
						if err := approve(next, nextDocument, false); err != nil {
							return err
						}
						attempt = 0
						continue
					}
				}
				select {
				case <-cmd.Context().Done():
					return cmd.Context().Err()
				case <-time.After(joinPollInterval):
				}
			}
		}
		// The joins after a setup can still find the gateway being set up.
		result, err = wait(result, err)
		if errors.As(err, &waited) {
			return err
		}
		if err != nil {
			return friendlyError(cmd, opts, project, err)
		}
		return writeJSON(cmd, result)
	}}
	cmd.Flags().StringVar(&executable, "helper-executable", "", "Explicit local helper build instead of downloading this plugin's release")
	cmd.Flags().StringVar(&gateway, "gateway", "", "Managed ConnectGateway to join through when more than one can serve the network; the daemon remembers it for later joins")
	cmd.Flags().BoolVar(&createGateway, "create-gateway", false, "Create a gateway for the network if the project has none; it runs in every available location, counts against the project's gateway quota, and every device in the project can use it. Has no effect when a gateway exists")
	cmd.Flags().DurationVar(&waitTimeout, "wait-timeout", 0, "Longest the whole join may take, from its first request and including any approval prompt, such as 10m; 0 means no limit. Without this flag the limit is 15m when standard input is not a terminal and none when it is. On timeout or Ctrl-C join exits with status 1; run the same command again to continue")
	cmd.Flags().BoolVar(&upgrade, "upgrade-helper", false, "Approve matching-helper upgrade; active IP attachments disconnect")
	cmd.Flags().BoolVar(&replaceApproval, "replace-helper-approval", false, "Replace a changed administrator approval for this network; active IP attachments disconnect")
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
