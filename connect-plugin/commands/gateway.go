package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
)

// gatewayDetails are the details of gateway_setup_required and
// gateway_provisioning: the network, and the gateway that would be created or
// is being set up.
type gatewayDetails struct {
	Network string `json:"network"`
	Gateway string `json:"gateway"`
}

func parseGatewayDetails(raw json.RawMessage) gatewayDetails {
	var details gatewayDetails
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &details)
	}
	return details
}

// gatewayExplanation is what the user needs to know before agreeing.
const gatewayExplanation = "Connect can create one. It runs in every available location, counts against the project's gateway quota, and every device connected to the project can use it."

// codedError is an error whose text is the plugin's own and that still
// carries the daemon's response, so `--output json` reports its code.
type codedError struct {
	message string
	cause   error
}

func (e *codedError) Error() string { return e.message }
func (e *codedError) Unwrap() error { return e.cause }

// gatewaySetupError is what a join that may not ask says when the project
// has no gateway: the flag that gives consent.
func gatewaySetupError(cause error, projectID, network string, details gatewayDetails) error {
	if details.Network != "" {
		network = details.Network
	}
	return &codedError{cause: cause, message: fmt.Sprintf(
		"The project has no gateway for network %q.\n%s\nTo create it, join again with --create-gateway:\n  %s",
		network, gatewayExplanation, joinCommand(projectID, network, " --create-gateway"))}
}

// gatewayProvisioningError says the gateway is being set up and the exact
// command that continues the join.
func gatewayProvisioningError(cause error, projectID, network string, details gatewayDetails) error {
	if details.Network != "" {
		network = details.Network
	}
	what := "The gateway"
	if details.Gateway != "" {
		what = "Gateway " + details.Gateway
	}
	return &codedError{cause: cause, message: fmt.Sprintf(
		"%s for network %q is being set up. This can take a few minutes.\nRun the same command again to continue where it left off:\n  %s",
		what, network, joinCommand(projectID, network, ""))}
}

// joinCommand is the command that joins network in the project, with extra
// flags.
func joinCommand(projectID, network, extra string) string {
	command := "datumctl connect join " + shellArg(network) + extra
	if projectID != "" && projectID != currentProject() {
		command += fmt.Sprintf(" --project %q", projectID)
	}
	return command
}

// confirmGatewayCreation explains what creating the gateway means and asks
// the user to agree; the answer defaults to no. It is used only where the
// join may prompt.
func confirmGatewayCreation(cmd *cobra.Command, network, gateway string) error {
	if gateway == "" {
		gateway = network
	}
	out := cmd.ErrOrStderr()
	fmt.Fprintf(out, "\nThe project has no gateway for network %q, so devices cannot connect to it yet.\n", network)
	fmt.Fprintln(out, gatewayExplanation)
	fmt.Fprintln(out, "Leaving the network later does not delete it.")
	if err := confirmSetup(cmd, fmt.Sprintf("Create gateway %q?", gateway)); err != nil {
		return fmt.Errorf("gateway not created; nothing was changed")
	}
	return nil
}

// gatewayWaitRetry is the pause before a join is sent again after the daemon
// answered gateway_provisioning. The daemon holds each join open while the
// gateway comes up, so this only keeps a daemon that answers at once from
// being asked in a tight loop.
var gatewayWaitRetry = 2 * time.Second

// waitForGateway keeps a join going while the gateway it attaches through is
// being set up. The daemon's join is idempotent and waits for the gateway
// for as long as its own budget allows; when that runs out it answers
// gateway_provisioning, and the join is sent again. The wait ends when the
// join succeeds, fails for any other reason, which includes a gateway that
// reports it cannot run, when waitTimeout passes (zero means no limit), or
// when the user interrupts. The last two return an error that says how to
// continue. result and err are the outcome of the join already made.
func waitForGateway(cmd *cobra.Command, join func(context.Context) (json.RawMessage, error), result json.RawMessage, err error, projectID, network string, waitTimeout time.Duration) (json.RawMessage, error) {
	var apiError *connectapi.HTTPError
	if !errors.As(err, &apiError) || apiError.Code != "gateway_provisioning" {
		return result, err
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if waitTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, waitTimeout)
		defer cancel()
	}
	details := parseGatewayDetails(apiError.Details)
	if details.Network != "" {
		network = details.Network
	}
	what := "The gateway"
	if details.Gateway != "" {
		what = "Gateway " + details.Gateway
	}
	// One line when the wait starts. The daemon reports nothing finer while
	// it waits, so there is no other state change to show.
	fmt.Fprintf(cmd.ErrOrStderr(), "%s for network %q is being set up. Waiting for it to become ready; this can take a few minutes. Press Ctrl-C to stop.\n", what, network)
	for {
		select {
		case <-ctx.Done():
		case <-time.After(gatewayWaitRetry):
		}
		if ctx.Err() == nil {
			result, err = join(ctx)
			if errors.As(err, &apiError) && apiError.Code == "gateway_provisioning" {
				continue
			}
		}
		if ctx.Err() == nil {
			return result, err
		}
		reason := "interrupted"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = fmt.Sprintf("stopped waiting after %s", waitTimeout)
		}
		return nil, &codedError{cause: apiError, message: fmt.Sprintf(
			"%s for network %q is still being set up (%s).\nRun the same command again to continue where it left off:\n  %s",
			what, network, reason, joinCommand(projectID, network, ""))}
	}
}
