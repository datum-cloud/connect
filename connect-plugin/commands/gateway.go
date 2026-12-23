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
	// Progress counts the gateway's placements, one per location; the daemon
	// leaves it out when it could not list them.
	Progress *gatewayProgress `json:"progress,omitempty"`
}

// gatewayProgress is how many of a gateway's locations exist and are ready.
type gatewayProgress struct {
	Matched int `json:"matched"`
	Ready   int `json:"ready"`
}

// gatewayWait is the state of one join's wait for a gateway: whether the
// "being set up" line is printed already, when the wait started, and the
// last progress shown.
type gatewayWait struct {
	announced bool
	started   time.Time
	shown     gatewayProgress
}

// announce prints the one line that says the gateway is being set up, unless
// it is printed already.
func (g *gatewayWait) announce(cmd *cobra.Command, line string) {
	if g.started.IsZero() {
		g.started = time.Now()
	}
	if g.announced {
		return
	}
	g.announced = true
	fmt.Fprintln(cmd.ErrOrStderr(), line)
}

// progress prints a line with the elapsed time when the counts differ from
// the last ones shown.
func (g *gatewayWait) progress(cmd *cobra.Command, p *gatewayProgress) {
	if p == nil || p.Matched == 0 || *p == g.shown {
		return
	}
	g.shown = *p
	elapsed := time.Since(g.started).Round(time.Second)
	fmt.Fprintf(cmd.ErrOrStderr(), "  [%d:%02d] %d of %d locations ready\n", int(elapsed.Minutes()), int(elapsed.Seconds())%60, p.Ready, p.Matched)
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
// answered gateway_provisioning. The daemon holds each join open for a few
// seconds while the gateway comes up, so this only keeps a daemon that
// answers at once from being asked in a tight loop.
var gatewayWaitRetry = 2 * time.Second

// captureSignals makes an interrupt or a terminate signal end the returned
// context instead of the process. It is installed only while join waits on
// the daemon, never at a prompt or during the helper's install, where the
// default behavior, ending the process at once, is what the user wants.
var captureSignals = func(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
}

// interruptedError is a daemon request that ended because the user
// interrupted it.
type interruptedError struct{ error }

func (e *interruptedError) Unwrap() error { return e.error }

// cutOff reports whether err is a request that ended because ctx did. A
// request cut off by a context ends in the HTTP client with the context's
// cause, which for a signal is "interrupt signal received" and is not
// context.Canceled, so the error alone does not tell. A transport error
// while ctx is done is ours; so is one the request wrapped as interrupted.
func cutOff(ctx context.Context, err error) bool {
	var interrupted *interruptedError
	var transport *connectapi.TransportError
	switch {
	case err == nil:
		return false
	case errors.As(err, &interrupted):
		return true
	case ctx.Err() == nil:
		return false
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &transport)
}

// defaultScriptWaitLimit is how long a join whose standard input is not a terminal
// waits when --wait-timeout is not given, so a gateway that never becomes
// ready cannot hang a script or CI job.
var defaultScriptWaitLimit = 15 * time.Minute

// joinWaitLimit is the longest the whole join may take; 0 means no limit. An
// explicit --wait-timeout always wins. Without it a terminal has no limit,
// because the user can press Ctrl-C, and anything else gets
// defaultScriptWaitLimit.
func joinWaitLimit(cmd *cobra.Command, flag time.Duration) time.Duration {
	if cmd.Flags().Changed("wait-timeout") {
		return flag
	}
	if interactiveTerminal(cmd) {
		return 0
	}
	return defaultScriptWaitLimit
}

// waitLimitReason says why a join stopped when its limit passed. It names the
// wait, that the gateway may still become ready, and the flag that sets the
// limit.
func waitLimitReason(waitTimeout time.Duration) string {
	return fmt.Sprintf("stopped waiting after %s; the gateway may still become ready, and --wait-timeout sets how long join waits", waitTimeout)
}

// waitForGateway keeps a join going while the gateway it attaches through is
// being set up. The daemon's join is idempotent and waits for the gateway
// for a few seconds; then it answers gateway_provisioning, with the count of
// ready locations, and the join is sent again. It returns at once when
// err is not that answer. Otherwise it returns the first other outcome of
// the join, success or any other error, as it is, so the caller handles it
// the same way as one that came without a wait. It stops with an error that
// says how to continue when ctx ends, by the user's interrupt or by
// --wait-timeout, while the last answer was gateway_provisioning or the
// call itself was cancelled. result and err are the outcome of the join
// already made.
func waitForGateway(cmd *cobra.Command, ctx context.Context, join func(context.Context) (json.RawMessage, error), result json.RawMessage, err error, projectID, network string, waitTimeout time.Duration, wait *gatewayWait) (json.RawMessage, error) {
	var apiError *connectapi.HTTPError
	if !errors.As(err, &apiError) || apiError.Code != "gateway_provisioning" {
		return result, err
	}
	provisioning := apiError
	ctx, stop := captureSignals(ctx)
	defer stop()
	details := parseGatewayDetails(provisioning.Details)
	if details.Network != "" {
		network = details.Network
	}
	what := "The gateway"
	if details.Gateway != "" {
		what = "Gateway " + details.Gateway
	}
	stopped := func() (json.RawMessage, error) {
		reason := "interrupted"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			reason = waitLimitReason(waitTimeout)
		}
		return nil, &codedError{cause: provisioning, message: fmt.Sprintf(
			"%s for network %q is still being set up (%s).\nRun the same command again to continue where it left off:\n  %s",
			what, network, reason, joinCommand(projectID, network, ""))}
	}
	// The line that says the gateway is being set up, unless the join printed
	// it already, then a line whenever the counts change.
	wait.announce(cmd, fmt.Sprintf("%s for network %q is being set up. Waiting for it to become ready; this can take a few minutes. Press Ctrl-C to stop.", what, network))
	wait.progress(cmd, details.Progress)
	for {
		select {
		case <-ctx.Done():
			return stopped()
		case <-time.After(gatewayWaitRetry):
		}
		result, err = join(ctx)
		if errors.As(err, &apiError) && apiError.Code == "gateway_provisioning" {
			provisioning = apiError
			if ctx.Err() != nil {
				return stopped()
			}
			wait.progress(cmd, parseGatewayDetails(apiError.Details).Progress)
			continue
		}
		if cutOff(ctx, err) {
			return stopped()
		}
		return result, err
	}
}

// joinStopped is the error for a join whose own request was cut off because
// ctx ended, by the user's interrupt or by --wait-timeout, before the daemon
// answered. It says how to continue.
func joinStopped(ctx context.Context, cause error, projectID, network string, waitTimeout time.Duration) error {
	reason := "interrupted"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		reason = waitLimitReason(waitTimeout)
	}
	return &codedError{cause: cause, message: fmt.Sprintf(
		"The join did not finish (%s).\nRun the same command again to continue where it left off:\n  %s",
		reason, joinCommand(projectID, network, ""))}
}
