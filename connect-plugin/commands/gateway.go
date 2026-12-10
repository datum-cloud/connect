package commands

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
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
