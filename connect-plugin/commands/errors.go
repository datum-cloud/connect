package commands

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
	"go.datum.net/datumctl/plugin"
)

// quotaResource names, in plain words, the kind of resource a quota message
// is about: the last element of the request path the daemon quotes, without
// the path itself.
func quotaResource(message string) string {
	_, rest, ok := strings.Cut(message, "quota exceeded for ")
	if !ok {
		return "a resource"
	}
	path, _, _ := strings.Cut(rest, ";")
	fields := strings.Fields(path)
	if len(fields) == 0 {
		return "a resource"
	}
	kind := fields[0][strings.LastIndex(fields[0], "/")+1:]
	switch kind {
	case "":
		return "a resource"
	case "connectnetworkbindings":
		return "network bindings"
	case "connectgateways":
		return "gateways"
	case "connectors":
		return "Connectors"
	}
	return kind
}

// currentProject is the project of the datumctl context, or empty.
func currentProject() string { return strings.TrimSpace(plugin.Context().Project) }

func setupCommand(project string) string {
	if project == "" || project == currentProject() {
		return "datumctl connect up"
	}
	return fmt.Sprintf("datumctl connect up --project %q", project)
}

func friendlyError(cmd *cobra.Command, opts *options, projectID string, err error) error {
	var transport *connectapi.TransportError
	if errors.As(err, &transport) {
		if transport.Timeout {
			return fmt.Errorf("the Connect daemon did not respond in time. The operation may still be running.\nCheck: datumctl connect status --project %q\nRetry with --verbose for connection diagnostics", projectID)
		}
		return fmt.Errorf("cannot reach the Connect daemon at %s.\nCheck: datumctl connect daemon status\nIf stopped: datumctl connect daemon start\nIf not installed: datumctl connect daemon install\nRetry with --verbose for connection diagnostics", transport.URL)
	}
	var response *connectapi.HTTPError
	if !errors.As(err, &response) {
		return err
	}
	if opts.verbose {
		fmt.Fprintf(cmd.ErrOrStderr(), "connect: %v\n", response)
	}
	switch response.Code {
	case "network_not_found":
		return fmt.Errorf("%s\nCheck: datumctl get networks --project %q", strings.TrimSpace(response.Message), projectID)
	case "gateway_conflict":
		// The conflict already includes its recovery step: the leave that
		// frees the choice. Verbose mode still emits HTTP status and the
		// request ID above.
		return errors.New(strings.TrimSpace(response.Message))
	case "project_not_configured", "credentials_required":
		return fmt.Errorf("Connect is not set up for project %q.\n\nConnect this device first:\n  %s\n\nIf you have not signed in, run `datumctl login`, then run the command above through datumctl.\nFor unattended servers, you can supply --credentials-file PATH with a connector or service-account credential instead.\nRun `datumctl connect up --help` for details", projectID, setupCommand(projectID))
	case "gateway_required", "gateway_not_found":
		// The message names the gateways that can serve the network and the
		// --gateway flag that chooses one.
		return fmt.Errorf("%s\nList them: datumctl get connectgateways --project %q", strings.TrimSpace(response.Message), projectID)
	case "gateway_setup_required":
		// Only a join that may not prompt, or a setup plan, gets here: a
		// guided join asks for consent itself.
		return gatewaySetupError(response, projectID, "", parseGatewayDetails(response.Details))
	case "gateway_provisioning":
		return gatewayProvisioningError(response, projectID, "", parseGatewayDetails(response.Details))
	case "quota_exceeded":
		if strings.Contains(response.Message, "connectgateways") {
			return &codedError{cause: response, message: fmt.Sprintf(
				"Project %q has reached its gateway limit, so Connect could not create a gateway.\nDelete a gateway you no longer use (datumctl delete connectgateway NAME --project %q), or ask for a higher limit.\nList them: datumctl get connectgateways --project %q",
				projectID, projectID, projectID)}
		}
		return &codedError{cause: response, message: fmt.Sprintf(
			"Project %q has reached its quota limit for %s.\nDelete ones you no longer use, or ask for a higher limit.",
			projectID, quotaResource(response.Message))}
	case "project_down":
		return fmt.Errorf("Connect is down for project %q.\nRun: %s", projectID, setupCommand(projectID))
	}
	switch response.StatusCode {
	case http.StatusUnauthorized:
		return fmt.Errorf("the local Connect daemon did not accept your token. This is local daemon authentication, not your Datum cloud login.\nSupply a valid token with --token-file PATH or DATUM_CONNECT_TOKEN. Retry with --verbose for diagnostics")
	case http.StatusForbidden:
		return fmt.Errorf("your local daemon token does not permit this operation for project %q.\nAsk the daemon administrator for a token with the required project and operation scope.\nRetry with --verbose for diagnostics", projectID)
	default:
		return fmt.Errorf("%s\nRetry with --verbose for diagnostics", strings.TrimSpace(response.Message))
	}
}
