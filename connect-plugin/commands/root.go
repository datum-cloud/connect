// Package commands contains the daemon-backed Datum Connect CLI commands.
package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
	"go.datum.net/datumctl-plugins/connect/internal/daemonservice"
	"go.datum.net/datumctl-plugins/connect/internal/output"
	"go.datum.net/datumctl-plugins/connect/internal/state"
)

type options struct {
	baseURL     string
	tokenFile   string
	timeout     time.Duration
	verbose     bool
	serviceGate func(*cobra.Command, string) error
}

// Add installs the daemon-backed commands on the plugin root.
func Add(root *cobra.Command) {
	opts := &options{}
	opts.serviceGate = runConnectServiceGate
	previousPreRun := root.PersistentPreRunE
	previousPreRunPlain := root.PersistentPreRun
	root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		// Before anything else, so no command reaches a daemon, a service
		// manager or the network where the daemon does not run.
		if !platformGateExempt(cmd) {
			if err := UnsupportedPlatform(platform); err != nil {
				return err
			}
		}
		format, _ := cmd.Flags().GetString("output")
		if format != "table" && format != "json" && format != "yaml" {
			return fmt.Errorf("unsupported output format %q (use table, json, or yaml)", format)
		}
		if previousPreRun != nil {
			if err := previousPreRun(cmd, args); err != nil {
				return err
			}
		}
		if previousPreRunPlain != nil {
			previousPreRunPlain(cmd, args)
		}
		if connectServiceGateRequired(cmd) {
			projectID, _ := cmd.Flags().GetString("project")
			return opts.serviceGate(cmd, strings.TrimSpace(projectID))
		}
		return nil
	}
	root.PersistentFlags().StringVar(&opts.baseURL, "daemon-url", connectapi.DefaultBaseURL, "Datum Connect daemon URL")
	root.PersistentFlags().StringVar(&opts.tokenFile, "token-file", "", "File containing a daemon bearer token")
	root.PersistentFlags().DurationVar(&opts.timeout, "timeout", 30*time.Second, "Daemon request timeout")
	root.PersistentFlags().BoolVarP(&opts.verbose, "verbose", "v", false, "Print request timing and connectivity diagnostics (never tokens or bodies)")

	root.AddCommand(newHealth(opts))
	root.AddCommand(newStatus(opts))
	root.AddCommand(newUp(opts))
	root.AddCommand(newDown(opts))
	root.AddCommand(newJoin(opts))
	root.AddCommand(newDoctor(opts))
	root.AddCommand(newLeave(opts))
	root.AddCommand(newDaemon())
	root.AddCommand(daemonservice.BootstrapCommand())
}

func project(cmd *cobra.Command) (string, error) {
	p, err := cmd.Flags().GetString("project")
	if err != nil {
		return "", err
	}
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("choose a project with --project PROJECT or your datumctl context.\nExample: datumctl connect %s --project PROJECT", cmd.Name())
	}
	return p, nil
}

func (o *options) client(cmd *cobra.Command, auth bool) (*connectapi.Client, error) {
	token := ""
	if auth {
		var err error
		token, err = resolveToken(cmd, o.tokenFile)
		if err != nil {
			return nil, err
		}
	}
	client, err := connectapi.New(o.baseURL, token, o.timeout)
	if err == nil && o.verbose {
		client.SetDiagnostics(cmd.ErrOrStderr())
	}
	return client, err
}

func resolveToken(cmd *cobra.Command, explicit string) (string, error) {
	if explicit != "" {
		return readToken(explicit)
	}
	if token := strings.TrimSpace(os.Getenv("DATUM_CONNECT_TOKEN")); token != "" {
		return token, nil
	}
	// The setup token is a privileged local credential. Only an interactive
	// terminal gets the convenience fallback; automation must explicitly pass
	// --token-file or DATUM_CONNECT_TOKEN.
	if interactiveTerminal(cmd) {
		token, err := readToken(state.SetupTokenPath())
		if err != nil && errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("local Connect daemon setup is unavailable.\nIf not installed: datumctl connect daemon install\nThen run: datumctl connect daemon start")
		}
		return token, err
	}
	return "", fmt.Errorf("local daemon authentication required for automation.\nSupply a scoped daemon token with --token-file PATH or DATUM_CONNECT_TOKEN.\nThis authorizes access to the local daemon, not your Datum cloud account.\nThe privileged setup token is loaded automatically only in an interactive terminal")
}

func readToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read daemon token %s: %w", path, err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("daemon token file %s is empty", path)
	}
	return token, nil
}

func runRequest(cmd *cobra.Command, opts *options, auth bool, method, path, projectID string, body any) error {
	client, err := opts.client(cmd, auth)
	if err != nil {
		return err
	}
	result, err := client.Request(cmd.Context(), method, path, projectID, body)
	if err != nil {
		if projectID == "" {
			projectID, _ = cmd.Flags().GetString("project")
		}
		return friendlyError(cmd, opts, projectID, err)
	}
	return writeJSON(cmd, result)
}

func writeJSON(cmd *cobra.Command, data json.RawMessage) error {
	outputFormat, _ := cmd.Flags().GetString("output")
	switch outputFormat {
	case "json":
		_, err := fmt.Fprintln(cmd.OutOrStdout(), string(data))
		return err
	case "yaml":
		converted, err := output.ConvertJSONToYAML(data)
		if err != nil {
			return fmt.Errorf("convert daemon response to YAML: %w", err)
		}
		_, err = cmd.OutOrStdout().Write(converted)
		return err
	case "table":
		return writeHuman(cmd, data)
	default:
		return fmt.Errorf("unsupported output format %q (use table, json, or yaml)", outputFormat)
	}
}

func newHealth(opts *options) *cobra.Command {
	return &cobra.Command{Use: "health", Short: "Check whether the local Connect daemon is reachable", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return runRequest(cmd, opts, false, http.MethodGet, "/v1/health", "", nil)
	}}
}

func newStatus(opts *options) *cobra.Command {
	return &cobra.Command{Use: "status", Short: "Show your Connector and the networks it joined", Long: "Show whether Connect is running for your project and the state of each\nnetwork this device joined. Use --output json for automation.", Example: "  datumctl connect status\n  datumctl connect --project PROJECT status --output json", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		p, err := project(cmd)
		if err != nil {
			return err
		}
		return runRequest(cmd, opts, true, http.MethodGet, "/v1/status", p, nil)
	}}
}

// upRequestOptions returns opts with the timeout up needs: on a project where
// Connect was just enabled the daemon waits for the connector class, then
// for the Connector, so the default timeout would end the request first. It
// follows join's rule, so an explicit --timeout stays authoritative.
func upRequestOptions(cmd *cobra.Command, opts *options) *options {
	upOpts := *opts
	upOpts.timeout = joinRequestTimeout(cmd, opts)
	return &upOpts
}

func newUp(opts *options) *cobra.Command {
	var credentialsFile string
	var auth string
	var name string
	cmd := &cobra.Command{Use: "up", Short: "Connect this device to your project", Long: upLong, Example: upExample, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if auth != "auto" && auth != "oidc" && auth != "stored" {
			return fmt.Errorf("--auth must be auto, oidc, or stored")
		}
		if credentialsFile != "" && auth != "auto" {
			return fmt.Errorf("--credentials-file cannot be combined with --auth %s", auth)
		}
		if name != "" && !validDeviceName(name) {
			return fmt.Errorf("--name must contain 1–63 lowercase letters, digits, or hyphens, and start and end with a letter or digit")
		}
		p, err := project(cmd)
		if err != nil {
			if guidedSetupEnabled(cmd, opts) && credentialsFile == "" && auth != "stored" {
				return hostSetup(cmd, strings.TrimSpace(os.Getenv("DATUM_SESSION")) == "")
			}
			return err
		}
		body := map[string]any{"project": p, "name_hint": deviceNameHint()}
		if name != "" {
			body["name"] = name
		}
		if err := addUpAuthentication(body, auth, credentialsFile); err != nil {
			if guidedSetupEnabled(cmd, opts) && auth == "oidc" && strings.TrimSpace(os.Getenv("DATUM_SESSION")) == "" {
				return hostSetup(cmd, true)
			}
			return err
		}
		if credentialsFile != "" {
			abs, err := filepath.Abs(credentialsFile)
			if err != nil {
				return fmt.Errorf("credentials file: %w", err)
			}
			if info, err := os.Stat(abs); err != nil {
				return fmt.Errorf("credentials file: %w", err)
			} else if info.IsDir() {
				return fmt.Errorf("credentials file %s is a directory", abs)
			}
			body["credentials_file"] = abs
		}
		if err := ensureDaemonForUp(cmd, opts); err != nil {
			return err
		}
		client, err := upRequestOptions(cmd, opts).client(cmd, true)
		if err != nil {
			return err
		}
		result, err := client.Request(cmd.Context(), http.MethodPost, "/v1/up", "", body)
		if err != nil {
			var response *connectapi.HTTPError
			if errors.As(err, &response) && response.Code == "credentials_required" && guidedSetupEnabled(cmd, opts) && credentialsFile == "" && auth != "stored" {
				return hostSetup(cmd, true)
			}
			return friendlyError(cmd, opts, p, err)
		}
		return writeJSON(cmd, result)
	}}
	cmd.Flags().StringVar(&credentialsFile, "credentials-file", "", "OAuth refresh-token or service-account JSON file")
	cmd.Flags().StringVar(&auth, "auth", "auto", "Authentication source: auto (reuse saved, otherwise datumctl), oidc (replace with current session), or stored (reuse only)")
	cmd.Flags().StringVar(&name, "name", "", "Unique device name for first enrollment (default: hostname); existing device names are preserved")
	return cmd
}

// upLong and upExample are the up command's help.
const (
	upLong    = "Connect this device to your project and reconnect the networks it joined.\nIn an interactive user terminal, up starts your local daemon and asks before\ninstalling a background service. It offers datumctl login and context selection\nwhen needed.\n\nBy default, up reuses saved credentials. On first setup, it uses your named\ndatumctl login session and your user permissions. The daemon pins that session;\nchanging your current datumctl context does not silently switch its identity.\nPrivate refresh credentials stay with datumctl. If the session expires, log in\nagain to the same named session before reconnecting.\n\nUse --name to choose a unique device name on first enrollment. Existing names\nare preserved. Use --auth oidc to explicitly replace saved authorization, or\n--auth stored to reuse it. Scripts, JSON/YAML output, explicit tokens and custom\ndaemon URLs require explicit setup; they never prompt.\nFor unattended servers, use --credentials-file to import private service-account\nor Connector credential JSON instead."
	upExample = "  datumctl connect up\n  datumctl connect up --name my-laptop\n  datumctl connect up --auth oidc\n  datumctl connect up --auth stored\n  datumctl connect up --credentials-file /path/to/credentials.json"
)

func newDown(opts *options) *cobra.Command {
	return &cobra.Command{Use: "down", Short: "Disconnect this project and its networks", Long: "Disconnect this project without stopping the daemon or forgetting your device\nidentity. Joined networks reconnect when you run datumctl connect up.", Example: "  datumctl connect down\n  datumctl connect up", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		p, err := project(cmd)
		if err != nil {
			return err
		}
		return runRequest(cmd, opts, true, http.MethodPost, "/v1/down", p, nil)
	}}
}

func newLeave(opts *options) *cobra.Command {
	var removeBinding bool
	cmd := &cobra.Command{Use: "leave NETWORK", Short: "Leave a project VPC network", Long: "Leave detaches this device from NETWORK: the daemon closes the tunnel, removes the local interface, its routes and its private DNS, and forgets that the network should reconnect. It deletes nothing in the project: the ConnectNetworkBinding stays, because deleting it could disconnect other Connectors, and joining again reuses it. While it stays, the control plane still grants this Connector its address and gateway access for the network, and the output says so with the command that removes it. Use --remove-binding to delete this device's ConnectNetworkBinding for the network as well; the daemon deletes it only if it has not changed since it was read, and never another Connector's. A gateway in demand mode authorizes a Connector only while it has a binding for the gateway's network, so deleting the binding revokes this device's access through that gateway on the controller's next sweep, along with its private DNS route and published connection details; its access to other networks is not affected. To revoke a device on every gateway and network at once, an administrator deletes its Connector; up does not recreate it. While the project is not connected the binding cannot be deleted: the device still leaves, the output says the binding was not removed and why, and the command exits non-zero.", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		p, err := project(cmd)
		if err != nil {
			return err
		}
		path := "/v1/networks/" + url.PathEscape(args[0])
		if removeBinding {
			path += "?remove_binding=true"
		}
		client, err := opts.client(cmd, true)
		if err != nil {
			return err
		}
		result, err := client.Request(cmd.Context(), http.MethodDelete, path, p, nil)
		if err != nil {
			return friendlyError(cmd, opts, p, err)
		}
		if err := writeJSON(cmd, result); err != nil {
			return err
		}
		return bindingKept(args[0], removeBinding, result)
	}}
	cmd.Flags().BoolVar(&removeBinding, "remove-binding", false, "Also delete this device's ConnectNetworkBinding for the network in the project")
	return cmd
}

// bindingKept returns an error when the leave was asked to remove the
// network's binding and the daemon kept it, so the command exits non-zero.
// The local leave has happened either way.
func bindingKept(network string, removeBinding bool, result json.RawMessage) error {
	if !removeBinding {
		return nil
	}
	var value struct {
		Reason string `json:"control_plane_binding_not_removed_reason"`
	}
	if json.Unmarshal(result, &value) != nil || value.Reason == "" {
		return nil
	}
	return fmt.Errorf("left %s on this device, but its ConnectNetworkBinding was NOT removed: %s", network, value.Reason)
}

func newDaemon() *cobra.Command {
	cmd := &cobra.Command{Use: "daemon", Short: "Manage the local Datum Connect daemon service"}
	cmd.AddCommand(daemonservice.InstallCommand(), daemonservice.UninstallCommand(), daemonservice.StartCommand(), daemonservice.StopCommand(), daemonservice.StatusCommand(), daemonservice.HelperCommand())
	return cmd
}
