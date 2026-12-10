package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.datum.net/datumctl-plugins/connect/commands"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
	"go.datum.net/datumctl-plugins/connect/internal/daemonservice"
	"go.datum.net/datumctl/plugin"
	"go.miloapis.com/service-catalog/pkg/activation"
)

// Overridden at build time via -ldflags "-X main.version=vX.Y.Z".
// See Taskfile.yaml and .goreleaser.yaml.
var version = "v0.1.0-dev"

func main() {
	// Serve manifest before cobra parses anything
	m := plugin.Manifest{
		Name:        "connect",
		Version:     version,
		Description: "Connect devices to project networks through Datum Connect",
		APIVersion:  1,
	}
	plugin.ServeManifest(m)

	// Create root command with pre-wired flags
	cmd := plugin.NewRootCmd("connect", "Manage Datum Connect")
	cmd.Version = version
	cmd.Args = cobra.NoArgs
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.Long, cmd.Example = rootHelp(runtime.GOOS)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	commands.Add(cmd)
	cmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the CLI and daemon versions",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "datumctl-connect %s\n", version)
			if commands.UnsupportedPlatform(runtime.GOOS) != nil {
				// No daemon runs here, whatever an earlier release left.
				return
			}
			if daemonPath, err := daemonservice.DiscoverExecutable(); err == nil {
				ctx, cancel := context.WithTimeout(cmd.Context(), 3*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, daemonPath, "--version").Output()
				if err == nil {
					fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(string(out)))
				}
			}
		},
	})

	if executed, err := cmd.ExecuteC(); err != nil {
		// The activation SDK writes its complete user-facing message itself.
		// Avoid printing the typed error a second time, and retain the SDK's
		// documented exit codes for automation.
		var activationErr *activation.Error
		if !errors.As(err, &activationErr) {
			writeError(os.Stderr, executed, err)
		}
		os.Exit(activation.ExitCodeOf(err))
	}
}

// writeError reports the failure of the command that ran. With --output
// json it is one JSON object on a line, {"error": MESSAGE}, the shape of
// the daemon's own error bodies, with "code" when the daemon gave one, so
// a script that asked for JSON can parse the failure too. Standard output
// keeps only what a command wrote on success. Otherwise it is
// "Error: MESSAGE".
func writeError(w io.Writer, cmd *cobra.Command, err error) {
	format := ""
	if cmd != nil {
		if flag := cmd.Flag("output"); flag != nil {
			format = flag.Value.String()
		}
	}
	if format != "json" {
		fmt.Fprintf(w, "Error: %v\n", err)
		return
	}
	body := struct {
		Error string `json:"error"`
		Code  string `json:"code,omitempty"`
		// Details is the daemon's "details" for the code, passed through.
		Details json.RawMessage `json:"details,omitempty"`
	}{Error: err.Error()}
	var response *connectapi.HTTPError
	if errors.As(err, &response) {
		body.Code = response.Code
		body.Details = response.Details
	}
	data, _ := json.Marshal(body)
	fmt.Fprintln(w, string(data))
}

// rootHelp is the root command's help on goos. Where the daemon does not
// run, it says so first.
func rootHelp(goos string) (string, string) {
	long := "Connect this device to your project's VPC networks.\n\nStart with up in an interactive user terminal for guided setup.\nConnect asks before installing a background service, uses datumctl login and\nyour current project, and enrolls this device. Then join a network.\nScripts require explicit setup and authorization.\nConnect runs on macOS and Linux."
	example := "  # Enroll this device, or reconnect it\n  datumctl connect up\n\n  # Join a VPC network, and leave it\n  datumctl connect join NETWORK\n  datumctl connect leave NETWORK\n\n  # Use the project selected in your datumctl context, or pass --project PROJECT\n  datumctl connect status"
	if err := commands.UnsupportedPlatform(goos); err != nil {
		long = err.Error() + "\n\n" + long
	}
	return long, example
}
