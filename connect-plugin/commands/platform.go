package commands

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

// platform is the system the plugin runs on. Tests replace it so the
// commands behave the same on any host.
var platform = runtime.GOOS

// UnsupportedPlatform returns the error every command that needs the
// Connect daemon gives on goos, or nil where the daemon runs. The daemon
// runs on macOS and Linux only.
func UnsupportedPlatform(goos string) error {
	switch goos {
	case "darwin", "linux":
		return nil
	case "windows":
		return fmt.Errorf("Connect does not support Windows yet; the Connect daemon runs on macOS and Linux only.\n" +
			"If an earlier release installed the Connect service on this computer, remove it from an elevated PowerShell:\n" +
			"  sc.exe stop datum-connect-daemon\n" +
			"  sc.exe delete datum-connect-daemon")
	default:
		return fmt.Errorf("Connect does not support %s yet; the Connect daemon runs on macOS and Linux only", goos)
	}
}

// platformGateExempt reports whether cmd works without the daemon, on any
// platform: the root, which only prints help, and help, version and shell
// completion.
func platformGateExempt(cmd *cobra.Command) bool {
	if !cmd.HasParent() {
		return true
	}
	for c := cmd; c.HasParent(); c = c.Parent() {
		switch c.Name() {
		case "help", "version", "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
			return true
		}
	}
	return false
}
