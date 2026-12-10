package daemonservice

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/kardianos/service"
	"github.com/spf13/cobra"
	"go.datum.net/datumctl-plugins/connect/internal/output"
)

// HelperCommand holds the network helper's commands: uninstall, and the
// hidden root side of the approval a join asks for. A join installs the
// helper and keeps it current.
func HelperCommand() *cobra.Command {
	root := &cobra.Command{Use: "helper", Short: "Manage the privileged networking helper", Long: "Manage the privileged networking helper that sets up the interfaces, routes and\nprivate DNS of the networks you join. Your Connect daemon keeps your datumctl\nlogin and Connector identity; the helper receives no cloud credentials.\n`datumctl connect join` installs the helper and asks an administrator to\napprove what it may set up."}
	root.AddCommand(helperUninstallCommand(), helperApproveCommand())
	return root
}

// helperUninstallCommand removes the helper of a user: the helper, and the
// helper service an earlier release installed, when there is one.
func helperUninstallCommand() *cobra.Command {
	var uid uint32
	var removeApprovals bool
	cmd := &cobra.Command{Use: "uninstall", Args: cobra.NoArgs, Short: "Stop and uninstall the networking helper", RunE: func(cmd *cobra.Command, _ []string) error {
		if err := goHelperPlatform(); err != nil {
			return err
		}
		if uid == 0 || uid == ^uint32(0) {
			return fmt.Errorf("pass --uid with the non-root user who runs Connect (run id -u in that user's terminal)")
		}
		if err := requireSystemPrivileges(); err != nil {
			return fmt.Errorf("managing the networking helper requires administrator privileges; rerun this command with sudo (your regular Connect daemon stays unprivileged)")
		}
		// The helper first: on Linux its uninstall also removes the
		// earlier helper's service and executables, on macOS the launchd
		// job. Then the earlier helper's service, when there is one. Run
		// again, it finds nothing and succeeds.
		handled, dir, err := uninstallGoHelper(cmd.Context(), cmd.ErrOrStderr(), uid, removeApprovals)
		if err != nil {
			return err
		}
		if !handled {
			if err := uninstallEarlierHelper(uid, removeApprovals); err != nil {
				return err
			}
		}
		if dir == "" {
			dir = helperStateDir(uid)
		}
		remain := fmt.Sprintf("Administrator approvals remain at %s; pass --remove-approvals to delete them.", dir)
		if removeApprovals {
			remain = "Administrator approvals were removed."
		}
		return output.Write(cmd, map[string]any{"action": "uninstalled", "uid": uid, "state_dir": dir, "approvals_removed": removeApprovals}, fmt.Sprintf("Uninstalled networking helper. %s\n", remain))
	}}
	cmd.Flags().Uint32Var(&uid, "uid", 0, "Non-root user ID allowed to use this helper (id -u)")
	cmd.Flags().BoolVar(&removeApprovals, "remove-approvals", false, "Also delete the administrator approvals and the helper's state for this user")
	return cmd
}

// uninstallEarlierHelper stops and removes the helper service an earlier
// release installed for uid, if there is one, and with removeApprovals its
// state directory.
func uninstallEarlierHelper(uid uint32, removeApprovals bool) error {
	svc, err := service.New(nil, earlierHelperService(uid))
	if err != nil {
		return err
	}
	if _, err := svc.Status(); !errors.Is(err, service.ErrNotInstalled) {
		if err := svc.Stop(); err != nil {
			return fmt.Errorf("stop helper before uninstalling: %w", err)
		}
		if err := svc.Uninstall(); err != nil {
			return err
		}
	}
	if removeApprovals {
		return removeHelperState(helperStateDir(uid))
	}
	return nil
}

// removeHelperState deletes a helper state directory after checking that
// only root can write its parent.
func removeHelperState(dir string) error {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := validatePrivilegedExecutable(filepath.Dir(dir)); err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

func helperStateDir(uid uint32) string {
	base := "/var/lib"
	if runtime.GOOS == "darwin" {
		base = "/Library/PrivilegedHelperTools"
	}
	return filepath.Join(base, "datum-connect-network-"+strconv.FormatUint(uint64(uid), 10))
}

// helperExecutableDir keeps executable code out of mutable state directories.
// On SELinux systems, /var/lib is labeled var_lib_t and systemd cannot execute
// a helper stored there. Linux executables belong under /usr/libexec, or the
// resolved /usr/local/sbin when /usr is read-only; approvals and the socket
// remain under /var/lib.
func helperExecutableDir(uid uint32) string {
	if runtime.GOOS == "linux" {
		return filepath.Join(linuxHelperExecutableBase(), strconv.FormatUint(uint64(uid), 10))
	}
	return helperStateDir(uid)
}

// earlierHelperService is the service an earlier release installed for
// uid's network helper. Only its name and scope matter: the service is
// found to be stopped and removed, never installed.
func earlierHelperService(uid uint32) *service.Config {
	return &service.Config{
		Name:   "datum-connect-network-helper-" + strconv.FormatUint(uint64(uid), 10),
		Option: service.KeyValue{"UserService": false},
	}
}
