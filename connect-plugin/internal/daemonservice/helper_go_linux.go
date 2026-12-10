//go:build linux

package daemonservice

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

const systemdUnitDir = "/etc/systemd/system"

// goHelperPlatform reports whether this host can run the Go helper: it
// needs systemd, which runs one helper instance per user.
func goHelperPlatform() error {
	if info, err := os.Stat("/run/systemd/system"); err != nil || !info.IsDir() {
		return errors.New("the network helper runs as a systemd service, and this host is not running systemd; nothing was changed")
	}
	return nil
}

// installGoHelper is the root side on Linux.
func installGoHelper(ctx context.Context, out io.Writer, req goHelperRequest) error {
	g := &systemdGoHelper{
		goHelperRequest: req,
		ExecutableDir:   helperExecutableDir(req.UID),
		StateDir:        helperStateDir(req.UID),
		UnitDir:         systemdUnitDir,
		TemplateDirs:    []string{"/usr/lib/systemd/system", "/lib/systemd/system"},
		Run:             systemRunner,
		Trust:           validatePrivilegedExecutable,
		Relabel:         restoreSELinuxContext,
		Out:             out,
	}
	return g.run(ctx)
}

// systemRunner runs systemctl from its fixed path, never from PATH, and
// anything else by the absolute path it is given.
func systemRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	if name == "systemctl" {
		name = "/usr/bin/systemctl"
		if _, err := os.Stat(name); err != nil {
			name = "/bin/systemctl"
		}
	}
	if !filepath.IsAbs(name) {
		return nil, errors.New("refuse to run a program by a relative name as root")
	}
	return runCommand(ctx, stdin, name, args...)
}

// installedGoHelper is the root-owned helper executable the user's systemd
// instance runs, or "" when there is none.
func installedGoHelper(uid uint32) string {
	dropIn := filepath.Join(systemdUnitDir, goHelperUnit+strconv.FormatUint(uint64(uid), 10)+".service.d", "10-executable.conf")
	data, err := os.ReadFile(dropIn)
	if err != nil {
		return ""
	}
	executable := dropInExecutable(data)
	if executable == "" || validatePrivilegedExecutable(executable) != nil {
		return ""
	}
	return executable
}

// uninstallGoHelper removes the user's systemd instance, its drop-in, the
// helper executables and the Rust helper's service, and with
// removeApprovals the state directory. It reports true: nothing is left
// for the Rust flow's uninstall to do.
func uninstallGoHelper(ctx context.Context, out io.Writer, uid uint32, removeApprovals bool) (bool, string, error) {
	g := &systemdGoHelper{
		goHelperRequest: goHelperRequest{UID: uid},
		ExecutableDir:   helperExecutableDir(uid),
		StateDir:        helperStateDir(uid),
		UnitDir:         systemdUnitDir,
		TemplateDirs:    []string{"/usr/lib/systemd/system", "/lib/systemd/system"},
		Run:             systemRunner,
		Trust:           validatePrivilegedExecutable,
		Relabel:         restoreSELinuxContext,
		Out:             out,
	}
	return true, g.StateDir, g.uninstall(ctx, removeApprovals)
}
