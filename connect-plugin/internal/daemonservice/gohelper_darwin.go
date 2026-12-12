package daemonservice

// This file installs the Go network helper, connect-network-helper from the
// connect-daemon module, as a launchd daemon on macOS. helper_go_darwin.go
// drives it from the root side of EnsureGoNetworking and from
// "daemon helper uninstall".
//
// The job matches connect-daemon/packaging/launchd: one launchd job per
// user, labelled net.datum.connect.network-helper.<uid>, running
// "connect-network-helper serve -uid <uid>" as root while the user's
// approval file exists.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"
	"time"
)

const (
	// goHelperExecutable is where the Go helper is installed. Every
	// directory on the path must be root-owned and writable by root alone;
	// validatePrivilegedExecutable checks that before the job is loaded.
	goHelperExecutable = "/Library/PrivilegedHelperTools/datum-connect/connect-network-helper"
	launchDaemonsDir   = "/Library/LaunchDaemons"
	launchctlPath      = "/bin/launchctl"
)

// goHelperLabel is the launchd label of uid's helper job.
func goHelperLabel(uid uint32) string {
	return "net.datum.connect.network-helper." + strconv.FormatUint(uint64(uid), 10)
}

// goHelperPlistPath is where uid's helper job is installed.
func goHelperPlistPath(uid uint32) string {
	return filepath.Join(launchDaemonsDir, goHelperLabel(uid)+".plist")
}

// goHelperStateDir is the helper's root-owned state directory for uid: the
// approval file, the socket connectd dials, and the pf token. It must match
// helper.StateDir in connect-daemon.
func goHelperStateDir(uid uint32) string {
	return "/private/var/db/datum-connect-network-" + strconv.FormatUint(uint64(uid), 10)
}

// goHelperSocket is the socket connectd passes as -helper-socket.
func goHelperSocket(uid uint32) string {
	return filepath.Join(goHelperStateDir(uid), "connectd.sock")
}

var goHelperPlist = template.Must(template.New("plist").Funcs(template.FuncMap{"xml": xmlText}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{{xml .Label}}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{{xml .Executable}}</string>
		<string>serve</string>
		<string>-uid</string>
		<string>{{.UID}}</string>
	</array>
	<key>KeepAlive</key>
	<dict>
		<key>PathState</key>
		<dict>
			<key>{{xml .Approvals}}</key>
			<true/>
		</dict>
	</dict>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>Umask</key>
	<integer>63</integer>
	<key>ProcessType</key>
	<string>Adaptive</string>
	<key>StandardErrorPath</key>
	<string>{{xml .Log}}</string>
</dict>
</plist>
`))

func xmlText(s string) (string, error) {
	var b strings.Builder
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return "", err
	}
	return b.String(), nil
}

// renderGoHelperPlist renders uid's launchd job for the helper at
// executable, an absolute path.
func renderGoHelperPlist(uid uint32, executable string) ([]byte, error) {
	if uid == 0 {
		return nil, errors.New("the network helper serves a regular user, never root")
	}
	if !filepath.IsAbs(executable) || filepath.Clean(executable) != executable {
		return nil, fmt.Errorf("helper executable %q is not a clean absolute path", executable)
	}
	var out bytes.Buffer
	err := goHelperPlist.Execute(&out, struct {
		Label, Executable, Approvals, Log string
		UID                               uint32
	}{
		Label:      goHelperLabel(uid),
		Executable: executable,
		Approvals:  filepath.Join(goHelperStateDir(uid), "networks.json"),
		Log:        "/private/var/log/datum-connect-network-helper-" + strconv.FormatUint(uint64(uid), 10) + ".log",
		UID:        uid,
	})
	return out.Bytes(), err
}

// goHelperService manages uid's helper job. It must run as root.
type goHelperService struct {
	UID        uint32
	Executable string // goHelperExecutable unless a test changes it
	run        commandRunner
	// plistPath and validate default to the real ones.
	plistPath string
	validate  func(string) error
	// sleep waits between launchd checks; tests replace it.
	sleep func(context.Context, time.Duration) error
	// unloadTimeout bounds the wait for launchd to drop the job.
	unloadTimeout time.Duration
}

const (
	goHelperUnloadStep    = 100 * time.Millisecond
	goHelperUnloadTimeout = 30 * time.Second
	goHelperBootstrapTry  = 5
)

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func newGoHelperService(uid uint32) *goHelperService {
	return &goHelperService{
		UID:           uid,
		Executable:    goHelperExecutable,
		run:           runCommand,
		plistPath:     goHelperPlistPath(uid),
		validate:      validatePrivilegedExecutable,
		sleep:         sleepContext,
		unloadTimeout: goHelperUnloadTimeout,
	}
}

func (s *goHelperService) target() string { return "system/" + goHelperLabel(s.UID) }

// Install writes the job and (re)loads it. launchd starts the helper once
// the approval file exists, so Install may come before or after Approve.
// Reloading a running job restarts the helper, which ends its sessions;
// connectd opens them again.
func (s *goHelperService) Install(ctx context.Context) error {
	if err := s.validate(s.Executable); err != nil {
		return err
	}
	data, err := renderGoHelperPlist(s.UID, s.Executable)
	if err != nil {
		return err
	}
	if err := writeRootFileMode(s.plistPath, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", s.plistPath, err)
	}
	if err := s.bootout(ctx); err != nil {
		return err
	}
	return s.bootstrap(ctx)
}

// bootstrap loads the job. launchctl bootout returns before launchd has
// removed the job, and bootstrap fails with an input/output error until it
// has, so bootout waits for the job to go and bootstrap retries that
// failure.
func (s *goHelperService) bootstrap(ctx context.Context) error {
	var last error
	for try := 0; try < goHelperBootstrapTry; try++ {
		if try > 0 {
			if err := s.sleep(ctx, time.Duration(try)*500*time.Millisecond); err != nil {
				return err
			}
			if loaded, _, err := s.Status(ctx); err == nil && loaded {
				return nil
			}
			if err := s.waitUnloaded(ctx); err != nil {
				return err
			}
		}
		out, err := s.run(ctx, nil, launchctlPath, "bootstrap", "system", s.plistPath)
		if err == nil {
			return nil
		}
		last = fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
		var exit *exec.ExitError
		if !(errors.As(err, &exit) && exit.ExitCode() == 5) && !strings.Contains(string(out), "Input/output error") {
			break
		}
	}
	if loaded, _, err := s.Status(ctx); err == nil && loaded {
		return nil
	}
	return fmt.Errorf("launchctl bootstrap system %s: %w; to load the helper by hand run: sudo launchctl bootstrap system %s", s.plistPath, last, s.plistPath)
}

// waitUnloaded waits until launchd no longer knows the job.
func (s *goHelperService) waitUnloaded(ctx context.Context) error {
	var waited time.Duration
	for {
		loaded, _, err := s.Status(ctx)
		if err != nil {
			return err
		}
		if !loaded {
			return nil
		}
		if waited >= s.unloadTimeout {
			return fmt.Errorf("launchd still has %s loaded after %s; to load the helper by hand run: sudo launchctl bootout %s; sudo launchctl bootstrap system %s", s.target(), s.unloadTimeout, s.target(), s.plistPath)
		}
		if err := s.sleep(ctx, goHelperUnloadStep); err != nil {
			return err
		}
		waited += goHelperUnloadStep
	}
}

// Uninstall unloads the job, which stops the helper, and removes it. The
// helper removes its pf anchors as its sessions end. The approvals stay;
// "connect-network-helper revoke" removes them.
func (s *goHelperService) Uninstall(ctx context.Context) error {
	if err := s.bootout(ctx); err != nil {
		return err
	}
	if err := os.Remove(s.plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// bootout unloads the job if it is loaded.
func (s *goHelperService) bootout(ctx context.Context) error {
	loaded, _, err := s.Status(ctx)
	if err != nil || !loaded {
		return err
	}
	if out, err := s.run(ctx, nil, launchctlPath, "bootout", s.target()); err != nil {
		return fmt.Errorf("launchctl bootout %s: %w: %s", s.target(), err, bytes.TrimSpace(out))
	}
	return s.waitUnloaded(ctx)
}

// Status reports whether the job is loaded and whether the helper is
// running.
func (s *goHelperService) Status(ctx context.Context) (loaded, running bool, err error) {
	out, err := s.run(ctx, nil, launchctlPath, "print", s.target())
	if err != nil {
		var exit *exec.ExitError
		// launchctl print exits 113 for a service it does not know.
		if errors.As(err, &exit) && exit.ExitCode() == 113 {
			return false, false, nil
		}
		if strings.Contains(string(out), "Could not find service") {
			return false, false, nil
		}
		return false, false, fmt.Errorf("launchctl print %s: %w: %s", s.target(), err, bytes.TrimSpace(out))
	}
	return true, launchdJobRunning(string(out)), nil
}

// Approve hands approvals, the helper's JSON approval file format, to
// "connect-network-helper approve", which validates and merges them into
// the root-owned approval file. replace replaces an approval that differs
// for the same interface. The helper's output, one line per approval, is
// returned for the administrator to read.
func (s *goHelperService) Approve(ctx context.Context, approvals []byte, replace bool) (string, error) {
	if err := s.validate(s.Executable); err != nil {
		return "", err
	}
	args := []string{"approve", "-uid", strconv.FormatUint(uint64(s.UID), 10)}
	if replace {
		args = append(args, "-replace")
	}
	out, err := s.run(ctx, approvals, s.Executable, args...)
	if err != nil {
		return "", fmt.Errorf("connect-network-helper approve: %w: %s", err, bytes.TrimSpace(out))
	}
	return string(out), nil
}

// writeRootFileMode writes data to path through a temporary file in the
// same directory and renames it into place, so launchd never reads a
// partial job.
func writeRootFileMode(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
