//go:build darwin

package daemonservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// goHelperPlatform reports whether this host can run the Go helper: launchd
// runs one helper job per user.
func goHelperPlatform() error {
	if _, err := os.Stat(launchctlPath); err != nil {
		return errors.New("the network helper runs as a launchd daemon, and launchctl is missing; nothing was changed")
	}
	return nil
}

// installGoHelper is the root side on macOS.
func installGoHelper(ctx context.Context, out io.Writer, req goHelperRequest) error {
	rust := earlierHelperService(req.UID).Name
	g := &launchdGoHelper{
		goHelperRequest: req,
		Executable:      goHelperExecutable,
		StateDir:        goHelperStateDir(req.UID),
		JobsDir:         launchDaemonsDir,
		RustLabel:       rust,
		RustPlist:       filepath.Join(launchDaemonsDir, rust+".plist"),
		RustStateDir:    helperStateDir(req.UID),
		Service:         newGoHelperService(req.UID),
		Run:             systemRunner,
		Trust:           validatePrivilegedExecutable,
		Out:             out,
	}
	return g.run(ctx)
}

// systemRunner runs a program by the absolute path it is given, never from
// PATH.
func systemRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(name) {
		return nil, errors.New("refuse to run a program by a relative name as root")
	}
	return runCommand(ctx, stdin, name, args...)
}

// installedGoHelper is the root-owned helper executable the user's launchd
// job runs, or "" when there is none.
func installedGoHelper(uid uint32) string {
	data, err := os.ReadFile(goHelperPlistPath(uid))
	if err != nil || !bytes.Contains(data, []byte("<string>"+goHelperExecutable+"</string>")) {
		return ""
	}
	if validatePrivilegedExecutable(goHelperExecutable) != nil {
		return ""
	}
	return goHelperExecutable
}

// uninstallGoHelper unloads and removes uid's launchd job, and with
// removeApprovals its state directory. Run again it does nothing and
// succeeds. It reports false: the Rust helper's job, if any, is the
// caller's to remove.
func uninstallGoHelper(ctx context.Context, _ io.Writer, uid uint32, removeApprovals bool) (bool, string, error) {
	s := newGoHelperService(uid)
	s.run = systemRunner
	dir := goHelperStateDir(uid)
	if _, err := os.Lstat(s.plistPath); err == nil {
		if err := s.Uninstall(ctx); err != nil {
			return false, "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, "", err
	}
	if removeApprovals {
		if err := removeHelperState(dir); err != nil {
			return false, dir, err
		}
	}
	return false, dir, nil
}

// launchdGoHelper is the root side on macOS, with every path and command it
// uses as a field so a test can run it in a directory of its own.
type launchdGoHelper struct {
	goHelperRequest

	// Executable is where the helper is installed, in a directory only
	// root can write. Every user's job runs it.
	Executable string
	// StateDir is the Go helper's state directory for the user.
	StateDir string
	// JobsDir holds the helper jobs of every user.
	JobsDir string
	// RustLabel, RustPlist and RustStateDir are the launchd job and the
	// state the Rust flow installed for the user.
	RustLabel, RustPlist, RustStateDir string
	// Service loads the user's job.
	Service *goHelperService
	// Run runs the helper and launchctl.
	Run   commandRunner
	Trust func(string) error
	Out   io.Writer
}

func (g *launchdGoHelper) helper(ctx context.Context, target string, stdin []byte, args ...string) error {
	output, err := g.Run(ctx, stdin, target, args...)
	message := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(output)), "connect-network-helper:"))
	if err != nil {
		if message != "" {
			return fmt.Errorf("the network helper refused the approval: %s", message)
		}
		return fmt.Errorf("the network helper refused the approval: %w", err)
	}
	if args[0] == "approve" && len(output) > 0 {
		_, _ = g.Out.Write(output)
	}
	return nil
}

// run installs and approves. Nothing is approved before the executable is
// staged and verified, the installed executable is replaced only after the
// helper accepted the approval and checked the file, and a replacement
// whose job does not load is rolled back. A run that fails removes every
// directory it created that is still empty.
func (g *launchdGoHelper) run(ctx context.Context) (err error) {
	if g.Out == nil {
		g.Out = io.Discard
	}
	var made madeDirs
	// Registered before the lock is taken, so it runs after unlock has
	// removed the lock file and the staged copy is gone.
	defer func() {
		if err != nil {
			made.removeEmpty()
		}
	}()
	dir := filepath.Dir(g.Executable)
	if err := g.Trust(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := made.mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := g.Trust(dir); err != nil {
		return err
	}
	if err := g.Trust(filepath.Dir(g.StateDir)); err != nil {
		return err
	}
	if err := made.mkdir(g.StateDir, 0o711); err != nil {
		return err
	}
	if err := g.Trust(g.StateDir); err != nil {
		return err
	}
	unlock, err := made.lock(filepath.Join(g.StateDir, "installer"))
	if err != nil {
		return err
	}
	defer unlock()

	current, _ := executableHash(g.Executable)
	replacing := current != "" && current != g.Digest
	if replacing && !g.Upgrade {
		if jobs, _ := filepath.Glob(filepath.Join(g.JobsDir, "net.datum.connect.network-helper.*.plist")); len(jobs) > 0 {
			return fmt.Errorf("a network helper upgrade requires explicit approval: the installed helper is %s and this one is %s; retry the join with --upgrade-helper; active IP attachments will disconnect", shortDigest(current), shortDigest(g.Digest))
		}
	}
	target := g.Executable
	staged := ""
	if current != g.Digest {
		if staged, err = g.stage(); err != nil {
			return err
		}
		defer os.Remove(staged)
		target = staged
	}

	// The helper merges the document into its approval file and refuses a
	// changed approval or policy unless asked to replace it.
	uid := strconv.FormatUint(uint64(g.UID), 10)
	approve := []string{"approve", "-uid", uid}
	if g.Replace {
		approve = append(approve, "-replace")
	}
	if err := g.helper(ctx, target, g.Document, approve...); err != nil {
		return err
	}
	if err := g.helper(ctx, target, nil, "check", "-uid", uid); err != nil {
		return err
	}

	// Two helpers must not serve one user.
	if err := g.removeRustService(ctx); err != nil {
		return err
	}

	previous := g.Executable + ".previous"
	if staged != "" {
		if replacing {
			if err := os.Rename(g.Executable, previous); err != nil {
				return err
			}
		}
		if err := os.Rename(staged, g.Executable); err != nil {
			if replacing {
				err = errors.Join(err, os.Rename(previous, g.Executable))
			}
			return err
		}
	}

	// A running helper reads the approval file on every request, so an
	// added approval needs no restart. A new executable or job does.
	loaded, _, err := g.Service.Status(ctx)
	if err != nil {
		return err
	}
	want, err := renderGoHelperPlist(g.UID, g.Executable)
	if err != nil {
		return err
	}
	have, _ := os.ReadFile(g.Service.plistPath)
	if staged != "" || !loaded || !bytes.Equal(have, want) {
		if err := g.Service.Install(ctx); err != nil {
			if replacing {
				return g.rollback(ctx, previous, err)
			}
			return err
		}
	}
	if loaded, _, err := g.Service.Status(ctx); err != nil || !loaded {
		return errors.Join(errors.New("launchd did not load the network helper job"), err)
	}
	if replacing {
		_ = os.Remove(previous)
	}
	return nil
}

// shortDigest is the first 12 hex digits of a SHA-256 digest.
func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// stage copies the verified helper next to the installed path, under its
// digest, and checks the copy.
func (g *launchdGoHelper) stage() (string, error) {
	staged := filepath.Join(filepath.Dir(g.Executable), ".connect-network-helper-"+g.Digest)
	_ = os.Remove(staged)
	if err := copyPrivateFile(g.Source, staged, 256<<20); err != nil {
		return "", err
	}
	if actual, err := executableHash(staged); err != nil || actual != g.Digest {
		_ = os.Remove(staged)
		return "", errors.New("the network helper changed after it was verified; no privileged code ran")
	}
	if err := os.Chmod(staged, 0o755); err != nil {
		_ = os.Remove(staged)
		return "", err
	}
	if err := g.Trust(staged); err != nil {
		_ = os.Remove(staged)
		return "", err
	}
	return staged, nil
}

// rollback puts the previous executable back after the job failed to load
// the new one, and loads it again.
func (g *launchdGoHelper) rollback(ctx context.Context, previous string, cause error) error {
	failures := []error{fmt.Errorf("start the upgraded network helper: %w", cause)}
	if err := os.Rename(previous, g.Executable); err != nil {
		failures = append(failures, fmt.Errorf("restore the previous helper: %w", err))
	} else if err := g.Service.Install(ctx); err != nil {
		failures = append(failures, fmt.Errorf("restart the previous helper: %w", err))
	}
	return errors.Join(failures...)
}

// removeRustService unloads and removes the launchd job the Rust flow
// installed for this user. Its approvals file stays, for the record.
func (g *launchdGoHelper) removeRustService(ctx context.Context) error {
	if _, err := os.Lstat(g.RustPlist); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	target := "system/" + g.RustLabel
	if out, err := g.Run(ctx, nil, launchctlPath, "print", target); err == nil {
		if out, err := g.Run(ctx, nil, launchctlPath, "bootout", target); err != nil {
			return fmt.Errorf("stop the earlier network helper: %w: %s", err, bytes.TrimSpace(out))
		}
	} else if !strings.Contains(string(out), "Could not find service") {
		return fmt.Errorf("launchctl print %s: %w: %s", target, err, bytes.TrimSpace(out))
	}
	if err := os.Remove(g.RustPlist); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(filepath.Join(g.RustStateDir, "installed.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Fprintf(g.Out, "Removed the earlier network helper service %s; its approvals stay in %s.\n", g.RustLabel, filepath.Join(g.RustStateDir, "approvals.json"))
	return nil
}
