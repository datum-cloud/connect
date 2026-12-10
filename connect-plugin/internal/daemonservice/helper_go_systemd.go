package daemonservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// goHelperUnit is the systemd template unit the helper runs under, one
// instance per user.
const goHelperUnit = "datum-connect-network-helper@"

// systemdGoHelper is the root side on a systemd host, with every path and
// command it uses as a field so a test can run it in a directory of its
// own.
type systemdGoHelper struct {
	goHelperRequest

	// ExecutableDir holds the user's helper executables, named by digest.
	ExecutableDir string
	// StateDir is the helper's state directory, which the Rust helper
	// shared.
	StateDir string
	// UnitDir is where units are installed; TemplateDirs are where a
	// packaged template unit may already be.
	UnitDir      string
	TemplateDirs []string
	// Run runs systemctl and the helper.
	Run commandRunner
	// Trust checks a root-owned path; Relabel restores its SELinux label.
	Trust   func(string) error
	Relabel func(string) error
	Out     io.Writer
}

func (g *systemdGoHelper) instance() string {
	return goHelperUnit + strconv.FormatUint(uint64(g.UID), 10) + ".service"
}

// executable is where the helper whose SHA-256 is g.Digest is installed.
func (g *systemdGoHelper) executable() string {
	return filepath.Join(g.ExecutableDir, "connect-network-helper-"+g.Digest)
}

// dropIn is the instance's drop-in that names the executable.
func (g *systemdGoHelper) dropIn() string {
	return filepath.Join(g.UnitDir, g.instance()+".d", "10-executable.conf")
}

// rustService is the kardianos unit the Rust flow installed for the user.
func (g *systemdGoHelper) rustService() string {
	return filepath.Join(g.UnitDir, "datum-connect-network-helper-"+strconv.FormatUint(uint64(g.UID), 10)+".service")
}

func (g *systemdGoHelper) systemctl(ctx context.Context, args ...string) error {
	output, err := g.Run(ctx, nil, "systemctl", args...)
	if err != nil {
		if message := strings.TrimSpace(string(output)); message != "" {
			return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), message)
		}
		return fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

func (g *systemdGoHelper) helper(ctx context.Context, target string, stdin []byte, args ...string) error {
	output, err := g.Run(ctx, stdin, target, args...)
	message := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(output)), "connect-network-helper:"))
	if err != nil {
		if message != "" {
			return fmt.Errorf("the network helper refused the approval: %s", strings.TrimSpace(message))
		}
		return fmt.Errorf("the network helper refused the approval: %w", err)
	}
	if args[0] == "approve" && len(output) > 0 {
		_, _ = g.Out.Write(output)
	}
	return nil
}

// ensureDir creates path when it is missing, recording it in made unless
// made is nil, and checks it.
func (g *systemdGoHelper) ensureDir(path string, mode os.FileMode, made *madeDirs) error {
	if err := os.Mkdir(path, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create %s: %w", path, err)
	} else if err == nil {
		made.add(path)
		if err := os.Chmod(path, mode); err != nil {
			return err
		}
	}
	if err := g.Trust(path); err != nil {
		return err
	}
	return g.Relabel(path)
}

// run installs and approves. Nothing is approved before the executable is
// in place and verified, and nothing starts before the helper accepted the
// approval and checked the file. A run that fails before the unit names
// the executable removes the executable it copied, and every directory it
// created that is still empty.
func (g *systemdGoHelper) run(ctx context.Context) (err error) {
	if g.Out == nil {
		g.Out = io.Discard
	}
	var made madeDirs
	copied, committed := "", false
	// Registered before the lock is taken, so it runs after unlock has
	// removed the lock file.
	defer func() {
		if err == nil {
			return
		}
		if copied != "" && !committed {
			_ = os.Remove(copied)
		}
		made.removeEmpty()
	}()
	if err := g.Trust(filepath.Dir(filepath.Dir(g.ExecutableDir))); err != nil {
		return err
	}
	if err := g.ensureDir(filepath.Dir(g.ExecutableDir), 0o755, &made); err != nil {
		return err
	}
	if err := g.ensureDir(g.ExecutableDir, 0o755, &made); err != nil {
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

	target, fresh, err := g.installExecutable()
	if err != nil {
		return err
	}
	if fresh {
		copied = target
	}
	current := g.currentExecutable()
	replacing := current != "" && current != target
	active := g.systemctl(ctx, "is-active", "--quiet", g.instance()) == nil
	if replacing && active && !g.Upgrade {
		return errors.New("a network helper upgrade requires explicit approval: retry the join with --upgrade-helper; active IP attachments will disconnect")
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

	// Two helpers must not serve one state directory.
	if err := g.removeRustService(ctx); err != nil {
		return err
	}

	// From here the drop-in may name the executable.
	committed = true
	if err := g.installUnit(target); err != nil {
		return err
	}
	if err := g.systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if err := g.systemctl(ctx, "enable", g.instance()); err != nil {
		return err
	}
	switch {
	case replacing && active:
		if err := g.systemctl(ctx, "restart", g.instance()); err != nil {
			return g.rollback(ctx, current, err)
		}
	case !active:
		if err := g.systemctl(ctx, "start", g.instance()); err != nil {
			return err
		}
	}
	// A running helper reads the approval file on every request, so an
	// added approval needs no restart.
	if replacing {
		if goExecutable.MatchString(filepath.Base(current)) && filepath.Dir(current) == g.ExecutableDir {
			_ = os.Remove(current)
		}
	}
	return nil
}

// installExecutable copies the verified helper to a root-owned path named
// by its digest and checks the copy, as the Rust flow does. It returns the
// installed path, and whether this call copied it there.
func (g *systemdGoHelper) installExecutable() (target string, fresh bool, err error) {
	target = g.executable()
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		if err := copyPrivateFile(g.Source, target, 256<<20); err != nil {
			return "", false, err
		}
		fresh = true
		fail := func(err error) (string, bool, error) {
			_ = os.Remove(target)
			return "", false, err
		}
		if actual, err := executableHash(target); err != nil || actual != g.Digest {
			return fail(errors.New("the network helper changed after it was verified; no privileged code ran"))
		}
		if err := os.Chmod(target, 0o700); err != nil {
			return fail(err)
		}
	} else if err != nil {
		return "", false, err
	}
	refuse := func(err error) (string, bool, error) {
		if fresh {
			_ = os.Remove(target)
		}
		return "", false, err
	}
	if err := g.Relabel(target); err != nil {
		return refuse(err)
	}
	if err := g.Trust(target); err != nil {
		return refuse(err)
	}
	if actual, err := executableHash(target); err != nil || actual != g.Digest {
		return refuse(errors.New("the installed network helper does not match its digest; left unchanged"))
	}
	return target, fresh, nil
}

// currentExecutable is the helper executable the instance's drop-in names,
// or "".
func (g *systemdGoHelper) currentExecutable() string {
	data, err := os.ReadFile(g.dropIn())
	if err != nil {
		return ""
	}
	return dropInExecutable(data)
}

// dropInExecutable reads the executable from a drop-in written by
// goHelperDropIn.
func dropInExecutable(data []byte) string {
	executable := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecStart=")
		if !ok || value == "" {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) == 4 && fields[1] == "serve" && fields[2] == "-uid" && filepath.IsAbs(fields[0]) {
			executable = fields[0]
		}
	}
	return executable
}

func goHelperDropIn(executable string) string {
	return "# Written by datumctl connect. The helper executable this user's instance runs.\n" +
		"[Service]\nExecStart=\nExecStart=" + executable + " serve -uid %i\n"
}

// installUnit writes the template unit, unless one is installed already,
// and the instance's drop-in that names the executable.
func (g *systemdGoHelper) installUnit(target string) error {
	template := goHelperUnit + ".service"
	present := false
	for _, dir := range append([]string{g.UnitDir}, g.TemplateDirs...) {
		if _, err := os.Lstat(filepath.Join(dir, template)); err == nil {
			present = true
			break
		}
	}
	if !present {
		if err := writeUnitFile(filepath.Join(g.UnitDir, template), []byte(goHelperTemplateUnit)); err != nil {
			return err
		}
	}
	if err := g.ensureDir(filepath.Dir(g.dropIn()), 0o755, nil); err != nil {
		return err
	}
	return writeUnitFile(g.dropIn(), []byte(goHelperDropIn(target)))
}

// rollback puts the previous executable back in the drop-in after the new
// one failed to start.
func (g *systemdGoHelper) rollback(ctx context.Context, previous string, cause error) error {
	failures := []error{fmt.Errorf("start the upgraded network helper: %w", cause)}
	if err := writeUnitFile(g.dropIn(), []byte(goHelperDropIn(previous))); err != nil {
		failures = append(failures, fmt.Errorf("restore the previous helper: %w", err))
	} else if err := g.systemctl(ctx, "daemon-reload"); err != nil {
		failures = append(failures, err)
	} else if err := g.systemctl(ctx, "restart", g.instance()); err != nil {
		failures = append(failures, fmt.Errorf("restart the previous helper: %w", err))
	}
	return errors.Join(failures...)
}

// removeRustService stops and removes the service the Rust flow installed
// for this user, and the helper executables it copied. Its approvals file
// stays, for the record. An executable an earlier run left behind goes
// even when the service is gone already.
func (g *systemdGoHelper) removeRustService(ctx context.Context) error {
	unit := g.rustService()
	if _, err := os.Lstat(unit); errors.Is(err, os.ErrNotExist) {
		return g.removeRustExecutables()
	} else if err != nil {
		return err
	}
	name := filepath.Base(unit)
	// Stopping a service that is not running succeeds.
	if err := g.systemctl(ctx, "stop", name); err != nil {
		return fmt.Errorf("stop the earlier network helper: %w", err)
	}
	if err := g.systemctl(ctx, "disable", name); err != nil {
		return fmt.Errorf("disable the earlier network helper: %w", err)
	}
	if err := os.Remove(unit); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(filepath.Join(g.StateDir, "installed.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := g.removeRustExecutables(); err != nil {
		return err
	}
	fmt.Fprintf(g.Out, "Removed the earlier network helper service %s; its approvals stay in %s.\n", name, filepath.Join(g.StateDir, "approvals.json"))
	return nil
}

// rustExecutable is how the Rust flow named the helper it copied into the
// user's executable directory: "helper-" and its SHA-256.
var rustExecutable = regexp.MustCompile(`^helper-[0-9a-f]{64}$`)

// goExecutable is how the setup names the helper it installs:
// "connect-network-helper-" and its SHA-256.
var goExecutable = regexp.MustCompile(`^connect-network-helper-[0-9a-f]{64}$`)

// removeRustExecutables removes the helper executables the Rust flow left
// in the user's executable directory, a directory only root can write.
// Only regular files named as the Rust flow names them are touched.
func (g *systemdGoHelper) removeRustExecutables() error {
	return g.removeExecutables(func(name string) bool { return rustExecutable.MatchString(name) })
}

// removeExecutables removes the regular files in g.ExecutableDir whose
// names match, after checking that only root can write the directory.
func (g *systemdGoHelper) removeExecutables(match func(string) bool) error {
	entries, err := os.ReadDir(g.ExecutableDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := g.Trust(g.ExecutableDir); err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !match(entry.Name()) {
			continue
		}
		if err := os.Remove(filepath.Join(g.ExecutableDir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// uninstall stops and removes everything the helper setup installed for
// the user: the instance, its drop-in, the helper executables and the Rust
// flow's service. Run again it does nothing and succeeds. The template unit
// stays, since other users' instances use it. The approvals stay unless
// removeApprovals is set; then the user's state directory goes too.
func (g *systemdGoHelper) uninstall(ctx context.Context, removeApprovals bool) error {
	if g.Out == nil {
		g.Out = io.Discard
	}
	_, dropInErr := os.Lstat(g.dropIn())
	installed := dropInErr == nil
	for _, dir := range append([]string{g.UnitDir}, g.TemplateDirs...) {
		if _, err := os.Lstat(filepath.Join(dir, goHelperUnit+".service")); err == nil {
			installed = true
		}
	}
	// Without the template and the drop-in systemd knows no such
	// instance, and stopping it would fail.
	if installed {
		if err := g.systemctl(ctx, "disable", "--now", g.instance()); err != nil {
			return fmt.Errorf("stop the network helper: %w", err)
		}
	}
	if err := os.Remove(g.dropIn()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(filepath.Dir(g.dropIn())); err != nil && !errors.Is(err, os.ErrNotExist) && !isNotEmpty(err) {
		return err
	}
	if err := g.removeRustService(ctx); err != nil {
		return err
	}
	if err := g.removeExecutables(func(name string) bool {
		return goExecutable.MatchString(name) || rustExecutable.MatchString(name)
	}); err != nil {
		return err
	}
	if err := os.Remove(g.ExecutableDir); err != nil && !errors.Is(err, os.ErrNotExist) && !isNotEmpty(err) {
		return err
	}
	if installed {
		if err := g.systemctl(ctx, "daemon-reload"); err != nil {
			return err
		}
	}
	if removeApprovals {
		if _, err := os.Lstat(g.StateDir); err == nil {
			if err := g.Trust(filepath.Dir(g.StateDir)); err != nil {
				return err
			}
			if err := os.RemoveAll(g.StateDir); err != nil {
				return err
			}
		}
	}
	return nil
}

func isNotEmpty(err error) bool {
	return errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST)
}

// writeUnitFile replaces a unit file in one step, readable by all, as
// systemd expects.
func writeUnitFile(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".unit-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(data)
	chmodErr := file.Chmod(0o644)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, chmodErr, syncErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
