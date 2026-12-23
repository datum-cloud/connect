package daemonservice

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRenderGoHelperPlist(t *testing.T) {
	data, err := renderGoHelperPlist(501, goHelperExecutable)
	if err != nil {
		t.Fatal(err)
	}
	// The rendered job is the packaged one with the comments taken out and
	// UID filled in.
	packaged, err := os.ReadFile("../../../connect-daemon/packaging/launchd/net.datum.connect.network-helper.UID.plist")
	if err != nil {
		t.Fatal(err)
	}
	comments := regexp.MustCompile(`(?s)\s*<!--.*?-->`)
	want := strings.ReplaceAll(comments.ReplaceAllString(string(packaged), ""), "UID", "501")
	if string(data) != want {
		t.Errorf("rendered job differs from the packaged one:\n%s\nwant:\n%s", data, want)
	}
	if path, err := exec.LookPath("plutil"); err == nil {
		file := filepath.Join(t.TempDir(), "job.plist")
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(path, "-lint", file).CombinedOutput(); err != nil {
			t.Errorf("plutil -lint: %v: %s", err, out)
		}
	}
}

func TestRenderGoHelperPlistRefuses(t *testing.T) {
	for _, tc := range []struct {
		uid        uint32
		executable string
	}{
		{0, goHelperExecutable},
		{501, "connect-network-helper"},
		{501, "/Library/../tmp/connect-network-helper"},
	} {
		if _, err := renderGoHelperPlist(tc.uid, tc.executable); err == nil {
			t.Errorf("renderGoHelperPlist(%d, %q) succeeded", tc.uid, tc.executable)
		}
	}
	data, err := renderGoHelperPlist(501, "/opt/a&b<c>/helper")
	if err != nil || !strings.Contains(string(data), "/opt/a&amp;b&lt;c&gt;/helper") {
		t.Errorf("executable not escaped: %v\n%s", err, data)
	}
}

func TestGoHelperPaths(t *testing.T) {
	if got := goHelperPlistPath(501); got != "/Library/LaunchDaemons/net.datum.connect.network-helper.501.plist" {
		t.Errorf("plist path %s", got)
	}
	if got := goHelperSocket(501); got != "/private/var/db/datum-connect-network-501/connectd.sock" {
		t.Errorf("socket %s", got)
	}
}

type launchctlCall struct {
	name  string
	args  []string
	stdin string
}

// fakeLaunchctl knows which jobs are loaded and records every call.
type fakeLaunchctl struct {
	loaded map[string]bool
	calls  []launchctlCall
	fail   string // fails the first call whose arguments contain it

	// lingerPrints is how many print calls still report a job loaded after
	// its bootout; bootstrap fails with exit status 5 until they are used.
	lingerPrints int
	lingering    string
	t            *testing.T
	// bootstrapIO makes every bootstrap fail with exit status 5.
	bootstrapIO bool
}

// exitStatus5 is the error exec returns for a program that exits with 5.
func exitStatus5(t *testing.T) error {
	t.Helper()
	err := exec.Command("sh", "-c", "exit 5").Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("no ExitError from sh: %v", err)
	}
	return err
}

func (f *fakeLaunchctl) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, launchctlCall{name, args, string(stdin)})
	if f.fail != "" && strings.Contains(strings.Join(args, " "), f.fail) {
		return []byte("failed"), errors.New("exit status 1")
	}
	if name != launchctlPath {
		return []byte("approved dc0123456789 for user 501\n"), nil
	}
	switch args[0] {
	case "print":
		if f.lingering == args[1] {
			if f.lingerPrints == 0 {
				delete(f.loaded, args[1])
				f.lingering = ""
			}
			f.lingerPrints--
		}
		if !f.loaded[args[1]] {
			return []byte("Could not find service \"x\" in domain for system"), errors.New("exit status 113")
		}
		return []byte("system/x = {\n\tstate = running\n\tpid = 42\n}\n"), nil
	case "bootstrap":
		if f.bootstrapIO || f.lingering != "" {
			return []byte("Bootstrap failed: 5: Input/output error"), exitStatus5(f.t)
		}
		f.loaded["system/"+strings.TrimSuffix(filepath.Base(args[2]), ".plist")] = true
	case "bootout":
		if f.lingerPrints > 0 {
			f.lingering = args[1]
		} else {
			delete(f.loaded, args[1])
		}
	}
	return nil, nil
}

func (f *fakeLaunchctl) commands() []string {
	var out []string
	for _, c := range f.calls {
		out = append(out, filepath.Base(c.name)+" "+strings.Join(c.args, " "))
	}
	return out
}

func newTestGoHelperService(t *testing.T) (*goHelperService, *fakeLaunchctl) {
	t.Helper()
	f := &fakeLaunchctl{t: t, loaded: map[string]bool{}}
	s := newGoHelperService(501)
	s.run = f.run
	s.plistPath = filepath.Join(t.TempDir(), goHelperLabel(501)+".plist")
	s.validate = func(string) error { return nil }
	s.sleep = func(context.Context, time.Duration) error { return nil }
	return s, f
}

func TestGoHelperServiceInstall(t *testing.T) {
	s, f := newTestGoHelperService(t)
	ctx := context.Background()
	if err := s.Install(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(s.plistPath)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("job file: %v, %v", info, err)
	}
	loaded, running, err := s.Status(ctx)
	if !loaded || !running || err != nil {
		t.Errorf("Status = %v, %v, %v", loaded, running, err)
	}
	// Installing again reloads the job.
	f.calls = nil
	if err := s.Install(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"launchctl print system/net.datum.connect.network-helper.501",
		"launchctl bootout system/net.datum.connect.network-helper.501",
		"launchctl print system/net.datum.connect.network-helper.501",
		"launchctl bootstrap system " + s.plistPath,
	}
	if got := f.commands(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("reinstall ran\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	if err := s.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.plistPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("job file after Uninstall: %v", err)
	}
	if loaded, _, _ := s.Status(ctx); loaded {
		t.Error("job loaded after Uninstall")
	}
	// Uninstalling what is not there succeeds.
	if err := s.Uninstall(ctx); err != nil {
		t.Errorf("second Uninstall: %v", err)
	}
}

func TestGoHelperServiceInstallRefusesUnsafeExecutable(t *testing.T) {
	s, f := newTestGoHelperService(t)
	s.validate = func(string) error { return errors.New("unsafe") }
	if err := s.Install(context.Background()); err == nil {
		t.Fatal("Install succeeded with an unsafe executable")
	}
	if _, err := os.Stat(s.plistPath); !errors.Is(err, os.ErrNotExist) || len(f.calls) != 0 {
		t.Errorf("Install changed something: %v, %v", err, f.calls)
	}
	if _, err := s.Approve(context.Background(), []byte("{}"), false); err == nil || len(f.calls) != 0 {
		t.Errorf("Approve ran an unsafe executable: %v", err)
	}
}

func TestGoHelperServiceInstallReportsBootstrapFailure(t *testing.T) {
	s, f := newTestGoHelperService(t)
	f.fail = "bootstrap"
	if err := s.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "failed") {
		t.Errorf("Install = %v", err)
	}
}

func TestGoHelperServiceInstallWaitsForBootout(t *testing.T) {
	s, f := newTestGoHelperService(t)
	f.loaded[s.target()] = true
	f.lingerPrints = 4
	var slept int
	s.sleep = func(context.Context, time.Duration) error { slept++; return nil }
	if err := s.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if slept < 4 {
		t.Errorf("waited %d times for the job to unload, want at least 4", slept)
	}
	if loaded, _, _ := s.Status(context.Background()); !loaded {
		t.Error("job not loaded after Install")
	}
}

func TestGoHelperServiceInstallRetriesBootstrapIOError(t *testing.T) {
	s, f := newTestGoHelperService(t)
	f.loaded[s.target()] = true
	attempts := 0
	s.run = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "bootstrap" {
			attempts++
			if attempts < 3 {
				return nil, exitStatus5(t)
			}
		}
		return f.run(ctx, stdin, name, args...)
	}
	if err := s.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if attempts != 3 {
		t.Errorf("bootstrap ran %d times, want 3", attempts)
	}
}

// Without an exit code, the launchctl message still marks the race.
func TestGoHelperServiceInstallRetriesOnIOErrorText(t *testing.T) {
	s, f := newTestGoHelperService(t)
	f.loaded[s.target()] = true
	attempts := 0
	s.run = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "bootstrap" {
			if attempts++; attempts < 2 {
				return []byte("Bootstrap failed: 5: Input/output error"), errors.New("failed")
			}
		}
		return f.run(ctx, stdin, name, args...)
	}
	if err := s.Install(context.Background()); err != nil || attempts != 2 {
		t.Fatalf("Install = %v after %d bootstraps", err, attempts)
	}
}

func TestGoHelperServiceInstallNamesRecoveryCommand(t *testing.T) {
	s, f := newTestGoHelperService(t)
	f.bootstrapIO = true
	err := s.Install(context.Background())
	if err == nil {
		t.Fatal("Install succeeded although bootstrap kept failing")
	}
	for _, want := range []string{"launchctl bootstrap system " + s.plistPath, "sudo launchctl bootstrap system " + s.plistPath} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestGoHelperServiceInstallSucceedsWhenBootstrapFailedButJobLoaded(t *testing.T) {
	s, f := newTestGoHelperService(t)
	s.run = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "bootstrap" {
			f.loaded[s.target()] = true
			return []byte("Bootstrap failed: 5: Input/output error"), errors.New("exit status 5")
		}
		return f.run(ctx, stdin, name, args...)
	}
	if err := s.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestGoHelperServiceApprove(t *testing.T) {
	s, f := newTestGoHelperService(t)
	approvals := `{"version":1,"allowed_uid":501,"networks":[]}`
	out, err := s.Approve(context.Background(), []byte(approvals), true)
	if err != nil || !strings.HasPrefix(out, "approved") {
		t.Fatalf("Approve = %q, %v", out, err)
	}
	c := f.calls[0]
	if c.name != goHelperExecutable || strings.Join(c.args, " ") != "approve -uid 501 -replace" || c.stdin != approvals {
		t.Errorf("ran %s %v with %q", c.name, c.args, c.stdin)
	}
	f.fail = "approve"
	if _, err := s.Approve(context.Background(), []byte(approvals), false); err == nil {
		t.Error("a failed approve succeeded")
	}
}
