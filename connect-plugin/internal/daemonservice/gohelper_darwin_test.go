package daemonservice

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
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
}

func (f *fakeLaunchctl) run(_ context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	var in []byte
	if stdin != nil {
		in, _ = io.ReadAll(stdin)
	}
	f.calls = append(f.calls, launchctlCall{name, args, string(in)})
	if f.fail != "" && strings.Contains(strings.Join(args, " "), f.fail) {
		return []byte("failed"), errors.New("exit status 1")
	}
	if name != launchctlPath {
		return []byte("approved dc0123456789 for user 501\n"), nil
	}
	switch args[0] {
	case "print":
		if !f.loaded[args[1]] {
			return []byte("Could not find service \"x\" in domain for system"), errors.New("exit status 113")
		}
		return []byte("system/x = {\n\tstate = running\n\tpid = 42\n}\n"), nil
	case "bootstrap":
		f.loaded["system/"+strings.TrimSuffix(filepath.Base(args[2]), ".plist")] = true
	case "bootout":
		delete(f.loaded, args[1])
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
	f := &fakeLaunchctl{loaded: map[string]bool{}}
	s := newGoHelperService(501)
	s.run = f.run
	s.plistPath = filepath.Join(t.TempDir(), goHelperLabel(501)+".plist")
	s.validate = func(string) error { return nil }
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
