//go:build darwin

package daemonservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// newLaunchdFixture is the macOS root side in a directory of its own, with
// launchctl and the helper stood in for by fakeLaunchctl.
func newLaunchdFixture(t *testing.T, contents string) (*launchdGoHelper, *fakeLaunchctl, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source", "connect-network-helper")
	jobs := filepath.Join(root, "LaunchDaemons")
	for _, dir := range []string{filepath.Dir(source), jobs, filepath.Join(root, "tools"), filepath.Join(root, "db"), filepath.Join(root, "rust")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(source, []byte(contents), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(contents))
	f := &fakeLaunchctl{t: t, loaded: map[string]bool{}}
	s := newGoHelperService(1000)
	s.run = f.run
	s.plistPath = filepath.Join(jobs, goHelperLabel(1000)+".plist")
	s.validate = func(string) error { return nil }
	s.sleep = func(context.Context, time.Duration) error { return nil }
	s.Executable = filepath.Join(root, "tools", "datum-connect", "connect-network-helper")
	out := &bytes.Buffer{}
	g := &launchdGoHelper{
		goHelperRequest: goHelperRequest{UID: 1000, Source: source, Digest: hex.EncodeToString(sum[:]), Document: []byte(testGoDocument)},
		Executable:      s.Executable,
		StateDir:        filepath.Join(root, "db", "datum-connect-network-1000"),
		JobsDir:         jobs,
		RustLabel:       "datum-connect-network-helper-1000",
		RustPlist:       filepath.Join(jobs, "datum-connect-network-helper-1000.plist"),
		RustStateDir:    filepath.Join(root, "rust"),
		Service:         s,
		Run:             f.run,
		Trust:           func(string) error { return nil },
		Out:             out,
	}
	return g, f, out
}

func helperCalls(f *fakeLaunchctl) []string {
	var out []string
	for _, c := range f.calls {
		name := filepath.Base(c.name)
		if c.name != launchctlPath {
			name = "helper"
		}
		out = append(out, name+" "+strings.Join(c.args, " "))
	}
	return out
}

func TestLaunchdGoHelperFirstInstall(t *testing.T) {
	g, f, _ := newLaunchdFixture(t, "helper build one")
	if err := g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	job := "system/" + goHelperLabel(1000)
	want := []string{
		"helper approve -uid 1000",
		"helper check -uid 1000",
		"launchctl print " + job,
		"launchctl print " + job,
		"launchctl bootstrap system " + g.Service.plistPath,
		"launchctl print " + job,
	}
	if got := helperCalls(f); !slices.Equal(got, want) {
		t.Fatalf("calls:\n got %q\nwant %q", got, want)
	}
	// The approval is the plan's document, on standard input, to the
	// verified build.
	if f.calls[0].stdin != testGoDocument {
		t.Errorf("approve read %q", f.calls[0].stdin)
	}
	if hash, err := executableHash(g.Executable); err != nil || hash != g.Digest {
		t.Fatalf("installed helper %s, %v", hash, err)
	}
	if info, err := os.Stat(g.Executable); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("installed helper mode %v, %v", info, err)
	}
	plist, err := os.ReadFile(g.Service.plistPath)
	if err != nil || !strings.Contains(string(plist), "<string>"+g.Executable+"</string>") {
		t.Fatalf("job %q, %v", plist, err)
	}
	if staged, _ := filepath.Glob(filepath.Join(filepath.Dir(g.Executable), ".connect-network-helper-*")); len(staged) != 0 {
		t.Errorf("staged copies left: %q", staged)
	}
}

// A refused first approval leaves none of the directories it created.
func TestLaunchdGoHelperRefusedApprovalRemovesItsDirectories(t *testing.T) {
	g, f, _ := newLaunchdFixture(t, "helper build one")
	f.fail = "approve"
	if err := g.run(context.Background()); err == nil {
		t.Fatal("a refused approval succeeded")
	}
	for _, dir := range []string{filepath.Dir(g.Executable), g.StateDir} {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			entries, _ := os.ReadDir(dir)
			t.Errorf("%s stayed (%v), holding %v", dir, err, entries)
		}
	}
	for _, dir := range []string{filepath.Dir(filepath.Dir(g.Executable)), filepath.Dir(g.StateDir)} {
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("a directory that was there before was removed: %v", err)
		}
	}
}

// A later approval on a loaded job of the same build reloads nothing: the
// helper reads its approvals on every request.
func TestLaunchdGoHelperLaterApprovalReloadsNothing(t *testing.T) {
	g, f, _ := newLaunchdFixture(t, "helper build one")
	if err := g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	g.Replace = true
	if err := g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls := helperCalls(f)
	if slices.ContainsFunc(calls, func(c string) bool { return strings.Contains(c, "bootout") || strings.Contains(c, "bootstrap") }) {
		t.Errorf("a later approval reloaded the job: %q", calls)
	}
	if calls[0] != "helper approve -uid 1000 -replace" {
		t.Errorf("replace not passed to the installed helper: %q", calls)
	}
	if f.calls[0].name != g.Executable {
		t.Errorf("approved with %s, want the installed helper", f.calls[0].name)
	}
}

func TestLaunchdGoHelperUpgradeNeedsConsentAndRollsBack(t *testing.T) {
	g, f, _ := newLaunchdFixture(t, "helper build one")
	if err := g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := g.Digest

	next, _, _ := newLaunchdFixture(t, "helper build two")
	g.Source, g.Digest = next.Source, next.Digest
	f.calls = nil
	err := g.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--upgrade-helper") {
		t.Fatalf("upgrade without consent: %v", err)
	}
	if len(f.calls) != 0 {
		t.Errorf("ran before the upgrade was agreed: %q", helperCalls(f))
	}

	// With consent the job reloads on the new build; when that fails the
	// previous build is put back.
	g.Upgrade = true
	f.fail = "bootstrap"
	if err := g.run(context.Background()); err == nil {
		t.Fatal("a failed reload reported success")
	}
	if hash, _ := executableHash(g.Executable); hash != first {
		t.Fatalf("helper after a failed upgrade is %s, want the previous build", hash)
	}
	f.fail = ""
	if err := g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hash, _ := executableHash(g.Executable); hash != g.Digest {
		t.Fatalf("helper after the upgrade is %s", hash)
	}
	if _, err := os.Stat(g.Executable + ".previous"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the previous build stayed: %v", err)
	}
}

func TestLaunchdGoHelperRollbackNamesRecoveryCommand(t *testing.T) {
	g, f, _ := newLaunchdFixture(t, "helper build one")
	if err := g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	next, _, _ := newLaunchdFixture(t, "helper build two")
	g.Source, g.Digest = next.Source, next.Digest
	g.Upgrade = true
	f.bootstrapIO = true
	err := g.run(context.Background())
	if err == nil {
		t.Fatal("a failed reload reported success")
	}
	if want := "sudo launchctl bootstrap system " + g.Service.plistPath; strings.Count(err.Error(), want) < 2 {
		t.Errorf("error %q should name %q for the upgrade and the rollback", err, want)
	}
}

func TestLaunchdGoHelperRemovesTheRustHelperService(t *testing.T) {
	g, f, out := newLaunchdFixture(t, "helper build one")
	if err := os.WriteFile(g.RustPlist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.loaded["system/"+g.RustLabel] = true
	receipt := filepath.Join(g.RustStateDir, "installed.json")
	approvals := filepath.Join(g.RustStateDir, "approvals.json")
	for _, path := range []string{receipt, approvals} {
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls := helperCalls(f)
	bootout := slices.Index(calls, "launchctl bootout system/"+g.RustLabel)
	check := slices.Index(calls, "helper check -uid 1000")
	bootstrap := slices.Index(calls, "launchctl bootstrap system "+g.Service.plistPath)
	if bootout < 0 || bootout < check || bootout > bootstrap {
		t.Fatalf("calls %q", calls)
	}
	if _, err := os.Stat(g.RustPlist); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Rust job stayed: %v", err)
	}
	if _, err := os.Stat(receipt); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Rust receipt stayed: %v", err)
	}
	if _, err := os.Stat(approvals); err != nil {
		t.Errorf("Rust approvals were removed: %v", err)
	}
	if !strings.Contains(out.String(), "Removed the earlier network helper service") {
		t.Errorf("output %q", out.String())
	}
}

// A refused approval changes nothing: no job, no installed helper, and the
// Rust helper stays.
func TestLaunchdGoHelperRefusedApprovalChangesNothing(t *testing.T) {
	g, f, _ := newLaunchdFixture(t, "helper build one")
	if err := os.WriteFile(g.RustPlist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.fail = "approve"
	if err := g.run(context.Background()); err == nil {
		t.Fatal("a refused approval succeeded")
	}
	if slices.ContainsFunc(f.calls, func(c launchctlCall) bool { return c.name == launchctlPath }) {
		t.Errorf("a refused approval ran %q", helperCalls(f))
	}
	for _, path := range []string{g.Service.plistPath, g.Executable} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists after a refused approval: %v", path, err)
		}
	}
	if _, err := os.Stat(g.RustPlist); err != nil {
		t.Errorf("a refused approval removed the Rust job: %v", err)
	}
}

// A helper that changed after the user verified it never runs as root.
func TestLaunchdGoHelperRefusesAChangedExecutable(t *testing.T) {
	g, f, _ := newLaunchdFixture(t, "helper build one")
	if err := os.WriteFile(g.Source, []byte("swapped after verification"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := g.run(context.Background()); err == nil || !strings.Contains(err.Error(), "no privileged code ran") {
		t.Fatalf("run = %v", err)
	}
	if len(f.calls) != 0 {
		t.Errorf("ran %q", helperCalls(f))
	}
}
