// The Go network helper runs only on Linux; its systemd flow takes the
// install lock, which Windows does not provide.
//go:build !windows

package daemonservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

const testGoDocument = `{"version":1,"allowed_uid":1000,"networks":[],"policy":{"address_ranges":["fc00::/7"],"minimum_address_prefix":96,` +
	`"route_ranges":["fc00::/7"],"minimum_route_prefix":16,"maximum_routes_per_attachment":32,"minimum_mtu":1280,"maximum_mtu":1500,` +
	`"maximum_active_attachments":8}}`

func TestParseGoHelperDocument(t *testing.T) {
	site := `{"version":1,"allowed_uid":1000,"networks":[{"interface_name":"dcf94d11d731","address_prefixes":["fd20::/96"],"routes":[],"mtu":1280,` +
		`"dns":{"resolver":"fd53::53","domains":["internal.example"]},"site":{"interface_name":"dsf94d11d731","local_networks":["192.168.1.0/24"],"remote_networks":[],"mtu":1260}}]}`
	for _, tt := range []struct {
		name string
		doc  string
		ok   bool
	}{
		{"policy", testGoDocument, true},
		{"network with DNS and site", site, true},
		{"policy and network", strings.TrimSuffix(site, "}") + `,"policy":` + testGoDocument[strings.Index(testGoDocument, `{"address`):], true},
		{"empty", ``, false},
		{"another user", strings.Replace(testGoDocument, `1000`, `1001`, 1), false},
		{"root", strings.Replace(testGoDocument, `1000`, `0`, 1), false},
		{"nothing approved", `{"version":1,"allowed_uid":1000,"networks":[]}`, false},
		{"two networks", strings.Replace(site, `}]}`, `},{"interface_name":"dcother","address_prefixes":[],"routes":[],"mtu":1280}]}`, 1), false},
		{"unknown field", strings.Replace(testGoDocument, `"networks"`, `"exec":"x","networks"`, 1), false},
		{"unknown policy field", strings.Replace(testGoDocument, `"maximum_active_attachments"`, `"site":true,"maximum_active_attachments"`, 1), false},
		{"trailing data", testGoDocument + `{}`, false},
		{"version 2", strings.Replace(testGoDocument, `"version":1`, `"version":2`, 1), false},
		{"global route range", strings.Replace(testGoDocument, `"route_ranges":["fc00::/7"]`, `"route_ranges":["2000::/3"]`, 1), false},
		{"default route range", strings.Replace(testGoDocument, `"route_ranges":["fc00::/7"]`, `"route_ranges":["::/0"]`, 1), false},
		{"IPv4 address range", strings.Replace(testGoDocument, `"address_ranges":["fc00::/7"]`, `"address_ranges":["10.0.0.0/8"]`, 1), false},
		{"oversized", `{"version":1,"allowed_uid":1000,"networks":[]` + strings.Repeat(" ", maxGoHelperDocument) + `}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseGoHelperDocument([]byte(tt.doc), 1000)
			if (err == nil) != tt.ok {
				t.Fatalf("ParseGoHelperDocument = %v, want ok %v", err, tt.ok)
			}
		})
	}
}

// fakeSystem stands in for systemctl and the helper executable.
type fakeSystem struct {
	t      *testing.T
	calls  []string
	stdin  map[string][]byte
	active bool
	fail   map[string]error
}

func (f *fakeSystem) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	call := filepath.Base(name) + " " + strings.Join(args, " ")
	if strings.HasPrefix(filepath.Base(name), "connect-network-helper-") {
		call = "helper " + strings.Join(args, " ")
	}
	f.calls = append(f.calls, call)
	if stdin != nil {
		f.stdin[call] = stdin
	}
	if err := f.fail[call]; err != nil {
		return []byte("connect-network-helper: " + err.Error()), err
	}
	switch call {
	case "systemctl is-active --quiet " + goHelperUnit + "1000.service":
		if !f.active {
			return nil, errors.New("exit status 3")
		}
	case "systemctl start " + goHelperUnit + "1000.service", "systemctl restart " + goHelperUnit + "1000.service":
		f.active = true
	}
	return nil, nil
}

type goHelperFixture struct {
	g      *systemdGoHelper
	system *fakeSystem
	root   string
	out    *bytes.Buffer
}

func newGoHelperFixture(t *testing.T, contents string) *goHelperFixture {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source", "connect-network-helper")
	for _, dir := range []string{filepath.Dir(source), filepath.Join(root, "libexec"), filepath.Join(root, "lib"), filepath.Join(root, "etc"), filepath.Join(root, "packaged")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(source, []byte(contents), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(contents))
	system := &fakeSystem{t: t, stdin: map[string][]byte{}, fail: map[string]error{}}
	out := &bytes.Buffer{}
	return &goHelperFixture{
		g: &systemdGoHelper{
			goHelperRequest: goHelperRequest{UID: 1000, Source: source, Digest: hex.EncodeToString(sum[:]), Document: []byte(testGoDocument)},
			ExecutableDir:   filepath.Join(root, "libexec", "datum-connect", "1000"),
			StateDir:        filepath.Join(root, "lib", "datum-connect-network-1000"),
			UnitDir:         filepath.Join(root, "etc"),
			TemplateDirs:    []string{filepath.Join(root, "packaged")},
			Run:             system.run,
			Trust:           func(string) error { return nil },
			Relabel:         func(string) error { return nil },
			Out:             out,
		},
		system: system,
		root:   root,
		out:    out,
	}
}

func (f *goHelperFixture) target() string {
	return filepath.Join(f.g.ExecutableDir, "connect-network-helper-"+f.g.Digest)
}

func TestGoHelperFirstInstall(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	instance := goHelperUnit + "1000.service"
	want := []string{
		"systemctl is-active --quiet " + instance,
		"helper approve -uid 1000",
		"helper check -uid 1000",
		"systemctl daemon-reload",
		"systemctl enable " + instance,
		"systemctl start " + instance,
	}
	if !slices.Equal(f.system.calls, want) {
		t.Fatalf("calls:\n got %q\nwant %q", f.system.calls, want)
	}
	// The document goes to the helper unchanged, through standard input.
	if string(f.system.stdin["helper approve -uid 1000"]) != testGoDocument {
		t.Errorf("approve read %q", f.system.stdin["helper approve -uid 1000"])
	}
	// The root copy is named by its digest, private to root, and matches.
	info, err := os.Stat(f.target())
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("installed helper %v, %v", info, err)
	}
	if hash, err := executableHash(f.target()); err != nil || hash != f.g.Digest {
		t.Fatalf("installed helper hash %s, %v", hash, err)
	}
	dropIn, err := os.ReadFile(f.g.dropIn())
	if err != nil || dropInExecutable(dropIn) != f.target() {
		t.Fatalf("drop-in %q, %v", dropIn, err)
	}
	if !strings.Contains(string(dropIn), "ExecStart=\nExecStart="+f.target()+" serve -uid %i\n") {
		t.Errorf("drop-in does not replace ExecStart: %q", dropIn)
	}
	template, err := os.ReadFile(filepath.Join(f.g.UnitDir, goHelperUnit+".service"))
	if err != nil || string(template) != goHelperTemplateUnit {
		t.Fatalf("template unit %v", err)
	}
}

func TestGoHelperKeepsAPackagedTemplate(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	packaged := filepath.Join(f.g.TemplateDirs[0], goHelperUnit+".service")
	if err := os.WriteFile(packaged, []byte("packaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.g.UnitDir, goHelperUnit+".service")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrote a template beside the packaged one: %v", err)
	}
	if _, err := os.Stat(f.g.dropIn()); err != nil {
		t.Fatalf("no drop-in: %v", err)
	}
}

// A later approval on a running helper of the same build restarts nothing:
// the helper reads its approvals on every request.
func TestGoHelperLaterApprovalRestartsNothing(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.system.calls = nil
	f.g.Replace = true
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, call := range f.system.calls {
		if strings.Contains(call, "restart") || strings.Contains(call, "start ") || strings.Contains(call, "stop") {
			t.Errorf("a later approval touched the service: %q", call)
		}
	}
	if !slices.Contains(f.system.calls, "helper approve -uid 1000 -replace") {
		t.Errorf("replace not passed to the helper: %q", f.system.calls)
	}
}

func TestGoHelperUpgradeNeedsConsentAndRollsBack(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := f.target()

	next := newGoHelperFixture(t, "helper build two")
	f.g.Source, f.g.Digest = next.g.Source, next.g.Digest
	f.system.calls = nil
	err := f.g.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--upgrade-helper") {
		t.Fatalf("upgrade without consent: %v", err)
	}
	if slices.ContainsFunc(f.system.calls, func(c string) bool { return strings.HasPrefix(c, "helper ") }) {
		t.Errorf("approved before the upgrade was agreed: %q", f.system.calls)
	}

	// With consent the instance restarts on the new build; when that fails
	// the previous build is put back.
	f.g.Upgrade = true
	f.system.fail["systemctl restart "+goHelperUnit+"1000.service"] = errors.New("start failed")
	f.system.calls = nil
	if err := f.g.run(context.Background()); err == nil {
		t.Fatal("a failed restart reported success")
	}
	if dropIn, _ := os.ReadFile(f.g.dropIn()); dropInExecutable(dropIn) != first {
		t.Fatalf("drop-in after a failed upgrade names %q, want %q", dropInExecutable(dropIn), first)
	}
	delete(f.system.fail, "systemctl restart "+goHelperUnit+"1000.service")
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dropIn, _ := os.ReadFile(f.g.dropIn()); dropInExecutable(dropIn) != f.target() {
		t.Fatalf("drop-in after the upgrade names %q", dropInExecutable(dropIn))
	}
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the previous build stayed: %v", err)
	}
}

func TestGoHelperRemovesTheRustHelperService(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	rust := filepath.Join(f.g.UnitDir, "datum-connect-network-helper-1000.service")
	if err := os.WriteFile(rust, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(f.g.StateDir, 0o711); err != nil {
		t.Fatal(err)
	}
	receipt := filepath.Join(f.g.StateDir, "installed.json")
	approvals := filepath.Join(f.g.StateDir, "approvals.json")
	for _, path := range []string{receipt, approvals} {
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	stop := slices.Index(f.system.calls, "systemctl stop datum-connect-network-helper-1000.service")
	start := slices.Index(f.system.calls, "systemctl start "+goHelperUnit+"1000.service")
	check := slices.Index(f.system.calls, "helper check -uid 1000")
	if stop < 0 || !slices.Contains(f.system.calls, "systemctl disable datum-connect-network-helper-1000.service") || stop < check || stop > start {
		t.Fatalf("calls %q", f.system.calls)
	}
	if _, err := os.Stat(rust); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Rust unit stayed: %v", err)
	}
	if _, err := os.Stat(receipt); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Rust receipt stayed: %v", err)
	}
	if _, err := os.Stat(approvals); err != nil {
		t.Errorf("Rust approvals were removed: %v", err)
	}
	if !strings.Contains(f.out.String(), "Removed the earlier network helper service") {
		t.Errorf("output %q", f.out.String())
	}
}

// A refused approval changes no service: nothing is started, written as a
// unit, or stopped, the Rust helper included.
func TestGoHelperRefusedApprovalChangesNoService(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	rust := filepath.Join(f.g.UnitDir, "datum-connect-network-helper-1000.service")
	os.WriteFile(rust, []byte("[Service]\n"), 0o644)
	f.system.fail["helper approve -uid 1000"] = errors.New("the existing policy differs; review it and approve again with -replace")
	err := f.g.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "approve again with -replace") {
		t.Fatalf("run = %v", err)
	}
	for _, call := range f.system.calls {
		if strings.HasPrefix(call, "systemctl") && !strings.HasPrefix(call, "systemctl is-active") {
			t.Errorf("a refused approval ran %q", call)
		}
	}
	if _, err := os.Stat(f.g.dropIn()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused approval wrote the drop-in: %v", err)
	}
	if _, err := os.Stat(rust); err != nil {
		t.Errorf("a refused approval removed the Rust unit: %v", err)
	}
}

// A helper that changed after the user verified it never runs as root.
func TestGoHelperRefusesAChangedExecutable(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	if err := os.WriteFile(f.g.Source, []byte("swapped after verification"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := f.g.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no privileged code ran") {
		t.Fatalf("run = %v", err)
	}
	if len(f.system.calls) != 0 {
		t.Errorf("ran %q", f.system.calls)
	}
	if _, err := os.Stat(f.target()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the changed executable was installed: %v", err)
	}
}

func TestGoHelperTemplateMatchesPackaging(t *testing.T) {
	packaged, err := os.ReadFile(filepath.Join("..", "..", "..", "connect-daemon", "packaging", "systemd", "datum-connect-network-helper@.service"))
	if err != nil {
		t.Skipf("packaging not in this checkout: %v", err)
	}
	if string(packaged) != goHelperTemplateUnit {
		t.Fatal("goHelperTemplateUnit differs from connect-daemon/packaging/systemd/datum-connect-network-helper@.service")
	}
}

func TestDropInExecutable(t *testing.T) {
	for in, want := range map[string]string{
		goHelperDropIn("/usr/libexec/datum-connect/1000/connect-network-helper-ab"): "/usr/libexec/datum-connect/1000/connect-network-helper-ab",
		"[Service]\nExecStart=\n":                          "",
		"[Service]\nExecStart=relative serve -uid %i\n":    "",
		"[Service]\nExecStart=/bin/sh -c 'evil' x\n":       "",
		"[Service]\nExecStart=/bin/helper serve -uid %i\n": "/bin/helper",
	} {
		if got := dropInExecutable([]byte(in)); got != want {
			t.Errorf("dropInExecutable(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/libexec/datum-connect/1000/x": "/usr/libexec/datum-connect/1000/x",
		"-uid":                              "-uid",
		"/home/a user/plugin":               "'/home/a user/plugin'",
		"it's":                              `'it'\''s'`,
		"$(rm)":                             "'$(rm)'",
		"":                                  "''",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEnsureGoNetworkingRunsOneSudoCommand(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetErr(io.Discard)
	if err := goHelperPlatform(); err != nil {
		// macOS and others: a clear refusal, and nothing run.
		previous := runPrivileged
		t.Cleanup(func() { runPrivileged = previous })
		runPrivileged = func(context.Context, []byte, string, ...string) ([]byte, error) {
			t.Fatal("elevated on a platform without a Go helper setup")
			return nil, nil
		}
		got := EnsureGoNetworking(cmd, "v0", "/unused", uint32(os.Geteuid()), []byte(testGoDocument), false, false)
		if got == nil || !strings.Contains(got.Error(), "not supported") && runtime.GOOS != "linux" {
			t.Fatalf("EnsureGoNetworking = %v", got)
		}
		return
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	for _, marker := range containerMarkers {
		if _, err := os.Lstat(marker); err == nil {
			t.Skip("inside a container")
		}
	}
	uid := uint32(os.Geteuid())
	document := strings.Replace(testGoDocument, "1000", fmt.Sprint(uid), 1)
	executable := filepath.Join(t.TempDir(), "connect-network-helper")
	os.WriteFile(executable, []byte("helper"), 0o755)
	previousRun, previousVersion := runPrivileged, goHelperVersion
	t.Cleanup(func() { runPrivileged, goHelperVersion = previousRun, previousVersion })

	goHelperVersion = func(context.Context, []byte, string, ...string) ([]byte, error) {
		return []byte("datum-connect-network-helper 0.1\n"), nil
	}
	runPrivileged = func(context.Context, []byte, string, ...string) ([]byte, error) {
		t.Fatal("elevated with a helper that is not the Go helper")
		return nil, nil
	}
	if err := EnsureGoNetworking(cmd, "v0", executable, uid, []byte(document), false, false); err == nil || !strings.Contains(err.Error(), "not the Go network helper") {
		t.Fatalf("Rust helper accepted: %v", err)
	}

	goHelperVersion = func(context.Context, []byte, string, ...string) ([]byte, error) {
		return []byte(fmt.Sprintf("connect-network-helper protocol %d approvals 1\n", GoHelperProtocol)), nil
	}
	var calls [][]string
	var stdin []byte
	runPrivileged = func(_ context.Context, in []byte, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		stdin = in
		return nil, nil
	}
	if err := EnsureGoNetworking(cmd, "v0", executable, uid, []byte(document), true, true); err != nil {
		t.Fatal(err)
	}
	hash, _ := executableHash(executable)
	plugin, _ := os.Executable()
	want := []string{"/usr/bin/sudo", "--", plugin, "daemon", "helper", "approve", "--uid", fmt.Sprint(uid), "--executable", executable, "--sha256", hash, "--upgrade", "--replace-approval"}
	if len(calls) != 1 || !slices.Equal(calls[0], want) || string(stdin) != document {
		t.Fatalf("sudo calls %q stdin %q", calls, stdin)
	}
}
