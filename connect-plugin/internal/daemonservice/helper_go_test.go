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
	"os/exec"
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
	// The Rust flow's executable goes with its service; a file it did not
	// name that way stays.
	rustExecutable, other := rustHelperFiles(t, f)
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rustExecutable); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the Rust helper executable stayed: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file the Rust flow did not name was removed: %v", err)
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

// A refused first approval leaves nothing of the attempt behind: not the
// executable it copied, and none of the directories it created. A
// directory that was there before stays.
func TestGoHelperRefusedApprovalRemovesWhatItCreated(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	f.system.fail["helper approve -uid 1000"] = errors.New("the existing policy differs; review it and approve again with -replace")
	if err := f.g.run(context.Background()); err == nil {
		t.Fatal("a refused approval succeeded")
	}
	for _, dir := range []string{filepath.Join(f.root, "libexec", "datum-connect"), f.g.StateDir} {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			entries, _ := os.ReadDir(dir)
			t.Errorf("%s stayed (%v), holding %v", dir, err, entries)
		}
	}
	for _, dir := range []string{filepath.Join(f.root, "libexec"), filepath.Join(f.root, "lib")} {
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("a directory that was there before was removed: %v", err)
		}
	}

	// A directory that holds something, such as the approvals of an
	// earlier setup, stays; so does a directory that was there before.
	f = newGoHelperFixture(t, "helper build one")
	if err := os.MkdirAll(f.g.StateDir, 0o711); err != nil {
		t.Fatal(err)
	}
	approvals := filepath.Join(f.g.StateDir, "approvals.json")
	if err := os.WriteFile(approvals, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.system.fail["helper approve -uid 1000"] = errors.New("refused")
	if err := f.g.run(context.Background()); err == nil {
		t.Fatal("a refused approval succeeded")
	}
	if _, err := os.Stat(approvals); err != nil {
		t.Errorf("the earlier approvals are gone: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.g.StateDir, "installer")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the installer lock directory stayed: %v", err)
	}
}

// Once the unit may name the executable, a later failure leaves the
// executable in place: removing it would leave a unit that starts nothing.
func TestGoHelperFailedStartKeepsTheExecutableTheUnitNames(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	f.system.fail["systemctl start "+goHelperUnit+"1000.service"] = errors.New("start failed")
	if err := f.g.run(context.Background()); err == nil {
		t.Fatal("a failed start reported success")
	}
	dropIn, err := os.ReadFile(f.g.dropIn())
	if err != nil {
		t.Fatal(err)
	}
	if dropInExecutable(dropIn) != f.target() {
		t.Fatalf("drop-in names %q, want %q", dropInExecutable(dropIn), f.target())
	}
	if _, err := os.Stat(f.target()); err != nil {
		t.Errorf("the executable the unit names is gone: %v", err)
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

// TestGoHelperManualCommandChecksAUserOwnedPlugin runs the printed command
// with a stand-in sudo. The plugin lives where its user can change it, so the
// command must run a root-side copy whose SHA-256 it checked, and must run
// nothing when the plugin changed after the command was printed.
func TestGoHelperManualCommandChecksAUserOwnedPlugin(t *testing.T) {
	if err := goHelperPlatform(); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	helper := filepath.Join(dir, "connect-network-helper")
	if err := os.WriteFile(helper, []byte("helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	ran := filepath.Join(dir, "ran")
	plugin := filepath.Join(dir, "plugin dir", "datumctl-connect")
	if err := os.MkdirAll(filepath.Dir(plugin), 0o755); err != nil {
		t.Fatal(err)
	}
	// The stand-in plugin records where it ran from, its arguments and the
	// document on standard input.
	script := "#!/bin/sh\n{ echo \"$0\"; echo \"$*\"; cat; } > " + shellQuote(ran) + "\n"
	if err := os.WriteFile(plugin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -- ] && shift\nexec \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	previousPlugin, previousTrust := pluginExecutable, trustedPluginPath
	t.Cleanup(func() { pluginExecutable, trustedPluginPath = previousPlugin, previousTrust })
	pluginExecutable = func() (string, error) { return plugin, nil }
	trustedPluginPath = validatePrivilegedExecutable

	uid := uint32(os.Geteuid())
	document := strings.Replace(testGoDocument, "1000", fmt.Sprint(uid), 1)
	command := GoHelperManualCommand(uid, []byte(document), helper, false, false)
	pluginHash, _ := executableHash(plugin)
	if !strings.Contains(command, pluginHash) || strings.Contains(command, "sudo -- "+shellQuote(plugin)) {
		t.Fatalf("command runs the user's plugin unchecked or does not show its SHA-256:\n%s", command)
	}
	// The copies go in a directory of the test's own, so a copy another
	// run left in the shared one is not mistaken for this run's.
	scratch := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		t.Fatal(err)
	}
	// Not every mktemp honours TMPDIR for a directory without a template,
	// so a stand-in passes one.
	mktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Skip(err)
	}
	shim := "#!/bin/sh\nexec " + shellQuote(mktemp) + " -d \"$TMPDIR/tmp.XXXXXX\"\n"
	if err := os.WriteFile(filepath.Join(bin, "mktemp"), []byte(shim), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func() error {
		shell := exec.Command("/bin/sh", "-c", command)
		shell.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR="+scratch)
		output, err := shell.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, output)
		}
		return nil
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(ran)
	if err != nil {
		t.Fatalf("the plugin copy did not run: %v", err)
	}
	lines := strings.SplitN(string(got), "\n", 3)
	hash, _ := executableHash(helper)
	if lines[0] == plugin || !strings.HasSuffix(lines[0], "/datumctl-connect") ||
		lines[1] != "daemon helper approve --uid "+fmt.Sprint(uid)+" --executable "+helper+" --sha256 "+hash ||
		strings.TrimSpace(lines[2]) != document {
		t.Fatalf("the copy ran as %q", got)
	}
	if _, err := os.Stat(filepath.Dir(lines[0])); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the command left its copy behind: %v", err)
	}

	// The user swaps the plugin after the command was printed.
	os.Remove(ran)
	if err := os.WriteFile(plugin, []byte(script+"# changed\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	err = run()
	if _, statErr := os.Stat(ran); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("a changed plugin ran as root")
	}
	// The command fails, says why, and still removes its copy.
	if err == nil || !strings.Contains(err.Error(), "The plugin changed after this command was printed") {
		t.Errorf("the command with a changed plugin: %v", err)
	}
	if copies, _ := filepath.Glob(filepath.Join(scratch, "*", "datumctl-connect")); len(copies) > 0 {
		t.Errorf("the failed command left its copy behind: %v", copies)
	}

	// A plugin that root owns, in directories only root can change, runs
	// where it is.
	trustedPluginPath = func(string) error { return nil }
	command = GoHelperManualCommand(uid, []byte(document), helper, false, false)
	if !strings.HasPrefix(command, "sudo -- "+shellQuote(plugin)+" daemon helper approve ") || strings.Contains(command, "mktemp") {
		t.Fatalf("command for a root-owned plugin:\n%s", command)
	}
}

// rustHelperFiles puts the Rust flow's helper executable in the user's
// executable directory, and beside it a file named otherwise.
func rustHelperFiles(t *testing.T, f *goHelperFixture) (rust, other string) {
	t.Helper()
	if err := os.MkdirAll(f.g.ExecutableDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rust = filepath.Join(f.g.ExecutableDir, "helper-"+strings.Repeat("ab", 32))
	other = filepath.Join(f.g.ExecutableDir, "helper-notes")
	for _, path := range []string{rust, other} {
		if err := os.WriteFile(path, []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return rust, other
}

// An executable the Rust flow left after its service was removed goes at
// the next setup.
func TestGoHelperRemovesALeftoverRustExecutable(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	rustExecutable, other := rustHelperFiles(t, f)
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rustExecutable); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the Rust helper executable stayed: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file the Rust flow did not name was removed: %v", err)
	}
}

func TestGoHelperUninstall(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	if err := f.g.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	rust := filepath.Join(f.g.UnitDir, "datum-connect-network-helper-1000.service")
	if err := os.WriteFile(rust, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rustExecutable, other := rustHelperFiles(t, f)
	approvals := filepath.Join(f.g.StateDir, "networks.json")
	if err := os.WriteFile(approvals, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Files named almost as the setup names its helper are not its own.
	lookalikes := []string{"connect-network-helper-notes", "connect-network-helper-" + strings.Repeat("AB", 32), "connect-network-helper-" + strings.Repeat("ab", 31)}
	for _, name := range lookalikes {
		if err := os.WriteFile(filepath.Join(f.g.ExecutableDir, name), []byte("x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.system.calls = nil

	if err := f.g.uninstall(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	instance := goHelperUnit + "1000.service"
	if !slices.Equal(f.system.calls[:1], []string{"systemctl disable --now " + instance}) ||
		!slices.Contains(f.system.calls, "systemctl stop datum-connect-network-helper-1000.service") ||
		f.system.calls[len(f.system.calls)-1] != "systemctl daemon-reload" {
		t.Fatalf("calls %q", f.system.calls)
	}
	for _, gone := range []string{f.g.dropIn(), filepath.Dir(f.g.dropIn()), f.target(), rust, rustExecutable} {
		if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s stayed: %v", gone, err)
		}
	}
	// Another user's instances use the template; a file the setup did not
	// name, and the approvals, stay.
	kept := []string{filepath.Join(f.g.UnitDir, goHelperUnit+".service"), other, approvals}
	for _, name := range lookalikes {
		kept = append(kept, filepath.Join(f.g.ExecutableDir, name))
	}
	for _, kept := range kept {
		if _, err := os.Lstat(kept); err != nil {
			t.Errorf("%s was removed: %v", kept, err)
		}
	}

	// Run again, with nothing of the user's left, it succeeds. Only the
	// template is there, so the instance is stopped once more.
	f.system.calls = nil
	if err := f.g.uninstall(context.Background(), false); err != nil {
		t.Fatalf("a second uninstall: %v", err)
	}
	// The approvals go only when asked.
	if err := f.g.uninstall(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(f.g.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state directory stayed: %v", err)
	}
}

// TestGoHelperUninstallOfNothing: on a host where no helper was ever set up
// for the user, uninstall calls systemctl not at all and succeeds.
func TestGoHelperUninstallOfNothing(t *testing.T) {
	f := newGoHelperFixture(t, "helper build one")
	// A unit systemd does not know cannot be stopped.
	f.system.fail["systemctl disable --now "+goHelperUnit+"1000.service"] = errors.New("exit status 5")
	f.system.fail["systemctl stop datum-connect-network-helper-1000.service"] = errors.New("exit status 5")
	if err := f.g.uninstall(context.Background(), false); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if len(f.system.calls) != 0 {
		t.Errorf("calls %q", f.system.calls)
	}
}

// The plugin's owner chooses its path, so nothing in the printed command
// may let that path leave a comment or a quoted word.
func TestGoHelperManualCommandKeepsThePluginPathQuoted(t *testing.T) {
	if err := goHelperPlatform(); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	helper := filepath.Join(dir, "connect-network-helper")
	if err := os.WriteFile(helper, []byte("helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "marker")
	plugin := filepath.Join(dir, "a\ntouch "+marker+"\n#", "datumctl-connect")
	if err := os.MkdirAll(filepath.Dir(plugin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plugin, []byte("#!/bin/sh\ncat >/dev/null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\n[ \"$1\" = -- ] && shift\nexec \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	previousPlugin, previousTrust := pluginExecutable, trustedPluginPath
	t.Cleanup(func() { pluginExecutable, trustedPluginPath = previousPlugin, previousTrust })
	pluginExecutable = func() (string, error) { return plugin, nil }
	trustedPluginPath = validatePrivilegedExecutable

	uid := uint32(os.Geteuid())
	document := strings.Replace(testGoDocument, "1000", fmt.Sprint(uid), 1)
	command := GoHelperManualCommand(uid, []byte(document), helper, false, false)
	if command == "" {
		t.Fatal("no command was printed")
	}
	header, _, found := strings.Cut(command, "\n(\n")
	if !found {
		t.Fatalf("command has no subshell:\n%s", command)
	}
	for _, line := range strings.Split(header, "\n") {
		if !strings.HasPrefix(line, "# ") {
			t.Fatalf("header line is not a comment: %q", line)
		}
	}
	shell := exec.Command("/bin/sh", "-c", command)
	shell.Env = append(os.Environ(), "PATH="+bin+":/usr/bin:/bin:/usr/sbin:/sbin")
	if output, err := shell.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("part of the plugin's path ran as a command")
	}
}
