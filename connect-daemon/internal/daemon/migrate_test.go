package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
)

// rustFixture is a state directory as the Rust daemon leaves it: its
// state.json (testdata/rust-state.json, laid out as serde_json writes
// connect-lib's DaemonState), a datumctl session descriptor for proj, a
// Connector credential for headless, a Connector key and the setup token.
type rustFixture struct {
	dir   string            // the state directory, the Rust daemon's --repo
	files map[string][]byte // path relative to dir -> contents
}

func newRustFixture(t *testing.T) *rustFixture {
	t.Helper()
	state, err := os.ReadFile(filepath.Join("testdata", "rust-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &rustFixture{dir: t.TempDir(), files: map[string][]byte{
		"daemon/state.json": state,
		"daemon/projects/proj/credentials.json": []byte(`{"type":"datumctl_session","project_id":"proj",` +
			`"api_endpoint":"https://api.example.com","helper_path":"/usr/bin/datumctl","session":"me@example.com"}`),
		"daemon/projects/headless/credentials.json": []byte(`{"type":"connector","project_id":"headless",` +
			`"api_endpoint":"https://api.example.com","token_uri":"https://auth.example.com/token","client_id":"c","refresh_token":"secret-refresh"}`),
		"daemon/projects/proj/connector.key": bytes.Repeat([]byte{7}, 32),
		"daemon_auth/setup.token":            []byte("setup-token\n"),
	}}
	for name, data := range f.files {
		path := filepath.Join(f.dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// unchanged fails the test when the import changed any file the Rust daemon
// owns.
func (f *rustFixture) unchanged(t *testing.T) {
	t.Helper()
	for name, want := range f.files {
		got, err := os.ReadFile(filepath.Join(f.dir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s was changed or removed (err %v)", name, err)
		}
	}
}

func (f *rustFixture) own(t *testing.T) *fileState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "daemon", "connectd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state fileState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	return &state
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestImportRustStateCarriesIntentOver(t *testing.T) {
	f := newRustFixture(t)
	report, err := ImportRustState(f.dir, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	if !report.Imported || !reflect.DeepEqual(report.Projects, []string{"headless", "idle", "proj"}) {
		t.Fatalf("report %+v", report)
	}
	want := map[string]*projectState{
		"proj": {
			DesiredUp: true, Connector: "laptop", ConnectorUID: "00000000-0000-4000-8000-000000000001",
			Session:  &sessionState{HelperPath: "/usr/bin/datumctl", Session: "me@example.com", APIEndpoint: "https://api.example.com"},
			Networks: []string{"net-a", "net-c"}, // net-b was left
		},
		"headless": {
			DesiredUp: true, Connector: "server", ConnectorUID: "00000000-0000-4000-8000-000000000002",
			// The Rust daemon's own copy, which holds its latest rotated
			// refresh token, by reference: no secret is copied.
			Credentials: &credentialsState{Path: filepath.Join(f.dir, "daemon", "projects", "headless", "credentials.json"), APIEndpoint: "https://api.example.com", TokenURI: "https://auth.example.com/token"},
			Networks:    []string{"net-d"},
		},
		"idle": {Networks: []string{}},
	}
	if got := f.own(t); got.Version != stateVersion || !reflect.DeepEqual(got.Projects, want) {
		t.Errorf("imported state:\n%+v\nwant\n%+v", got.Projects, want)
	}
	notices := strings.Join(report.Notices, "\n")
	for _, want := range []string{
		"project proj: 1 shared services, 1 dials, 1 peer networks are not supported",
		"1 local API tokens",
	} {
		if !strings.Contains(notices, want) {
			t.Errorf("notices do not say %q:\n%s", want, notices)
		}
	}
	if strings.Contains(notices, "headless") {
		t.Errorf("a credentials-file project was reported as not carried over:\n%s", notices)
	}
	if strings.Contains(notices, "secret-refresh") {
		t.Error("a notice carries a credential")
	}
	own, _ := os.ReadFile(filepath.Join(f.dir, "daemon", "connectd.json"))
	if strings.Contains(string(own), "secret-refresh") {
		t.Error("the imported state holds the credential's secret")
	}
	f.unchanged(t)
}

func TestImportRustStateIsIdempotent(t *testing.T) {
	f := newRustFixture(t)
	if _, err := ImportRustState(f.dir, quietLog()); err != nil {
		t.Fatal(err)
	}
	// The user changes something under this daemon.
	st, err := openStore(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	state, _ := st.load()
	state.Projects["proj"].DesiredUp = false
	state.Projects["proj"].Networks = []string{"net-a"}
	if err := st.save(state); err != nil {
		t.Fatal(err)
	}
	st.close()
	before, _ := os.ReadFile(filepath.Join(f.dir, "daemon", "connectd.json"))

	// Every later start with the same Rust state changes nothing.
	for range 2 {
		report, err := ImportRustState(f.dir, quietLog())
		if err != nil || report.Imported || len(report.Notices) != 0 {
			t.Fatalf("second import: %+v, %v", report, err)
		}
	}
	after, _ := os.ReadFile(filepath.Join(f.dir, "daemon", "connectd.json"))
	if !bytes.Equal(before, after) {
		t.Error("a repeated import overwrote this daemon's state")
	}
	f.unchanged(t)
}

func TestImportRustStateAgainAfterTheRustDaemonRan(t *testing.T) {
	f := newRustFixture(t)
	if _, err := ImportRustState(f.dir, quietLog()); err != nil {
		t.Fatal(err)
	}
	// A project only this daemon knows survives a later import.
	st, err := openStore(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	state, _ := st.load()
	state.Projects["other"] = &projectState{DesiredUp: true, Connector: "x", Networks: []string{"net-z"}}
	if err := st.save(state); err != nil {
		t.Fatal(err)
	}
	st.close()

	// After a downgrade the Rust daemon ran and the user left net-a.
	var rust map[string]any
	if err := json.Unmarshal(f.files["daemon/state.json"], &rust); err != nil {
		t.Fatal(err)
	}
	networks := rust["projects"].(map[string]any)["proj"].(map[string]any)["managed_networks"].(map[string]any)
	networks["net-a"].(map[string]any)["desired_attached"] = false
	rewritten, _ := json.MarshalIndent(rust, "", "  ")
	if err := os.WriteFile(filepath.Join(f.dir, "daemon", "state.json"), rewritten, 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := ImportRustState(f.dir, quietLog())
	if err != nil || !report.Imported {
		t.Fatalf("import after a Rust run: %+v, %v", report, err)
	}
	got := f.own(t)
	if p := got.Projects["proj"]; !reflect.DeepEqual(p.Networks, []string{"net-c"}) || p.Session == nil {
		t.Errorf("proj after the second import: %+v", p)
	}
	if p := got.Projects["other"]; p == nil || !reflect.DeepEqual(p.Networks, []string{"net-z"}) {
		t.Errorf("the import dropped a project only this daemon knows: %+v", p)
	}
}

func TestImportRustStateKeepsThisDaemonsOwnState(t *testing.T) {
	f := newRustFixture(t)
	own := []byte(`{"version":1,"projects":{"proj":{"desired_up":false,"connector":"laptop","networks":[]}}}` + "\n")
	if err := os.WriteFile(filepath.Join(f.dir, "daemon", "connectd.json"), own, 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := ImportRustState(f.dir, quietLog())
	if err != nil || report.Imported || len(report.Notices) != 1 {
		t.Fatalf("import over existing state: %+v, %v", report, err)
	}
	if got, _ := os.ReadFile(filepath.Join(f.dir, "daemon", "connectd.json")); !bytes.Equal(got, own) {
		t.Error("the import replaced this daemon's existing state")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "daemon", rustImportMarker)); err != nil {
		t.Errorf("no marker recorded: %v", err)
	}
	if report, _ := ImportRustState(f.dir, quietLog()); report.Imported || len(report.Notices) != 0 {
		t.Errorf("the notice repeats: %+v", report)
	}
}

func TestImportRustStateWithNothingToImport(t *testing.T) {
	dir := t.TempDir()
	report, err := ImportRustState(dir, quietLog())
	if err != nil || report.Imported {
		t.Fatalf("import without Rust state: %+v, %v", report, err)
	}
	for _, name := range []string{"connectd.json", rustImportMarker} {
		if _, err := os.Stat(filepath.Join(dir, "daemon", name)); !os.IsNotExist(err) {
			t.Errorf("%s was created: %v", name, err)
		}
	}
}

func TestImportRustStateRefusesStateItCannotRead(t *testing.T) {
	for name, tt := range map[string]struct{ state, reason string }{
		"not JSON":        {"{", "the Rust daemon's state.json is not valid JSON of the expected shape"},
		"wrong shape":     {`{"version":1,"projects":"secret-value"}`, "the Rust daemon's state.json is not valid JSON of the expected shape"},
		"another version": {`{"version":2,"projects":{}}`, "the Rust daemon's state.json has a version this daemon does not support"},
	} {
		state := tt.state
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "daemon", "state.json")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(state), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := ImportRustState(dir, quietLog())
			if err == nil {
				t.Fatal("imported unreadable Rust state")
			}
			// The reason status shows is fixed text: no contents, no path.
			if got := RustImportFailure(err); got != tt.reason {
				t.Errorf("RustImportFailure = %q, want %q", got, tt.reason)
			}
			for _, name := range []string{"connectd.json", rustImportMarker} {
				if _, err := os.Stat(filepath.Join(dir, "daemon", name)); !os.IsNotExist(err) {
					t.Errorf("%s was created: %v", name, err)
				}
			}
			if got, _ := os.ReadFile(path); string(got) != state {
				t.Error("state.json was changed")
			}
		})
	}
}

// TestImportRustStateReasonForAnUnreadableFile: a state.json that cannot be
// read at all fails with a reason that names no path.
func TestImportRustStateReasonForAnUnreadableFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "daemon", "state.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := ImportRustState(dir, quietLog())
	if got := RustImportFailure(err); got != "the Rust daemon's state.json cannot be read" || strings.Contains(got, dir) {
		t.Errorf("RustImportFailure(%v) = %q", err, got)
	}
}

// TestStatusReportsAFailedImportUntilUp: a daemon whose start could not
// import the Rust state says so in every project's status, also one it
// does not know, until an up succeeds. A start with nothing to report
// says nothing.
func TestStatusReportsAFailedImportUntilUp(t *testing.T) {
	const reason = "the Rust daemon's state.json cannot be read"
	e := &env{t: t, dir: t.TempDir(), resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels(),
		rustImportFailure: reason}
	e.start()
	ctx := context.Background()
	for _, project := range []string{testProject, "other"} {
		if status, err := e.d.Status(ctx, project); err != nil || status.RustImportFailure != reason {
			t.Errorf("status of %s before up: %+v, %v", project, status, err)
		}
	}
	// An up that fails does not dismiss it.
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "stored"}); err == nil {
		t.Fatal("up without a session succeeded")
	}
	if status, _ := e.d.Status(ctx, testProject); status.RustImportFailure != reason {
		t.Errorf("a failed up dismissed the import failure: %+v", status)
	}
	if status := e.up(); status.RustImportFailure != "" {
		t.Errorf("up still reports the import failure: %q", status.RustImportFailure)
	}
	if status, _ := e.d.Status(ctx, "other"); status.RustImportFailure != "" {
		t.Errorf("status after up still reports the import failure: %q", status.RustImportFailure)
	}
	// A project the daemon knows reports a failed import as well.
	e.d.Close()
	e.rustImportFailure = reason
	e.start()
	if status, err := e.d.Status(ctx, testProject); err != nil || status.RustImportFailure != reason || !status.Enrolled {
		t.Errorf("status of a known project: %+v, %v", status, err)
	}
	// The up saved this daemon's own state, which wins over Rust state that
	// was never imported: the next start does not fail on it again.
	e.d.Close()
	if err := os.WriteFile(filepath.Join(e.dir, "daemon", "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportRustState(e.dir, quietLog()); err != nil {
		t.Errorf("the start after up failed the import again: %v", err)
	}

	if status, _ := newEnv(t).d.Status(ctx, testProject); status.RustImportFailure != "" {
		t.Errorf("a daemon without a failed import reports one: %q", status.RustImportFailure)
	}
}

// TestUpgradedDaemonReattachesImportedNetworks is the upgrade: the Rust
// daemon's directory, the import, then a daemon start that resumes the
// project with the saved login and attaches the joined networks the helper
// approves, with the device's existing key.
func TestUpgradedDaemonReattachesImportedNetworks(t *testing.T) {
	f := newRustFixture(t)
	if _, err := ImportRustState(f.dir, quietLog()); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dir: f.dir, resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels()}
	a := e.network(testPlan("net-a", 1))
	c := e.network(testPlan("net-c", 3))
	e.start()

	e.waitState("net-a", localapi.StateConnected)
	e.waitState("net-c", localapi.StateConnected)
	if e.tunnels.started(a) != 1 || e.tunnels.started(c) != 1 {
		t.Error("the imported networks were not attached once each")
	}
	if cfg := e.lastConfig(); cfg.Project != testProject || cfg.Connector != "laptop" || cfg.Session != "me@example.com" ||
		cfg.HelperPath != "/usr/bin/datumctl" || cfg.APIEndpoint != "https://api.example.com" {
		t.Errorf("resumed with %+v", cfg)
	}
	status, err := e.d.Status(context.Background(), testProject)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Running || !status.DesiredUp || status.Connector == nil ||
		status.Connector.PublicKey != hex.EncodeToString(ed25519.NewKeyFromSeed(f.files["daemon/projects/proj/connector.key"]).Public().(ed25519.PublicKey)) {
		t.Errorf("upgraded project %+v", status)
	}
	if len(status.Networks) != 2 {
		t.Errorf("networks %+v, want net-a and net-c", status.Networks)
	}
	e.d.Close()
	f.unchanged(t)

	// Another start, as after a reboot, imports nothing again.
	if report, err := ImportRustState(f.dir, quietLog()); err != nil || report.Imported {
		t.Errorf("import on the next start: %+v, %v", report, err)
	}
}

// TestUpgradedDaemonReattachesUnderPolicy is the upgrade on a host whose Go
// helper holds only the administrator's policy, as the first approval
// through the plugin leaves it: the imported networks are opened by the
// policy, not by exact approvals the import never had. Until the helper
// holds anything, they wait for an approval and the helper refuses to open them.
func TestUpgradedDaemonReattachesUnderPolicy(t *testing.T) {
	f := newRustFixture(t)
	if _, err := ImportRustState(f.dir, quietLog()); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dir: f.dir, resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels()}
	e.resolver.set(testPlan("net-a", 1))
	e.resolver.set(testPlan("net-c", 3))
	e.start()
	e.waitState("net-a", localapi.StateApprovalRequired)
	if s := e.helper.session(InterfaceName(testProject, "net-a")); s != nil {
		t.Fatal("a session was opened with nothing approved")
	}
	e.d.Close()

	policy := helper.RustDefaultPolicy(nil)
	e.helper.mu.Lock()
	e.helper.policy = &policy
	e.helper.mu.Unlock()
	e.start()
	for _, network := range []string{"net-a", "net-c"} {
		e.waitState(network, localapi.StateConnected)
		if !slices.Contains(e.helper.calls(), "open "+InterfaceName(testProject, network)+" by policy") {
			t.Errorf("%s: not opened by the policy: %q", network, e.helper.calls())
		}
	}
}

// TestMigratedUpRereadsConnector: the Rust daemon enrolled the device, so
// the first up after the import only reads the Connector the import named.
// It never creates one, which would bring back a Connector an administrator
// deleted.
func TestMigratedUpRereadsConnector(t *testing.T) {
	f := newRustFixture(t)
	if _, err := ImportRustState(f.dir, quietLog()); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dir: f.dir, resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels()}
	e.start()
	e.up()
	calls := e.control.calls()
	if !slices.Contains(calls, "refresh-connector laptop") || slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "ensure-connector") }) {
		t.Errorf("up after the import: %q, want only a refresh of laptop", calls)
	}

	// A Connector the control plane no longer has is reported, not recreated.
	e.control.mu.Lock()
	e.control.refreshErr = binding.ErrConnectorNotFound
	e.control.mu.Unlock()
	if _, err := e.d.Up(context.Background(), localapi.UpRequest{Project: testProject, Auth: "auto", Session: testSession}); err == nil {
		t.Error("up succeeded without the Connector")
	}
	if slices.ContainsFunc(e.control.calls(), func(c string) bool { return strings.HasPrefix(c, "ensure-connector") }) {
		t.Errorf("a missing Connector was created: %q", e.control.calls())
	}
}

// A record of the import that cannot be written loses no state, so status
// has nothing to report: the reason is empty and the full error is kept
// for the log.
func TestImportRecordFailureIsNotAFailedImport(t *testing.T) {
	// A file where the state directory should be: the record cannot be
	// written below it.
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := &store{dir: blocked}
	err := s.saveMarker("digest", time.Unix(0, 0))
	if err == nil {
		t.Fatal("the record was written below a file")
	}
	if got := RustImportFailure(err); got != "" {
		t.Errorf("reason %q, want none", got)
	}
	if got := RustImportFailure(errors.New("other")); got == "" {
		t.Error("an unknown import error has no reason")
	}
}
