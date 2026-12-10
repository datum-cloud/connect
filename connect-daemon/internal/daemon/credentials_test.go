//go:build unix

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.datum.net/connect-daemon/internal/localapi"
)

const testSecret = "secret-refresh-token"

// fakeTokenEndpoint answers token exchanges with access-N while refuse is
// false, and with 401 and a body that echoes the request otherwise. While
// rotate is set, each answer also carries the refresh token rotated-N.
type fakeTokenEndpoint struct {
	*httptest.Server
	refuse    atomic.Bool
	rotate    atomic.Bool
	exchanges atomic.Int32
	// sent is the refresh token of the last exchange.
	sent atomic.Value
}

func newFakeTokenEndpoint(t *testing.T) *fakeTokenEndpoint {
	t.Helper()
	f := &fakeTokenEndpoint{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.sent.Store(r.PostForm.Get("refresh_token"))
		n := f.exchanges.Add(1)
		if f.refuse.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, `{"error":"invalid_grant","echo":%q}`, r.PostForm.Encode())
			return
		}
		rotated := ""
		if f.rotate.Load() {
			rotated = fmt.Sprintf(`,"refresh_token":"rotated-%d"`, n)
		}
		fmt.Fprintf(w, `{"access_token":"access-%d","token_type":"bearer","expires_in":3600%s}`, n, rotated)
	}))
	t.Cleanup(f.Close)
	return f
}

// credentialsFile writes a connector credential for project to a 0600 file.
func credentialsFile(t *testing.T, endpoint *fakeTokenEndpoint, project string) string {
	t.Helper()
	return credentialsFileWith(t, endpoint, project, testSecret)
}

// credentialsFileWith is credentialsFile with another refresh token.
func credentialsFileWith(t *testing.T, endpoint *fakeTokenEndpoint, project, refresh string) string {
	t.Helper()
	data, _ := json.Marshal(map[string]string{
		"type": "connector", "project_id": project, "api_endpoint": "https://api.example.test",
		"token_uri": endpoint.URL + "/token", "client_id": "client", "refresh_token": refresh,
	})
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// syncBuffer collects the daemon's log from every goroutine.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestUpWithACredentialsFile(t *testing.T) {
	ctx := context.Background()
	endpoint := newFakeTokenEndpoint(t)
	logs := &syncBuffer{}
	e := &env{t: t, dir: t.TempDir(), resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels(),
		log: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	e.start()
	path := credentialsFile(t, endpoint, testProject)

	status, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Name: "server", Auth: "auto", CredentialsFile: path})
	if err != nil {
		t.Fatal(err)
	}
	if !status.Running || !status.CredentialConfigured || status.Authentication == nil ||
		*status.Authentication != (localapi.Authentication{Kind: "credential_file"}) || status.LastError != "" {
		t.Errorf("status %+v", status)
	}
	cfg := e.lastConfig()
	if cfg.Tokens == nil || cfg.HelperPath != "" || cfg.APIEndpoint != "https://api.example.test" {
		t.Errorf("resolver config %+v", cfg)
	}
	if endpoint.exchanges.Load() != 1 {
		t.Errorf("%d exchanges at up, want the first one", endpoint.exchanges.Load())
	}
	// The resolver and the control plane share one source.
	if token, err := cfg.Tokens.Token(ctx); err != nil || token != "access-1" {
		t.Errorf("shared token %q, %v", token, err)
	}

	// The state names the file and holds no secret.
	saved, err := os.ReadFile(filepath.Join(e.dir, "daemon", "connectd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state fileState
	if err := json.Unmarshal(saved, &state); err != nil {
		t.Fatal(err)
	}
	if got := state.Projects[testProject].Credentials; got == nil || got.Path != path || state.Projects[testProject].Session != nil {
		t.Errorf("saved %+v", state.Projects[testProject])
	}

	// A restart, as after a reboot, reads the API with the same file.
	e.d.Close()
	e.start()
	if cfg := e.lastConfig(); cfg.Tokens == nil {
		t.Fatal("the restarted daemon has no token source")
	}
	if token, err := e.lastConfig().Tokens.Token(ctx); err != nil || token != "access-2" {
		t.Errorf("token after restart %q, %v", token, err)
	}
	restarted, _ := e.d.Status(ctx, testProject)
	if !restarted.Running || restarted.Authentication == nil || restarted.Authentication.Kind != "credential_file" {
		t.Errorf("restarted %+v", restarted)
	}

	// No secret or token in the state directory, the log, or the API.
	handler, err := localapi.NewHandler(e.d, localapi.Options{Token: "AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Logger: e.log})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/status?project="+testProject, nil)
	req.Header.Set("Authorization", "Bearer AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"credential_file"`) {
		t.Fatalf("status API %d %s", rec.Code, rec.Body)
	}
	texts := map[string]string{"log": logs.String(), "status API": rec.Body.String()}
	filepath.WalkDir(e.dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := os.ReadFile(p)
			texts[p] = string(data)
		}
		return nil
	})
	for where, text := range texts {
		if strings.Contains(text, testSecret) || strings.Contains(text, "access-") {
			t.Errorf("%s carries a secret or a token:\n%s", where, text)
		}
	}
}

func TestUpRefusesAnUnusableCredentialsFile(t *testing.T) {
	ctx := context.Background()
	endpoint := newFakeTokenEndpoint(t)
	open := credentialsFile(t, endpoint, testProject)
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	malformed := filepath.Join(t.TempDir(), "malformed.json")
	if err := os.WriteFile(malformed, []byte(`{"type":"connector",`+testSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct{ path, want string }{
		"world readable":  {open, "chmod 600"},
		"malformed":       {malformed, "not a JSON object"},
		"another project": {credentialsFile(t, endpoint, "other-project"), "for project other-project"},
		"relative":        {"credentials.json", "absolute"},
	} {
		e := newEnv(t)
		_, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: tt.path})
		var api *localapi.Error
		if !errors.As(err, &api) || api.Status != http.StatusBadRequest || !strings.Contains(api.Message, tt.want) || strings.Contains(api.Message, testSecret) {
			t.Errorf("%s: %v, want 400 saying %q", name, err, tt.want)
		}
		status, _ := e.d.Status(ctx, testProject)
		if status.DesiredUp || status.Running || status.CredentialConfigured || len(e.control.calls()) != 0 {
			t.Errorf("%s: a refused file changed the project: %+v", name, status)
		}
	}
	if endpoint.exchanges.Load() != 0 {
		t.Error("an unusable file was sent to the token endpoint")
	}
}

func TestCredentialsRefusalIsInTheStatus(t *testing.T) {
	ctx := context.Background()
	endpoint := newFakeTokenEndpoint(t)
	path := credentialsFile(t, endpoint, testProject)
	e := newEnv(t)

	// Refused at the first up: nothing is created, and up says why.
	endpoint.refuse.Store(true)
	_, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusForbidden || api.Code != localapi.CodeCredentialsRequired ||
		!strings.Contains(api.Message, "token endpoint refused the credentials file (HTTP 401)") || strings.Contains(api.Message, "invalid_grant") {
		t.Fatalf("up: %v", err)
	}
	if len(e.control.calls()) != 0 {
		t.Errorf("a refused credential reached the control plane: %q", e.control.calls())
	}

	// Refused later, while the project runs: the status says so, and
	// clears once the endpoint accepts the file again.
	endpoint.refuse.Store(false)
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path}); err != nil {
		t.Fatal(err)
	}
	tokens := e.lastConfig().Tokens
	endpoint.refuse.Store(true)
	tokens.Invalidate() // the API answered 401
	if _, err := tokens.Token(ctx); err == nil {
		t.Fatal("a refused exchange returned a token")
	}
	status, _ := e.d.Status(ctx, testProject)
	if !status.Running || status.LastErrorStage != "credentials" || !strings.Contains(status.LastError, "HTTP 401") {
		t.Errorf("status while refused: %q at %q", status.LastError, status.LastErrorStage)
	}
	endpoint.refuse.Store(false)
	// A refusal is not asked about again for a few seconds; Invalidate
	// stands in for that wait.
	if _, err := tokens.Token(ctx); err == nil {
		t.Fatal("the refused credential was sent again at once")
	}
	tokens.Invalidate()
	if _, err := tokens.Token(ctx); err != nil {
		t.Fatal(err)
	}
	if status, _ = e.d.Status(ctx, testProject); status.LastError != "" {
		t.Errorf("status after recovery: %q", status.LastError)
	}

	// An up of the enrolled project that the endpoint refuses is in the
	// status too. The running source serves a valid token from memory, so
	// the API's refusal of it comes first.
	endpoint.refuse.Store(true)
	tokens.Invalidate()
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto"}); err == nil {
		t.Fatal("a refused up succeeded")
	}
	status, _ = e.d.Status(ctx, testProject)
	if status.LastErrorStage != "credentials" || !strings.Contains(status.LastError, "HTTP 401") {
		t.Errorf("status after a refused up: %q at %q", status.LastError, status.LastErrorStage)
	}
	// And an up the endpoint accepts again clears it.
	endpoint.refuse.Store(false)
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto"}); err != nil {
		t.Fatal(err)
	}
	if status, _ = e.d.Status(ctx, testProject); status.LastError != "" {
		t.Errorf("status after a good up: %q", status.LastError)
	}
}

func TestDefaultCredentialsFile(t *testing.T) {
	ctx := context.Background()
	endpoint := newFakeTokenEndpoint(t)
	path := credentialsFile(t, endpoint, testProject)

	// A project with nothing saved uses the daemon's file, even when the
	// caller offers a login session: the Rust daemon's order.
	e := &env{t: t, dir: t.TempDir(), resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels(),
		defaultCredentials: path}
	e.start()
	status, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", Session: testSession})
	if err != nil {
		t.Fatal(err)
	}
	if status.Authentication == nil || status.Authentication.Kind != "credential_file" {
		t.Errorf("first up: %+v", status.Authentication)
	}
	// --auth oidc replaces it with the session, removes the file's rotated
	// token copy, and a later auto up keeps the session rather than going
	// back to the file.
	projectDir := filepath.Join(e.dir, "daemon", "projects", testProject)
	for _, name := range []string{"rotated-token.0123456789abcdef.json", "rotated-token.fedcba9876543210.json", ".rotated-token.0123456789abcdef.json.1.tmp"} {
		if err := os.WriteFile(filepath.Join(projectDir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if status, err = e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "oidc", Session: testSession}); err != nil || status.Authentication.Kind != "oidc" {
		t.Fatalf("oidc up: %+v, %v", status.Authentication, err)
	}
	if left := tokenCopies(t, e.dir); len(left) != 0 {
		t.Errorf("rotated token copies outlived the switch to a login session: %v", left)
	}
	if _, err := os.Lstat(filepath.Join(projectDir, "connector.key")); err != nil {
		t.Errorf("the switch removed the device key: %v", err)
	}
	if status, err = e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto"}); err != nil || status.Authentication.Kind != "oidc" {
		t.Errorf("auto up after oidc: %+v, %v", status.Authentication, err)
	}
	// "stored" never takes the default file.
	other := &env{t: t, dir: t.TempDir(), resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels(),
		defaultCredentials: path}
	other.start()
	if _, err := other.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "stored"}); err == nil {
		t.Error("stored up used the default file")
	}
}

func TestImportedRustCredentialsFileResumes(t *testing.T) {
	ctx := context.Background()
	endpoint := newFakeTokenEndpoint(t)
	f := newRustFixture(t)
	// The Rust daemon's copy of the headless project's credential, for
	// the fake endpoint.
	copyPath := filepath.Join(f.dir, "daemon", "projects", "headless", "credentials.json")
	data, _ := json.Marshal(map[string]string{
		"type": "connector", "project_id": "headless", "api_endpoint": "https://api.example.com",
		"token_uri": endpoint.URL + "/token", "client_id": "c", "refresh_token": testSecret,
	})
	if err := os.WriteFile(copyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportRustState(f.dir, quietLog()); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, dir: f.dir, resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels()}
	e.start()
	status, _ := e.d.Status(ctx, "headless")
	if !status.Running || status.Authentication == nil || status.Authentication.Kind != "credential_file" {
		t.Fatalf("imported project after start: %+v", status)
	}
	var tokens interface {
		Token(context.Context) (string, error)
	}
	e.mu.Lock()
	for _, cfg := range e.configs {
		if cfg.Project == "headless" && cfg.Tokens != nil {
			tokens = cfg.Tokens
		}
	}
	e.mu.Unlock()
	if tokens == nil {
		t.Fatal("the imported project has no token source")
	}
	if token, err := tokens.Token(ctx); err != nil || token != "access-1" {
		t.Errorf("token %q, %v", token, err)
	}
}

// TestRotatedTokenGoesToTheStateDirectory checks that the daemon keeps a
// rotated refresh token in its own state directory, leaves the operator's
// file as it was, and uses the rotated token after a restart.
func TestRotatedTokenGoesToTheStateDirectory(t *testing.T) {
	ctx := context.Background()
	endpoint := newFakeTokenEndpoint(t)
	path := credentialsFile(t, endpoint, testProject)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t)
	endpoint.rotate.Store(true)
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path}); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	now, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, before) || now.Mode() != info.Mode() || !now.ModTime().Equal(info.ModTime()) {
		t.Error("the daemon changed the credentials file")
	}
	copies := tokenCopies(t, e.dir)
	if len(copies) != 1 || slices.Collect(maps.Values(copies))[0] != "rotated-1" {
		t.Fatalf("copies %v, want one with the rotated token", copies)
	}
	for name := range copies {
		data, _ := os.ReadFile(filepath.Join(e.dir, "daemon", "projects", testProject, name))
		if strings.Contains(string(data), testSecret) {
			t.Error("the copy holds the file's refresh token")
		}
	}

	// A restart exchanges the rotated token.
	endpoint.rotate.Store(false)
	e.d.Close()
	e.start()
	if _, err := e.lastConfig().Tokens.Token(ctx); err != nil {
		t.Fatal(err)
	}
	if got := endpoint.sent.Load(); got != "rotated-1" {
		t.Errorf("exchange after a restart sent %q, want the rotated token", got)
	}
}

// tokenCopies maps the name of each rotated token copy and temporary file
// in the test project's directory to the refresh token it holds.
func tokenCopies(t *testing.T, dir string) map[string]string {
	t.Helper()
	projectDir := filepath.Join(dir, "daemon", "projects", testProject)
	entries, err := os.ReadDir(projectDir)
	if err != nil {
		t.Fatal(err)
	}
	copies := map[string]string{}
	for _, entry := range entries {
		if name := entry.Name(); strings.HasPrefix(name, "rotated-token") || strings.HasPrefix(name, ".rotated-token") {
			data, _ := os.ReadFile(filepath.Join(projectDir, name))
			var saved struct {
				RefreshToken string `json:"refresh_token"`
			}
			json.Unmarshal(data, &saved)
			copies[name] = saved.RefreshToken
		}
	}
	return copies
}

// holding returns the names of the copies that hold refresh.
func holding(copies map[string]string, refresh string) []string {
	var names []string
	for name, token := range copies {
		if token == refresh {
			names = append(names, name)
		}
	}
	return names
}

// TestUpWithAnotherFileKeepsTheOldCopyUntilCommitted checks that an up that
// switches credentials files and fails after the new file's first exchange
// leaves the saved credential's rotated token, so a restart still uses it,
// and that an up that succeeds removes it, and the files a crashed save
// left, only once it is committed.
func TestUpWithAnotherFileKeepsTheOldCopyUntilCommitted(t *testing.T) {
	ctx := context.Background()
	endpoint := newFakeTokenEndpoint(t)
	endpoint.rotate.Store(true)
	e := newEnv(t)
	first := credentialsFileWith(t, endpoint, testProject, "secret-refresh-a")
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Name: "server", Auth: "auto", CredentialsFile: first}); err != nil {
		t.Fatal(err)
	}
	if got := holding(tokenCopies(t, e.dir), "rotated-1"); len(got) != 1 {
		t.Fatalf("copies %v, want the first file's rotated token", tokenCopies(t, e.dir))
	}

	// The second file is exchanged, then enrollment fails.
	second := credentialsFileWith(t, endpoint, testProject, "secret-refresh-b")
	e.control.mu.Lock()
	e.control.refreshErr = errors.New("the control plane is unavailable")
	e.control.mu.Unlock()
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Name: "server", Auth: "auto", CredentialsFile: second}); err == nil {
		t.Fatal("up succeeded with enrollment failing")
	}
	if endpoint.exchanges.Load() != 2 || endpoint.sent.Load() != "secret-refresh-b" {
		t.Fatalf("the second file was not exchanged before enrollment: %d exchanges", endpoint.exchanges.Load())
	}
	if got := holding(tokenCopies(t, e.dir), "rotated-1"); len(got) != 1 {
		t.Errorf("after a failed up, copies %v, want the first file's rotated token kept", tokenCopies(t, e.dir))
	}

	// A restart resumes the saved first file, with its rotated token.
	endpoint.rotate.Store(false)
	e.d.Close()
	e.start()
	if _, err := e.lastConfig().Tokens.Token(ctx); err != nil {
		t.Fatal(err)
	}
	if got := endpoint.sent.Load(); got != "rotated-1" {
		t.Errorf("the restarted daemon sent %q, want the first file's rotated token", got)
	}

	// An up that succeeds removes the first file's copy, and the temporary
	// files a crashed save left, once it is committed.
	projectDir := filepath.Join(e.dir, "daemon", "projects", testProject)
	for _, name := range []string{".rotated-token.0123456789abcdef.json.1.tmp", ".rotated-token.fedcba9876543210.json.2.tmp"} {
		if err := os.WriteFile(filepath.Join(projectDir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	endpoint.rotate.Store(true)
	e.control.mu.Lock()
	e.control.refreshErr = nil
	e.control.mu.Unlock()
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Name: "server", Auth: "auto", CredentialsFile: second}); err != nil {
		t.Fatal(err)
	}
	copies := tokenCopies(t, e.dir)
	latest := fmt.Sprintf("rotated-%d", endpoint.exchanges.Load())
	if len(copies) != 1 || len(holding(copies, latest)) != 1 {
		t.Errorf("after a committed up, copies %v, want only the second file's, holding %s", copies, latest)
	}
	if _, err := os.Lstat(filepath.Join(projectDir, "connector.key")); err != nil {
		t.Errorf("the cleanup removed the device key: %v", err)
	}
}

// TestUpKeepsTheNewCopyWhenTheOldSourceRotates checks that the running
// source of the old file, which still serves the project while up switches
// files, cannot overwrite the new file's rotated token.
func TestUpKeepsTheNewCopyWhenTheOldSourceRotates(t *testing.T) {
	ctx := context.Background()
	endpoint := newFakeTokenEndpoint(t)
	endpoint.rotate.Store(true)
	e := newEnv(t)
	first := credentialsFileWith(t, endpoint, testProject, "secret-refresh-a")
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Name: "server", Auth: "auto", CredentialsFile: first}); err != nil {
		t.Fatal(err)
	}
	old := e.lastConfig().Tokens
	// While up enrolls with the second file, the old source exchanges, and
	// its token rotates.
	var oldErr error
	e.control.mu.Lock()
	e.control.onRefresh = func() {
		old.Invalidate()
		_, oldErr = old.Token(ctx)
	}
	e.control.mu.Unlock()
	second := credentialsFileWith(t, endpoint, testProject, "secret-refresh-b")
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Name: "server", Auth: "auto", CredentialsFile: second}); err != nil {
		t.Fatal(err)
	}
	if oldErr != nil || endpoint.exchanges.Load() != 3 || endpoint.sent.Load() != "rotated-1" {
		t.Fatalf("the old source did not rotate during up: %v, %d exchanges", oldErr, endpoint.exchanges.Load())
	}
	copies := tokenCopies(t, e.dir)
	if len(copies) != 1 || len(holding(copies, "rotated-2")) != 1 {
		t.Errorf("copies %v, want only the second file's, holding rotated-2", copies)
	}
	endpoint.rotate.Store(false)
	e.d.Close()
	e.start()
	if _, err := e.lastConfig().Tokens.Token(ctx); err != nil {
		t.Fatal(err)
	}
	if got := endpoint.sent.Load(); got != "rotated-2" {
		t.Errorf("the restarted daemon sent %q, want the second file's rotated token", got)
	}
}

// savedCredentials reads the test project's file reference from the state
// file on disk.
func savedCredentials(t *testing.T, e *env) *credentialsState {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.dir, "daemon", "connectd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var state fileState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if p := state.Projects[testProject]; p != nil {
		return p.Credentials
	}
	return nil
}

// TestUpFixesTheTokenEndpoint checks that up saves the file's token
// endpoint, and that a file replaced with one naming another endpoint is
// refused, after a restart too, without anything sent there, until up
// names the file again.
func TestUpFixesTheTokenEndpoint(t *testing.T) {
	ctx := context.Background()
	first, other := newFakeTokenEndpoint(t), newFakeTokenEndpoint(t)
	path := credentialsFile(t, first, testProject)
	e := newEnv(t)
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path}); err != nil {
		t.Fatal(err)
	}
	if got := savedCredentials(t, e); got == nil || got.TokenURI != first.URL+"/token" {
		t.Fatalf("saved %+v, want the file's token endpoint", got)
	}

	// The same refresh token, sent elsewhere.
	data, _ := json.Marshal(map[string]string{
		"type": "connector", "project_id": testProject, "api_endpoint": "https://api.example.test",
		"token_uri": other.URL + "/token", "client_id": "client", "refresh_token": testSecret,
	})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	refused := func(when string) {
		t.Helper()
		tokens := e.lastConfig().Tokens
		tokens.Invalidate()
		if _, err := tokens.Token(ctx); err == nil || !strings.Contains(err.Error(), "nothing was sent to the new endpoint") {
			t.Errorf("%s: %v, want the file refused", when, err)
		}
		status, _ := e.d.Status(ctx, testProject)
		if status.LastErrorStage != "credentials" || !strings.Contains(status.LastError, "nothing was sent to the new endpoint") {
			t.Errorf("%s: status %q at %q", when, status.LastError, status.LastErrorStage)
		}
	}
	refused("running")
	e.d.Close()
	e.start()
	refused("after a restart")
	// An up that does not name the file keeps the saved endpoint.
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto"}); err == nil {
		t.Error("up without the file took the new token endpoint")
	}
	if n := other.exchanges.Load(); n != 0 {
		t.Fatalf("the new token endpoint was sent %d requests", n)
	}

	// up with the file takes the new endpoint.
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path}); err != nil {
		t.Fatal(err)
	}
	if got := savedCredentials(t, e); got == nil || got.TokenURI != other.URL+"/token" {
		t.Errorf("saved %+v after up with the file", got)
	}
	if other.exchanges.Load() == 0 {
		t.Error("up with the file did not use its token endpoint")
	}
}

// TestTokenEndpointFixedAfterAnUpgrade checks the rule for a project set
// up before the token endpoint was fixed: the first file the daemon reads
// fixes it, it is saved at once, and a file naming another endpoint is
// refused from then on, after a restart too.
func TestTokenEndpointFixedAfterAnUpgrade(t *testing.T) {
	ctx := context.Background()
	for _, how := range []string{"restart", "up"} {
		t.Run(how, func(t *testing.T) {
			first, other := newFakeTokenEndpoint(t), newFakeTokenEndpoint(t)
			path := credentialsFile(t, first, testProject)
			e := newEnv(t)
			if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path}); err != nil {
				t.Fatal(err)
			}
			// Rewrite the state as an earlier build saved it.
			e.d.Close()
			statePath := filepath.Join(e.dir, "daemon", "connectd.json")
			data, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			var state fileState
			if err := json.Unmarshal(data, &state); err != nil {
				t.Fatal(err)
			}
			if state.Projects[testProject].Credentials.TokenURI != first.URL+"/token" {
				t.Fatalf("the state names no token endpoint: %s", data)
			}
			state.Projects[testProject].Credentials.TokenURI = ""
			old, _ := json.Marshal(state)
			if err := os.WriteFile(statePath, old, 0o600); err != nil {
				t.Fatal(err)
			}
			e.start()
			if got := savedCredentials(t, e); got == nil || got.TokenURI != "" {
				t.Fatalf("saved %+v, want no token endpoint", got)
			}
			switch how {
			case "restart":
				if _, err := e.lastConfig().Tokens.Token(ctx); err != nil {
					t.Fatal(err)
				}
			case "up":
				if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto"}); err != nil {
					t.Fatal(err)
				}
			}
			if got := savedCredentials(t, e); got == nil || got.TokenURI != first.URL+"/token" {
				t.Fatalf("saved %+v, want the first file's token endpoint", got)
			}
			data, _ = json.Marshal(map[string]string{
				"type": "connector", "project_id": testProject, "api_endpoint": "https://api.example.test",
				"token_uri": other.URL + "/token", "client_id": "client", "refresh_token": testSecret,
			})
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				tokens := e.lastConfig().Tokens
				tokens.Invalidate()
				if _, err := tokens.Token(ctx); err == nil || !strings.Contains(err.Error(), "nothing was sent to the new endpoint") {
					t.Errorf("err %v, want the file refused", err)
				}
				e.d.Close()
				e.start()
			}
			if n := other.exchanges.Load(); n != 0 {
				t.Errorf("the new token endpoint was sent %d requests", n)
			}
		})
	}
}

// TestUpFixesTheTokenEndpointItRead checks that up fixes the token
// endpoint of the file it checked, not of a file swapped in before the
// first exchange.
func TestUpFixesTheTokenEndpointItRead(t *testing.T) {
	ctx := context.Background()
	first, other := newFakeTokenEndpoint(t), newFakeTokenEndpoint(t)
	path := credentialsFile(t, first, testProject)
	e := newEnv(t)
	e.mu.Lock()
	e.onResolver = func() {
		data, _ := json.Marshal(map[string]string{
			"type": "connector", "project_id": testProject, "api_endpoint": "https://api.example.test",
			"token_uri": other.URL + "/token", "client_id": "client", "refresh_token": testSecret,
		})
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Error(err)
		}
	}
	e.mu.Unlock()
	_, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path})
	var api *localapi.Error
	if !errors.As(err, &api) || api.Status != http.StatusBadRequest || !strings.Contains(api.Message, "nothing was sent to the new endpoint") {
		t.Errorf("up: %v, want the swapped file refused", err)
	}
	if n := other.exchanges.Load(); n != 0 {
		t.Errorf("the swapped-in token endpoint was sent %d requests", n)
	}
}

// TestPinTokenURIKeepsAFixedEndpoint checks that a source's pin never
// replaces a token endpoint up saved, nor lands on a project that reads
// the API another way now.
func TestPinTokenURIKeepsAFixedEndpoint(t *testing.T) {
	ctx := context.Background()
	first := newFakeTokenEndpoint(t)
	path := credentialsFile(t, first, testProject)
	e := newEnv(t)
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path}); err != nil {
		t.Fatal(err)
	}
	ref := *savedCredentials(t, e)
	e.d.pinTokenURI(testProject, credentialsState{Path: ref.Path, APIEndpoint: ref.APIEndpoint}, "https://auth.example.test/token")
	if got := savedCredentials(t, e); got == nil || *got != ref {
		t.Errorf("saved %+v, want %+v", got, ref)
	}
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "oidc", Session: testSession}); err != nil {
		t.Fatal(err)
	}
	e.d.pinTokenURI(testProject, credentialsState{Path: ref.Path, APIEndpoint: ref.APIEndpoint}, "https://auth.example.test/token")
	if got := savedCredentials(t, e); got != nil {
		t.Errorf("a pin brought back the file reference: %+v", got)
	}
}

// TestStatusSaysTheTokenEndpointIsUnsaved checks that a token endpoint the
// daemon could not save shows in the status until a save works.
func TestStatusSaysTheTokenEndpointIsUnsaved(t *testing.T) {
	ctx := context.Background()
	first := newFakeTokenEndpoint(t)
	path := credentialsFile(t, first, testProject)
	e := newEnv(t)
	if _, err := e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "auto", CredentialsFile: path}); err != nil {
		t.Fatal(err)
	}
	// The project was saved before the token endpoint was fixed.
	e.d.mu.Lock()
	e.d.state.Projects[testProject].Credentials.TokenURI = ""
	e.d.mu.Unlock()
	ref := credentialsState{Path: path, APIEndpoint: savedCredentials(t, e).APIEndpoint}
	notices := func() []string {
		t.Helper()
		status, err := e.d.Status(ctx, testProject)
		if err != nil {
			t.Fatal(err)
		}
		return status.Notices
	}

	// A directory where the state file goes makes every save fail.
	statePath := filepath.Join(e.dir, "daemon", "connectd.json")
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(statePath, "blocked"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := e.d.pinTokenURI(testProject, ref, first.URL+"/token"); err == nil {
		t.Fatal("the save worked")
	}
	if got := notices(); len(got) != 1 || !strings.Contains(got[0], "token endpoint of the credentials file was not saved") || !strings.Contains(got[0], "tries again") {
		t.Fatalf("notices %q", got)
	}

	if err := os.RemoveAll(statePath); err != nil {
		t.Fatal(err)
	}
	if err := e.d.pinTokenURI(testProject, ref, first.URL+"/token"); err != nil {
		t.Fatal(err)
	}
	if got := notices(); len(got) != 0 {
		t.Errorf("notices after a save that worked: %q", got)
	}
}
