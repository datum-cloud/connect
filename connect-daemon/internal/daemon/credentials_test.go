//go:build unix

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.datum.net/connect-daemon/internal/localapi"
)

const testSecret = "secret-refresh-token"

// fakeTokenEndpoint answers token exchanges with access-N while refuse is
// false, and with 401 and a body that echoes the request otherwise.
type fakeTokenEndpoint struct {
	*httptest.Server
	refuse    atomic.Bool
	exchanges atomic.Int32
}

func newFakeTokenEndpoint(t *testing.T) *fakeTokenEndpoint {
	t.Helper()
	f := &fakeTokenEndpoint{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		n := f.exchanges.Add(1)
		if f.refuse.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, `{"error":"invalid_grant","echo":%q}`, r.PostForm.Encode())
			return
		}
		fmt.Fprintf(w, `{"access_token":"access-%d","token_type":"bearer","expires_in":3600}`, n)
	}))
	t.Cleanup(f.Close)
	return f
}

// credentialsFile writes a connector credential for project to a 0600 file.
func credentialsFile(t *testing.T, endpoint *fakeTokenEndpoint, project string) string {
	t.Helper()
	data, _ := json.Marshal(map[string]string{
		"type": "connector", "project_id": project, "api_endpoint": "https://api.example.test",
		"token_uri": endpoint.URL + "/token", "client_id": "client", "refresh_token": testSecret,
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
	// --auth oidc replaces it with the session, and a later auto up keeps
	// the session rather than going back to the file.
	if status, err = e.d.Up(ctx, localapi.UpRequest{Project: testProject, Auth: "oidc", Session: testSession}); err != nil || status.Authentication.Kind != "oidc" {
		t.Fatalf("oidc up: %+v, %v", status.Authentication, err)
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
