//go:build unix

package binding

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	testRefresh = "secret-refresh-one"
	testAPI     = "https://api.example.test"
)

// tokenServer is a fake OAuth token endpoint. It answers each exchange with
// access-N, and records the forms it was sent.
type tokenServer struct {
	*httptest.Server
	mu sync.Mutex
	// status, when not 200, is the answer to every exchange, with a body
	// that echoes the request as a careless endpoint might.
	status int
	// rotate, when set, is the refresh token the next answer carries.
	rotate    string
	expiresIn int
	forms     []url.Values
	// abort, when set, drops the connection instead of answering, as a
	// network failure would.
	abort bool
	// during, when set, runs once while an exchange is answered.
	during func()
}

func newTokenServer(t *testing.T) *tokenServer {
	t.Helper()
	s := &tokenServer{status: http.StatusOK, expiresIn: 3600}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.forms = append(s.forms, r.PostForm)
		if s.during != nil {
			s.during()
			s.during = nil
		}
		if s.abort {
			panic(http.ErrAbortHandler)
		}
		if s.status != http.StatusOK {
			w.WriteHeader(s.status)
			fmt.Fprintf(w, `{"error":"invalid_grant","echo":%q}`, r.PostForm.Encode())
			return
		}
		answer := map[string]any{
			"access_token": fmt.Sprintf("access-%d", len(s.forms)),
			"token_type":   "Bearer",
			"expires_in":   s.expiresIn,
		}
		if s.rotate != "" {
			answer["refresh_token"] = s.rotate
			s.rotate = ""
		}
		json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *tokenServer) set(f func(*tokenServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *tokenServer) exchanges() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]url.Values(nil), s.forms...)
}

// connectorFile writes a connector credential for the token server and
// returns its path.
func connectorFile(t *testing.T, dir, tokenURI, refresh string, extra map[string]any) string {
	t.Helper()
	creds := map[string]any{
		"type": "connector", "project_id": "p1", "api_endpoint": testAPI,
		"token_uri": tokenURI, "client_id": "client-1", "refresh_token": refresh,
	}
	for k, v := range extra {
		creds[k] = v
	}
	return writeJSONFile(t, filepath.Join(dir, "credentials.json"), creds, 0o600)
}

func writeJSONFile(t *testing.T, path string, value any, mode os.FileMode) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	// Write beside and rename, as an operator's tooling replaces a file,
	// so the replacement is a new inode.
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	return path
}

// lockedBuffer collects log output from any goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// clock is a settable time.Now.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type sourceEnv struct {
	server *tokenServer
	path   string
	source *FileTokenSource
	clock  *clock
	logs   *lockedBuffer
}

func newSourceEnv(t *testing.T) *sourceEnv {
	t.Helper()
	e := &sourceEnv{server: newTokenServer(t), clock: &clock{now: time.Unix(1_800_000_000, 0)}, logs: &lockedBuffer{}}
	e.path = connectorFile(t, t.TempDir(), e.server.URL+"/token", testRefresh, nil)
	var err error
	e.source, err = NewFileTokenSource(FileTokenConfig{
		Path: e.path, Project: "p1", APIEndpoint: testAPI, Now: e.clock.Now,
		Logger: slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *sourceEnv) token(t *testing.T) string {
	t.Helper()
	token, err := e.source.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// noSecrets fails when the logs or err carry a secret or a token.
func (e *sourceEnv) noSecrets(t *testing.T, texts ...string) {
	t.Helper()
	texts = append(texts, e.logs.String())
	for _, text := range texts {
		for _, secret := range []string{"secret-", "access-", "BEGIN", "assertion"} {
			if strings.Contains(text, secret) {
				t.Errorf("%q leaked into %q", secret, text)
			}
		}
	}
}

func TestFileTokenSourceFirstExchangeAndCache(t *testing.T) {
	e := newSourceEnv(t)
	if got := e.token(t); got != "access-1" {
		t.Fatalf("token %q", got)
	}
	forms := e.server.exchanges()
	if len(forms) != 1 {
		t.Fatalf("%d exchanges", len(forms))
	}
	want := url.Values{"client_id": {"client-1"}, "grant_type": {"refresh_token"}, "refresh_token": {testRefresh}}
	if forms[0].Encode() != want.Encode() {
		t.Errorf("form %v", forms[0])
	}
	// A second use within the token's lifetime makes no request.
	e.clock.advance(time.Hour - 31*time.Second)
	if got := e.token(t); got != "access-1" || len(e.server.exchanges()) != 1 {
		t.Errorf("second use: %q after %d exchanges", got, len(e.server.exchanges()))
	}
	if e.source.Err() != nil {
		t.Errorf("Err after success: %v", e.source.Err())
	}
	e.noSecrets(t)
}

func TestFileTokenSourceRefreshesBeforeExpiry(t *testing.T) {
	e := newSourceEnv(t)
	e.token(t)
	// 30 seconds before expiry the token is replaced.
	e.clock.advance(time.Hour - 30*time.Second)
	if got := e.token(t); got != "access-2" {
		t.Errorf("token near expiry %q, want a new one", got)
	}
	// A refusal by the API drops the token at once.
	e.source.Invalidate()
	if got := e.token(t); got != "access-3" {
		t.Errorf("token after Invalidate %q", got)
	}
}

func TestFileTokenSourceReadsAReplacedFile(t *testing.T) {
	e := newSourceEnv(t)
	e.token(t)
	// The operator rotates the credential: the cached token is from the
	// old one, so the new file is exchanged at once.
	connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", "secret-refresh-two", nil)
	if got := e.token(t); got != "access-2" {
		t.Fatalf("token after rotation %q", got)
	}
	if forms := e.server.exchanges(); forms[1].Get("refresh_token") != "secret-refresh-two" {
		t.Errorf("exchanged %q, want the new file's refresh token", forms[1].Get("refresh_token"))
	}
	// A file made group-readable is noticed too, and refused.
	if err := os.Chmod(e.path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := e.source.Token(context.Background()); !errors.Is(err, ErrCredentialsFile) || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("token from a group-readable file: %v", err)
	}
}

func TestFileTokenSourceSavesARotatedRefreshToken(t *testing.T) {
	e := newSourceEnv(t)
	connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", testRefresh, map[string]any{"note": "kept"})
	e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
	e.token(t)

	data, err := os.ReadFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["refresh_token"] != "secret-refresh-rotated" || saved["note"] != "kept" || saved["client_id"] != "client-1" {
		t.Errorf("rewritten file %v", saved)
	}
	if info, _ := os.Stat(e.path); info.Mode().Perm() != 0o600 {
		t.Errorf("rewritten file mode %v", info.Mode().Perm())
	}
	if entries, _ := os.ReadDir(filepath.Dir(e.path)); len(entries) != 1 {
		t.Errorf("the rewrite left %d files beside it", len(entries))
	}
	// Our own write is not mistaken for a rotation by the operator; the
	// next exchange uses the rotated token.
	if got := e.token(t); got != "access-1" {
		t.Errorf("token after the rewrite %q, want the cached one", got)
	}
	e.clock.advance(time.Hour)
	e.token(t)
	if forms := e.server.exchanges(); forms[1].Get("refresh_token") != "secret-refresh-rotated" {
		t.Errorf("second exchange used %q", forms[1].Get("refresh_token"))
	}
	e.noSecrets(t)
}

func TestFileTokenSourceRotationKeptInMemoryWhenTheFileCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	e := newSourceEnv(t)
	dir := filepath.Dir(e.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
	if got := e.token(t); got != "access-1" {
		t.Fatalf("token %q", got)
	}
	if err := e.source.Err(); err == nil || !strings.Contains(err.Error(), "credentials file") {
		t.Errorf("Err after a failed save: %v", err)
	}
	e.clock.advance(time.Hour)
	e.token(t)
	if forms := e.server.exchanges(); forms[1].Get("refresh_token") != "secret-refresh-rotated" {
		t.Errorf("second exchange used %q, want the rotated token kept in memory", forms[1].Get("refresh_token"))
	}
	e.noSecrets(t, fmt.Sprint(e.source.Err()))
}

// TestFileTokenSourceKeepsAnUnsavedRotatedTokenThroughFailures is the
// sequence that once lost a rotated refresh token for good: the rotation
// succeeds, the file cannot be written, the token expires and the next
// exchanges fail for a while. Every exchange after the rotation must send
// the rotated token, the file's old one having been invalidated, and the
// token is saved once the file can be written.
func TestFileTokenSourceKeepsAnUnsavedRotatedTokenThroughFailures(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	e := newSourceEnv(t)
	dir := filepath.Dir(e.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
	if got := e.token(t); got != "access-1" {
		t.Fatalf("token %q", got)
	}
	var unsaved *UnsavedTokenError
	if err := e.source.Err(); !errors.As(err, &unsaved) || !strings.Contains(err.Error(), "not saved") {
		t.Fatalf("Err after a failed save: %v", err)
	}
	// Touching the file changes its stamp, not the credential it holds.
	later := e.clock.Now().Add(time.Minute)
	if err := os.Chtimes(e.path, later, later); err != nil {
		t.Fatal(err)
	}

	e.clock.advance(time.Hour)
	for _, fail := range []func(*tokenServer){
		func(s *tokenServer) { s.status = http.StatusServiceUnavailable },
		func(s *tokenServer) { s.status = http.StatusTooManyRequests },
		func(s *tokenServer) { s.status, s.abort = http.StatusOK, true },
	} {
		e.server.set(fail)
		_, err := e.source.Token(context.Background())
		if err == nil || errors.Is(err, ErrCredentialsRefused) {
			t.Fatalf("a failed exchange: %v, want a failure that is not a refusal", err)
		}
		if err := e.source.Err(); !errors.As(err, &unsaved) {
			t.Errorf("Err after a failed exchange drops the unsaved notice: %v", err)
		}
	}
	e.server.set(func(s *tokenServer) { s.status, s.abort = http.StatusOK, false })
	if got := e.token(t); got != "access-5" {
		t.Fatalf("token after the failures %q", got)
	}
	forms := e.server.exchanges()
	for i, form := range forms[1:] {
		if got := form.Get("refresh_token"); got != "secret-refresh-rotated" {
			t.Errorf("exchange %d after the rotation sent %q, want the rotated token", i+2, got)
		}
	}
	if err := e.source.Err(); !errors.As(err, &unsaved) {
		t.Errorf("Err while the file still cannot be written: %v", err)
	}

	// Once the file can be written, a later use saves the token.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(saveRetryDelay)
	e.token(t)
	if err := e.source.Err(); err != nil {
		t.Errorf("Err after the save: %v", err)
	}
	var saved map[string]any
	if data, err := os.ReadFile(e.path); err != nil || json.Unmarshal(data, &saved) != nil || saved["refresh_token"] != "secret-refresh-rotated" {
		t.Errorf("the file after the save: %v, %v", saved, err)
	}
	e.noSecrets(t)
}

// TestFileTokenSourceSpacesExchangesAfterARefusal checks that a refused
// credential is not sent again on every use: a token that is still valid
// keeps being returned, and once it expires the refusal is the answer
// without another request until the delay has passed.
func TestFileTokenSourceSpacesExchangesAfterARefusal(t *testing.T) {
	e := newSourceEnv(t)
	e.token(t)
	e.server.set(func(s *tokenServer) { s.status = http.StatusBadRequest })
	e.clock.advance(time.Hour - 20*time.Second)
	for i := range 4 {
		if got := e.token(t); got != "access-1" {
			t.Fatalf("use %d after the refusal: token %q, want the valid one", i, got)
		}
	}
	if n := len(e.server.exchanges()); n != 2 {
		t.Errorf("%d exchanges while the refused token is valid, want 2", n)
	}
	if !errors.Is(e.source.Err(), ErrCredentialsRefused) {
		t.Errorf("Err %v", e.source.Err())
	}
	// The token expires: one more request, then the refusal is repeated
	// from memory until the delay has passed.
	e.clock.advance(20 * time.Second)
	for i := range 4 {
		if token, err := e.source.Token(context.Background()); token != "" || !errors.Is(err, ErrCredentialsRefused) {
			t.Fatalf("use %d after expiry: token %q, err %v", i, token, err)
		}
	}
	if n := len(e.server.exchanges()); n != 3 {
		t.Errorf("%d exchanges after expiry, want 3", n)
	}
	// Retry asks again at once.
	e.source.Retry()
	if _, err := e.source.Token(context.Background()); !errors.Is(err, ErrCredentialsRefused) {
		t.Fatalf("err after Retry %v", err)
	}
	if n := len(e.server.exchanges()); n != 4 {
		t.Errorf("%d exchanges after Retry, want 4", n)
	}
	e.clock.advance(exchangeRetryDelay)
	e.server.set(func(s *tokenServer) { s.status = http.StatusOK })
	if got := e.token(t); got == "" || got == "access-1" {
		t.Errorf("token once the endpoint accepts the file again: %q", got)
	}
	if n := len(e.server.exchanges()); n != 5 {
		t.Errorf("%d exchanges after recovery, want 5", n)
	}
}

// TestFileTokenSourceUsesAValidTokenWhenAnExchangeFails checks that a token
// that has not expired is used while the exchange to replace it fails, and
// that the failure is reported.
func TestFileTokenSourceUsesAValidTokenWhenAnExchangeFails(t *testing.T) {
	e := newSourceEnv(t)
	e.token(t)
	e.server.set(func(s *tokenServer) { s.status = http.StatusServiceUnavailable })
	e.clock.advance(time.Hour - 20*time.Second)
	if got := e.token(t); got != "access-1" {
		t.Fatalf("token while the endpoint fails %q, want the valid one", got)
	}
	if err := e.source.Err(); err == nil || !strings.Contains(err.Error(), "HTTP 503") || errors.Is(err, ErrCredentialsRefused) {
		t.Errorf("Err %v", err)
	}
	// The exchange is not tried on every use, but again a little later.
	e.token(t)
	if n := len(e.server.exchanges()); n != 2 {
		t.Errorf("%d exchanges, want 2", n)
	}
	e.clock.advance(exchangeRetryDelay)
	e.token(t)
	if n := len(e.server.exchanges()); n != 3 {
		t.Errorf("%d exchanges, want 3", n)
	}
	// Once it expires, the failure is the answer.
	e.clock.advance(20 * time.Second)
	if token, err := e.source.Token(context.Background()); err == nil || token != "" {
		t.Errorf("token after expiry %q, %v", token, err)
	}
	// A refusal is also no reason to stop using a valid token: the API
	// decides whether it still takes it.
	e.server.set(func(s *tokenServer) { s.status = http.StatusOK })
	e.token(t)
	e.server.set(func(s *tokenServer) { s.status = http.StatusBadRequest })
	e.clock.advance(time.Hour - 20*time.Second)
	if got := e.token(t); got == "" {
		t.Error("a refusal dropped a valid token")
	}
	if !errors.Is(e.source.Err(), ErrCredentialsRefused) {
		t.Errorf("Err after a refusal: %v", e.source.Err())
	}
}

// TestFileTokenSourceDoesNotOverwriteAReplacedFile checks that a file the
// operator replaces while a rotated refresh token is being saved is kept:
// a new credential in it wins over the rotated token, and the same
// credential gets the rotated token.
func TestFileTokenSourceDoesNotOverwriteAReplacedFile(t *testing.T) {
	for name, tt := range map[string]struct {
		replacement, want string
	}{
		"with another credential":  {"secret-refresh-operator", "secret-refresh-operator"},
		"with the same credential": {testRefresh, "secret-refresh-rotated"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t)
			e.server.set(func(s *tokenServer) {
				s.rotate = "secret-refresh-rotated"
				s.during = func() {
					connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", tt.replacement, map[string]any{"note": "operator"})
				}
			})
			if got := e.token(t); got != "access-1" {
				t.Fatalf("token %q", got)
			}
			var saved map[string]any
			if data, err := os.ReadFile(e.path); err != nil || json.Unmarshal(data, &saved) != nil {
				t.Fatal(err)
			}
			if saved["refresh_token"] != tt.want || saved["note"] != "operator" {
				t.Errorf("the file holds %v, want the operator's file with %s", saved, tt.want)
			}
			if err := e.source.Err(); err != nil {
				t.Errorf("Err %v", err)
			}
			e.clock.advance(time.Hour)
			e.token(t)
			forms := e.server.exchanges()
			if got := forms[len(forms)-1].Get("refresh_token"); got != tt.want {
				t.Errorf("the next exchange sent %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFileTokenSourceEndpointRefusal(t *testing.T) {
	e := newSourceEnv(t)
	e.server.set(func(s *tokenServer) { s.status = http.StatusUnauthorized })
	_, err := e.source.Token(context.Background())
	var exchange *ExchangeError
	if !errors.As(err, &exchange) || exchange.Status != http.StatusUnauthorized || !errors.Is(err, ErrCredentialsRefused) {
		t.Fatalf("err %v", err)
	}
	if !errors.Is(e.source.Err(), ErrCredentialsRefused) {
		t.Errorf("Err %v", e.source.Err())
	}
	e.noSecrets(t, err.Error())
	if strings.Contains(err.Error(), "invalid_grant") {
		t.Error("the error carries the endpoint's body")
	}
	// After the refusal the file is read again, even when nothing about it
	// tells it changed: the operator rewrote it in place, at the same size,
	// and its modification time was put back.
	info, err := os.Stat(e.path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	fixed := bytes.Replace(data, []byte(testRefresh), []byte("secret-refresh-new"), 1)
	if len(fixed) != len(data) {
		t.Fatal("the fix changes the size")
	}
	if err := os.WriteFile(e.path, fixed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(e.path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	e.server.set(func(s *tokenServer) { s.status = http.StatusOK })
	if got := e.token(t); got != "access-2" {
		t.Errorf("token after the fix %q", got)
	}
	if forms := e.server.exchanges(); forms[1].Get("refresh_token") != "secret-refresh-new" {
		t.Errorf("exchange after a refusal used %q", forms[1].Get("refresh_token"))
	}
	if e.source.Err() != nil {
		t.Errorf("Err after recovery: %v", e.source.Err())
	}
}

func TestFileTokenSourceRefusesBadAnswers(t *testing.T) {
	for name, answer := range map[string]string{
		"not json":    `secret-token`,
		"not bearer":  `{"access_token":"secret-t","token_type":"mac","expires_in":60}`,
		"no expiry":   `{"access_token":"secret-t","token_type":"bearer"}`,
		"too long":    `{"access_token":"secret-t","token_type":"bearer","expires_in":40000000}`,
		"empty token": `{"access_token":"","token_type":"bearer","expires_in":60}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(answer))
			}))
			defer srv.Close()
			path := connectorFile(t, t.TempDir(), srv.URL, testRefresh, nil)
			source, err := NewFileTokenSource(FileTokenConfig{Path: path, Project: "p1", Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			token, err := source.Token(context.Background())
			if err == nil || token != "" || strings.Contains(err.Error(), "secret") {
				t.Errorf("token %q, err %v", token, err)
			}
		})
	}
}

// TestFileTokenSourceDoesNotFollowARedirect checks that a token endpoint's
// redirect is not followed, so the credential never reaches the other host,
// and that it is a refusal.
func TestFileTokenSourceDoesNotFollowARedirect(t *testing.T) {
	var reached sync.Mutex
	hits := 0
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Lock()
		hits++
		reached.Unlock()
		w.Write([]byte(`{"access_token":"access-elsewhere","token_type":"bearer","expires_in":60}`))
	}))
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/token", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	path := connectorFile(t, t.TempDir(), srv.URL, testRefresh, nil)
	source, err := NewFileTokenSource(FileTokenConfig{Path: path, Project: "p1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	token, err := source.Token(context.Background())
	var exchange *ExchangeError
	if token != "" || !errors.As(err, &exchange) || exchange.Status != http.StatusTemporaryRedirect || !errors.Is(err, ErrCredentialsRefused) {
		t.Errorf("token %q, err %v; want a refusal with HTTP 307", token, err)
	}
	reached.Lock()
	defer reached.Unlock()
	if hits != 0 {
		t.Errorf("the redirect target was sent %d requests", hits)
	}
}

func TestLoadCredentialsFileChecksTheFile(t *testing.T) {
	dir := t.TempDir()
	good := map[string]any{
		"type": "connector", "project_id": "p1", "api_endpoint": testAPI,
		"token_uri": "https://auth.example.test/token", "client_id": "c", "refresh_token": "secret-r",
	}
	with := func(changes map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range good {
			m[k] = v
		}
		for k, v := range changes {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	tests := map[string]struct {
		value any
		mode  os.FileMode
		want  string
	}{
		"group readable":          {good, 0o640, "chmod 600"},
		"world readable":          {good, 0o604, "chmod 600"},
		"group writable":          {good, 0o620, "chmod 600"},
		"not json":                {"secret-r", 0o600, "not a JSON object"},
		"no refresh token":        {with(map[string]any{"refresh_token": nil}), 0o600, "needs a refresh_token"},
		"no client":               {with(map[string]any{"client_id": nil}), 0o600, "client_id is required"},
		"unknown type":            {with(map[string]any{"type": "password"}), 0o600, "expected a renewable"},
		"session descriptor":      {with(map[string]any{"type": "datumctl_session"}), 0o600, "datumctl session descriptor"},
		"plain http token uri":    {with(map[string]any{"token_uri": "http://auth.example.test/token"}), 0o600, "token_uri must be"},
		"token uri with query":    {with(map[string]any{"token_uri": "https://auth.example.test/token?x=1"}), 0o600, "token_uri must be"},
		"api with credentials":    {with(map[string]any{"api_endpoint": "https://u:p@api.example.test"}), 0o600, "api_endpoint must be"},
		"bad project":             {with(map[string]any{"project_id": "a/b"}), 0o600, "project_id"},
		"number for a string":     {with(map[string]any{"client_id": 7}), 0o600, "client_id must be a string"},
		"service account no key":  {with(map[string]any{"type": "datum_service_account", "private_key_id": "k"}), 0o600, "needs private_key_id and private_key"},
		"service account bad key": {with(map[string]any{"type": "datum_service_account", "private_key_id": "k", "private_key": "secret-not-pem"}), 0o600, "not an RSA private key"},
		"loopback http token uri": {with(map[string]any{"token_uri": "http://127.0.0.1:1/token"}), 0o600, ""},
		"null optional fields":    {with(map[string]any{"scope": nil, "private_key": nil}), 0o600, ""},
		"unknown fields are fine": {with(map[string]any{"client_email": "sa@example.test"}), 0o600, ""},
		"owner read only is fine": {good, 0o400, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			path := writeJSONFile(t, filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json"), tt.value, tt.mode)
			creds, err := LoadCredentialsFile(path)
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tt.want == "":
				if s := fmt.Sprintf("%v %+v %#v %v %+v %#v %s", creds, creds, creds, *creds, *creds, *creds, []Credentials{*creds}); strings.Contains(s, "secret") || strings.Contains(s, "BEGIN") {
					t.Errorf("formatting the credential prints its secret: %s", s)
				}
				if data, _ := json.Marshal(creds); strings.Contains(string(data), "secret") {
					t.Errorf("encoding the credential prints its secret: %s", data)
				}
			case !errors.Is(err, ErrCredentialsFile) || !strings.Contains(err.Error(), tt.want):
				t.Errorf("err %v, want %q", err, tt.want)
			case strings.Contains(err.Error(), "secret"):
				t.Errorf("the error quotes the file: %v", err)
			}
		})
	}

	t.Run("symbolic link", func(t *testing.T) {
		target := writeJSONFile(t, filepath.Join(dir, "target.json"), good, 0o600)
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCredentialsFile(link); !errors.Is(err, ErrCredentialsFile) || !strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("err %v", err)
		}
	})
	t.Run("directory and FIFO", func(t *testing.T) {
		fifo := filepath.Join(dir, "fifo.json")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
		sub := filepath.Join(dir, "sub.json")
		if err := os.Mkdir(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{fifo, sub} {
			done := make(chan error, 1)
			go func() {
				_, err := LoadCredentialsFile(path)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, ErrCredentialsFile) || !strings.Contains(err.Error(), "must be a regular file") {
					t.Errorf("%s: %v", filepath.Base(path), err)
				}
			case <-time.After(5 * time.Second):
				// The FIFO has no writer: an open that waits for one hangs.
				t.Fatalf("%s: the read blocked", filepath.Base(path))
			}
		}
	})
	t.Run("directory, missing, relative and oversized", func(t *testing.T) {
		big := filepath.Join(dir, "big.json")
		if err := os.WriteFile(big, bytes.Repeat([]byte(" "), credentialsMaxSize+1), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{dir, filepath.Join(dir, "missing.json"), "credentials.json", big} {
			if _, err := LoadCredentialsFile(path); !errors.Is(err, ErrCredentialsFile) {
				t.Errorf("%s: %v", path, err)
			}
		}
	})
}

// fakeInfo is file metadata with another owner, which a test cannot make
// without root.
type fakeInfo struct {
	os.FileInfo
	stat *syscall.Stat_t
}

func (f fakeInfo) Sys() any { return f.stat }

func TestCredentialsFileMustBeOwnedByTheDaemonsUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat := *info.Sys().(*syscall.Stat_t)
	if _, err := checkOwnerOnly(path, fakeInfo{info, &stat}); err != nil {
		t.Fatalf("own file refused: %v", err)
	}
	stat.Uid = uint32(os.Geteuid()) + 1
	if _, err := checkOwnerOnly(path, fakeInfo{info, &stat}); !errors.Is(err, ErrCredentialsFile) || !strings.Contains(err.Error(), "owned by the user") {
		t.Errorf("another user's file: %v", err)
	}
}

func TestFileTokenSourceChecksProjectAndEndpoint(t *testing.T) {
	srv := newTokenServer(t)
	path := connectorFile(t, t.TempDir(), srv.URL, testRefresh, nil)
	for name, cfg := range map[string]FileTokenConfig{
		"another project": {Path: path, Project: "p2", Logger: slog.New(slog.DiscardHandler)},
		"another API":     {Path: path, Project: "p1", APIEndpoint: "https://other.example.test", Logger: slog.New(slog.DiscardHandler)},
	} {
		source, err := NewFileTokenSource(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := source.Token(context.Background()); !errors.Is(err, ErrCredentialsFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(srv.exchanges()) != 0 {
		t.Error("a mismatched file was sent to the token endpoint")
	}
	if _, err := NewFileTokenSource(FileTokenConfig{Path: "relative.json", Project: "p1"}); err == nil {
		t.Error("accepted a relative path")
	}
}

func TestFileTokenSourceServiceAccount(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	srv := newTokenServer(t)
	path := writeJSONFile(t, filepath.Join(t.TempDir(), "sa.json"), map[string]any{
		"type": "datum_service_account", "project_id": "p1", "api_endpoint": testAPI,
		"token_uri": srv.URL + "/oauth/token", "client_id": "sa-client", "private_key_id": "kid-1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}, 0o600)
	logs := &lockedBuffer{}
	now := time.Unix(1_800_000_000, 0)
	source, err := NewFileTokenSource(FileTokenConfig{
		Path: path, Project: "p1", Now: func() time.Time { return now },
		Logger: slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	if token, err := source.Token(context.Background()); err != nil || token != "access-1" {
		t.Fatalf("token %q, %v", token, err)
	}
	form := srv.exchanges()[0]
	if form.Get("grant_type") != jwtBearerGrant || form.Get("client_id") != "sa-client" || form.Get("scope") != "openid profile email" {
		t.Errorf("form %v", form)
	}
	parts := strings.Split(form.Get("assertion"), ".")
	if len(parts) != 3 {
		t.Fatalf("assertion has %d parts", len(parts))
	}
	decode := func(part string, out any) {
		data, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			t.Fatal(err)
		}
		if out != nil {
			if err := json.Unmarshal(data, out); err != nil {
				t.Fatal(err)
			}
		}
	}
	var header map[string]string
	var claims map[string]any
	decode(parts[0], &header)
	decode(parts[1], &claims)
	if header["alg"] != "RS256" || header["kid"] != "kid-1" || header["typ"] != "JWT" {
		t.Errorf("header %v", header)
	}
	if claims["iss"] != "sa-client" || claims["sub"] != "sa-client" || claims["aud"] != srv.URL ||
		claims["iat"] != float64(now.Unix()) || claims["exp"] != float64(now.Unix()+60) || len(claims["jti"].(string)) != 32 {
		t.Errorf("claims %v", claims)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Errorf("signature: %v", err)
	}
	if text := logs.String(); strings.Contains(text, parts[2]) || strings.Contains(text, "access-1") || strings.Contains(text, "PRIVATE") {
		t.Errorf("logs carry a secret: %s", text)
	}
}
