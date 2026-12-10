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
	"slices"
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
	// refuse is a refresh token the endpoint answers with 400, as one it
	// no longer takes.
	refuse string
	// body, when set, replaces the body of a refusal.
	body *string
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
		if status := s.status; status != http.StatusOK || (s.refuse != "" && r.PostForm.Get("refresh_token") == s.refuse) {
			if status == http.StatusOK {
				status = http.StatusBadRequest
			}
			if status >= 300 && status < 400 {
				w.Header().Set("Location", "/elsewhere")
			}
			w.WriteHeader(status)
			if s.body != nil {
				fmt.Fprint(w, *s.body)
				return
			}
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
	// copyDir is the directory of the daemon's copies, which the source
	// creates, and copyPath the copy of the file's first credential.
	copyDir  string
	copyPath string
	source   *FileTokenSource
	clock    *clock
	logs     *lockedBuffer
}

func newSourceEnv(t *testing.T) *sourceEnv {
	t.Helper()
	e := &sourceEnv{server: newTokenServer(t), clock: &clock{now: time.Unix(1_800_000_000, 0)}, logs: &lockedBuffer{}}
	e.path = connectorFile(t, t.TempDir(), e.server.URL+"/token", testRefresh, nil)
	e.copyDir = filepath.Join(t.TempDir(), "state", "projects", "p1")
	e.copyPath = e.copyPathFor(testRefresh, "client-1", e.server.URL+"/token")
	e.restart(t)
	return e
}

// copyPathFor is the path of the copy of a connector credential.
func (e *sourceEnv) copyPathFor(refresh, client, tokenURI string) string {
	return filepath.Join(e.copyDir, copyName(copyBinding(&Credentials{ClientID: client, TokenURI: tokenURI, refreshToken: refresh})))
}

// restart replaces the source with a new one on the same files, as a
// daemon restart does.
func (e *sourceEnv) restart(t *testing.T) {
	t.Helper()
	var err error
	e.source, err = NewFileTokenSource(FileTokenConfig{
		Path: e.path, TokenCopyDir: e.copyDir, Project: "p1", APIEndpoint: testAPI, Now: e.clock.Now,
		Logger: slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
}

// lastSent is the refresh token of the last exchange.
func (e *sourceEnv) lastSent(t *testing.T) string {
	t.Helper()
	forms := e.server.exchanges()
	if len(forms) == 0 {
		t.Fatal("no exchange")
	}
	return forms[len(forms)-1].Get("refresh_token")
}

// readCopy returns the copy's contents.
func (e *sourceEnv) readCopy(t *testing.T) tokenCopy {
	t.Helper()
	data, err := os.ReadFile(e.copyPath)
	if err != nil {
		t.Fatalf("read the copy: %v", err)
	}
	var saved tokenCopy
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	return saved
}

// blockCopy makes the copy impossible to write, by putting a file where
// its directory goes, and returns the function that undoes it.
func (e *sourceEnv) blockCopy(t *testing.T) func() {
	t.Helper()
	dir := filepath.Dir(e.copyPath)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
	}
}

// fileSnapshot is a file's bytes and metadata.
type fileSnapshot struct {
	data  []byte
	mode  os.FileMode
	mtime time.Time
	ino   uint64
}

func snapshot(t *testing.T, path string) fileSnapshot {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fileSnapshot{data: data, mode: info.Mode(), mtime: info.ModTime(), ino: uint64(info.Sys().(*syscall.Stat_t).Ino)}
}

func (f fileSnapshot) same(t *testing.T, path string) {
	t.Helper()
	now := snapshot(t, path)
	if !bytes.Equal(now.data, f.data) || now.mode != f.mode || !now.mtime.Equal(f.mtime) || now.ino != f.ino {
		t.Errorf("%s changed: mode %v to %v, mtime %v to %v, inode %d to %d, same bytes %v",
			filepath.Base(path), f.mode, now.mode, f.mtime, now.mtime, f.ino, now.ino, bytes.Equal(now.data, f.data))
	}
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

// TestFileTokenSourceSavesARotatedRefreshToken checks that a rotated
// refresh token goes to the daemon's copy, never to the operator's file.
func TestFileTokenSourceSavesARotatedRefreshToken(t *testing.T) {
	e := newSourceEnv(t)
	connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", testRefresh, map[string]any{"note": "kept"})
	// An older modification time shows any write, even within the clock's
	// resolution.
	old := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(e.path, old, old); err != nil {
		t.Fatal(err)
	}
	user := snapshot(t, e.path)
	e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
	e.token(t)

	user.same(t, e.path)
	if entries, _ := os.ReadDir(filepath.Dir(e.path)); len(entries) != 1 {
		t.Errorf("the credentials file's directory holds %d files, want only the file", len(entries))
	}
	saved := e.readCopy(t)
	binding := copyBinding(&Credentials{ClientID: "client-1", TokenURI: e.server.URL + "/token", refreshToken: testRefresh})
	if saved.RefreshToken != "secret-refresh-rotated" || saved.Version != tokenCopyVersion || saved.Binding != fmt.Sprintf("%x", binding) {
		t.Errorf("copy %+v", saved)
	}
	if data, _ := os.ReadFile(e.copyPath); strings.Contains(string(data), testRefresh) {
		t.Error("the copy holds the file's refresh token in clear")
	}
	if info, err := os.Lstat(e.copyPath); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Errorf("copy mode %v, %v", info.Mode(), err)
	}
	if info, err := os.Lstat(filepath.Dir(e.copyPath)); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Errorf("copy directory mode %v, %v", info.Mode(), err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(e.copyPath)); len(entries) != 1 {
		t.Errorf("the save left %d files in the copy's directory", len(entries))
	}
	// The next exchange uses the rotated token, and the file stays as it is.
	if got := e.token(t); got != "access-1" {
		t.Errorf("token after the save %q, want the cached one", got)
	}
	e.clock.advance(time.Hour)
	e.token(t)
	if got := e.lastSent(t); got != "secret-refresh-rotated" {
		t.Errorf("second exchange used %q", got)
	}
	user.same(t, e.path)
	e.noSecrets(t)
}

// TestFileTokenSourceCopyDirectoryIsMadePrivate checks that an existing
// directory for the copy is made 0700.
func TestFileTokenSourceCopyDirectoryIsMadePrivate(t *testing.T) {
	e := newSourceEnv(t)
	dir := filepath.Dir(e.copyPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
	e.token(t)
	if info, err := os.Lstat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("copy directory mode %v, %v", info.Mode(), err)
	}
	if e.readCopy(t).RefreshToken != "secret-refresh-rotated" {
		t.Error("the rotated token was not saved")
	}
}

// TestFileTokenSourceRestartUsesTheCopy checks that a restarted daemon
// exchanges the rotated token, not the file's older one.
func TestFileTokenSourceRestartUsesTheCopy(t *testing.T) {
	e := newSourceEnv(t)
	e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
	e.token(t)
	e.restart(t)
	e.token(t)
	if got := e.lastSent(t); got != "secret-refresh-rotated" {
		t.Errorf("exchange after a restart sent %q, want the rotated token", got)
	}
	// A file that is only touched, or written again with the same
	// credential, keeps the copy.
	connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", testRefresh, map[string]any{"note": "same"})
	e.restart(t)
	e.token(t)
	if got := e.lastSent(t); got != "secret-refresh-rotated" {
		t.Errorf("exchange after the same credential was written again sent %q", got)
	}
	e.noSecrets(t)
}

// TestFileTokenSourceIgnoresTheCopyOfAReplacedCredential checks that a
// copy of another credential is not used, whether the file is replaced
// while the daemon runs or while it is stopped, and that the source leaves
// it on disk: only the daemon removes it, once it committed to the new
// credential.
func TestFileTokenSourceIgnoresTheCopyOfAReplacedCredential(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart %v", restart), func(t *testing.T) {
			e := newSourceEnv(t)
			e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
			e.token(t)
			if e.readCopy(t).RefreshToken != "secret-refresh-rotated" {
				t.Fatal("no copy")
			}
			connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", "secret-refresh-two", nil)
			if restart {
				e.restart(t)
			}
			e.token(t)
			if got := e.lastSent(t); got != "secret-refresh-two" {
				t.Errorf("exchange after the file was replaced sent %q, want the new file's token", got)
			}
			if e.readCopy(t).RefreshToken != "secret-refresh-rotated" {
				t.Error("the source changed the old credential's copy")
			}
		})
	}
	// The same refresh token for another client, or for another token
	// endpoint, is another credential.
	t.Run("another client", func(t *testing.T) {
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", testRefresh, map[string]any{"client_id": "client-2"})
		e.restart(t)
		e.token(t)
		if got := e.lastSent(t); got != testRefresh {
			t.Errorf("exchange for another client sent %q", got)
		}
	})
	t.Run("another token endpoint", func(t *testing.T) {
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		other := newTokenServer(t)
		connectorFile(t, filepath.Dir(e.path), other.URL+"/token", testRefresh, nil)
		e.restart(t)
		if _, err := e.source.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
		forms := other.exchanges()
		if len(forms) != 1 || forms[0].Get("refresh_token") != testRefresh {
			t.Errorf("the other endpoint was sent %v, want the file's token", forms)
		}
	})
}

// TestFileTokenSourceIgnoresACopyOfAnUnknownVersion checks that a copy a
// later daemon wrote is neither used nor removed.
func TestFileTokenSourceIgnoresACopyOfAnUnknownVersion(t *testing.T) {
	e := newSourceEnv(t)
	e.token(t)
	data, _ := json.Marshal(tokenCopy{Version: tokenCopyVersion + 1, Binding: fmt.Sprintf("%x", e.source.binding), RefreshToken: "secret-refresh-later"})
	if err := os.MkdirAll(e.copyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.copyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	e.restart(t)
	e.token(t)
	if got := e.lastSent(t); got != testRefresh {
		t.Errorf("exchange sent %q, want the file's token", got)
	}
	if now, err := os.ReadFile(e.copyPath); err != nil || !bytes.Equal(now, data) {
		t.Errorf("the copy of an unknown version changed: %v", err)
	}
	e.noSecrets(t)
}

// TestFileTokenSourceKeepsEachCredentialsCopy checks that two sources of
// different credentials in one copy directory, as during an up that
// switches files, never read, write or remove each other's copy.
func TestFileTokenSourceKeepsEachCredentialsCopy(t *testing.T) {
	a := newSourceEnv(t)
	a.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-a1" })
	a.token(t)

	b := &sourceEnv{server: a.server, clock: a.clock, logs: a.logs, copyDir: a.copyDir}
	b.path = connectorFile(t, t.TempDir(), b.server.URL+"/token", "secret-refresh-b", nil)
	b.copyPath = b.copyPathFor("secret-refresh-b", "client-1", b.server.URL+"/token")
	b.restart(t)
	b.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-b1" })
	b.token(t)
	if got := a.readCopy(t).RefreshToken; got != "secret-refresh-a1" {
		t.Errorf("reading another file changed the first credential's copy: %q", got)
	}
	// The first source rotates again while the second runs.
	a.clock.advance(time.Hour)
	a.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-a2" })
	a.token(t)
	if got := b.readCopy(t).RefreshToken; got != "secret-refresh-b1" {
		t.Errorf("the first source's rotation changed the second credential's copy: %q", got)
	}
	if got := a.readCopy(t).RefreshToken; got != "secret-refresh-a2" {
		t.Errorf("first credential's copy %q", got)
	}
	// Each restarted source uses its own copy.
	a.restart(t)
	a.source.Invalidate()
	a.token(t)
	if got := a.lastSent(t); got != "secret-refresh-a2" {
		t.Errorf("the first source sent %q", got)
	}
	b.restart(t)
	b.token(t)
	if got := b.lastSent(t); got != "secret-refresh-b1" {
		t.Errorf("the second source sent %q", got)
	}
}

// TestRemoveOtherCopies checks the cleanup the daemon runs once it
// committed to a source: other credentials' copies and every temporary file
// go, the source's own copy and anything else in the directory stay.
func TestRemoveOtherCopies(t *testing.T) {
	e := newSourceEnv(t)
	if err := os.MkdirAll(e.copyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	plant := func(names ...string) {
		for _, name := range names {
			if err := os.WriteFile(filepath.Join(e.copyDir, name), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	others := []string{
		filepath.Base(e.copyPathFor("secret-refresh-other", "client-1", e.server.URL+"/token")),
		"rotated-token.json",
		".rotated-token.0123456789abcdef.json.123.tmp",
		"." + filepath.Base(e.copyPath) + ".456.tmp",
	}
	plant(others...)
	plant("connector.key")
	// Before the source has read its file, nothing is removed.
	if err := e.source.RemoveOtherCopies(); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(e.copyDir); len(entries) != len(others)+1 {
		t.Fatalf("%d entries left before the file was read, want all %d", len(entries), len(others)+1)
	}
	e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
	e.token(t)
	if err := e.source.RemoveOtherCopies(); err != nil {
		t.Fatal(err)
	}
	var left []string
	entries, _ := os.ReadDir(e.copyDir)
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	want := []string{filepath.Base(e.copyPath), "connector.key"}
	if strings.Join(left, " ") != strings.Join(want, " ") && strings.Join(left, " ") != want[1]+" "+want[0] {
		t.Errorf("left %q, want %q", left, want)
	}
	if e.readCopy(t).RefreshToken != "secret-refresh-rotated" {
		t.Error("the source's own copy changed")
	}
	// RemoveTokenCopies removes the source's own copy too.
	plant(others...)
	if err := RemoveTokenCopies(e.copyDir); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(e.copyDir); len(entries) != 1 || entries[0].Name() != "connector.key" {
		t.Errorf("RemoveTokenCopies left %d entries", len(entries))
	}
	if err := RemoveTokenCopies(filepath.Join(e.copyDir, "missing")); err != nil {
		t.Errorf("a missing directory: %v", err)
	}
}

// TestFileTokenSourceFallsBackOnceWhenTheCopyIsRefused checks that a
// refused rotated token is followed by one exchange of the file's own
// token, and that a refusal of both is reported without asking again until
// the delay has passed, and then only with the file's token.
func TestFileTokenSourceFallsBackOnceWhenTheCopyIsRefused(t *testing.T) {
	t.Run("the file's token works", func(t *testing.T) {
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		e.restart(t)
		e.server.set(func(s *tokenServer) { s.refuse = "secret-refresh-rotated" })
		if got := e.token(t); got != "access-3" {
			t.Errorf("token %q", got)
		}
		forms := e.server.exchanges()
		if len(forms) != 3 || forms[1].Get("refresh_token") != "secret-refresh-rotated" || forms[2].Get("refresh_token") != testRefresh {
			t.Errorf("exchanges %v, want the rotated token then the file's", forms)
		}
		if _, err := os.Lstat(e.copyPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the refused copy was kept: %v", err)
		}
		if err := e.source.Err(); err != nil {
			t.Errorf("Err %v", err)
		}
		e.noSecrets(t)
	})
	t.Run("both are refused", func(t *testing.T) {
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		e.restart(t)
		e.server.set(func(s *tokenServer) { s.status = http.StatusBadRequest })
		_, err := e.source.Token(context.Background())
		if !errors.Is(err, ErrCredentialsRefused) || !strings.Contains(err.Error(), "(HTTP 400, invalid_grant)") || strings.Contains(err.Error(), "echo") {
			t.Fatalf("err %v", err)
		}
		if n := len(e.server.exchanges()); n != 3 {
			t.Fatalf("%d exchanges, want the first, the copy's and the file's", n)
		}
		// The refusal is the answer until the delay has passed.
		for range 3 {
			if _, err := e.source.Token(context.Background()); !errors.Is(err, ErrCredentialsRefused) {
				t.Fatalf("err %v", err)
			}
		}
		if n := len(e.server.exchanges()); n != 3 {
			t.Errorf("%d exchanges within the delay, want 3", n)
		}
		// Then one exchange, of the file's token only.
		e.clock.advance(exchangeRetryDelay)
		e.source.Token(context.Background())
		forms := e.server.exchanges()
		if len(forms) != 4 || forms[3].Get("refresh_token") != testRefresh {
			t.Errorf("%d exchanges after the delay, the last with %q; want 4, the file's token", len(forms), forms[len(forms)-1].Get("refresh_token"))
		}
	})
	t.Run("a copy that cannot be removed is not used again", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root removes files from a read-only directory")
		}
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		e.restart(t)
		dir := filepath.Dir(e.copyPath)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		e.server.set(func(s *tokenServer) { s.status = http.StatusBadRequest })
		e.source.Token(context.Background())
		if _, err := os.Lstat(e.copyPath); err != nil {
			t.Fatalf("the copy is gone, so this checks nothing: %v", err)
		}
		e.clock.advance(exchangeRetryDelay)
		e.source.Token(context.Background())
		forms := e.server.exchanges()
		if len(forms) != 4 || forms[3].Get("refresh_token") != testRefresh {
			t.Errorf("%d exchanges, the last with %q; want 4, the file's token", len(forms), forms[len(forms)-1].Get("refresh_token"))
		}
	})
}

// TestFileTokenSourceKeepsTheCopyThroughOtherRefusals checks that only an
// invalid_grant answer abandons the rotated token: any other refusal keeps
// the copy on disk, never sends the file's older token, and is spaced like
// any refusal.
func TestFileTokenSourceKeepsTheCopyThroughOtherRefusals(t *testing.T) {
	body := func(text string) *string { return &text }
	for name, tt := range map[string]struct {
		status int
		body   *string
	}{
		"403":                 {http.StatusForbidden, nil},
		"404":                 {http.StatusNotFound, nil},
		"401":                 {http.StatusUnauthorized, nil},
		"400 without a body":  {http.StatusBadRequest, body("")},
		"400 not json":        {http.StatusBadRequest, body("invalid_grant")},
		"400 invalid_request": {http.StatusBadRequest, body(`{"error":"invalid_request"}`)},
		"302":                 {http.StatusFound, nil},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t)
			e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
			e.token(t)
			e.restart(t)
			e.server.set(func(s *tokenServer) { s.status, s.body = tt.status, tt.body })
			_, err := e.source.Token(context.Background())
			var exchange *ExchangeError
			if !errors.As(err, &exchange) || exchange.Status != tt.status || !errors.Is(err, ErrCredentialsRefused) || exchange.InvalidGrant() {
				t.Fatalf("err %v", err)
			}
			// Within the delay the refusal is the answer; Retry asks at once.
			e.source.Token(context.Background())
			e.source.Retry()
			e.source.Token(context.Background())
			e.clock.advance(exchangeRetryDelay)
			e.source.Token(context.Background())
			forms := e.server.exchanges()
			if len(forms) != 4 {
				t.Errorf("%d exchanges, want the first and three of the copy's", len(forms))
			}
			for i, form := range forms[1:] {
				if got := form.Get("refresh_token"); got != "secret-refresh-rotated" {
					t.Errorf("exchange %d sent %q, want the copy's token", i+2, got)
				}
			}
			if got := e.readCopy(t).RefreshToken; got != "secret-refresh-rotated" {
				t.Errorf("the copy holds %q", got)
			}
			e.noSecrets(t, err.Error())
		})
	}
	t.Run("an unsaved rotated token", func(t *testing.T) {
		e := newSourceEnv(t)
		unblock := e.blockCopy(t)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		e.clock.advance(time.Hour)
		e.server.set(func(s *tokenServer) { s.status = http.StatusForbidden })
		if _, err := e.source.Token(context.Background()); !errors.Is(err, ErrCredentialsRefused) {
			t.Fatalf("err %v", err)
		}
		unblock()
		e.clock.advance(saveRetryDelay)
		e.server.set(func(s *tokenServer) { s.status = http.StatusOK })
		e.token(t)
		for i, form := range e.server.exchanges()[1:] {
			if got := form.Get("refresh_token"); got != "secret-refresh-rotated" {
				t.Errorf("exchange %d sent %q, want the rotated token kept in memory", i+2, got)
			}
		}
		if got := e.readCopy(t).RefreshToken; got != "secret-refresh-rotated" {
			t.Errorf("the copy holds %q", got)
		}
	})
}

// TestFileTokenSourceDoesNotFollowALinkAtTheCopy checks that a symbolic
// link planted at the copy's path, or in place of its directory, is never
// read through or written through.
func TestFileTokenSourceDoesNotFollowALinkAtTheCopy(t *testing.T) {
	plant := func(t *testing.T, e *sourceEnv) (string, fileSnapshot) {
		t.Helper()
		target := filepath.Join(t.TempDir(), "target.json")
		data, _ := json.Marshal(tokenCopy{Version: tokenCopyVersion, Binding: fmt.Sprintf("%x", e.source.binding), RefreshToken: "secret-refresh-planted"})
		if err := os.WriteFile(target, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(e.copyPath), 0o700); err != nil {
			t.Fatal(err)
		}
		os.Remove(e.copyPath)
		if err := os.Symlink(target, e.copyPath); err != nil {
			t.Fatal(err)
		}
		return target, snapshot(t, target)
	}
	t.Run("read", func(t *testing.T) {
		e := newSourceEnv(t)
		e.token(t)
		// The link is bound to the credential, so only the link stops it.
		target, before := plant(t, e)
		e.restart(t)
		e.token(t)
		if got := e.lastSent(t); got != testRefresh {
			t.Errorf("exchange sent %q, want the file's token", got)
		}
		if _, err := os.Lstat(e.copyPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the link was kept: %v", err)
		}
		before.same(t, target)
	})
	t.Run("write", func(t *testing.T) {
		e := newSourceEnv(t)
		e.token(t)
		target, before := plant(t, e)
		e.clock.advance(time.Hour)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		before.same(t, target)
		if info, err := os.Lstat(e.copyPath); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("the copy is not a regular file: %v", err)
		}
		if e.readCopy(t).RefreshToken != "secret-refresh-rotated" {
			t.Error("the rotated token was not saved")
		}
	})
	t.Run("directory", func(t *testing.T) {
		e := newSourceEnv(t)
		elsewhere := t.TempDir()
		dir := filepath.Dir(e.copyPath)
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, dir); err != nil {
			t.Fatal(err)
		}
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		var unsaved *UnsavedTokenError
		if err := e.source.Err(); !errors.As(err, &unsaved) {
			t.Errorf("Err %v, want the token unsaved", err)
		}
		if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
			t.Errorf("the save wrote %d files through the link", len(entries))
		}
	})
	t.Run("writable by others", func(t *testing.T) {
		e := newSourceEnv(t)
		e.token(t)
		e.writeCopy(t, []byte(e.copyJSON("secret-refresh-planted")), 0o666)
		e.restart(t)
		e.token(t)
		if got := e.lastSent(t); got != testRefresh {
			t.Errorf("exchange sent %q from a copy others can write", got)
		}
		if _, err := os.Lstat(e.copyPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the copy others can write was kept: %v", err)
		}
	})
}

// copyJSON is a copy of the env's credential holding refresh.
func (e *sourceEnv) copyJSON(refresh string) string {
	data, _ := json.Marshal(tokenCopy{Version: tokenCopyVersion, Binding: fmt.Sprintf("%x", e.source.binding), RefreshToken: refresh})
	return string(data)
}

// writeCopy puts data at the copy's path with mode, whatever the umask.
func (e *sourceEnv) writeCopy(t *testing.T, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(e.copyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.copyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.copyPath, mode); err != nil {
		t.Fatal(err)
	}
}

// TestFileTokenSourceRemovesOnlyACopyProvenUseless checks which copies the
// source removes, falling back to the file's own refresh token: those that
// are not a copy the daemon wrote, or hold no copy at all. A copy others may
// only read is still this user's, so it is used and made 0600.
func TestFileTokenSourceRemovesOnlyACopyProvenUseless(t *testing.T) {
	for name, plant := range map[string]func(*testing.T, *sourceEnv){
		"not json": func(t *testing.T, e *sourceEnv) {
			e.writeCopy(t, []byte("secret-refresh-planted"), 0o600)
		},
		"another shape": func(t *testing.T, e *sourceEnv) {
			e.writeCopy(t, []byte(`{"version":"one","refresh_token":["secret-refresh-planted"]}`), 0o600)
		},
		"a directory": func(t *testing.T, e *sourceEnv) {
			if err := os.MkdirAll(e.copyPath, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"group writable": func(t *testing.T, e *sourceEnv) {
			e.writeCopy(t, []byte(e.copyJSON("secret-refresh-planted")), 0o620)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t)
			e.token(t)
			plant(t, e)
			e.restart(t)
			e.token(t)
			if got := e.lastSent(t); got != testRefresh {
				t.Errorf("exchange sent %q, want the file's token", got)
			}
			if _, err := os.Lstat(e.copyPath); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the useless copy was kept: %v", err)
			}
			e.noSecrets(t)
		})
	}
	t.Run("readable by others", func(t *testing.T) {
		e := newSourceEnv(t)
		e.token(t)
		e.writeCopy(t, []byte(e.copyJSON("secret-refresh-rotated")), 0o644)
		e.restart(t)
		e.token(t)
		if got := e.lastSent(t); got != "secret-refresh-rotated" {
			t.Errorf("exchange sent %q, want the copy's token", got)
		}
		if info, err := os.Lstat(e.copyPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("copy mode %v, %v; want 0600", info.Mode(), err)
		}
	})
}

// TestReadTokenCopySortsFailures checks what readTokenCopy proves about
// each file: nothing there, a file that cannot be trusted, or one that
// could not be read.
func TestReadTokenCopySortsFailures(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	own := write("own.json", 0o600)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(own, link); err != nil {
		t.Fatal(err)
	}
	notDir := filepath.Join(own, "copy.json")
	var bad *badCopyError
	var unreadable *CopyReadError
	if _, err := readTokenCopy(own); err != nil {
		t.Errorf("own copy: %v", err)
	}
	for path, want := range map[string]func(error) bool{
		filepath.Join(dir, "missing.json"): func(err error) bool { return errors.Is(err, errNoCopy) },
		notDir:                             func(err error) bool { return errors.Is(err, errNoCopy) },
		link:                               func(err error) bool { return errors.As(err, &bad) },
		dir:                                func(err error) bool { return errors.As(err, &bad) },
		write("others.json", 0o602):        func(err error) bool { return errors.As(err, &bad) },
	} {
		if _, err := readTokenCopy(path); !want(err) {
			t.Errorf("%s: %v", filepath.Base(path), err)
		}
	}
	if os.Geteuid() != 0 {
		if _, err := readTokenCopy(write("denied.json", 0o000)); !errors.As(err, &unreadable) {
			t.Errorf("denied: %v, want a read error", err)
		}
	}
	// Another user's file: processUID stands in for a chown, which needs
	// root.
	real := processUID
	processUID = func() int { return real() + 1 }
	defer func() { processUID = real }()
	if _, err := readTokenCopy(own); !errors.As(err, &bad) || !strings.Contains(err.Error(), "another user") {
		t.Errorf("another user's copy: %v", err)
	}
}

// TestFileTokenSourceKeepsACopyItCannotRead is the sequence that once lost
// a headless machine's login: the refresh token rotates, the daemon
// restarts, and its copy cannot be read. The copy must be kept, the file's
// retired token never sent, and the error reported and tried again a few
// seconds later, so the machine logs in once the copy can be read.
func TestFileTokenSourceKeepsACopyItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 000")
	}
	for name, deny := range map[string]func(*sourceEnv) string{
		"copy":      func(e *sourceEnv) string { return e.copyPath },
		"directory": func(e *sourceEnv) string { return filepath.Dir(e.copyPath) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t)
			e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
			e.token(t)
			e.restart(t)
			denied := deny(e)
			info, err := os.Stat(denied)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(denied, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(denied, info.Mode().Perm()) })
			var unreadable *CopyReadError
			for range 3 {
				if _, err := e.source.Token(context.Background()); !errors.As(err, &unreadable) {
					t.Fatalf("err %v, want the copy's read error", err)
				}
			}
			if !errors.As(e.source.Err(), &unreadable) {
				t.Errorf("Err %v", e.source.Err())
			}
			if n := len(e.server.exchanges()); n != 1 {
				t.Errorf("%d exchanges while the copy cannot be read, want only the first", n)
			}
			// Readable again: within the delay the error stands, then the
			// copy's token is used.
			if err := os.Chmod(denied, info.Mode().Perm()); err != nil {
				t.Fatal(err)
			}
			if _, err := e.source.Token(context.Background()); !errors.As(err, &unreadable) {
				t.Errorf("err within the delay %v", err)
			}
			e.clock.advance(exchangeRetryDelay)
			e.token(t)
			if got := e.lastSent(t); got != "secret-refresh-rotated" {
				t.Errorf("exchange sent %q, want the copy's token", got)
			}
			if got := e.readCopy(t).RefreshToken; got != "secret-refresh-rotated" {
				t.Errorf("the copy holds %q", got)
			}
			if err := e.source.Err(); err != nil {
				t.Errorf("Err after recovery %v", err)
			}
			e.noSecrets(t)
		})
	}
	t.Run("a valid token is kept", func(t *testing.T) {
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		// A refusal that is not invalid_grant drops the credential from
		// memory, so the next use reads the file and the copy again.
		e.clock.advance(time.Hour - 20*time.Second)
		e.server.set(func(s *tokenServer) { s.status = http.StatusForbidden })
		if got := e.token(t); got != "access-1" {
			t.Fatalf("token %q", got)
		}
		if err := os.Chmod(e.copyPath, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(e.copyPath, 0o600) })
		e.clock.advance(exchangeRetryDelay)
		if got := e.token(t); got != "access-1" {
			t.Errorf("token while the copy cannot be read %q, want the valid one", got)
		}
		var unreadable *CopyReadError
		if !errors.As(e.source.Err(), &unreadable) {
			t.Errorf("Err %v", e.source.Err())
		}
		if n := len(e.server.exchanges()); n != 2 {
			t.Errorf("%d exchanges, want 2", n)
		}
	})
	t.Run("after invalid_grant", func(t *testing.T) {
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
		e.token(t)
		e.restart(t)
		e.server.set(func(s *tokenServer) {
			s.refuse = "secret-refresh-rotated"
			s.during = func() { os.Chmod(e.copyPath, 0) }
		})
		t.Cleanup(func() { os.Chmod(e.copyPath, 0o600) })
		var unreadable *CopyReadError
		if _, err := e.source.Token(context.Background()); !errors.As(err, &unreadable) {
			t.Fatalf("err %v, want the copy's read error", err)
		}
		for i, form := range e.server.exchanges()[1:] {
			if got := form.Get("refresh_token"); got != "secret-refresh-rotated" {
				t.Errorf("exchange %d sent %q while the copy could not be read", i+2, got)
			}
		}
		if _, err := os.Lstat(e.copyPath); err != nil {
			t.Errorf("the copy is gone: %v", err)
		}
	})
}

func TestFileTokenSourceRotationKeptInMemoryWhenTheCopyCannotBeWritten(t *testing.T) {
	e := newSourceEnv(t)
	e.blockCopy(t)
	user := snapshot(t, e.path)
	e.server.set(func(s *tokenServer) { s.rotate = "secret-refresh-rotated" })
	if got := e.token(t); got != "access-1" {
		t.Fatalf("token %q", got)
	}
	if err := e.source.Err(); err == nil || !strings.Contains(err.Error(), "not saved") {
		t.Errorf("Err after a failed save: %v", err)
	}
	e.clock.advance(time.Hour)
	e.token(t)
	if got := e.lastSent(t); got != "secret-refresh-rotated" {
		t.Errorf("second exchange used %q, want the rotated token kept in memory", got)
	}
	user.same(t, e.path)
	e.noSecrets(t, fmt.Sprint(e.source.Err()))
}

// TestFileTokenSourceKeepsAnUnsavedRotatedTokenThroughFailures is the
// sequence that once lost a rotated refresh token for good: the rotation
// succeeds, the copy cannot be written, the token expires and the next
// exchanges fail for a while. Every exchange after the rotation must send
// the rotated token, the file's old one having been invalidated, and the
// token is saved once the copy can be written.
func TestFileTokenSourceKeepsAnUnsavedRotatedTokenThroughFailures(t *testing.T) {
	e := newSourceEnv(t)
	unblock := e.blockCopy(t)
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
		t.Errorf("Err while the copy still cannot be written: %v", err)
	}

	// Once the copy can be written, a use a minute later saves the token,
	// and not before.
	unblock()
	e.clock.advance(saveRetryDelay - time.Second)
	e.token(t)
	if _, err := os.Lstat(e.copyPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("saved before the retry delay: %v", err)
	}
	e.clock.advance(time.Second)
	e.token(t)
	if err := e.source.Err(); err != nil {
		t.Errorf("Err after the save: %v", err)
	}
	if got := e.readCopy(t).RefreshToken; got != "secret-refresh-rotated" {
		t.Errorf("the copy after the save holds %q", got)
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

// TestFileTokenSourceKeepsAFileReplacedDuringARotation checks that a file
// the operator replaces while a refresh token rotates is left as the
// operator wrote it: a new credential in it wins over the rotated token,
// and the same credential keeps the rotated token.
func TestFileTokenSourceKeepsAFileReplacedDuringARotation(t *testing.T) {
	for name, tt := range map[string]struct {
		replacement, want string
	}{
		"with another credential":  {"secret-refresh-operator", "secret-refresh-operator"},
		"with the same credential": {testRefresh, "secret-refresh-rotated"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSourceEnv(t)
			var operator fileSnapshot
			e.server.set(func(s *tokenServer) {
				s.rotate = "secret-refresh-rotated"
				s.during = func() {
					connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", tt.replacement, map[string]any{"note": "operator"})
					operator = snapshot(t, e.path)
				}
			})
			if got := e.token(t); got != "access-1" {
				t.Fatalf("token %q", got)
			}
			if err := e.source.Err(); err != nil {
				t.Errorf("Err %v", err)
			}
			e.clock.advance(time.Hour)
			e.token(t)
			if got := e.lastSent(t); got != tt.want {
				t.Errorf("the next exchange sent %q, want %q", got, tt.want)
			}
			operator.same(t, e.path)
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
			source, err := NewFileTokenSource(FileTokenConfig{Path: path, TokenCopyDir: t.TempDir(), Project: "p1", Logger: slog.New(slog.DiscardHandler)})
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
	source, err := NewFileTokenSource(FileTokenConfig{Path: path, TokenCopyDir: t.TempDir(), Project: "p1", Logger: slog.New(slog.DiscardHandler)})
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
		"another project": {Path: path, TokenCopyDir: t.TempDir(), Project: "p2", Logger: slog.New(slog.DiscardHandler)},
		"another API":     {Path: path, TokenCopyDir: t.TempDir(), Project: "p1", APIEndpoint: "https://other.example.test", Logger: slog.New(slog.DiscardHandler)},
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
	if _, err := NewFileTokenSource(FileTokenConfig{Path: "relative.json", TokenCopyDir: t.TempDir(), Project: "p1"}); err == nil {
		t.Error("accepted a relative path")
	}
	if _, err := NewFileTokenSource(FileTokenConfig{Path: path, TokenCopyDir: "copies", Project: "p1"}); err == nil {
		t.Error("accepted a relative copy path")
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
		Path: path, TokenCopyDir: t.TempDir(), Project: "p1", Now: func() time.Time { return now },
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

// TestFileTokenSourceRefusesAnotherTokenEndpoint checks that a file
// replaced with one naming another token endpoint is refused before its
// refresh token or signed assertion is sent there, whether the endpoint was
// fixed at up or, for a project set up before that, by the first file the
// source read.
func TestFileTokenSourceRefusesAnotherTokenEndpoint(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]func(t *testing.T, path, tokenURI string){
		"connector": func(t *testing.T, path, tokenURI string) {
			connectorFile(t, filepath.Dir(path), tokenURI, testRefresh, nil)
		},
		"service account": func(t *testing.T, path, tokenURI string) {
			writeJSONFile(t, path, map[string]any{
				"type": "datum_service_account", "project_id": "p1", "api_endpoint": testAPI,
				"token_uri": tokenURI, "client_id": "sa-client", "private_key_id": "kid-1",
				"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
			}, 0o600)
		},
	}
	for kind, write := range files {
		for _, fixed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, fixed at up %v", kind, fixed), func(t *testing.T) {
				first, other := newTokenServer(t), newTokenServer(t)
				path := filepath.Join(t.TempDir(), "credentials.json")
				write(t, path, first.URL+"/token")
				var pins []string
				cfg := FileTokenConfig{
					Path: path, TokenCopyDir: t.TempDir(), Project: "p1", APIEndpoint: testAPI,
					PinTokenURI: func(uri string) error { pins = append(pins, uri); return nil },
					Logger:      slog.New(slog.DiscardHandler),
				}
				if fixed {
					cfg.TokenURI = first.URL + "/token"
				}
				source, err := NewFileTokenSource(cfg)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := source.Token(context.Background()); err != nil {
					t.Fatal(err)
				}
				switch {
				case fixed && len(pins) != 0:
					t.Errorf("fixed at up, yet pinned %v", pins)
				case !fixed && !slices.Equal(pins, []string{first.URL + "/token"}):
					t.Errorf("pinned %v, want the first file's endpoint once", pins)
				}
				if got := source.TokenURI(); got != first.URL+"/token" {
					t.Errorf("TokenURI %q", got)
				}

				write(t, path, other.URL+"/token")
				for range 2 {
					source.Invalidate()
					_, err := source.Token(context.Background())
					if !errors.Is(err, ErrCredentialsFile) || !strings.Contains(err.Error(), "nothing was sent to the new endpoint") ||
						!strings.Contains(err.Error(), other.URL+"/token") || !strings.Contains(err.Error(), first.URL+"/token") {
						t.Errorf("err %v, want the file refused", err)
					}
				}
				if n := len(other.exchanges()); n != 0 {
					t.Errorf("the new token endpoint was sent %d requests", n)
				}
				if n := len(first.exchanges()); n != 1 {
					t.Errorf("the first token endpoint was sent %d requests, want 1", n)
				}
				if !fixed && len(pins) != 1 {
					t.Errorf("pinned %v, want only the first endpoint", pins)
				}
				// The file named the first endpoint again: it is used again.
				write(t, path, first.URL+"/token")
				if _, err := source.Token(context.Background()); err != nil {
					t.Errorf("err %v", err)
				}
			})
		}
	}
	if _, err := NewFileTokenSource(FileTokenConfig{Path: "/c.json", TokenCopyDir: "/copies", Project: "p1", TokenURI: "http://auth.example.test/token"}); err == nil {
		t.Error("accepted a fixed plain http token endpoint")
	}
}

// TestOAuthErrorCodeKeepsOnlyStandardCodes checks that only the token
// endpoint error codes of RFC 6749 section 5.2 are kept from a refusal's
// body, and anything else becomes one fixed placeholder.
func TestOAuthErrorCodeKeepsOnlyStandardCodes(t *testing.T) {
	for _, code := range []string{"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope"} {
		if got := oauthErrorCode([]byte(`{"error":"` + code + `"}`)); got != code {
			t.Errorf("%s: %q", code, got)
		}
	}
	for body, want := range map[string]string{
		`{"error":"secretrefreshtokenvalue"}`: otherOAuthError,
		`{"error":"Invalid_Grant"}`:           otherOAuthError,
		`{"error":"invalid_grant "}`:          otherOAuthError,
		`{"error":"access_denied"}`:           otherOAuthError,
		`{"error":""}`:                        otherOAuthError,
		`{"error":7}`:                         otherOAuthError,
		`{"error":{"code":"invalid_grant"}}`:  otherOAuthError,
		`{"error":null}`:                      "",
		`{"error_description":"x"}`:           "",
		`invalid_grant`:                       "",
		``:                                    "",
	} {
		if got := oauthErrorCode([]byte(body)); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

// TestFileTokenSourceDoesNotKeepAnEchoedSecret checks that a token endpoint
// that echoes the refresh token as its error code leaves it out of the
// error, the log and Err.
func TestFileTokenSourceDoesNotKeepAnEchoedSecret(t *testing.T) {
	e := newSourceEnv(t)
	body := `{"error":"` + strings.ReplaceAll(testRefresh, "-", "_") + `"}`
	e.server.set(func(s *tokenServer) { s.status, s.body = http.StatusBadRequest, &body })
	_, err := e.source.Token(context.Background())
	var exchange *ExchangeError
	if !errors.As(err, &exchange) || exchange.Code != otherOAuthError || exchange.InvalidGrant() {
		t.Fatalf("err %v", err)
	}
	echoed := strings.ReplaceAll(testRefresh, "-", "_")
	for _, text := range []string{err.Error(), e.source.Err().Error(), e.logs.String()} {
		if strings.Contains(text, echoed) {
			t.Errorf("the echoed secret is in %q", text)
		}
	}
}

// TestFileTokenSourceBacksOffADeadCredential checks that invalid_grant with
// nothing left to fall back to is asked about again after 5 seconds, then
// twice as long each time up to 5 minutes, and that a successful
// exchange, a file holding another credential, or Retry starts over at 5
// seconds. Other refusals stay 5 seconds apart.
func TestFileTokenSourceBacksOffADeadCredential(t *testing.T) {
	// refusedAfter advances the clock by delay less a second, checks that
	// no exchange is made, then by the second and checks that one is.
	refusedAfter := func(t *testing.T, e *sourceEnv, delay time.Duration) {
		t.Helper()
		n := len(e.server.exchanges())
		e.clock.advance(delay - time.Second)
		if _, err := e.source.Token(context.Background()); !errors.Is(err, ErrCredentialsRefused) {
			t.Fatalf("err %v", err)
		}
		if got := len(e.server.exchanges()); got != n {
			t.Fatalf("asked again %v after the last refusal, want after %v", delay-time.Second, delay)
		}
		e.clock.advance(time.Second)
		if _, err := e.source.Token(context.Background()); !errors.Is(err, ErrCredentialsRefused) {
			t.Fatalf("err %v", err)
		}
		if got := len(e.server.exchanges()); got != n+1 {
			t.Fatalf("not asked again %v after the last refusal", delay)
		}
	}
	askedNow := func(t *testing.T, e *sourceEnv) {
		t.Helper()
		n := len(e.server.exchanges())
		if _, err := e.source.Token(context.Background()); !errors.Is(err, ErrCredentialsRefused) {
			t.Fatalf("err %v", err)
		}
		if got := len(e.server.exchanges()); got != n+1 {
			t.Fatal("not asked again at once")
		}
	}
	dead := func(t *testing.T) *sourceEnv {
		t.Helper()
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.status = http.StatusBadRequest })
		if _, err := e.source.Token(context.Background()); !invalidGrant(err) {
			t.Fatalf("err %v", err)
		}
		return e
	}
	t.Run("doubles up to the cap", func(t *testing.T) {
		e := dead(t)
		for _, delay := range []time.Duration{5, 10, 20, 40, 80, 160, 300, 300} {
			refusedAfter(t, e, delay*time.Second)
		}
		e.noSecrets(t)
	})
	t.Run("Retry starts over", func(t *testing.T) {
		e := dead(t)
		refusedAfter(t, e, 5*time.Second)
		refusedAfter(t, e, 10*time.Second)
		e.source.Retry()
		askedNow(t, e)
		refusedAfter(t, e, 5*time.Second)
	})
	t.Run("another credential starts over", func(t *testing.T) {
		e := dead(t)
		refusedAfter(t, e, 5*time.Second)
		refusedAfter(t, e, 10*time.Second)
		connectorFile(t, filepath.Dir(e.path), e.server.URL+"/token", "secret-refresh-two", nil)
		askedNow(t, e)
		refusedAfter(t, e, 5*time.Second)
		if got := e.lastSent(t); got != "secret-refresh-two" {
			t.Errorf("sent %q, want the new credential", got)
		}
	})
	t.Run("a success starts over", func(t *testing.T) {
		e := dead(t)
		refusedAfter(t, e, 5*time.Second)
		refusedAfter(t, e, 10*time.Second)
		e.server.set(func(s *tokenServer) { s.status = http.StatusOK })
		e.clock.advance(20 * time.Second)
		e.token(t)
		e.server.set(func(s *tokenServer) { s.status = http.StatusBadRequest })
		e.source.Invalidate()
		if _, err := e.source.Token(context.Background()); !invalidGrant(err) {
			t.Fatalf("err %v", err)
		}
		refusedAfter(t, e, 5*time.Second)
	})
	t.Run("while a token is valid", func(t *testing.T) {
		e := newSourceEnv(t)
		e.token(t)
		e.server.set(func(s *tokenServer) { s.status = http.StatusBadRequest })
		e.clock.advance(time.Hour - 29*time.Second)
		e.token(t)
		for _, delay := range []time.Duration{5 * time.Second, 10 * time.Second} {
			n := len(e.server.exchanges())
			e.clock.advance(delay - time.Second)
			e.token(t)
			if got := len(e.server.exchanges()); got != n {
				t.Fatalf("asked again %v after the last refusal, want after %v", delay-time.Second, delay)
			}
			e.clock.advance(time.Second)
			e.token(t)
			if got := len(e.server.exchanges()); got != n+1 {
				t.Fatalf("not asked again %v after the last refusal", delay)
			}
		}
	})
	t.Run("other refusals stay 5 seconds apart", func(t *testing.T) {
		e := newSourceEnv(t)
		e.server.set(func(s *tokenServer) { s.status = http.StatusForbidden })
		if _, err := e.source.Token(context.Background()); !errors.Is(err, ErrCredentialsRefused) {
			t.Fatalf("err %v", err)
		}
		for range 4 {
			refusedAfter(t, e, exchangeRetryDelay)
		}
	})
}

// asAnotherUser makes this user's files look like another user's for the
// rest of the test, as a chown would, which needs root.
func asAnotherUser(t *testing.T) {
	t.Helper()
	real := processUID
	processUID = func() int { return real() + 1 }
	t.Cleanup(func() { processUID = real })
}

// TestCheckPrivateDir checks that the copy's directory must be a directory
// of this user, not a symbolic link, and that only such a directory is
// made 0700.
func TestCheckPrivateDir(t *testing.T) {
	base := t.TempDir()
	mode := func(path string) os.FileMode {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	set := func(path string, m os.FileMode) {
		t.Helper()
		if err := os.Chmod(path, m); err != nil {
			t.Fatal(err)
		}
	}
	set(open, 0o755)
	link := filepath.Join(base, "link")
	if err := os.Symlink(open, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	set(file, 0o644)

	for name, path := range map[string]string{"a symbolic link": link, "a file": file} {
		if err := checkPrivateDir(path); err == nil || !strings.Contains(err.Error(), "must be a directory owned by the daemon's user") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if mode(open) != 0o755 || mode(file) != 0o644 {
		t.Errorf("a refused path was changed: directory %v, file %v", mode(open), mode(file))
	}
	if err := checkPrivateDir(filepath.Join(base, "missing")); err == nil {
		t.Error("a missing directory was accepted")
	}
	t.Run("another user's directory", func(t *testing.T) {
		asAnotherUser(t)
		if err := checkPrivateDir(open); err == nil || !strings.Contains(err.Error(), "owned by the daemon's user") {
			t.Errorf("err %v", err)
		}
		if mode(open) != 0o755 {
			t.Errorf("another user's directory was made %v", mode(open))
		}
	})
	if err := checkPrivateDir(open); err != nil {
		t.Fatal(err)
	}
	if mode(open) != 0o700 {
		t.Errorf("directory mode %v, want 0700", mode(open))
	}
}

// TestWriteOwnerOnlyRefusesAnotherUsersDirectory checks that a rotated
// token is never written into a directory of another user.
func TestWriteOwnerOnlyRefusesAnotherUsersDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "copies")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	asAnotherUser(t)
	if err := writeOwnerOnly(filepath.Join(dir, "copy.json"), []byte("secret-refresh")); err == nil {
		t.Error("wrote into another user's directory")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the directory holds %d files", len(entries))
	}
}

// A token endpoint the daemon could not save is held in memory only, and a
// restart would fix whatever endpoint the file names then. The source
// tries the save again, a delay apart, until it works.
func TestFileTokenSourceSavesTheFixedEndpointAgainAfterAFailure(t *testing.T) {
	server := newTokenServer(t)
	path := connectorFile(t, t.TempDir(), server.URL+"/token", "refresh-0", nil)
	now := time.Now()
	var calls []string
	failing := true
	source, err := NewFileTokenSource(FileTokenConfig{
		Path: path, TokenCopyDir: t.TempDir(), Project: "p1", APIEndpoint: testAPI,
		PinTokenURI: func(uri string) error {
			calls = append(calls, uri)
			if failing {
				return errors.New("disk full")
			}
			return nil
		},
		Logger: slog.New(slog.DiscardHandler),
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	token := func() {
		t.Helper()
		if _, err := source.Token(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	token()
	token()
	if len(calls) != 1 {
		t.Fatalf("saves %v, want one try before the delay", calls)
	}
	now = now.Add(saveRetryDelay)
	token()
	if len(calls) != 2 {
		t.Fatalf("saves %v, want a second try after the delay", calls)
	}
	failing = false
	now = now.Add(saveRetryDelay)
	token()
	now = now.Add(saveRetryDelay)
	token()
	if len(calls) != 3 {
		t.Errorf("saves %v, want none after one that worked", calls)
	}
	for _, uri := range calls {
		if uri != server.URL+"/token" {
			t.Errorf("saved %q", uri)
		}
	}
}

// TestWriteOwnerOnlyModeAndLinks checks the copy is 0600 whatever was at
// its path, that a symbolic link at the path is replaced and its target
// left alone, and that a symbolic link for the directory is refused.
func TestWriteOwnerOnlyModeAndLinks(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "copies")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "copy.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeOwnerOnly(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if data, _ := os.ReadFile(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || string(data) != "new" {
		t.Errorf("copy %v %q, %v; want a regular 0600 file holding the new data", info.Mode(), data, err)
	}

	target := filepath.Join(base, "target")
	if err := os.WriteFile(target, []byte("not yours"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := writeOwnerOnly(path, []byte("secret-refresh")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(target); string(data) != "not yours" {
		t.Errorf("the link's target was written: %q", data)
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Errorf("the link was not replaced by a 0600 file: %v, %v", info, err)
	}

	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(base, "linked")
	if err := os.Symlink(elsewhere, linked); err != nil {
		t.Fatal(err)
	}
	if err := writeOwnerOnly(filepath.Join(linked, "copy.json"), []byte("secret-refresh")); err == nil || !strings.Contains(err.Error(), "not a symbolic link") {
		t.Errorf("a linked directory: %v", err)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("the linked directory holds %d files", len(entries))
	}
}

// TestWriteOwnerOnlyWritesWhereItChecked checks that a directory swapped
// for a link after it was checked is never written to: the copy lands in
// the directory that was checked.
func TestWriteOwnerOnlyWritesWhereItChecked(t *testing.T) {
	base := t.TempDir()
	dir, moved, other := filepath.Join(base, "copies"), filepath.Join(base, "moved"), filepath.Join(base, "other")
	for _, d := range []string{dir, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	previous := dirOpened
	t.Cleanup(func() { dirOpened = previous })
	dirOpened = func() {
		if err := os.Rename(dir, moved); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(other, dir); err != nil {
			t.Error(err)
		}
	}
	if err := writeOwnerOnly(filepath.Join(dir, "copy.json"), []byte("secret-refresh")); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(other); len(entries) != 0 {
		t.Errorf("the swapped-in directory holds %v", entries)
	}
	if data, err := os.ReadFile(filepath.Join(moved, "copy.json")); err != nil || string(data) != "secret-refresh" {
		t.Errorf("the checked directory's copy: %q, %v", data, err)
	}
}
