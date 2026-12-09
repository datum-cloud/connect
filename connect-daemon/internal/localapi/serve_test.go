package localapi

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSetupTokenFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are a Unix notion")
	}
	state := filepath.Join(t.TempDir(), "daemon")
	token, err := LoadOrCreateSetupToken(state)
	if err != nil {
		t.Fatal(err)
	}
	// The form of auth.rs mint: 9 and 32 random bytes, base64url, unpadded.
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{12}\.[A-Za-z0-9_-]{43}$`).MatchString(token) {
		t.Errorf("token %q is not ID.SECRET", token)
	}
	// The plugin reads this path, connect-plugin/internal/state/state.go:52-54.
	path := filepath.Join(state, "daemon_auth", "setup.token")
	if path != SetupTokenPath(state) {
		t.Errorf("SetupTokenPath = %s", SetupTokenPath(state))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != token+"\n" {
		t.Errorf("file holds %q", raw)
	}
	// PRIVATE_FILE_MODE and PRIVATE_DIR_MODE, connect-lib/lib/src/secure_fs.rs:8-9.
	mode := func(path string) os.FileMode {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	if got := mode(path); got != 0o600 {
		t.Errorf("token mode %o, want 600", got)
	}
	if got := mode(filepath.Dir(path)); got != 0o700 {
		t.Errorf("directory mode %o, want 700", got)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("leftover files: %v", entries)
	}

	// A restart keeps the token and tightens modes someone loosened.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreateSetupToken(state)
	if err != nil || again != token {
		t.Errorf("second load = %q, %v", again, err)
	}
	if mode(path) != 0o600 || mode(filepath.Dir(path)) != 0o700 {
		t.Errorf("modes after reload: %o %o", mode(path), mode(filepath.Dir(path)))
	}

	// A token that cannot be used is replaced.
	if err := os.WriteFile(path, []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	replaced, err := LoadOrCreateSetupToken(state)
	if err != nil || replaced == token || !strings.Contains(replaced, ".") || mode(path) != 0o600 {
		t.Errorf("replacement = %q, %v, mode %o", replaced, err, mode(path))
	}

	// A symlink in the token's place is refused, not followed.
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("a.b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSetupToken(state); err == nil {
		t.Error("a symlinked token was accepted")
	}
}

func TestServeRefusesNonLoopback(t *testing.T) {
	handler := newTestHandler(t, &fakeBackend{})

	directory, err := os.MkdirTemp("", "api")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	unix, err := net.Listen("unix", filepath.Join(directory, "s"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Serve(context.Background(), unix, handler); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("unix listener: %v", err)
	}
	if _, err := unix.Accept(); err == nil {
		t.Error("the refused listener was left open")
	}

	wildcard, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skipf("cannot bind a wildcard address: %v", err)
	}
	if err := Serve(context.Background(), wildcard, handler); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("wildcard listener: %v", err)
	}
}

func TestListenAndServe(t *testing.T) {
	listener, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	if !address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("Listen bound %s", address)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, listener, newTestHandler(t, &fakeBackend{})) }()

	client := &http.Client{Timeout: 5 * time.Second}
	base := "http://" + address.String()
	response, err := client.Get(base + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(body) != `{"status":"ok"}` || response.Header.Get("X-Request-Id") == "" {
		t.Errorf("health: %d %s", response.StatusCode, body)
	}

	req, _ := http.NewRequest("GET", base+"/v1/status?project=p1", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	response, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Errorf("status: %d", response.StatusCode)
	}

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Serve returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return after its context ended")
	}
	if _, err := net.DialTimeout("tcp", address.String(), time.Second); err == nil {
		t.Error("the listener is still open")
	}
}
