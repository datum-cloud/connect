//go:build unix

package binding

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeHelper writes a fake datumctl that records its arguments and prints
// output. Each run appends a line to the calls file.
func writeHelper(t *testing.T, mode os.FileMode, output string) (path, calls string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("the helper token source refuses to run as root")
	}
	dir := t.TempDir()
	// A temporary directory can sit behind a symlink.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	path, calls = filepath.Join(dir, "datumctl"), filepath.Join(dir, "calls")
	script := "#!/bin/sh\necho \"$*\" >> '" + calls + "'\necho 'helper stderr s3cr3t' >&2\ncat <<'EOF'\n" + output + "\nEOF\n"
	if err := os.WriteFile(path, []byte(script), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path, calls
}

func execCredential(token string, expiry time.Time) string {
	return `{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"` +
		token + `","expirationTimestamp":"` + expiry.UTC().Format(time.RFC3339) + `"}}`
}

func countCalls(t *testing.T, calls string) []string {
	t.Helper()
	data, err := os.ReadFile(calls)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestHelperTokenSource(t *testing.T) {
	helper, calls := writeHelper(t, 0o700, execCredential("helper-token", time.Now().Add(time.Hour)))
	source, err := NewHelperTokenSource(helper, "work")
	if err != nil {
		t.Fatalf("NewHelperTokenSource: %v", err)
	}

	for range 2 {
		token, err := source.Token(t.Context())
		if err != nil || token != "helper-token" {
			t.Fatalf("Token = %q, %v", token, err)
		}
	}
	got := countCalls(t, calls)
	if len(got) != 1 {
		t.Fatalf("the helper ran %d times for two Token calls, want the second served from memory", len(got))
	}
	if want := "auth get-token --session work --output client.authentication.k8s.io/v1"; got[0] != want {
		t.Errorf("helper arguments = %q, want %q", got[0], want)
	}

	source.Invalidate()
	if _, err := source.Token(t.Context()); err != nil {
		t.Fatalf("Token after Invalidate: %v", err)
	}
	if n := len(countCalls(t, calls)); n != 2 {
		t.Errorf("the helper ran %d times, want a new run after Invalidate", n)
	}

	// A far expiry is still served from memory for 30 seconds at most.
	if limit := time.Now().Add(helperMaxCache + time.Second); source.expires.After(limit) {
		t.Errorf("the token is cached until %v, want at most 30s", source.expires)
	}
}

func TestHelperTokenSourceFailures(t *testing.T) {
	future := time.Now().Add(time.Hour)
	tests := []struct {
		name   string
		output string
	}{
		{"not JSON", "s3cr3t plain text"},
		{"wrong kind", strings.Replace(execCredential("s3cr3t", future), "ExecCredential", "Other", 1)},
		{"wrong API version", strings.Replace(execCredential("s3cr3t", future), "/v1", "/v1beta1", 1)},
		{"empty token", execCredential("  ", future)},
		{"control character in token", execCredential(`s3cr3t\n`, future)},
		{"expired", execCredential("s3cr3t", time.Now().Add(-time.Minute))},
		{"expiry too far", execCredential("s3cr3t", time.Now().Add(2*helperMaxLifetime))},
		{"bad expiry", strings.Replace(execCredential("s3cr3t", future), future.UTC().Format(time.RFC3339), "s3cr3t-soon", 1)},
		{"too much output", execCredential(strings.Repeat("s3cr3t", helperMaxOutput/6+1), future)},
		{"helper fails", "s3cr3t\nEOF\nexit 3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			helper, _ := writeHelper(t, 0o700, tt.output)
			source, err := NewHelperTokenSource(helper, "work")
			if err != nil {
				t.Fatalf("NewHelperTokenSource: %v", err)
			}
			token, err := source.Token(t.Context())
			if err == nil {
				t.Fatalf("Token = %q, want an error", token)
			}
			if strings.Contains(err.Error(), "s3cr3t") {
				t.Errorf("the error quotes the helper's output: %v", err)
			}
		})
	}
}

func TestHelperTokenSourceRefusesUnsafeHelpers(t *testing.T) {
	good, _ := writeHelper(t, 0o700, "{}")
	writable, _ := writeHelper(t, 0o722, "{}")
	notExecutable, _ := writeHelper(t, 0o600, "{}")
	tests := []struct {
		name, helper, session string
	}{
		{"relative path", "datumctl", "work"},
		{"missing helper", filepath.Join(t.TempDir(), "missing"), "work"},
		{"writable by others", writable, "work"},
		{"not executable", notExecutable, "work"},
		{"directory", filepath.Dir(good), "work"},
		{"empty session", good, " "},
		{"control character in session", good, "work\nother"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewHelperTokenSource(tt.helper, tt.session); err == nil {
				t.Error("NewHelperTokenSource accepted it")
			}
		})
	}

	// A helper that turns unsafe after the source was made is not run.
	source, err := NewHelperTokenSource(good, "work")
	if err != nil {
		t.Fatalf("NewHelperTokenSource: %v", err)
	}
	if err := os.Chmod(good, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Token(t.Context()); err == nil {
		t.Error("Token ran a helper that others can write")
	}
}
