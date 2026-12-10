package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.datum.net/datumctl-plugins/connect/commands"
)

// requireDaemonPlatform skips a test of the daemon commands where the
// plugin refuses them. TestWindowsRefusesDaemonCommands covers that host.
func requireDaemonPlatform(t *testing.T) {
	t.Helper()
	if err := commands.UnsupportedPlatform(runtime.GOOS); err != nil {
		t.Skip(err)
	}
}

func TestDaemonCLIHTTPContract(t *testing.T) {
	requireDaemonPlatform(t)
	type observed struct {
		Method, Path, Project, Authorization string
		Body                                 map[string]any
	}
	requests := make(chan observed, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entry := observed{Method: r.Method, Path: r.URL.Path, Project: r.URL.Query().Get("project"), Authorization: r.Header.Get("Authorization")}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&entry.Body)
		}
		requests <- entry
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"network":"lab","running":true,"connected":true}`)
	}))
	defer server.Close()

	bin := buildPlugin(t)
	cmd := exec.Command(bin, "--daemon-url", server.URL, "--project", "project-e2e", "--output", "json", "join", "lab", "--gateway", "gateway-a")
	cmd.Env = append(os.Environ(), "DATUM_CONNECT_TOKEN=e2e-secret")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("join: %v\n%s", err, out)
	}
	var response map[string]any
	if err := json.Unmarshal(out, &response); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	request := <-requests
	if request.Method != http.MethodPost || request.Path != "/v1/networks" || request.Project != "project-e2e" {
		t.Fatalf("request = %#v", request)
	}
	if request.Authorization != "Bearer e2e-secret" {
		t.Fatalf("authorization = %q", request.Authorization)
	}
	if request.Body["network"] != "lab" || request.Body["gateway"] != "gateway-a" {
		t.Fatalf("body = %#v", request.Body)
	}
}

func TestUpPassesProjectAndAbsoluteCredentialPath(t *testing.T) {
	requireDaemonPlatform(t)
	requests := make(chan map[string]any, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		requests <- body
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"up"}`)
	}))
	defer server.Close()
	credential := filepath.Join(t.TempDir(), "credential.json")
	if err := os.WriteFile(credential, []byte(`{"type":"connector"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(buildPlugin(t), "--daemon-url", server.URL, "--project", "p", "up", "--credentials-file", credential)
	cmd.Env = append(os.Environ(), "DATUM_CONNECT_TOKEN=token")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("up: %v\n%s", err, out)
	}
	body := <-requests
	if body["project"] != "p" || body["credentials_file"] != credential {
		t.Fatalf("body = %#v", body)
	}
}

func TestVerboseErrorHasRequestIDButNoToken(t *testing.T) {
	requireDaemonPlatform(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-ID", "req-123")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"scope denied"}`)
	}))
	defer server.Close()
	cmd := exec.Command(buildPlugin(t), "--daemon-url", server.URL, "--project", "p", "--verbose", "status")
	cmd.Env = append(os.Environ(), "DATUM_CONNECT_TOKEN=do-not-print-me")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure: %s", out)
	}
	text := string(out)
	if !strings.Contains(text, "req-123") || !strings.Contains(text, "HTTP 403") {
		t.Fatalf("missing diagnostics: %s", out)
	}
	if strings.Contains(text, "do-not-print-me") {
		t.Fatalf("token leaked: %s", out)
	}
}

func TestJoinBeforeSetupGivesCLIRecovery(t *testing.T) {
	requireDaemonPlatform(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-ID", "req-private")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"project has not been configured","code":"project_not_configured"}`)
	}))
	defer server.Close()
	cmd := exec.Command(buildPlugin(t), "join", "lab", "--daemon-url", server.URL, "--project", "first-run")
	cmd.Env = append(os.Environ(), "DATUM_CONNECT_TOKEN=do-not-print-me")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected failure: %s", out)
	}
	for _, want := range []string{`project "first-run"`, `datumctl connect up --project "first-run"`, "datumctl login", "up --help"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing %q: %s", want, out)
		}
	}
	for _, unwanted := range []string{"HTTP", "/v1/", "req-private", "do-not-print-me"} {
		if strings.Contains(string(out), unwanted) {
			t.Fatalf("leaked %q: %s", unwanted, out)
		}
	}
}

// A command asked for JSON fails with JSON too: one object on standard
// error with the message in "error", nothing on standard output, and a
// non-zero exit. Without --output json the failure stays plain text.
func TestJSONOutputFailsWithAJSONError(t *testing.T) {
	requireDaemonPlatform(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"the network is held by another gateway","code":"gateway_conflict"}`)
	}))
	defer server.Close()
	run := func(args ...string) (string, string, error) {
		cmd := exec.Command(buildPlugin(t), append([]string{"--daemon-url", server.URL, "--project", "p"}, args...)...)
		cmd.Env = append(os.Environ(), "DATUM_CONNECT_TOKEN=token")
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	stdout, stderr, err := run("-o", "json", "leave", "vpc")
	if err == nil || stdout != "" {
		t.Fatalf("leave -o json: err %v, stdout %q", err, stdout)
	}
	var body map[string]any
	if json.Unmarshal([]byte(stderr), &body) != nil || len(body) == 0 || !strings.Contains(body["error"].(string), "held by another gateway") {
		t.Fatalf("stderr %q is not a JSON error", stderr)
	}
	// A failure before any request, such as a bad argument, is JSON too.
	_, stderr, err = run("--output", "json", "leave")
	if err == nil || json.Unmarshal([]byte(stderr), &body) != nil || body["error"] == "" {
		t.Fatalf("leave without a network: err %v, stderr %q", err, stderr)
	}
	_, stderr, err = run("leave", "vpc")
	if err == nil || !strings.HasPrefix(stderr, "Error: ") {
		t.Fatalf("table output: err %v, stderr %q", err, stderr)
	}
}
