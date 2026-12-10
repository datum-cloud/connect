package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"go.datum.net/datumctl-plugins/connect/commands"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
)

var testPlugin string

func TestMain(m *testing.M) {
	// Cross-compiled tests can exercise the actual packaged executable without
	// requiring a second Go toolchain inside the target OS or Wine environment.
	// Normal go test continues to build a fresh plugin from this checkout.
	if prebuilt := os.Getenv("DATUM_CONNECT_TEST_PLUGIN"); prebuilt != "" {
		info, err := os.Stat(prebuilt)
		if !filepath.IsAbs(prebuilt) || err != nil || !info.Mode().IsRegular() {
			fmt.Fprintln(os.Stderr, "DATUM_CONNECT_TEST_PLUGIN must name an existing absolute executable path")
			os.Exit(1)
		}
		testPlugin = prebuilt
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "connect-cli-tests-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testPlugin = filepath.Join(dir, "datumctl-connect")
	if runtime.GOOS == "windows" {
		testPlugin += ".exe"
	}
	build := exec.Command("go", "build", "-o", testPlugin, ".")
	if output, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build plugin: %v\n%s", err, output)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	result := m.Run()
	os.RemoveAll(dir)
	os.Exit(result)
}

func buildPlugin(t *testing.T) string { t.Helper(); return testPlugin }

func TestPluginManifestBeforeCommandParsing(t *testing.T) {
	out, err := exec.Command(testPlugin, "--plugin-manifest", "--unknown-flag").CombinedOutput()
	if err != nil {
		t.Fatalf("manifest: %v\n%s", err, out)
	}
	var manifest map[string]any
	if err := json.Unmarshal(out, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest["name"] != "connect" || manifest["api_version"] != float64(1) {
		t.Fatalf("unexpected manifest: %s", out)
	}
}

func TestFlatCommandSurface(t *testing.T) {
	out, err := exec.Command(testPlugin, "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("help: %v\n%s", err, out)
	}
	available := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && strings.HasPrefix(line, "  ") {
			available[fields[0]] = true
		}
	}
	for _, name := range []string{"up", "down", "status", "join", "leave", "daemon", "install", "health", "doctor", "version"} {
		if !available[name] {
			t.Errorf("missing flat command %q", name)
		}
		if output, err := exec.Command(testPlugin, name, "--help").CombinedOutput(); err != nil {
			t.Errorf("%s help: %v\n%s", name, err, output)
		}
	}
	for _, name := range []string{"tunnel", "login", "project", "network", "peer", "serve", "unserve", "dial", "hangup", "ping", "list", "update", "delete", "ps", "logs", "stop"} {
		if available[name] {
			t.Errorf("legacy command %q remains", name)
		}
	}
}

func TestRemovedCommandsFailWithoutSideEffects(t *testing.T) {
	for _, args := range [][]string{{"tunnel"}, {"tunnel", "listen", "--endpoint", "localhost:8080"}, {"login"}, {"project", "join"}, {"network"}, {"peer"}, {"serve", "localhost:8080"}, {"unserve", "localhost:8080"}, {"dial", "connector/localhost:22"}, {"hangup", "2222"}, {"ping", "connector"}} {
		t.Run(strings.Join(args, "-"), func(t *testing.T) {
			command := exec.Command(testPlugin, args...)
			stateDir := t.TempDir()
			command.Env = append(os.Environ(), "DATUM_CONNECT_DIR="+stateDir)
			out, err := command.CombinedOutput()
			if err == nil {
				t.Fatalf("removed command succeeds: %s", out)
			}
			if !strings.Contains(string(out), "unknown command") && !strings.Contains(string(out), "unknown flag") {
				t.Fatalf("expected a parse error, got: %s", out)
			}
			entries, err := os.ReadDir(stateDir)
			if err != nil || len(entries) != 0 {
				t.Fatalf("removed command touched state: %v %v", entries, err)
			}
		})
	}
}

func TestNoArgumentsShowHelp(t *testing.T) {
	out, err := exec.Command(testPlugin).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Connect this device to your project's VPC networks") {
		t.Fatalf("root help: %v\n%s", err, out)
	}
	if supported := commands.UnsupportedPlatform(runtime.GOOS) == nil; supported == strings.Contains(string(out), "does not support") {
		t.Fatalf("root help on %s:\n%s", runtime.GOOS, out)
	}
}

func TestRootHelpSaysWindowsIsNotSupported(t *testing.T) {
	windowsLong, windowsExample := rootHelp("windows")
	if !strings.HasPrefix(windowsLong, "Connect does not support Windows yet") {
		t.Errorf("Windows help does not say Windows is not supported:\n%s", windowsLong)
	}
	for _, goos := range []string{"darwin", "linux"} {
		long, example := rootHelp(goos)
		if strings.Contains(long, "does not support") {
			t.Errorf("%s help says the platform is not supported:\n%s", goos, long)
		}
		if example != windowsExample {
			t.Errorf("%s example differs from the Windows one", goos)
		}
		if !strings.Contains(long+example, "datumctl login") || !strings.Contains(example, "datumctl connect join NETWORK") {
			t.Errorf("unexpected %s help:\n%s\n%s", goos, long, example)
		}
	}
	for _, stale := range []string{"serve", "dial", "ping", "--public", "LocalSystem", "--system"} {
		if strings.Contains(windowsLong+windowsExample, stale) {
			t.Errorf("help names %q:\n%s\n%s", stale, windowsLong, windowsExample)
		}
	}
}

// TestWindowsRefusesDaemonCommands runs the packaged plugin on a Windows
// host: help and version work, every daemon command exits non-zero with
// one message and touches no state. commands.TestWindowsRefusesEveryDaemonCommand
// covers the same gate on any host.
func TestWindowsRefusesDaemonCommands(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("runs on a Windows host")
	}
	for _, args := range [][]string{{"--help"}, {"version"}, {"up", "--help"}} {
		if out, err := exec.Command(testPlugin, args...).CombinedOutput(); err != nil {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
	for _, args := range [][]string{{"up"}, {"status"}, {"join", "lab"}, {"leave", "lab"}, {"down"}, {"health"}, {"doctor"}, {"install"}, {"daemon", "install"}, {"daemon", "status"}} {
		t.Run(strings.Join(args, "-"), func(t *testing.T) {
			command := exec.Command(testPlugin, args...)
			stateDir := t.TempDir()
			command.Env = append(os.Environ(), "DATUM_CONNECT_DIR="+stateDir)
			out, err := command.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "Connect does not support Windows yet") {
				t.Fatalf("%v: %v\n%s", args, err, out)
			}
			if entries, err := os.ReadDir(stateDir); err != nil || len(entries) != 0 {
				t.Fatalf("refused command touched state: %v %v", entries, err)
			}
		})
	}
}

func TestWriteErrorKeepsTheDaemonCode(t *testing.T) {
	cmd := &cobra.Command{Use: "status"}
	cmd.Flags().String("output", "json", "")
	var out strings.Builder
	writeError(&out, cmd, fmt.Errorf("status: %w", &connectapi.HTTPError{StatusCode: 409, Message: "approval required", Code: "network_setup_required"}))
	var body map[string]string
	if err := json.Unmarshal([]byte(out.String()), &body); err != nil || body["code"] != "network_setup_required" || !strings.Contains(body["error"], "approval required") {
		t.Fatalf("writeError = %q", out.String())
	}
	out.Reset()
	cmd.Flags().Set("output", "json")
	writeError(&out, cmd, fmt.Errorf("join: %w", &connectapi.HTTPError{StatusCode: 409, Message: "no gateway", Code: "gateway_setup_required",
		Details: json.RawMessage(`{"network":"net-a","gateway":"net-a"}`)}))
	var withDetails struct {
		Code    string          `json:"code"`
		Details json.RawMessage `json:"details"`
	}
	if err := json.Unmarshal([]byte(out.String()), &withDetails); err != nil || withDetails.Code != "gateway_setup_required" || string(withDetails.Details) != `{"network":"net-a","gateway":"net-a"}` {
		t.Fatalf("writeError with details = %q", out.String())
	}
	out.Reset()
	writeError(&out, cmd, &connectapi.HTTPError{StatusCode: 409, Message: "x", Code: "c"})
	if strings.Contains(out.String(), "details") {
		t.Fatalf("details sent when there are none: %q", out.String())
	}
	out.Reset()
	writeError(&out, nil, errors.New("plain"))
	if out.String() != "Error: plain\n" {
		t.Fatalf("writeError without a command = %q", out.String())
	}
}
