package daemonservice

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// fakeGoDaemon builds an empty program whose main package path is the Go
// daemon's, which is all executableKind looks at.
func fakeGoDaemon(t *testing.T) string {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("needs the go command to build a fixture executable")
	}
	src := t.TempDir()
	for name, content := range map[string]string{
		"go.mod":               "module go.datum.net/connect-daemon\n\ngo 1.22\n",
		"cmd/connectd/main.go": "package main\n\nfunc main() {}\n",
	} {
		path := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exe := filepath.Join(t.TempDir(), "datum-connectd")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	build := exec.Command(goTool, "build", "-o", exe, "./cmd/connectd")
	build.Dir = src
	build.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the fixture: %v\n%s", err, out)
	}
	return exe
}

func TestExecutableKind(t *testing.T) {
	if got := executableKind(fakeGoDaemon(t)); got != goDaemon {
		t.Errorf("the Go daemon is detected as %v", got)
	}
	script := filepath.Join(t.TempDir(), "datum-connectd")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho datum-connectd v1.0.0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A non-Go executable, as the Rust daemon is, and a Go executable of
	// another program.
	for _, path := range []string{script, self, filepath.Join(t.TempDir(), "missing")} {
		if got := executableKind(path); got != rustDaemon {
			t.Errorf("%s is detected as %v", path, got)
		}
	}
}

func TestServiceArgumentsForTheGoDaemon(t *testing.T) {
	for name, test := range map[string]struct {
		in, want []string
		notices  int
		err      error
	}{
		"the plugin's user service": {
			in:   []string{"--repo", "/s", "--port", "47780", "--log-file", "/s/daemon.log"},
			want: []string{"--repo", "/s", "--port", "47780", "--log-file", "/s/daemon.log"},
		},
		"site routing and inline values": {
			in:   []string{"--repo=/s", "--forward-networks", "192.168.1.0/24", "--site-networks=10.0.5.0/24"},
			want: []string{"--repo=/s", "--forward-networks", "192.168.1.0/24", "--site-networks=10.0.5.0/24"},
		},
		"Rust-only features are dropped": {
			in:      []string{"--repo", "/s", "--local-ip-config", "/s/local-ip.json", "--offline", "--relay-urls=https://r.example.com", "--windows-service"},
			want:    []string{"--repo", "/s"},
			notices: 4,
		},
		"a credentials file is refused": {
			in:  []string{"--repo", "/s", "--credentials-file", "/s/credentials.json"},
			err: errUpgradeCredentialsFile,
		},
		"an unknown flag is refused":        {in: []string{"--repo", "/s", "--surprise"}, err: errAny},
		"a stray word is refused":           {in: []string{"--repo", "/s", "extra"}, err: errAny},
		"a flag without a value is refused": {in: []string{"--repo"}, err: errAny},
	} {
		t.Run(name, func(t *testing.T) {
			got, notices, err := serviceArgumentsFor(goDaemon, test.in)
			switch {
			case test.err == errAny && err == nil, test.err != nil && test.err != errAny && !errors.Is(err, test.err):
				t.Fatalf("err = %v, want %v", err, test.err)
			case test.err == nil && err != nil:
				t.Fatal(err)
			case test.err == nil && (!reflect.DeepEqual(got, test.want) || len(notices) != test.notices):
				t.Errorf("got %q with notices %q", got, notices)
			}
		})
	}
}

var errAny = errors.New("any error")

func TestServiceArgumentsBackToTheRustDaemon(t *testing.T) {
	// A downgrade keeps what the Rust daemon takes and maps the rest.
	got, notices, err := serviceArgumentsFor(rustDaemon, []string{"--state-dir", "/s", "--port", "47780", "--debug", "--helper-socket", "/run/h.sock"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"--repo", "/s", "--port", "47780"}; !reflect.DeepEqual(got, want) || len(notices) != 2 {
		t.Errorf("got %q with notices %q", got, notices)
	}
	// What the plugin writes for the Go daemon starts the Rust daemon as is.
	in := []string{"--repo", "/s", "--port", "47780", "--log-file", "/s/daemon.log"}
	if got, notices, err := serviceArgumentsFor(rustDaemon, in); err != nil || !reflect.DeepEqual(got, in) || len(notices) != 0 {
		t.Errorf("got %q, %q, %v", got, notices, err)
	}
}

// testSystemdUnit is a user unit as kardianos/service writes it for the Rust
// daemon with a local IP config.
const testSystemdUnit = `[Unit]
Description=Local Datum Connect networking daemon
ConditionFileIsExecutable=/home/u/.local/state/datumctl/connect/runtime/v1/datum-connectd

[Service]
StartLimitInterval=5
StartLimitBurst=10
ExecStart=/home/u/.local/state/datumctl/connect/runtime/v1/datum-connectd "--repo" "/home/u/Connect State" "--port" "47780" "--log-file" "/home/u/Connect State/daemon.log" "--local-ip-config" "/home/u/Connect State/local-ip.json"
Restart=on-failure
RestartSec=5
Environment=EXAMPLE=1

[Install]
WantedBy=default.target
`

func TestRewriteSystemdArgumentsForTheGoDaemon(t *testing.T) {
	_, replaced, err := replaceSystemdExecutable([]byte(testSystemdUnit), "/home/u/runtime/v2 new/datum-connectd")
	if err != nil {
		t.Fatal(err)
	}
	updated, notices, err := rewriteServiceArguments("linux", replaced, goDaemon)
	if err != nil {
		t.Fatal(err)
	}
	want := `ExecStart=/home/u/runtime/v2\x20new/datum-connectd "--repo" "/home/u/Connect State" "--port" "47780" "--log-file" "/home/u/Connect State/daemon.log"` + "\n"
	if !strings.Contains(string(updated), want) || len(notices) != 1 {
		t.Errorf("updated unit:\n%s\nnotices %q", updated, notices)
	}
	for _, keep := range []string{"ConditionFileIsExecutable=/home/u/runtime/v2\\x20new/datum-connectd\n", "Restart=on-failure\n", "Environment=EXAMPLE=1\n", "WantedBy=default.target\n"} {
		if !strings.Contains(string(updated), keep) {
			t.Errorf("the rewrite lost %q", keep)
		}
	}
	program, err := systemdProgram(updated)
	if err != nil || program[0] != "/home/u/runtime/v2 new/datum-connectd" || program[2] != "/home/u/Connect State" {
		t.Errorf("rewritten program %q, %v", program, err)
	}
	// Rewriting again changes nothing.
	again, notices, err := rewriteServiceArguments("linux", updated, goDaemon)
	if err != nil || string(again) != string(updated) || len(notices) != 0 {
		t.Errorf("a second rewrite changed the unit: %v %q", err, notices)
	}
}

func TestRewriteSystemdRefusesACredentialsService(t *testing.T) {
	unit := strings.Replace(testSystemdUnit, `"--local-ip-config"`, `"--credentials-file"`, 1)
	if _, _, err := rewriteServiceArguments("linux", []byte(unit), goDaemon); !errors.Is(err, errUpgradeCredentialsFile) {
		t.Fatalf("err = %v", err)
	}
	// The Rust daemon keeps it.
	if got, _, err := rewriteServiceArguments("linux", []byte(unit), rustDaemon); err != nil || string(got) != unit {
		t.Fatalf("the Rust rewrite changed the unit: %v", err)
	}
}

func TestSystemdProgramParsesQuotes(t *testing.T) {
	program, err := systemdProgram([]byte(`ExecStart=/a\x20b/datum-connectd "--repo" "/x \"y\"" --port 1` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/a b/datum-connectd", "--repo", `/x "y"`, "--port", "1"}; !reflect.DeepEqual(program, want) {
		t.Errorf("program %q", program)
	}
	if _, err := systemdProgram([]byte(`ExecStart=/a "--repo` + "\n")); err == nil {
		t.Error("accepted an unterminated quote")
	}
}

// launchdPlist is a LaunchAgent as kardianos/service writes it.
const launchdPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Disabled</key>
	<false/>
	<key>KeepAlive</key>
	<true/>
	<key>Label</key>
	<string>datum-connect-daemon</string>
	<key>ProgramArguments</key>
	<array>
		<string>/Users/u/Library/Application Support/datumctl/connect/runtime/v1/datum-connectd</string>
		<string>--repo</string>
		<string>/Users/u/Library/Application Support/datumctl/connect/daemon</string>
		<string>--port</string>
		<string>47780</string>
		<string>--log-file</string>
		<string>/Users/u/Library/Application Support/datumctl/connect/daemon/daemon.log</string>
		<string>--relay-urls</string>
		<string>https://a.example.com,https://b.example.com&amp;x</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`

func TestRewriteLaunchdArgumentsForTheGoDaemon(t *testing.T) {
	_, replaced, err := replaceLaunchdExecutable([]byte(launchdPlist), "/Users/u/new & improved/datum-connectd")
	if err != nil {
		t.Fatal(err)
	}
	updated, notices, err := rewriteServiceArguments("darwin", replaced, goDaemon)
	if err != nil || len(notices) != 1 {
		t.Fatalf("rewrite: %v, notices %q", err, notices)
	}
	program, err := launchdProgram(updated)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/Users/u/new & improved/datum-connectd", "--repo", "/Users/u/Library/Application Support/datumctl/connect/daemon",
		"--port", "47780", "--log-file", "/Users/u/Library/Application Support/datumctl/connect/daemon/daemon.log"}
	if !reflect.DeepEqual(program, want) {
		t.Errorf("program %q", program)
	}
	for _, keep := range []string{"<key>KeepAlive</key>\n\t<true/>", "<string>datum-connect-daemon</string>", "<key>RunAtLoad</key>", "<string>/Users/u/new &amp; improved/datum-connectd</string>", "</string>\n\t</array>"} {
		if !strings.Contains(string(updated), keep) {
			t.Errorf("the rewrite lost %q:\n%s", keep, updated)
		}
	}
	if strings.Contains(string(updated), "relay") {
		t.Error("the Rust-only flag survived")
	}
}

func TestLaunchdProgramRefusesOtherElements(t *testing.T) {
	plist := strings.Replace(launchdPlist, "<string>--port</string>", "<integer>1</integer>", 1)
	if _, err := launchdProgram([]byte(plist)); err == nil {
		t.Error("accepted a non-string argument")
	}
}

func TestValidateGoDaemonInstall(t *testing.T) {
	if err := validateGoDaemonInstall(installOptions{port: 47780}); err != nil {
		t.Errorf("refused the user service: %v", err)
	}
	if err := validateGoDaemonInstall(installOptions{credentialsFile: "/c.json"}); !errors.Is(err, errGoCredentialsFile) {
		t.Errorf("credentials file: %v", err)
	}
	for _, o := range []installOptions{{system: true}, {localIPConfig: "/ip.json"}} {
		if validateGoDaemonInstall(o) == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}

// TestInstallRefusesAGoDaemonCredentialsService checks the refusal happens
// before anything is written, and that it names the supported path.
func TestInstallRefusesAGoDaemonCredentialsService(t *testing.T) {
	if validatePlatformScope(false) != nil {
		t.Skip("user services are not available on this host")
	}
	exe := fakeGoDaemon(t)
	cmd := &cobra.Command{}
	err := install(cmd, installOptions{port: 47780, executable: exe, credentialsFile: filepath.Join(t.TempDir(), "credentials.json")})
	if !errors.Is(err, errGoCredentialsFile) || !strings.Contains(err.Error(), "datumctl login") {
		t.Fatalf("install: %v", err)
	}
	err = install(cmd, installOptions{port: 47780, executable: exe, system: true})
	if err == nil || !strings.Contains(err.Error(), "omit --system") {
		t.Fatalf("system install: %v", err)
	}
}
