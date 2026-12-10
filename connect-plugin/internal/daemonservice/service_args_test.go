package daemonservice

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"text/template"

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
		"a credentials file is kept": {
			in:   []string{"--repo", "/s", "--credentials-file", "/s/credentials.json"},
			want: []string{"--repo", "/s", "--credentials-file", "/s/credentials.json"},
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

// TestRewriteKeepsACredentialsService checks that a headless Rust service,
// which reads the API with a credentials file, moves to the Go daemon with
// the file, on Linux and on macOS.
func TestRewriteKeepsACredentialsService(t *testing.T) {
	const path = "/home/u/Connect State/credentials.json"
	unit := strings.Replace(testSystemdUnit, `"--local-ip-config" "/home/u/Connect State/local-ip.json"`, `"--credentials-file" "`+path+`"`, 1)
	updated, _, err := rewriteServiceArguments("linux", []byte(unit), goDaemon)
	if err != nil {
		t.Fatal(err)
	}
	if program, err := systemdProgram(updated); err != nil || !argumentPair(program, "--credentials-file", path) {
		t.Errorf("systemd program %q, %v", program, err)
	}
	plist := strings.Replace(launchdPlist, "<string>--relay-urls</string>\n\t\t<string>https://a.example.com,https://b.example.com&amp;x</string>",
		"<string>--credentials-file</string>\n\t\t<string>"+path+"</string>", 1)
	if plist == launchdPlist {
		t.Fatal("the fixture did not change")
	}
	updated, _, err = rewriteServiceArguments("darwin", []byte(plist), goDaemon)
	if err != nil {
		t.Fatal(err)
	}
	if program, err := launchdProgram(updated); err != nil || !argumentPair(program, "--credentials-file", path) {
		t.Errorf("launchd program %q, %v", program, err)
	}
	// The Rust daemon keeps it too.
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
	if err := validateGoDaemonInstall(installOptions{credentialsFile: "/c.json"}); err != nil {
		t.Errorf("refused a credentials file: %v", err)
	}
	for _, o := range []installOptions{{system: true}, {localIPConfig: "/ip.json"}} {
		if validateGoDaemonInstall(o) == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}

// TestInstallChecksAGoDaemonCredentialsFile checks that a credentials file
// the Go daemon would refuse is refused before anything is written, and
// that a system service still is.
func TestInstallChecksAGoDaemonCredentialsFile(t *testing.T) {
	if validatePlatformScope(false) != nil || (runtime.GOOS != "linux" && runtime.GOOS != "darwin") {
		t.Skip("user services are not available on this host")
	}
	exe := fakeGoDaemon(t)
	cmd := &cobra.Command{}
	open := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(open, []byte(`{"refresh_token":"secret"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o644); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{open: "chmod 600", "credentials.json": "absolute", filepath.Join(t.TempDir(), "missing.json"): "no such file"} {
		err := install(cmd, installOptions{port: 47780, executable: exe, credentialsFile: path})
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "secret") {
			t.Errorf("install with %s: %v, want %q", path, err, want)
		}
	}
	err := install(cmd, installOptions{port: 47780, executable: exe, system: true})
	if err == nil || !strings.Contains(err.Error(), "omit --system") {
		t.Fatalf("system install: %v", err)
	}
}

// TestGoServiceCarriesTheCredentialsPath checks that the Go daemon's
// service definition, a systemd unit on Linux and a launchd job on macOS,
// carries the credentials file's path and never its contents, and that
// nothing is copied.
func TestGoServiceCarriesTheCredentialsPath(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("the Go daemon's service runs on macOS and Linux")
	}
	// A space is carried as it is.
	dir := filepath.Join(t.TempDir(), "Connect State")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "credentials.json")
	if err := os.WriteFile(path, []byte(`{"type":"connector","refresh_token":"secret-refresh"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stateDir := t.TempDir()
	copyTo, servicePath, err := serviceCredentialsFor(path, true, stateDir)
	if err != nil || copyTo != "" || servicePath != path {
		t.Fatalf("Go daemon: copy to %q, service reads %q, %v", copyTo, servicePath, err)
	}
	// The Rust daemon's service still reads a copy in its state directory.
	if copyTo, servicePath, err := serviceCredentialsFor(path, false, stateDir); err != nil || copyTo != filepath.Join(stateDir, "credentials.json") || servicePath != copyTo {
		t.Errorf("Rust daemon: copy to %q, service reads %q, %v", copyTo, servicePath, err)
	}

	exe := filepath.Join(t.TempDir(), "datum-connectd")
	if err := os.WriteFile(exe, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := makeService(false, exe, 47780, servicePath, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyConfig(cfg, false); err != nil {
		t.Fatal(err)
	}
	if !argumentPair(cfg.Arguments, "--credentials-file", path) {
		t.Fatalf("arguments %q", cfg.Arguments)
	}

	// Linux: the user unit the plugin's template renders, read the way
	// systemd reads it.
	unit := renderSystemdUnit(t, exe, cfg.Arguments)
	program, err := systemdParsedExecStart(t, unit)
	if err != nil || !argumentPair(program, "--credentials-file", path) || program[0] != exe {
		t.Errorf("systemd program %q, %v:\n%s", program, err, unit)
	}
	if program, err := systemdProgram([]byte(unit)); err != nil || !argumentPair(program, "--credentials-file", path) {
		t.Errorf("the plugin reads the unit's program as %q, %v", program, err)
	}
	// macOS: the launchd job's ProgramArguments.
	plist, err := setLaunchdProgram([]byte(launchdPlist), append([]string{exe}, cfg.Arguments...))
	if err != nil {
		t.Fatal(err)
	}
	if program, err := launchdProgram(plist); err != nil || !argumentPair(program, "--credentials-file", path) {
		t.Errorf("launchd program %q, %v", program, err)
	}
	for name, definition := range map[string]string{"systemd": unit, "launchd": string(plist), "arguments": strings.Join(cfg.Arguments, " ")} {
		if strings.Contains(definition, "secret") {
			t.Errorf("the %s definition carries the credential", name)
		}
	}
	if entries, _ := os.ReadDir(stateDir); len(entries) != 0 {
		t.Errorf("the Go service copied %d files into its state directory", len(entries))
	}
}

// kardianosTemplateFuncs are the functions github.com/kardianos/service
// v1.2.4 renders a systemd unit with (tf in service_linux.go), copied
// because they are unexported and built on Linux only.
var kardianosTemplateFuncs = template.FuncMap{
	"cmd": func(s string) string {
		return `"` + strings.Replace(s, `"`, `\"`, -1) + `"`
	},
	"cmdEscape": func(s string) string {
		return strings.Replace(s, " ", `\x20`, -1)
	},
}

// renderSystemdUnit renders the plugin's user unit template as the service
// library does.
func renderSystemdUnit(t *testing.T, exe string, arguments []string) string {
	t.Helper()
	tmpl := template.Must(template.New("").Funcs(kardianosTemplateFuncs).Parse(systemdUnit(false)))
	var unit strings.Builder
	if err := tmpl.Execute(&unit, map[string]any{"Description": "Datum Connect", "Path": exe, "Name": serviceName, "Arguments": arguments}); err != nil {
		t.Fatal(err)
	}
	return unit.String()
}

// systemdParsedExecStart reads a unit's ExecStart line the way systemd does
// (systemd.service, "Command lines", and systemd.unit, "Specifiers"): words
// split at unquoted white space, double or single quotes, C escapes inside
// and outside quotes, % specifiers and $ variables. A specifier or a
// variable becomes a marker, since systemd replaces it with something else.
// A unit with more than one ExecStart line, as a line break in an argument
// makes, is an error.
func systemdParsedExecStart(t *testing.T, unit string) ([]string, error) {
	t.Helper()
	var line string
	// systemd ends a line at a carriage return as well as a newline.
	for _, l := range strings.FieldsFunc(unit, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if rest, ok := strings.CutPrefix(l, "ExecStart="); ok {
			if line != "" {
				return nil, errors.New("more than one ExecStart line")
			}
			line = rest
		}
	}
	var words []string
	for i := 0; i < len(line); {
		if line[i] == ' ' || line[i] == '\t' {
			i++
			continue
		}
		var quote byte
		if line[i] == '"' || line[i] == '\'' {
			quote = line[i]
			i++
		}
		var b strings.Builder
		closed := quote == 0
		for i < len(line) {
			c := line[i]
			if quote == 0 && (c == ' ' || c == '\t') {
				break
			}
			if quote != 0 && c == quote {
				closed = true
				i++
				break
			}
			switch {
			case c == '\\' && i+1 < len(line):
				switch e := line[i+1]; e {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case '\\', '"', '\'', ' ':
					b.WriteByte(e)
				case 'x':
					if i+3 >= len(line) {
						return nil, errors.New("short \\x escape")
					}
					var v byte
					if _, err := fmt.Sscanf(line[i+2:i+4], "%02x", &v); err != nil {
						return nil, err
					}
					b.WriteByte(v)
					i += 2
				default:
					return nil, fmt.Errorf("unknown escape \\%c", e)
				}
				i += 2
			case c == '%' && i+1 < len(line):
				if line[i+1] == '%' {
					b.WriteByte('%')
				} else {
					b.WriteString("<specifier %" + string(line[i+1]) + ">")
				}
				i += 2
			case c == '$':
				b.WriteString("<variable>")
				i++
			default:
				b.WriteByte(c)
				i++
			}
		}
		if !closed {
			return nil, errors.New("unterminated quote")
		}
		words = append(words, b.String())
	}
	return words, nil
}
