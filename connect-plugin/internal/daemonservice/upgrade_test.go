package daemonservice

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestDaemonExecutableVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the synthetic daemon fixture is a POSIX shell script")
	}
	path := filepath.Join(t.TempDir(), "datum-connectd")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf 'datum-connectd v1.2.3-preview.4\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	version, err := daemonExecutableVersion(path)
	if err != nil {
		t.Fatal(err)
	}
	if version != "1.2.3-preview.4" {
		t.Fatalf("version = %q", version)
	}
}

func TestReplaceLaunchdExecutablePreservesArguments(t *testing.T) {
	input := []byte(`<?xml version="1.0"?><plist><dict><key>ProgramArguments</key><array><string>/Users/test/old/datum-connect-daemon</string><string>--repo</string><string>/Users/test/Connect State</string></array><key>KeepAlive</key><true/></dict></plist>`)
	old, updated, err := replaceLaunchdExecutable(input, "/Users/test/new/datum-connectd")
	if err != nil {
		t.Fatal(err)
	}
	if old != "/Users/test/old/datum-connect-daemon" {
		t.Fatalf("old executable = %q", old)
	}
	for _, want := range []string{"<string>/Users/test/new/datum-connectd</string>", "<string>--repo</string>", "<string>/Users/test/Connect State</string>", "<key>KeepAlive</key>"} {
		if !strings.Contains(string(updated), want) {
			t.Errorf("updated service definition does not contain %q", want)
		}
	}
}

func TestReplaceLaunchdExecutableRejectsUnknownProgram(t *testing.T) {
	input := []byte(`<plist><dict><key>ProgramArguments</key><array><string>/tmp/other-daemon</string></array></dict></plist>`)
	if _, _, err := replaceLaunchdExecutable(input, "/tmp/datum-connectd"); err == nil {
		t.Fatal("expected an unrecognized service executable to be rejected")
	}
}

func TestReplaceSystemdExecutablePreservesArgumentsAndServiceSettings(t *testing.T) {
	input := []byte("[Service]\nExecStart=/home/test/old/datum-connect-daemon --repo \"/home/test/Connect State\"\nConditionFileIsExecutable=/home/test/old/datum-connect-daemon\nRestart=always\n")
	old, updated, err := replaceSystemdExecutable(input, "/home/test/new/datum-connectd")
	if err != nil {
		t.Fatal(err)
	}
	if old != "/home/test/old/datum-connect-daemon" {
		t.Fatalf("old executable = %q", old)
	}
	for _, want := range []string{"ExecStart=/home/test/new/datum-connectd --repo \"/home/test/Connect State\"", "ConditionFileIsExecutable=/home/test/new/datum-connectd", "Restart=always"} {
		if !strings.Contains(string(updated), want) {
			t.Errorf("updated service definition does not contain %q", want)
		}
	}
}

func TestReplaceSystemdExecutableRejectsUnknownOrAmbiguousExecStart(t *testing.T) {
	for _, input := range []string{
		"[Service]\nExecStart=/usr/bin/other-daemon\n",
		"[Service]\nExecStart=/home/test/datum-connectd\nExecStart=/home/test/datum-connectd\n",
	} {
		if _, _, err := replaceSystemdExecutable([]byte(input), "/home/test/new/datum-connectd"); err == nil {
			t.Errorf("expected service definition to be rejected: %q", input)
		}
	}
}

func TestAutomaticUpgradeSkipsLocalBuilds(t *testing.T) {
	for _, test := range []struct {
		version, executable string
		force, skip         bool
	}{
		{version: "1.0.0-preview.23", skip: false},
		{version: "0.1.0+5f7a378", skip: true}, // Taskfile development build
		{version: "1.0.0-dev", skip: true},
		{version: "", skip: true},
		{version: "0.1.0+5f7a378", executable: "/opt/datum-connectd", skip: false},
		{version: "0.1.0+5f7a378", force: true, skip: false},
	} {
		if got := skipAutomaticUpgrade(test.version, test.executable, test.force); got != test.skip {
			t.Errorf("skipAutomaticUpgrade(%q, %q, %v) = %v, want %v", test.version, test.executable, test.force, got, test.skip)
		}
	}
}

// TestCorrectingAUnitWithTheSameExecutable: an upgrade that only corrects
// the unit passes the executable the unit already names. That leaves the
// unit as it is, the correction rewrites it, the manager reloads and the
// unit is enabled again, and a unit already correct is left alone.
func TestCorrectingAUnitWithTheSameExecutable(t *testing.T) {
	previousGOOS, previousRun := serviceGOOS, userSystemctl
	t.Cleanup(func() { serviceGOOS, userSystemctl = previousGOOS, previousRun })
	serviceGOOS = "linux"
	var calls []string
	fail := ""
	userSystemctl = func(args ...string) error {
		call := strings.Join(args, " ")
		calls = append(calls, call)
		if call == fail {
			return errors.New("exit status 1")
		}
		return nil
	}

	old, same, err := replaceSystemdExecutable([]byte(kardianosUnit), "/home/u/.local/bin/datum-connectd")
	if err != nil || old != "/home/u/.local/bin/datum-connectd" || string(same) != kardianosUnit {
		t.Fatalf("replacing the executable with itself: %q, %v", old, err)
	}
	corrected := correctSystemdUnit(same, false)

	path := filepath.Join(t.TempDir(), serviceName+".service")
	if err := os.WriteFile(path, []byte(kardianosUnit), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rewriteServiceDefinition(path, []byte(kardianosUnit), corrected); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(corrected) {
		t.Errorf("unit after the rewrite:\n%s", got)
	}
	if want := []string{"daemon-reload", "reenable " + serviceName + ".service"}; !slices.Equal(calls, want) {
		t.Errorf("systemctl --user %q, want %q", calls, want)
	}
	if unitNeedsCorrectionOn("linux", corrected) || !unitNeedsCorrectionOn("linux", []byte(kardianosUnit)) {
		t.Error("unitNeedsCorrection does not tell the old form from the corrected one")
	}

	// A failed enable puts the previous unit back.
	if err := os.WriteFile(path, []byte(kardianosUnit), 0o644); err != nil {
		t.Fatal(err)
	}
	calls, fail = nil, "reenable "+serviceName+".service"
	if err := rewriteServiceDefinition(path, []byte(kardianosUnit), corrected); err == nil {
		t.Fatal("a failed enable was not reported")
	}
	if got, _ := os.ReadFile(path); string(got) != kardianosUnit {
		t.Errorf("the previous unit was not restored:\n%s", got)
	}
}
