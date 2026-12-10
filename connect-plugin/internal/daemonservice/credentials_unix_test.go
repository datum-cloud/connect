//go:build darwin || linux

package daemonservice

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestGoCredentialsFileRefusesWhatTheUnitWouldChange checks that a path
// systemd would read as something else is refused, naming the character,
// even when the file itself is fine.
func TestGoCredentialsFileRefusesWhatTheUnitWouldChange(t *testing.T) {
	// changed marks the characters systemd reads as something else in the
	// unit the service library writes. A double quote, which the library
	// escapes, and the other control characters are refused all the same,
	// so the rule is short and holds for launchd too.
	for name, tt := range map[string]struct {
		char    string
		changed bool
	}{
		"percent": {"%", true}, "dollar": {"$", true}, "backslash": {`\`, true},
		"newline": {"\n", true}, "carriage return": {"\r", true},
		"quote": {`"`, false}, "tab": {"\t", false}, "delete": {"\x7f", false},
	} {
		char := tt.char
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "c"+char+"h.json")
			if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := goCredentialsFile(path)
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%q", []rune(char)[0])) {
				t.Fatalf("goCredentialsFile = %q, %v; want a refusal naming %q", got, err, char)
			}
			// Rendered into the unit, systemd would read another path, or
			// another line.
			words, err := systemdParsedExecStart(t, renderSystemdUnit(t, "/usr/bin/datum-connectd", []string{"--credentials-file", path}))
			if same := err == nil && len(words) == 3 && words[2] == path; same == tt.changed {
				t.Errorf("systemd reads %q as %q (%v), want changed %v", path, words, err, tt.changed)
			}
		})
	}
}

// TestGoCredentialsFileMustBeARegularFile checks that a directory and a
// FIFO are refused, without blocking on the FIFO.
func TestGoCredentialsFileMustBeARegularFile(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "dir.json")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fifo, sub} {
		done := make(chan error, 1)
		go func() {
			_, err := goCredentialsFile(path)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "must be a regular file") {
				t.Errorf("%s: %v", filepath.Base(path), err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the check blocked", filepath.Base(path))
		}
	}
}
