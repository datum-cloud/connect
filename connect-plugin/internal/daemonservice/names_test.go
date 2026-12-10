package daemonservice

import (
	"runtime"
	"testing"
)

// TestHelperNames pins every name the helper setup chooses: each is a pure
// function of the user ID and the helper's digest.
func TestHelperNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the helper runs on macOS and Linux; Windows paths use another separator")
	}
	g := &systemdGoHelper{
		goHelperRequest: goHelperRequest{UID: 1000, Digest: "0123abcd"},
		ExecutableDir:   "/usr/libexec/datum-connect/1000",
		UnitDir:         "/etc/systemd/system",
	}
	for got, want := range map[string]string{
		g.instance():    "datum-connect-network-helper@1000.service",
		g.dropIn():      "/etc/systemd/system/datum-connect-network-helper@1000.service.d/10-executable.conf",
		g.executable():  "/usr/libexec/datum-connect/1000/connect-network-helper-0123abcd",
		g.rustService(): "/etc/systemd/system/datum-connect-network-helper-1000.service",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
