package daemonservice

import (
	"strings"
	"testing"
)

// install sets up the macOS and Linux daemon, which shares no services and
// opens no forwards: what it says next names up and join, never serve.
func TestInstallNamesNoRemovedCommand(t *testing.T) {
	cmd := BootstrapCommand()
	for name, text := range map[string]string{"help": cmd.Long, "ready message": installReadyMessage} {
		for _, stale := range []string{"serve", "dial", "share applications"} {
			if strings.Contains(text, stale) {
				t.Errorf("install %s names %q: %s", name, stale, text)
			}
		}
	}
	if !strings.Contains(installReadyMessage, "datumctl connect up") || !strings.Contains(installReadyMessage, "datumctl connect join") {
		t.Errorf("ready message %q", installReadyMessage)
	}
}
