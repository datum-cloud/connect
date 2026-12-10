package daemonservice

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHelperSetupRefusesContainers(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("container markers are Linux-only")
	}
	original := containerMarkers
	t.Cleanup(func() { containerMarkers = original })
	dir := t.TempDir()
	containerMarkers = []string{filepath.Join(dir, ".toolboxenv")}
	if err := refuseContainer(); err != nil {
		t.Fatalf("refused without a marker: %v", err)
	}
	if err := os.WriteFile(containerMarkers[0], nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refuseContainer(); err == nil || !strings.Contains(err.Error(), "from the host") {
		t.Fatalf("container was not refused: %v", err)
	}
}
