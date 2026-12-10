package daemonservice

import (
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestHelperExplainsItsPrivilegeBoundary(t *testing.T) {
	if goHelperPlatform() != nil || os.Geteuid() == 0 {
		t.Skip("requires an ordinary user on a host that runs the helper")
	}
	cmd := HelperCommand()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"uninstall", "--uid", "501"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "sudo") || strings.Contains(err.Error(), "--system") {
		t.Fatalf("unhelpful administrator guidance: %v", err)
	}
}

// TestHelperOffersOnlyUninstall checks that the helper's service is managed
// by join, and by uninstall, alone.
func TestHelperOffersOnlyUninstall(t *testing.T) {
	var visible []string
	for _, cmd := range HelperCommand().Commands() {
		if !cmd.Hidden {
			visible = append(visible, cmd.Name())
		}
	}
	if strings.Join(visible, " ") != "uninstall" {
		t.Fatalf("helper commands: %q", visible)
	}
}

// TestEarlierHelperServiceName pins the name of the helper service an
// earlier release installed, which uninstall and the helper setup remove.
func TestEarlierHelperServiceName(t *testing.T) {
	cfg := earlierHelperService(501)
	if cfg.Name != "datum-connect-network-helper-501" || cfg.Option["UserService"] != false {
		t.Fatalf("earlier helper service: %#v", cfg)
	}
}

func TestHelperExecutableIsOutsideLinuxStateDirectory(t *testing.T) {
	dir := helperExecutableDir(501)
	if runtime.GOOS == "linux" {
		if strings.HasPrefix(dir, helperStateDir(501)) {
			t.Fatalf("Linux helper executable remains under mutable state: %q", dir)
		}
	} else if dir != helperStateDir(501) {
		t.Fatalf("non-Linux helper path changed unexpectedly: %q", dir)
	}
}
