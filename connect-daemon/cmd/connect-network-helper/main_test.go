package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestRunUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
	}{
		{"no command", nil, 2},
		{"no uid", []string{"serve"}, 2},
		{"root as the user", []string{"serve", "-uid", "0"}, 2},
		{"uid sentinel", []string{"serve", "-uid", "4294967295"}, 2},
		{"uid overflow", []string{"serve", "-uid", "4294967296"}, 2},
		{"unknown flag", []string{"serve", "-uid", "1000", "-shell"}, 2},
		{"stray argument", []string{"serve", "-uid", "1000", "extra"}, 2},
		{"unknown command", []string{"exec", "-uid", "1000"}, 2},
		{"version with arguments", []string{"version", "-uid", "1000"}, 2},
	}
	for _, tt := range tests {
		var stdout, stderr bytes.Buffer
		if got := run(tt.args, strings.NewReader(""), &stdout, &stderr); got != tt.code {
			t.Errorf("%s: exit %d, want %d (%s)", tt.name, got, tt.code, stderr.String())
		}
	}
}

func TestChangesNeedRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	approvals := `{"version":1,"allowed_uid":1000,"networks":[{"interface_name":"dca","address_prefixes":["fd00::/64"],"routes":[],"mtu":1280}]}`
	config := t.TempDir() + "/networks.json"
	for _, args := range [][]string{
		{"approve", "-uid", "1000", "-config", config},
		{"revoke", "-uid", "1000", "-config", config, "-interface", "dca"},
		{"revoke", "-uid", "1000", "-config", config, "-policy"},
		{"serve", "-uid", "1000", "-config", config, "-socket", config + ".sock"},
	} {
		var stdout, stderr bytes.Buffer
		if got := run(args, strings.NewReader(approvals), &stdout, &stderr); got != 1 {
			t.Errorf("%v: exit %d, want 1 (%s)", args, got, stderr.String())
		}
		if !strings.Contains(stderr.String(), "root") {
			t.Errorf("%v: error does not mention root: %s", args, stderr.String())
		}
	}
	if _, err := os.Stat(config); err == nil {
		t.Error("an approval file was written without root")
	}
}

func TestVersionNeedsNothing(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := run([]string{"version"}, strings.NewReader(""), &stdout, &stderr); got != 0 {
		t.Fatalf("exit %d: %s", got, stderr.String())
	}
	if want := "connect-network-helper protocol 4 approvals 1\n"; stdout.String() != want {
		t.Errorf("version printed %q, want %q", stdout.String(), want)
	}
}
