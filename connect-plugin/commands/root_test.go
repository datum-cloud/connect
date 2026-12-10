package commands

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestDevNullIsNotInteractiveForSetupTokenFallback(t *testing.T) {
	t.Setenv("DATUM_CONNECT_TOKEN", "")
	repo := t.TempDir()
	t.Setenv("DATUM_CONNECT_DIR", repo)
	path := filepath.Join(repo, "daemon_auth", "setup.token")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("privileged-token"), 0600); err != nil {
		t.Fatal(err)
	}
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	cmd := &cobra.Command{}
	cmd.SetIn(devNull)
	_, err = resolveToken(cmd, "")
	if err == nil || !strings.Contains(err.Error(), "authentication required") {
		t.Fatalf("error = %v", err)
	}
}

func TestWriteJSONHonorsYAML(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.Flags().String("output", "yaml", "")
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	if err := writeJSON(cmd, json.RawMessage(`{"status":"ok","running":true}`)); err != nil {
		t.Fatal(err)
	}
	got := stdout.String()
	if !strings.Contains(got, "status: ok") || !strings.Contains(got, "running: true") {
		t.Fatalf("YAML output = %q", got)
	}
}
