package commands

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
)

func TestFriendlySetupError(t *testing.T) {
	cmd := &cobra.Command{}
	err := friendlyError(cmd, &options{}, "my-project", &connectapi.HTTPError{StatusCode: 404, Message: "internal API wording", Code: "project_not_configured", RequestID: "hidden-id"})
	for _, want := range []string{`project "my-project"`, `datumctl connect up --project "my-project"`, "datumctl login", "up --help"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("missing %q in %v", want, err)
		}
	}
	for _, unwanted := range []string{"HTTP", "hidden-id", "internal API"} {
		if strings.Contains(err.Error(), unwanted) {
			t.Fatalf("leaked %q in %v", unwanted, err)
		}
	}
}

func TestFriendlyErrorsPreserveVerboseCorrelation(t *testing.T) {
	cmd := &cobra.Command{}
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)
	err := friendlyError(cmd, &options{verbose: true}, "p", &connectapi.HTTPError{StatusCode: 403, Message: "scope denied", RequestID: "req-123"})
	if !strings.Contains(err.Error(), "local daemon token") {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "req-123") || !strings.Contains(stderr.String(), "HTTP 403") {
		t.Fatal(stderr.String())
	}
}

func TestFriendlyTransportError(t *testing.T) {
	err := friendlyError(&cobra.Command{}, &options{}, "p", &connectapi.TransportError{URL: "http://127.0.0.1:47780", Cause: errors.New("opaque network internals")})
	if !strings.Contains(err.Error(), "datumctl connect daemon start") || strings.Contains(err.Error(), "opaque") {
		t.Fatal(err)
	}
}

func TestGatewayConflictKeepsRecoveryWithoutDiagnosticsHint(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		cmd := &cobra.Command{}
		var stderr bytes.Buffer
		cmd.SetErr(&stderr)
		message := "Network lab already uses gateway gateway-a.\nNothing changed.\n\nTo choose another gateway, leave the network first:\n  datumctl connect leave lab --project demo"
		err := friendlyError(cmd, &options{verbose: verbose}, "demo", &connectapi.HTTPError{StatusCode: 409, Code: "gateway_conflict", Message: message, RequestID: "req-conflict"})
		if err.Error() != message {
			t.Fatalf("unexpected conflict output: %v", err)
		}
		if strings.Contains(stderr.String(), "req-conflict") != verbose {
			t.Fatalf("verbose correlation = %q", stderr.String())
		}
	}
}

func TestMissingTokenErrorKeepsNotExistIdentity(t *testing.T) {
	_, err := readToken(t.TempDir() + "/missing.token")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing token identity lost: %v", err)
	}
}

func TestInvalidOutputFailsBeforeAuthenticationOrRequest(t *testing.T) {
	previous := platform
	platform = "linux"
	t.Cleanup(func() { platform = previous })
	root := &cobra.Command{Use: "connect", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().String("output", "table", "")
	root.PersistentFlags().String("project", "p", "")
	Add(root)
	root.SetArgs([]string{"status", "--output", "typo"})
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "unsupported output format") {
		t.Fatalf("error = %v", err)
	}
}
