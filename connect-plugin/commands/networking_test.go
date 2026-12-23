package commands

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestJoinRequestTimeoutCoversFreshBindingReconciliation(t *testing.T) {
	for _, test := range []struct {
		name     string
		provided bool
		value    time.Duration
		want     time.Duration
	}{
		{name: "default", value: 30 * time.Second, want: defaultJoinRequestTimeout},
		{name: "custom longer", provided: true, value: 3 * time.Minute, want: 3 * time.Minute},
		{name: "custom shorter", provided: true, value: 20 * time.Second, want: 20 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := &options{timeout: test.value}
			root := &cobra.Command{Use: "datumctl"}
			root.PersistentFlags().DurationVar(&opts.timeout, "timeout", 30*time.Second, "")
			join := newJoin(opts)
			root.AddCommand(join)
			if test.provided {
				if err := root.PersistentFlags().Set("timeout", test.value.String()); err != nil {
					t.Fatal(err)
				}
			}
			if got := joinRequestTimeout(join, opts); got != test.want {
				t.Fatalf("joinRequestTimeout() = %s, want %s", got, test.want)
			}
		})
	}
}

func TestUpRequestTimeoutCoversConnectorClassWait(t *testing.T) {
	for _, test := range []struct {
		name     string
		provided bool
		value    time.Duration
		want     time.Duration
	}{
		{name: "default", value: 30 * time.Second, want: defaultJoinRequestTimeout},
		{name: "explicit", provided: true, value: 20 * time.Second, want: 20 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := &options{timeout: test.value}
			root := &cobra.Command{Use: "datumctl"}
			root.PersistentFlags().DurationVar(&opts.timeout, "timeout", 30*time.Second, "")
			up := newUp(opts)
			root.AddCommand(up)
			if test.provided {
				if err := root.PersistentFlags().Set("timeout", test.value.String()); err != nil {
					t.Fatal(err)
				}
			}
			if got := upRequestOptions(up, opts).timeout; got != test.want {
				t.Fatalf("up timeout = %s, want %s", got, test.want)
			}
			if opts.timeout != test.value {
				t.Fatalf("the shared options changed to %s", opts.timeout)
			}
		})
	}
}

func TestJoinReportsMissingNetworkWithDatumctlLookup(t *testing.T) {
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			io.WriteString(w, `{"status":"ok"}`)
		case "/v1/networks":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"error":"Network \"missing-vpc\" was not found in this project.","code":"network_not_found"}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	cmd := newJoin(&options{baseURL: server.URL, timeout: time.Second})
	cmd.Flags().String("project", "demo", "")
	cmd.Flags().String("output", "json", "")
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"missing-vpc"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "Network") || !strings.Contains(err.Error(), `datumctl get networks --project "demo"`) {
		t.Fatalf("join error=%v, want missing-network guidance and a CLI lookup", err)
	}
}

// TestJoinTakesNoDirectPeerFlags checks that the flags of direct Connector
// attachments are gone: the daemon joins managed networks only.
func TestJoinTakesNoDirectPeerFlags(t *testing.T) {
	for _, flag := range []string{"--peer", "--allow-tcp", "--allow-udp", "--allow-ping", "--routes", "--advertise-routes", "--wait", "--no-wait"} {
		if newJoin(&options{}).Flags().Lookup(strings.TrimPrefix(flag, "--")) != nil {
			t.Errorf("join still takes %s", flag)
		}
	}
}

func TestDoctorDisplaysSavedInactiveAttachments(t *testing.T) {
	cmd := &cobra.Command{Use: "doctor"}
	var output bytes.Buffer
	cmd.SetOut(&output)
	if err := writeHuman(cmd, json.RawMessage(`{"project":"demo","credential_configured":true,"networks":[{"network":"friend","running":false,"state":"approval_required","persistent":true}]}`)); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"approval required", "connect join friend", "Read-only checks"} {
		if !strings.Contains(output.String(), text) {
			t.Fatalf("missing %q in %s", text, output.String())
		}
	}
}
