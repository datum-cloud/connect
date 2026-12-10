package commands

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
)

const setupRequiredBody = `{"code":"gateway_setup_required","error":"The project has no gateway.","details":{"network":"vpc","gateway":"vpc"}}`

const provisioningBody = `{"code":"gateway_provisioning","error":"still being set up","details":{"network":"vpc","gateway":"vpc"}}`

// gatewayDaemon is a daemon for a project with no gateway: a join without a
// location is refused with the locations, a join with one is answered by
// afterJoin.
type gatewayDaemon struct {
	server    *httptest.Server
	bodies    []map[string]any
	afterJoin func(w http.ResponseWriter)
}

func newGatewayDaemon(t *testing.T, body string) *gatewayDaemon {
	t.Helper()
	d := &gatewayDaemon{afterJoin: func(w http.ResponseWriter) {
		io.WriteString(w, `{"network":"vpc","running":true,"connected":true}`)
	}}
	d.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			io.WriteString(w, `{"status":"ok"}`)
		case "/v1/status":
			io.WriteString(w, `{"running":true}`)
		case "/v1/networks":
			var request map[string]any
			_ = json.NewDecoder(r.Body).Decode(&request)
			d.bodies = append(d.bodies, request)
			if request["create_gateway"] == nil {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, body)
				return
			}
			d.afterJoin(w)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(d.server.Close)
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	return d
}

// failingReader fails the test when it is read: a join that must not
// prompt never reads the terminal.
type failingReader struct{ t *testing.T }

func (r failingReader) Read([]byte) (int, error) {
	r.t.Error("the join prompted")
	return 0, io.EOF
}

func (d *gatewayDaemon) join(t *testing.T, guided bool, stdin io.Reader, format string, args ...string) (stderr string, err error) {
	t.Helper()
	previous := guidedSetupEnabled
	t.Cleanup(func() { guidedSetupEnabled = previous })
	guidedSetupEnabled = func(*cobra.Command, *options) bool { return guided }
	cmd := newJoin(&options{baseURL: d.server.URL, timeout: time.Second})
	cmd.Flags().String("project", "demo", "")
	cmd.Flags().String("output", format, "")
	var out bytes.Buffer
	cmd.SetOut(io.Discard)
	cmd.SetErr(&out)
	cmd.SetIn(stdin)
	cmd.SetArgs(append([]string{"vpc"}, args...))
	err = cmd.Execute()
	return out.String(), err
}

func TestJoinWithoutConsentNeverPromptsAndNamesTheFlag(t *testing.T) {
	for _, format := range []string{"json", "yaml", "table"} {
		d := newGatewayDaemon(t, setupRequiredBody)
		// guided is false, as it is for scripts, a token or a non-table output.
		stderr, err := d.join(t, false, failingReader{t}, format)
		if err == nil {
			t.Fatalf("%s: the join succeeded", format)
		}
		for _, want := range []string{`The project has no gateway for network "vpc".`,
			"Connect can create one. It runs in every available location, counts against the project's gateway quota, and every device connected to the project can use it.",
			"To create it, join again with --create-gateway:", "datumctl connect join vpc --create-gateway"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: error lacks %q:\n%v", format, want, err)
			}
		}
		var response *connectapi.HTTPError
		if !errors.As(err, &response) || response.Code != "gateway_setup_required" {
			t.Errorf("%s: the code is lost: %v", format, err)
		}
		if len(d.bodies) != 1 || d.bodies[0]["create_gateway"] != nil || strings.Contains(stderr, "[y/N]") {
			t.Errorf("%s: requests %v, stderr %q", format, d.bodies, stderr)
		}
	}
}

func TestJoinFlagIsTheConsent(t *testing.T) {
	d := newGatewayDaemon(t, setupRequiredBody)
	if _, err := d.join(t, false, failingReader{t}, "json", "--create-gateway"); err != nil {
		t.Fatal(err)
	}
	if len(d.bodies) != 1 || d.bodies[0]["create_gateway"] != true {
		t.Errorf("requests %v", d.bodies)
	}
	// The flag stops a guided join from asking.
	d = newGatewayDaemon(t, setupRequiredBody)
	if _, err := d.join(t, true, failingReader{t}, "table", "--create-gateway", "--gateway", "gw-x"); err != nil {
		t.Fatal(err)
	}
	if d.bodies[0]["create_gateway"] != true || d.bodies[0]["gateway"] != "gw-x" {
		t.Errorf("requests %v", d.bodies)
	}
}

func TestGuidedJoinAsksOnceAndRetries(t *testing.T) {
	tests := []struct {
		name, input string
		requests    int
		created     bool
	}{
		{"yes", "y\n", 2, true},
		{"yes, spelled out", "Yes\n", 2, true},
		{"Enter is no", "\n", 1, false},
		{"no", "n\n", 1, false},
		{"end of input", "", 1, false},
		{"anything else is no", "sure\n", 1, false},
	}
	for _, tt := range tests {
		d := newGatewayDaemon(t, setupRequiredBody)
		stderr, err := d.join(t, true, strings.NewReader(tt.input), "table")
		if tt.created && err != nil || !tt.created && (err == nil || !strings.Contains(err.Error(), "nothing was changed")) {
			t.Errorf("%s: %v", tt.name, err)
		}
		if len(d.bodies) != tt.requests {
			t.Errorf("%s: %d requests, want %d", tt.name, len(d.bodies), tt.requests)
			continue
		}
		if tt.created && d.bodies[1]["create_gateway"] != true {
			t.Errorf("%s: retried with %v", tt.name, d.bodies[1])
		}
		for _, want := range []string{
			`The project has no gateway for network "vpc", so devices cannot connect to it yet.`,
			"Connect can create one. It runs in every available location, counts against the project's gateway quota, and every device connected to the project can use it.",
			"Leaving the network later does not delete it.",
			`Create gateway "vpc"? [y/N]`} {
			if !strings.Contains(stderr, want) {
				t.Errorf("%s: the explanation lacks %q:\n%s", tt.name, want, stderr)
			}
		}
	}
}

func TestJoinThatIsStillSettingUpTheGatewayTellsHowToContinue(t *testing.T) {
	d := newGatewayDaemon(t, setupRequiredBody)
	d.afterJoin = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, provisioningBody)
	}
	_, err := d.join(t, false, failingReader{t}, "table", "--create-gateway")
	if err == nil {
		t.Fatal("the join succeeded")
	}
	for _, want := range []string{"being set up", "few minutes", "datumctl connect join vpc"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
	var response *connectapi.HTTPError
	if !errors.As(err, &response) || response.Code != "gateway_provisioning" {
		t.Errorf("the code is lost: %v", err)
	}
	// The guided retry can end the same way.
	d = newGatewayDaemon(t, setupRequiredBody)
	d.afterJoin = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, provisioningBody)
	}
	if _, err := d.join(t, true, strings.NewReader("y\n"), "table"); err == nil || !strings.Contains(err.Error(), "being set up") {
		t.Errorf("guided: %v", err)
	}
}

func TestFriendlyErrorForTheGatewayCodes(t *testing.T) {
	cmd := &cobra.Command{}
	opts := &options{}
	quota := &connectapi.HTTPError{StatusCode: 403, Code: "quota_exceeded", Message: "project quota exceeded for /apis/connect.datumapis.com/v1alpha1/namespaces/default/connectgateways; delete unused resources or request a higher limit"}
	err := friendlyError(cmd, opts, "demo", quota)
	for _, want := range []string{"gateway limit", "datumctl delete connectgateway NAME", "higher limit"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("gateway quota lacks %q: %v", want, err)
		}
	}
	other := &connectapi.HTTPError{StatusCode: 403, Code: "quota_exceeded", Message: "project quota exceeded for /apis/connect.datumapis.com/v1alpha1/namespaces/default/connectnetworkbindings"}
	if err := friendlyError(cmd, opts, "demo", other); err == nil || strings.Contains(err.Error(), "gateway limit") || !strings.Contains(err.Error(), "quota limit for network bindings") || strings.Contains(err.Error(), "/apis/") {
		t.Errorf("other quota: %v", err)
	}
}

// The daemon's join, by its own budget (binding.DefaultJoinBudget, 200
// seconds), ends well inside this command's request timeout, so a join still
// waiting on a gateway ends with the daemon's gateway_provisioning answer and
// not a client timeout.
func TestDefaultJoinRequestTimeoutOutlastsTheDaemonBudget(t *testing.T) {
	if defaultJoinRequestTimeout < daemonJoinBudget+30*time.Second {
		t.Errorf("request timeout %s leaves less than 30s after the daemon's %s", defaultJoinRequestTimeout, daemonJoinBudget)
	}
}

func TestQuotaResourceNamesTheKindNotThePath(t *testing.T) {
	for message, want := range map[string]string{
		"project quota exceeded for /apis/connect.datumapis.com/v1alpha1/namespaces/default/connectnetworkbindings; delete unused resources": "network bindings",
		"project quota exceeded for /apis/x/v1/namespaces/default/connectgateways; delete":                                                   "gateways",
		"project quota exceeded for /apis/x/v1/namespaces/default/widgets; delete":                                                           "widgets",
		"something else":                       "a resource",
		"project quota exceeded for ":          "a resource",
		"project quota exceeded for ;":         "a resource",
		"project quota exceeded for  ; delete": "a resource",
	} {
		if got := quotaResource(message); got != want {
			t.Errorf("quotaResource(%q) = %q, want %q", message, got, want)
		}
	}
}
