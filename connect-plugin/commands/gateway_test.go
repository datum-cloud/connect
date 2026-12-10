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

func at(offsetHours float64) time.Time {
	return time.Date(2026, 1, 1, 12, 0, 0, 0, time.FixedZone("test", int(offsetHours*3600)))
}

func TestSuggestLocation(t *testing.T) {
	loc := func(name, longitude string) gatewayLocation { return gatewayLocation{Name: name, Longitude: longitude} }
	west, mid, east := loc("loc-west", "-75"), loc("loc-mid", "10"), loc("loc-east", "135")
	tests := []struct {
		name      string
		locations []gatewayLocation
		now       time.Time
		want      string
	}{
		{"UTC picks the one nearest zero", []gatewayLocation{east, west, mid}, at(0), "loc-mid"},
		{"UTC-5 is 75 degrees west", []gatewayLocation{east, mid, west}, at(-5), "loc-west"},
		{"UTC+9 is 135 degrees east", []gatewayLocation{west, mid, east}, at(9), "loc-east"},
		{"a half hour zone", []gatewayLocation{loc("loc-a", "80"), loc("loc-b", "100")}, at(5.5), "loc-a"},
		{"the short way around the globe at UTC+12", []gatewayLocation{loc("loc-a", "-170"), loc("loc-b", "175"), loc("loc-c", "100")}, at(12), "loc-b"},
		{"the short way around the globe at UTC-12", []gatewayLocation{loc("loc-a", "-170"), loc("loc-b", "175")}, at(-12), "loc-b"},
		{"missing coordinates fall back to the first by name", []gatewayLocation{loc("loc-z", ""), loc("loc-b", ""), loc("loc-m", "")}, at(3), "loc-b"},
		{"unparseable coordinates are not compared", []gatewayLocation{loc("loc-a", "east"), loc("loc-b", "NaN"), loc("loc-c", "999"), loc("loc-d", "20")}, at(0), "loc-d"},
		{"a location without coordinates loses to one with them", []gatewayLocation{loc("loc-a", ""), loc("loc-b", "100")}, at(0), "loc-b"},
		{"a tie goes to the first by name", []gatewayLocation{loc("loc-b", "15"), loc("loc-a", "-15")}, at(0), "loc-a"},
		{"one location", []gatewayLocation{loc("only", "")}, at(7), "only"},
		{"none", nil, at(0), ""},
	}
	for _, tt := range tests {
		before := append([]gatewayLocation(nil), tt.locations...)
		if got := suggestLocation(tt.locations, tt.now); got != tt.want {
			t.Errorf("%s: suggestLocation = %q, want %q", tt.name, got, tt.want)
		}
		for i := range before {
			if before[i] != tt.locations[i] {
				t.Errorf("%s: the input was reordered", tt.name)
			}
		}
	}
}

const setupRequiredBody = `{"code":"gateway_setup_required","error":"The project has no gateway.","details":{"network":"vpc","locations":[` +
	`{"name":"loc-b","region":"region-two","city":"Example City Two","country_code":"bb","longitude":"135"},` +
	`{"name":"loc-a","region":"region-one","city":"Example City","country_code":"aa","longitude":"-75"}]}}`

const provisioningBody = `{"code":"gateway_provisioning","error":"still being set up","details":{"network":"vpc","gateway":"vpc-loc-a"}}`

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
			if request["gateway_location"] == nil {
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
	previous, clock := guidedSetupEnabled, gatewayClock
	t.Cleanup(func() { guidedSetupEnabled, gatewayClock = previous, clock })
	guidedSetupEnabled = func(*cobra.Command, *options) bool { return guided }
	gatewayClock = func() time.Time { return at(9) } // 135 degrees east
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
		for _, want := range []string{"--gateway-location NAME", "loc-a  Example City, AA", "loc-b  Example City Two, BB", "quota", "every device", "datumctl connect join vpc --gateway-location loc-b"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: error lacks %q:\n%v", format, want, err)
			}
		}
		var response *connectapi.HTTPError
		if !errors.As(err, &response) || response.Code != "gateway_setup_required" {
			t.Errorf("%s: the code is lost: %v", format, err)
		}
		if len(d.bodies) != 1 || d.bodies[0]["gateway_location"] != nil || strings.Contains(stderr, "[y/N]") || strings.Contains(stderr, "which location") {
			t.Errorf("%s: requests %v, stderr %q", format, d.bodies, stderr)
		}
	}
}

func TestJoinFlagIsTheConsent(t *testing.T) {
	d := newGatewayDaemon(t, setupRequiredBody)
	if _, err := d.join(t, false, failingReader{t}, "json", "--gateway-location", "loc-a"); err != nil {
		t.Fatal(err)
	}
	if len(d.bodies) != 1 || d.bodies[0]["gateway_location"] != "loc-a" {
		t.Errorf("requests %v", d.bodies)
	}
	// The flag does not stop a guided join from running as before.
	d = newGatewayDaemon(t, setupRequiredBody)
	if _, err := d.join(t, true, failingReader{t}, "table", "--gateway-location", "loc-b", "--gateway", "gw-x"); err != nil {
		t.Fatal(err)
	}
	if d.bodies[0]["gateway_location"] != "loc-b" || d.bodies[0]["gateway"] != "gw-x" {
		t.Errorf("requests %v", d.bodies)
	}
}

func TestGuidedJoinAsksForTheLocationAndRetries(t *testing.T) {
	tests := []struct {
		name, input, want string
		requests          int
	}{
		{"a number", "1\n", "loc-a", 2},
		{"a name", "loc-b\n", "loc-b", 2},
		{"Enter takes the suggestion", "\n", "loc-b", 2}, // UTC+9 is nearest to 135
		{"after a wrong answer", "9\nloc-a\n", "loc-a", 2},
		{"cancel", "q\n", "", 1},
		{"end of input", "", "", 1},
		{"three wrong answers", "x\ny\nz\n", "", 1},
	}
	for _, tt := range tests {
		d := newGatewayDaemon(t, setupRequiredBody)
		stderr, err := d.join(t, true, strings.NewReader(tt.input), "table")
		if tt.want == "" {
			if err == nil || !strings.Contains(err.Error(), "nothing was created") {
				t.Errorf("%s: %v", tt.name, err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		if len(d.bodies) != tt.requests {
			t.Errorf("%s: %d requests, want %d", tt.name, len(d.bodies), tt.requests)
			continue
		}
		if tt.want != "" && d.bodies[1]["gateway_location"] != tt.want {
			t.Errorf("%s: retried with %v, want %s", tt.name, d.bodies[1], tt.want)
		}
		for _, want := range []string{"no gateway for network \"vpc\"", "gateway quota", "every device connected to the project can use it", "1. loc-a  Example City, AA", "2. loc-b  Example City Two, BB  (suggested)"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("%s: the explanation lacks %q:\n%s", tt.name, want, stderr)
			}
		}
	}
}

func TestGuidedJoinWithOneLocationAsksYesOrNo(t *testing.T) {
	one := `{"code":"gateway_setup_required","error":"none","details":{"network":"vpc","locations":[{"name":"loc-a","region":"region-one","city":"Example City","country_code":"aa"}]}}`
	d := newGatewayDaemon(t, one)
	stderr, err := d.join(t, true, strings.NewReader("y\n"), "table")
	if err != nil || len(d.bodies) != 2 || d.bodies[1]["gateway_location"] != "loc-a" || !strings.Contains(stderr, "Create a gateway in loc-a  Example City, AA? [y/N]") {
		t.Errorf("yes: %v, requests %v, stderr %q", err, d.bodies, stderr)
	}
	d = newGatewayDaemon(t, one)
	_, err = d.join(t, true, strings.NewReader("\n"), "table")
	if err == nil || len(d.bodies) != 1 {
		t.Errorf("no answer: %v, requests %v", err, d.bodies)
	}
}

func TestJoinThatIsStillSettingUpTheGatewayTellsHowToContinue(t *testing.T) {
	d := newGatewayDaemon(t, setupRequiredBody)
	d.afterJoin = func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, provisioningBody)
	}
	_, err := d.join(t, false, failingReader{t}, "table", "--gateway-location", "loc-a")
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
	if _, err := d.join(t, true, strings.NewReader("1\n"), "table"); err == nil || !strings.Contains(err.Error(), "being set up") {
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
	if err := friendlyError(cmd, opts, "demo", other); err == nil || strings.Contains(err.Error(), "gateway limit") || !strings.Contains(err.Error(), "quota limit") {
		t.Errorf("other quota: %v", err)
	}
	bad := &connectapi.HTTPError{StatusCode: 400, Code: "gateway_location_not_found", Message: `"loc-z" is not a Location a gateway can be created in.`,
		Details: json.RawMessage(`{"network":"vpc","locations":[{"name":"loc-a","city":"Example City","country_code":"aa"}]}`)}
	if err := friendlyError(cmd, opts, "demo", bad); err == nil || !strings.Contains(err.Error(), "loc-a  Example City, AA") {
		t.Errorf("location not found: %v", err)
	}
}
