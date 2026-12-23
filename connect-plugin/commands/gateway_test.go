package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	connectapi "go.datum.net/datumctl-plugins/connect/internal/api"
	"go.miloapis.com/service-catalog/pkg/activation"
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
	// beforeJoin, when set, runs before every answer to a join.
	beforeJoin func(r *http.Request)
	// stderr is what the last join printed so far, safe to read from the
	// daemon's handler while the join runs.
	stderr lockedBuffer
}

// lockedBuffer is a bytes.Buffer that the command writes while the test's
// daemon reads.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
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
			if d.beforeJoin != nil {
				d.beforeJoin(r)
			}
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
	cmd.SetOut(io.Discard)
	cmd.SetErr(&d.stderr)
	cmd.SetIn(stdin)
	cmd.SetArgs(append([]string{"vpc"}, args...))
	err = cmd.Execute()
	return d.stderr.String(), err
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

// The daemon holds the create request open for a few seconds, so the user is
// told the gateway is being set up before that request is sent, once, and a
// line follows each change in the count of ready locations.
func TestGuidedJoinSaysTheGatewayIsBeingSetUpBeforeTheCreateRequest(t *testing.T) {
	previous := gatewayWaitRetry
	gatewayWaitRetry = time.Millisecond
	t.Cleanup(func() { gatewayWaitRetry = previous })
	d := newGatewayDaemon(t, setupRequiredBody)
	var atCreate string
	d.beforeJoin = func(r *http.Request) {
		if len(d.bodies) == 2 {
			atCreate = d.stderr.String()
		}
	}
	progress := []string{`{"matched":17,"ready":0}`, `{"matched":17,"ready":0}`, `{"matched":17,"ready":2}`}
	calls := 0
	d.afterJoin = func(w http.ResponseWriter) {
		calls++
		if calls <= len(progress) {
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"code":"gateway_provisioning","error":"still being set up","details":{"network":"vpc","gateway":"vpc","progress":`+progress[calls-1]+`}}`)
			return
		}
		io.WriteString(w, `{"network":"vpc","running":true,"connected":true}`)
	}
	stderr, err := d.join(t, true, strings.NewReader("y\n"), "table")
	if err != nil {
		t.Fatalf("the join failed: %v\n%s", err, stderr)
	}
	if !strings.Contains(atCreate, `Creating gateway "vpc" for network "vpc". It is being set up`) {
		t.Errorf("nothing said before the create request:\n%s", atCreate)
	}
	if n := strings.Count(stderr, "is being set up"); n != 1 {
		t.Errorf("the line is printed %d times, want once:\n%s", n, stderr)
	}
	for _, want := range []string{"] 0 of 17 locations ready", "] 2 of 17 locations ready"} {
		if n := strings.Count(stderr, want); n != 1 {
			t.Errorf("%q printed %d times, want once:\n%s", want, n, stderr)
		}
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
	if defaultJoinRequestTimeout < daemonJoinBudget+daemonJoinRefusedWait+30*time.Second {
		t.Errorf("request timeout %s leaves less than 30s after the daemon's %s budget and %s longer wait", defaultJoinRequestTimeout, daemonJoinBudget, daemonJoinRefusedWait)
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

// provisioningDaemon answers the first answers joins with gateway_provisioning
// and then the final answer.
func provisioningDaemon(t *testing.T, answers int, final func(w http.ResponseWriter)) *gatewayDaemon {
	t.Helper()
	previous := gatewayWaitRetry
	gatewayWaitRetry = time.Millisecond
	t.Cleanup(func() { gatewayWaitRetry = previous })
	d := newGatewayDaemon(t, setupRequiredBody)
	calls := 0
	d.afterJoin = func(w http.ResponseWriter) {
		calls++
		if calls <= answers {
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, provisioningBody)
			return
		}
		final(w)
	}
	return d
}

func TestJoinWaitsThroughProvisioningUntilReady(t *testing.T) {
	d := provisioningDaemon(t, 3, func(w http.ResponseWriter) {
		io.WriteString(w, `{"network":"vpc","running":true,"connected":true}`)
	})
	stderr, err := d.join(t, false, failingReader{t}, "json", "--create-gateway")
	if err != nil {
		t.Fatalf("the join failed: %v", err)
	}
	if len(d.bodies) != 4 {
		t.Errorf("%d requests, want 4", len(d.bodies))
	}
	if n := strings.Count(stderr, "is being set up"); n != 1 {
		t.Errorf("progress printed %d times, want once:\n%s", n, stderr)
	}
}

func TestJoinStopsOnGatewayFailureWithTheReason(t *testing.T) {
	d := provisioningDaemon(t, 2, func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusNotImplemented)
		io.WriteString(w, `{"error":"ConnectGateway vpc has no location available yet (Degraded, NoMatchingLocations)."}`)
	})
	_, err := d.join(t, false, failingReader{t}, "json", "--create-gateway")
	if err == nil || !strings.Contains(err.Error(), "NoMatchingLocations") {
		t.Fatalf("the reason is lost: %v", err)
	}
	if len(d.bodies) != 3 {
		t.Errorf("%d requests, want 3", len(d.bodies))
	}
}

func TestJoinWaitTimeoutStopsWithTheHint(t *testing.T) {
	d := provisioningDaemon(t, 1<<30, nil)
	_, err := d.join(t, false, failingReader{t}, "json", "--create-gateway", "--wait-timeout", "50ms")
	if err == nil {
		t.Fatal("the join succeeded")
	}
	for _, want := range []string{"still being set up", "stopped waiting after 50ms", "Run the same command again", "datumctl connect join vpc"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

func TestJoinInterruptStopsWithTheHint(t *testing.T) {
	d := provisioningDaemon(t, 1<<30, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := d.afterJoin
	calls := 0
	d.afterJoin = func(w http.ResponseWriter) {
		if calls++; calls == 3 {
			cancel()
		}
		first(w)
	}
	previous := guidedSetupEnabled
	t.Cleanup(func() { guidedSetupEnabled = previous })
	guidedSetupEnabled = func(*cobra.Command, *options) bool { return false }
	cmd := newJoin(&options{baseURL: d.server.URL, timeout: time.Second})
	cmd.Flags().String("project", "demo", "")
	cmd.Flags().String("output", "json", "")
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"vpc", "--create-gateway"})
	err := cmd.ExecuteContext(ctx)
	if err == nil {
		t.Fatal("the join succeeded")
	}
	for _, want := range []string{"interrupted", "Run the same command again", "datumctl connect join vpc"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}

// A join that succeeds or fails for another reason as the user interrupts is
// reported as it is, not as an interruption.
func TestWaitForGatewayReportsTheAnswerThatCameWithTheInterrupt(t *testing.T) {
	previous := gatewayWaitRetry
	gatewayWaitRetry = time.Millisecond
	t.Cleanup(func() { gatewayWaitRetry = previous })
	provisioning := &connectapi.HTTPError{Code: "gateway_provisioning"}
	other := errors.New("no location available")
	for _, tt := range []struct {
		name    string
		result  json.RawMessage
		err     error
		wantErr error
	}{
		{"success", json.RawMessage(`{}`), nil, nil},
		{"other error", nil, other, other},
		{"provisioning", nil, provisioning, nil},
		{"call cancelled", nil, context.Canceled, nil},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		join := func(context.Context) (json.RawMessage, error) {
			cancel()
			return tt.result, tt.err
		}
		cmd := &cobra.Command{}
		cmd.SetErr(io.Discard)
		result, err := waitForGateway(cmd, ctx, join, nil, provisioning, "demo", "vpc", 0, &gatewayWait{})
		interrupted := err != nil && strings.Contains(err.Error(), "interrupted")
		switch tt.name {
		case "provisioning", "call cancelled":
			if !interrupted {
				t.Errorf("%s: %v", tt.name, err)
			}
		default:
			if interrupted || !errors.Is(err, tt.wantErr) || string(result) != string(tt.result) {
				t.Errorf("%s: %s, %v", tt.name, result, err)
			}
		}
		cancel()
	}
}

// --wait-timeout counts from the first request: a daemon that holds the
// first join open is cut off at the deadline, and the user is told how to
// continue. Were the first request not bound by it, the held join would end
// with the daemon's own answer after two seconds, a success here.
func TestJoinWaitTimeoutCountsFromTheFirstRequest(t *testing.T) {
	d := newGatewayDaemon(t, setupRequiredBody)
	d.beforeJoin = func(r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}
	started := time.Now()
	_, err := d.join(t, false, failingReader{t}, "json", "--create-gateway", "--wait-timeout", "100ms")
	if err == nil {
		t.Fatal("the join succeeded")
	}
	for _, want := range []string{"stopped waiting after 100ms", "Run the same command again", "datumctl connect join vpc"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
	if took := time.Since(started); took > time.Second {
		t.Errorf("the join took %s, the timeout is 100ms", took)
	}
}

// A request cut off by the user's interrupt or by --wait-timeout fails in
// net/http with a transport error, not a context error of its own. The join
// must still say that it stopped and how to continue, never that the daemon
// cannot be reached. The daemon here holds every join after the first
// provisioning answers open until the client goes away, as the real one does
// while a gateway comes up.
func TestJoinCutOffMidRequestSaysHowToContinue(t *testing.T) {
	for _, tt := range []struct {
		name     string
		holdFrom int // the join, counting from one, that is held open
		timeout  string
		cancel   bool
		signal   bool // a real SIGINT instead of cancelling the parent context
		want     string
	}{
		{"SIGINT in the first request", 1, "", false, true, "interrupted"},
		{"SIGINT in a retry", 2, "", false, true, "interrupted"},
		{"interrupt in the first request", 1, "", true, false, "interrupted"},
		{"interrupt in a retry", 2, "", true, false, "interrupted"},
		{"timeout in the first request", 1, "150ms", false, false, "stopped waiting after 150ms"},
		{"timeout in a retry", 2, "150ms", false, false, "stopped waiting after 150ms"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.signal && !canInterruptSelf {
				t.Skip("this platform cannot send itself an interrupt")
			}
			previous := gatewayWaitRetry
			gatewayWaitRetry = time.Millisecond
			t.Cleanup(func() { gatewayWaitRetry = previous })
			held := make(chan struct{}, 1)
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/health":
					io.WriteString(w, `{"status":"ok"}`)
				case "/v1/status":
					io.WriteString(w, `{"running":true}`)
				case "/v1/networks":
					// The server notices a client that left only once the
					// body is read.
					io.Copy(io.Discard, r.Body)
					calls++
					if calls >= tt.holdFrom {
						held <- struct{}{}
						<-r.Context().Done()
						return
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					io.WriteString(w, provisioningBody)
				}
			}))
			t.Cleanup(server.Close)
			t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
			previousGuided := guidedSetupEnabled
			t.Cleanup(func() { guidedSetupEnabled = previousGuided })
			guidedSetupEnabled = func(*cobra.Command, *options) bool { return false }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				<-held
				if tt.cancel {
					time.Sleep(50 * time.Millisecond)
					cancel()
				}
				if tt.signal {
					time.Sleep(50 * time.Millisecond)
					interruptSelf()
				}
			}()
			cmd := newJoin(&options{baseURL: server.URL, timeout: time.Minute})
			cmd.Flags().String("project", "demo", "")
			cmd.Flags().String("output", "json", "")
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			args := []string{"vpc", "--create-gateway"}
			if tt.timeout != "" {
				args = append(args, "--wait-timeout", tt.timeout)
			}
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(ctx)
			if err == nil {
				t.Fatal("the join succeeded")
			}
			if strings.Contains(err.Error(), "cannot reach") {
				t.Fatalf("reported as unreachable:\n%v", err)
			}
			for _, want := range []string{tt.want, "Run the same command again", "datumctl connect join vpc"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error lacks %q:\n%v", want, err)
				}
			}
		})
	}
}

func TestJoinWaitLimit(t *testing.T) {
	tests := []struct {
		name     string
		terminal bool
		args     []string
		want     time.Duration
	}{
		{"not a terminal, no flag", false, nil, 15 * time.Minute},
		{"not a terminal, flag", false, []string{"--wait-timeout", "3m"}, 3 * time.Minute},
		{"not a terminal, flag 0", false, []string{"--wait-timeout", "0"}, 0},
		{"terminal, no flag", true, nil, 0},
		{"terminal, flag", true, []string{"--wait-timeout", "3m"}, 3 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previous := interactiveTerminal
			t.Cleanup(func() { interactiveTerminal = previous })
			interactiveTerminal = func(*cobra.Command) bool { return tt.terminal }
			var got time.Duration
			cmd := newJoin(&options{})
			cmd.RunE = func(cmd *cobra.Command, _ []string) error {
				flag, _ := cmd.Flags().GetDuration("wait-timeout")
				got = joinWaitLimit(cmd, flag)
				return nil
			}
			cmd.SetArgs(append([]string{"vpc"}, tt.args...))
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("limit %s, want %s", got, tt.want)
			}
		})
	}
}

// With no flag and no terminal the default limit ends the wait with the
// message that names the wait, the chance the gateway still comes up and the
// flag, and the exit status the plugin uses for every failure.
func TestJoinDefaultLimitExpiryMessageAndExitCode(t *testing.T) {
	previous := defaultScriptWaitLimit
	t.Cleanup(func() { defaultScriptWaitLimit = previous })
	defaultScriptWaitLimit = 50 * time.Millisecond
	d := provisioningDaemon(t, 1<<30, nil)
	done := make(chan error, 1)
	go func() {
		_, err := d.join(t, false, failingReader{t}, "json", "--create-gateway")
		done <- err
	}()
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("join without a terminal did not stop at the default limit")
	}
	if err == nil {
		t.Fatal("the join succeeded")
	}
	for _, want := range []string{"stopped waiting after 50ms", "may still become ready", "--wait-timeout", "Run the same command again"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
	if code := activation.ExitCodeOf(err); code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
}
