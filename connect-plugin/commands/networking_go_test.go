package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// goPolicyDocument is the daemon's first proposal: a policy of the joined
// network's own ranges.
func goPolicyDocument(uid int) string {
	return fmt.Sprintf(`{"version":1,"allowed_uid":%d,"networks":[],"policy":{"address_ranges":["fd20:db8:1::6:0:0/96"],"minimum_address_prefix":96,`+
		`"route_ranges":["fd20:db8:1::/48"],"minimum_route_prefix":48,"maximum_routes_per_attachment":32,"minimum_mtu":1280,"maximum_mtu":1500,`+
		`"maximum_active_attachments":8,"dns_domains":["internal.example"]}}`, uid)
}

func goSiteDocument(uid int, iface string) string {
	return fmt.Sprintf(`{"version":1,"allowed_uid":%d,"networks":[{"interface_name":%q,"address_prefixes":["fd20:db8:1::6:0:0/96"],`+
		`"routes":["fd20:db8:1::/48"],"mtu":1280,"site":{"interface_name":"ds%s","local_networks":["192.168.1.0/24"],"remote_networks":[],"mtu":1260}}]}`,
		uid, iface, strings.TrimPrefix(iface, "dc"))
}

// goPlan is the Go daemon's setup plan around an approval document.
func goPlan(uid int, action, document string) string {
	return fmt.Sprintf(`{"network":"vpc","managed_gateway":true,"gateway_resource":"gw-1","approval_action":%q,"approval_changes":[],`+
		`"binding":{"assigned_address":"fd20:db8:1::6:0:0/96","interface_name":"dcf94d11d731","mtu":1280,"routes":["fd20:db8:1::/48"]},`+
		`"helper_config":{"allowed_uid":%d,"approvals":[],"managed_policy":{"client_only":true,"address_ranges":["fc00::/7"],"route_ranges":["fc00::/7"],`+
		`"minimum_route_prefix":16,"minimum_mtu":1280,"maximum_mtu":1500,"interface_prefix":"dc","interface_behavior":"ephemeral_exclusive",`+
		`"maximum_active_attachments":8,"maximum_routes_per_attachment":32,"deny_connect_route_overlap":true}},`+
		`"helper_socket":"/var/lib/datum-connect-network-%d/connectd.sock","managed_approval":{"interface_name":"dcf94d11d731"},`+
		`"site_approval":null,"helper_approval":%s}`, action, uid, uid, document)
}

type goJoinRun struct {
	stderr     string
	err        error
	goCalls    int
	document   []byte
	uid        uint32
	manualArgs []any
	// upgrade and replace are what the last Go helper setup was asked.
	upgrade, replace bool
}

func runGoJoin(t *testing.T, guided bool, plan string, manual string) goJoinRun {
	t.Helper()
	return runGoJoinWith(t, guided, plan, manual, nil)
}

// runGoJoinWith is runGoJoin with the Go helper setup failing with
// setupErr when it is not nil.
func runGoJoinWith(t *testing.T, guided bool, plan string, manual string, setupErr error) goJoinRun {
	t.Helper()
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	previousGuided, previousGo, previousManual := guidedSetupEnabled, ensureGoNetworking, goHelperManualCommand
	t.Cleanup(func() {
		guidedSetupEnabled, ensureGoNetworking, goHelperManualCommand = previousGuided, previousGo, previousManual
	})
	var run goJoinRun
	guidedSetupEnabled = func(*cobra.Command, *options) bool { return guided }
	ensureGoNetworking = func(_ *cobra.Command, _, _ string, uid uint32, document []byte, upgrade, replace bool) error {
		run.goCalls++
		run.uid, run.document = uid, document
		run.upgrade, run.replace = upgrade, replace
		return setupErr
	}
	goHelperManualCommand = func(uid uint32, document []byte, executable string, replace, current bool) string {
		run.manualArgs = []any{uid, string(document), executable, replace, current}
		return manual
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			io.WriteString(w, `{"status":"ok"}`)
		case "/v1/status":
			io.WriteString(w, `{"running":true}`)
		case "/v1/networks/vpc/setup":
			io.WriteString(w, plan)
		case "/v1/networks":
			if run.goCalls == 0 {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error":"approval required","code":"network_setup_required"}`)
				return
			}
			io.WriteString(w, `{"network":"vpc","running":true,"connected":true}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	cmd := newJoin(&options{baseURL: server.URL, timeout: time.Second})
	cmd.Flags().String("project", "demo", "")
	cmd.Flags().String("output", "json", "")
	var stderr bytes.Buffer
	cmd.SetOut(io.Discard)
	cmd.SetErr(&stderr)
	cmd.SetIn(strings.NewReader("y\n"))
	cmd.SetArgs([]string{"vpc"})
	run.err = cmd.Execute()
	run.stderr = stderr.String()
	return run
}

// goTestUID is the user the Go helper would serve. The Go helper runs
// only on Linux; Windows has no uid to approve.
func goTestUID(t *testing.T) int {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the Go network helper does not run on Windows")
	}
	return os.Geteuid()
}

func TestGoDaemonFirstJoinApprovesThePolicyOnce(t *testing.T) {
	uid := goTestUID(t)
	document := goPolicyDocument(uid)
	run := runGoJoin(t, true, goPlan(uid, "install", document), "")
	if run.err != nil {
		t.Fatalf("join: %v\n%s", run.err, run.stderr)
	}
	if run.goCalls != 1 {
		t.Fatalf("helper setups %d", run.goCalls)
	}
	// What goes to the helper is the daemon's document, byte for byte.
	if string(run.document) != document || run.uid != uint32(uid) {
		t.Errorf("approved %s for uid %d", run.document, run.uid)
	}
	for _, want := range []string{"One-time networking policy for this user", "fd20:db8:1::6:0:0/96 (/96 or narrower", "fd20:db8:1::/48 (/48 or narrower", "names under internal.example", "never site routing", "will not ask for an administrator password"} {
		if !strings.Contains(run.stderr, want) {
			t.Errorf("approval display lacks %q:\n%s", want, run.stderr)
		}
	}
}

// A second network outside the held policy is offered the policy widened
// by its ranges: the display says it keeps the current ranges, and the
// helper is asked to replace the held policy.
func TestGoDaemonWidenedPolicyReplacesTheHeldOne(t *testing.T) {
	uid := goTestUID(t)
	document := strings.Replace(goPolicyDocument(uid), `"route_ranges":["fd20:db8:1::/48"]`, `"route_ranges":["fd20:db8:1::/48","fd20:db8:2::/48"]`, 1)
	plan := strings.Replace(goPlan(uid, "replace", document), `"approval_changes":[]`, `"approval_changes":["policy route ranges"]`, 1)
	run := runGoJoin(t, true, plan, "")
	if run.err != nil || run.goCalls != 1 {
		t.Fatalf("join: %v, %d setups\n%s", run.err, run.goCalls, run.stderr)
	}
	if !run.replace || run.upgrade {
		t.Errorf("helper setup asked replace %v, upgrade %v", run.replace, run.upgrade)
	}
	for _, want := range []string{"Wider networking policy for this user", "keeps every range of the current policy", "apply to every range, the current ones included", "fd20:db8:1::/48, fd20:db8:2::/48",
		"policy route ranges changed", "Widen the networking policy to cover this network? Networks already joined stay connected."} {
		if !strings.Contains(run.stderr, want) {
			t.Errorf("display lacks %q:\n%s", want, run.stderr)
		}
	}
	if strings.Contains(run.stderr, "One-time networking policy") || strings.Contains(run.stderr, "will reconnect") {
		t.Errorf("display:\n%s", run.stderr)
	}
}

// The helper's approve, run when the daemon could not ask the helper what
// it holds, refuses an approval that differs and names its own -replace
// flag. The plugin user is told the join flag instead.
func TestGoDaemonHelperRefusalNamesTheJoinFlag(t *testing.T) {
	uid := goTestUID(t)
	refusal := errors.New("networking approval failed: helper: the existing approval for dcf94d11d731 differs; review it and approve again with -replace")
	run := runGoJoinWith(t, true, goPlan(uid, "install", goPolicyDocument(uid)), "", refusal)
	if run.err == nil || run.goCalls != 1 {
		t.Fatalf("join: %v, %d setups", run.err, run.goCalls)
	}
	want := "the existing approval for dcf94d11d731 differs; review it and rerun `datumctl connect join vpc --replace-helper-approval`"
	if !strings.Contains(run.err.Error(), want) || strings.Contains(run.err.Error(), " -replace") {
		t.Errorf("err %q, want it to contain %q", run.err, want)
	}
}

func TestGoDaemonSiteApprovalSaysWhatConnectDoes(t *testing.T) {
	uid := goTestUID(t)
	run := runGoJoin(t, true, goPlan(uid, "add", goSiteDocument(uid, "dcf94d11d731")), "")
	if run.err != nil || run.goCalls != 1 {
		t.Fatalf("join: %v, %d setups", run.err, run.goCalls)
	}
	if !strings.Contains(run.stderr, "Connect turns on IPv4 forwarding") || strings.Contains(run.stderr, "Turn on IPv4 forwarding") {
		t.Errorf("site routing display:\n%s", run.stderr)
	}
	if !strings.Contains(run.stderr, "Approval for this network only") || strings.Contains(run.stderr, "One-time networking policy") {
		t.Errorf("approval display:\n%s", run.stderr)
	}
}

func TestGoDaemonPlanRefusalsElevateNothing(t *testing.T) {
	uid := goTestUID(t)
	for name, plan := range map[string]string{
		"another user":       goPlan(uid, "add", goPolicyDocument(uid+1)),
		"another interface":  goPlan(uid, "add", goSiteDocument(uid, "dc0000000000")),
		"unknown field":      goPlan(uid, "add", strings.Replace(goPolicyDocument(uid), `"networks":[]`, `"networks":[],"shell":"x"`, 1)),
		"global policy":      goPlan(uid, "add", strings.Replace(goPolicyDocument(uid), `"route_ranges":["fd20:db8:1::/48"]`, `"route_ranges":["::/0"]`, 1)),
		"empty document":     goPlan(uid, "add", fmt.Sprintf(`{"version":1,"allowed_uid":%d,"networks":[]}`, uid)),
		"newer file version": goPlan(uid, "add", strings.Replace(goPolicyDocument(uid), `"version":1`, `"version":2`, 1)),
	} {
		t.Run(name, func(t *testing.T) {
			run := runGoJoin(t, true, plan, "")
			if run.err == nil || run.goCalls != 0 {
				t.Fatalf("err=%v setups=%d", run.err, run.goCalls)
			}
			if !strings.Contains(strings.ToLower(run.err.Error()), "nothing was elevated") {
				t.Errorf("error does not say nothing was elevated: %v", run.err)
			}
		})
	}
}

func TestGoDaemonScriptedJoinPrintsTheCommand(t *testing.T) {
	uid := goTestUID(t)
	document := goPolicyDocument(uid)
	command := "sudo /usr/libexec/datum-connect/1000/connect-network-helper-abc approve -uid 1000 <<'EOF'\n" + document + "\nEOF"
	run := runGoJoin(t, false, goPlan(uid, "add", document), command)
	if run.err == nil || run.goCalls != 0 {
		t.Fatalf("err=%v setups=%d", run.err, run.goCalls)
	}
	if !strings.Contains(run.err.Error(), command) || !strings.Contains(run.err.Error(), "nothing was changed") {
		t.Errorf("error does not carry the command:\n%v", run.err)
	}
	if fmt.Sprint(run.manualArgs) != fmt.Sprint([]any{uint32(uid), document, "", false, true}) {
		t.Errorf("manual command asked with %v", run.manualArgs)
	}

	// Without a command to name, it says how to get one.
	run = runGoJoin(t, false, goPlan(uid, "install", document), "")
	if run.err == nil || !strings.Contains(run.err.Error(), "once in a terminal") || run.goCalls != 0 {
		t.Fatalf("err=%v go=%d", run.err, run.goCalls)
	}
	if run.manualArgs[4] != false {
		t.Errorf("an uninstalled helper was taken as current: %v", run.manualArgs)
	}
}

// --gateway goes to the daemon with the join and with the setup plan, and a
// join that needs a gateway chosen shows the daemon's list and the flag.
func TestJoinSendsTheChosenGateway(t *testing.T) {
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	previousGuided := guidedSetupEnabled
	t.Cleanup(func() { guidedSetupEnabled = previousGuided })
	guidedSetupEnabled = func(*cobra.Command, *options) bool { return false }
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			io.WriteString(w, `{"status":"ok"}`)
		case "/v1/status":
			io.WriteString(w, `{"running":true}`)
		case "/v1/networks":
			data, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(data))
			if strings.Contains(string(data), `"gw-c"`) {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"code":"gateway_conflict","error":"ConnectNetworkBinding b already attaches network \"vpc\" through ConnectGateway gw-b, not gw-c. To choose another gateway, remove the binding with `+"`datumctl connect leave vpc --remove-binding`"+`, then join again with --gateway"}`)
				return
			}
			if !strings.Contains(string(data), `"gateway"`) {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"code":"gateway_required","error":"more than one managed ConnectGateway can serve network \"vpc\": gw-a, gw-b; choose one with `+"`datumctl connect join vpc --gateway GATEWAY`"+`"}`)
				return
			}
			io.WriteString(w, `{"network":"vpc","running":true,"connected":true}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	run := func(args ...string) error {
		cmd := newJoin(&options{baseURL: server.URL, timeout: time.Second})
		cmd.Flags().String("project", "demo", "")
		cmd.Flags().String("output", "json", "")
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(append([]string{"vpc"}, args...))
		return cmd.Execute()
	}
	err := run()
	if err == nil || !strings.Contains(err.Error(), "gw-a, gw-b") || !strings.Contains(err.Error(), "--gateway") ||
		!strings.Contains(err.Error(), "datumctl get connectgateways") {
		t.Errorf("join without a gateway: %v", err)
	}
	if err := run("--gateway", "gw-b"); err != nil {
		t.Fatal(err)
	}
	if last := bodies[len(bodies)-1]; !strings.Contains(last, `"gateway":"gw-b"`) {
		t.Errorf("join body %s", last)
	}
	// A gateway conflict shows the daemon's message, which names the
	// command that frees the choice, and nothing else.
	if err := run("--gateway", "gw-c"); err == nil || !strings.Contains(err.Error(), "`datumctl connect leave vpc --remove-binding`") ||
		strings.Contains(err.Error(), "Retry with --verbose") {
		t.Errorf("join through a conflicting gateway: %v", err)
	}
	if got := setupPath("vpc", "gw-b"); got != "/v1/networks/vpc/setup?gateway=gw-b" {
		t.Errorf("setupPath = %q", got)
	}
	if got := setupPath("vpc", ""); got != "/v1/networks/vpc/setup" {
		t.Errorf("setupPath without a gateway = %q", got)
	}
}

// A plain leave asks the daemon to keep the binding; --remove-binding asks
// it to delete it.
func TestLeaveRemovesTheBindingOnlyWhenAsked(t *testing.T) {
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	var deletes []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete && r.URL.Path == "/v1/networks/vpc" {
			deletes = append(deletes, r.URL.Query().Get("remove_binding"))
			io.WriteString(w, `{"network":"vpc","left":true,"control_plane_binding_removed":false}`)
			return
		}
		io.WriteString(w, `{"status":"ok"}`)
	}))
	defer server.Close()
	for _, args := range [][]string{{"vpc"}, {"vpc", "--remove-binding"}} {
		cmd := newLeave(&options{baseURL: server.URL, timeout: time.Second})
		cmd.Flags().String("project", "demo", "")
		cmd.Flags().String("output", "json", "")
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if len(deletes) != 2 || deletes[0] != "" || deletes[1] != "true" {
		t.Errorf("remove_binding sent %q", deletes)
	}
}

// A leave --remove-binding that the daemon could not carry out for the
// binding says so, with the reason, in every output format, and exits
// non-zero. A removal that happened, and a plain leave, succeed.
func TestLeaveSaysWhenTheBindingWasNotRemoved(t *testing.T) {
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	const reason = "the project is not connected, so its control plane could not be reached"
	body := `{"control_plane_binding_not_removed_reason":"` + reason + `","control_plane_binding_removed":false,"left":true,"network":"vpc"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method != http.MethodDelete:
			io.WriteString(w, `{"status":"ok"}`)
		case r.URL.Path == "/v1/networks/removed":
			io.WriteString(w, `{"control_plane_binding_removed":true,"left":true,"network":"removed"}`)
		case r.URL.Query().Get("remove_binding") == "true":
			io.WriteString(w, body)
		default:
			io.WriteString(w, `{"control_plane_binding_removed":false,"left":true,"network":"vpc"}`)
		}
	}))
	defer server.Close()
	run := func(output string, args ...string) (string, error) {
		var stdout strings.Builder
		cmd := newLeave(&options{baseURL: server.URL, timeout: time.Second})
		cmd.Flags().String("project", "demo", "")
		cmd.Flags().String("output", output, "")
		cmd.SetOut(&stdout)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return stdout.String(), err
	}
	for _, output := range []string{"table", "json", "yaml"} {
		t.Run(output, func(t *testing.T) {
			stdout, err := run(output, "vpc", "--remove-binding")
			if err == nil || !strings.Contains(err.Error(), "NOT removed") || !strings.Contains(err.Error(), reason) {
				t.Errorf("leave --remove-binding that kept the binding: %v", err)
			}
			want := map[string]string{"table": "ConnectNetworkBinding NOT removed", "json": `"control_plane_binding_not_removed_reason":"` + reason, "yaml": "control_plane_binding_not_removed_reason: " + reason}[output]
			if !strings.Contains(stdout, want) || !strings.Contains(stdout, "vpc") {
				t.Errorf("output does not say the binding stayed:\n%s", stdout)
			}
		})
	}
	if stdout, err := run("table", "removed", "--remove-binding"); err != nil || !strings.Contains(stdout, "ConnectNetworkBinding removed") {
		t.Errorf("leave that removed the binding: %v\n%s", err, stdout)
	}
	if stdout, err := run("table", "vpc"); err != nil || strings.Contains(stdout, "Binding") {
		t.Errorf("plain leave: %v\n%s", err, stdout)
	}
}

// A plain leave that kept a binding says so in text, with what the binding
// still grants and the command that removes it. Structured output carries
// the daemon's fields unchanged. No notice follows a removal, a removal the
// daemon could not carry out, or a leave with no binding.
func TestLeaveSaysTheBindingWasKept(t *testing.T) {
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	const kept = `{"control_plane_binding_kept":true,"control_plane_binding_removed":false,"left":true,"network":"vpc"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method != http.MethodDelete:
			io.WriteString(w, `{"status":"ok"}`)
		case r.URL.Path == "/v1/networks/none":
			io.WriteString(w, `{"control_plane_binding_removed":false,"left":true,"network":"none"}`)
		case r.URL.Query().Get("remove_binding") == "true" && r.URL.Path == "/v1/networks/down":
			io.WriteString(w, `{"control_plane_binding_not_removed_reason":"the project is not connected","control_plane_binding_removed":false,"left":true,"network":"down"}`)
		case r.URL.Query().Get("remove_binding") == "true":
			io.WriteString(w, `{"control_plane_binding_removed":true,"left":true,"network":"vpc"}`)
		default:
			io.WriteString(w, kept)
		}
	}))
	defer server.Close()
	run := func(output string, args ...string) (string, error) {
		var stdout strings.Builder
		cmd := newLeave(&options{baseURL: server.URL, timeout: time.Second})
		cmd.Flags().String("project", "demo", "")
		cmd.Flags().String("output", output, "")
		cmd.SetOut(&stdout)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return stdout.String(), err
	}

	stdout, err := run("table", "vpc")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Left vpc; local attachment removed.\n",
		"ConnectNetworkBinding kept: the control plane still grants this Connector its address and gateway access for vpc.\n",
		`To remove it: datumctl connect leave vpc --remove-binding --project "demo"` + "\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("plain leave lacks %q:\n%s", want, stdout)
		}
	}

	stdout, err = run("json", "vpc")
	var decoded map[string]any
	if err != nil || json.Unmarshal([]byte(stdout), &decoded) != nil || decoded["control_plane_binding_kept"] != true ||
		decoded["control_plane_binding_removed"] != false || strings.Contains(stdout, "To remove it") {
		t.Errorf("JSON output: %v\n%s", err, stdout)
	}
	stdout, err = run("yaml", "vpc")
	decoded = nil
	if err != nil || yaml.Unmarshal([]byte(stdout), &decoded) != nil || decoded["control_plane_binding_kept"] != true ||
		!strings.Contains(stdout, "control_plane_binding_kept: true") || !strings.Contains(stdout, "control_plane_binding_removed: false") ||
		strings.Contains(stdout, "To remove it") {
		t.Errorf("YAML output: %v\n%s", err, stdout)
	}

	for _, args := range [][]string{{"vpc", "--remove-binding"}, {"none"}, {"down", "--remove-binding"}} {
		stdout, _ := run("table", args...)
		if strings.Contains(stdout, "kept") || strings.Contains(stdout, "To remove it") {
			t.Errorf("%v: notice printed:\n%s", args, stdout)
		}
	}
}

// A leave that removed the binding separates the three levels: the local
// detachment, the binding deletion, which revokes the device's gateway access
// for that network, and the Connector deletion, which revokes it everywhere.
// Structured output carries the daemon's fields unchanged.
func TestLeaveRemoveBindingSaysWhatWasRevoked(t *testing.T) {
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method != http.MethodDelete:
			io.WriteString(w, `{"status":"ok"}`)
		case r.URL.Query().Get("remove_binding") != "true":
			io.WriteString(w, `{"control_plane_binding_kept":true,"control_plane_binding_removed":false,"left":true,"network":"vpc"}`)
		default:
			io.WriteString(w, `{"control_plane_binding_removed":true,"left":true,"network":"vpc"}`)
		}
	}))
	defer server.Close()
	run := func(output string, args ...string) (string, error) {
		var stdout strings.Builder
		cmd := newLeave(&options{baseURL: server.URL, timeout: time.Second})
		cmd.Flags().String("project", "demo", "")
		cmd.Flags().String("output", output, "")
		cmd.SetOut(&stdout)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return stdout.String(), err
	}

	const revoke = `To revoke this device on every gateway and network in the project at once, an administrator deletes its Connector: datumctl delete connectors.connect.datumapis.com NAME --project "demo" (datumctl connect status shows NAME).` + "\n"
	stdout, err := run("table", "vpc", "--remove-binding")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Left vpc; local attachment removed.\n",
		"ConnectNetworkBinding removed: this Connector no longer gets connection details or private DNS for vpc from it.\n",
		"This device's access through the gateway for vpc is revoked on the controller's next sweep. Its access to other networks is not affected.\n",
		revoke,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("leave --remove-binding lacks %q:\n%s", want, stdout)
		}
	}

	// A plain leave keeps the binding and does not offer Connector deletion.
	if stdout, err := run("table", "vpc"); err != nil || strings.Contains(stdout, "revoke") {
		t.Errorf("plain leave: %v\n%s", err, stdout)
	}

	for _, output := range []string{"json", "yaml"} {
		stdout, err := run(output, "vpc", "--remove-binding")
		var decoded map[string]any
		if output == "json" {
			err = errors.Join(err, json.Unmarshal([]byte(stdout), &decoded))
		} else {
			err = errors.Join(err, yaml.Unmarshal([]byte(stdout), &decoded))
		}
		if err != nil || decoded["control_plane_binding_removed"] != true || decoded["left"] != true || strings.Contains(stdout, "revoke") {
			t.Errorf("%s output: %v\n%s", output, err, stdout)
		}
	}
}

// TestGoDaemonRejoinOfABlockedNetworkRunsTheSetup: the daemon answers a join
// of a network that is joined already but waits for the helper with
// network_setup_required, and the plan's action says what the helper
// lacks. Each runs the one setup, asked to upgrade or replace only when
// the plan says so, and then joins.
func TestGoDaemonRejoinOfABlockedNetworkRunsTheSetup(t *testing.T) {
	uid := goTestUID(t)
	document := goPolicyDocument(uid)
	for _, tt := range []struct {
		why, action      string
		upgrade, replace bool
	}{
		{"helper not installed or not running", "install", false, false},
		{"helper too old", "upgrade", true, false},
		{"approval missing", "add", false, false},
		{"approval too narrow", "replace", false, true},
	} {
		t.Run(tt.why, func(t *testing.T) {
			run := runGoJoin(t, true, goPlan(uid, tt.action, document), "")
			if run.err != nil || run.goCalls != 1 {
				t.Fatalf("join: %v, setups %d\n%s", run.err, run.goCalls, run.stderr)
			}
			if run.upgrade != tt.upgrade || run.replace != tt.replace {
				t.Errorf("setup asked upgrade=%v replace=%v, want %v %v", run.upgrade, run.replace, tt.upgrade, tt.replace)
			}
		})
	}
}

// TestGoDaemonApprovalSaysMacOSHasNoHostDNS: the approval of private DNS
// says on macOS that the host's resolver is not set up, and only there.
func TestGoDaemonApprovalSaysMacOSHasNoHostDNS(t *testing.T) {
	uid := goTestUID(t)
	previous := platform
	t.Cleanup(func() { platform = previous })
	for _, goos := range []string{"darwin", "linux"} {
		platform = goos
		run := runGoJoin(t, true, goPlan(uid, "install", goPolicyDocument(uid)), "")
		if run.err != nil {
			t.Fatalf("join: %v", run.err)
		}
		if said := strings.Contains(run.stderr, "On macOS the host's DNS is not set up"); said != (goos == "darwin") {
			t.Errorf("on %s the approval says of host DNS %v:\n%s", goos, said, run.stderr)
		}
	}
}

// joinAfterSetup runs a join that answers network_setup_required until its
// okAt-th call, the first after the setup the earlier answers led to. The
// daemon answers each read of the setup plan with plan(n), n counting from
// zero. It reports the setups run, the joins made, the setup plan reads and
// what the plugin printed.
func joinAfterSetup(t *testing.T, okAt int, plan func(read int) string) (setups, joins, reads int, stderr string, err error) {
	t.Helper()
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	previousGuided, previousGo, previousPoll := guidedSetupEnabled, ensureGoNetworking, joinPollInterval
	t.Cleanup(func() {
		guidedSetupEnabled, ensureGoNetworking, joinPollInterval = previousGuided, previousGo, previousPoll
	})
	guidedSetupEnabled = func(*cobra.Command, *options) bool { return true }
	joinPollInterval = time.Millisecond
	ensureGoNetworking = func(*cobra.Command, string, string, uint32, []byte, bool, bool) error {
		setups++
		return nil
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			io.WriteString(w, `{"status":"ok"}`)
		case "/v1/status":
			io.WriteString(w, `{"running":true}`)
		case "/v1/networks/vpc/setup":
			io.WriteString(w, plan(reads))
			reads++
		case "/v1/networks":
			joins++
			if joins < okAt {
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error":"approval required","code":"network_setup_required"}`)
				return
			}
			io.WriteString(w, `{"network":"vpc","running":true,"connected":true}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	cmd := newJoin(&options{baseURL: server.URL, timeout: time.Second})
	cmd.Flags().String("project", "demo", "")
	cmd.Flags().String("output", "json", "")
	var out bytes.Buffer
	cmd.SetOut(io.Discard)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader("y\ny\ny\ny\n"))
	cmd.SetArgs([]string{"vpc"})
	err = cmd.Execute()
	return setups, joins, reads, out.String(), err
}

// widenedPolicy is the policy document with n extra route ranges: a
// different approval for each n.
func widenedPolicy(uid, n int) string {
	ranges := `"fd20:db8:1::/48"`
	for i := 1; i <= n; i++ {
		ranges += fmt.Sprintf(`,"fd20:db8:%x::/48"`, 0x50+i)
	}
	return strings.Replace(goPolicyDocument(uid), `"route_ranges":["fd20:db8:1::/48"]`, `"route_ranges":[`+ranges+`]`, 1)
}

// TestGoDaemonJoinWidensTheApprovalWhenThePlanChangedAfterSetup: the control
// plane added private DNS between the setup and the join, so the daemon
// answers the join with network_setup_required. The same command shows the
// widened approval, approves it and joins again.
func TestGoDaemonJoinWidensTheApprovalWhenThePlanChangedAfterSetup(t *testing.T) {
	uid := goTestUID(t)
	plans := []string{
		goPlan(uid, "install", widenedPolicy(uid, 0)),
		strings.Replace(goPlan(uid, "replace", widenedPolicy(uid, 1)), `"approval_changes":[]`, `"approval_changes":["routes","private DNS"]`, 1),
	}
	setups, joins, _, stderr, err := joinAfterSetup(t, 3, func(n int) string { return plans[min(n, len(plans)-1)] })
	if err != nil || setups != 2 || joins != 3 {
		t.Fatalf("join: %v, %d setups, %d joins\n%s", err, setups, joins, stderr)
	}
	for _, want := range []string{"routes, private DNS changed", "Widen the networking policy to cover this network?"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("display lacks %q:\n%s", want, stderr)
		}
	}
}

// TestGoDaemonJoinWaitsForAHelperThatIsNotReady: the same plan after the
// setup means the helper is still starting, so nothing is approved twice,
// and the setup plan is not read on every poll.
func TestGoDaemonJoinWaitsForAHelperThatIsNotReady(t *testing.T) {
	uid := goTestUID(t)
	plan := goPlan(uid, "install", goPolicyDocument(uid))
	setups, joins, reads, stderr, err := joinAfterSetup(t, 26, func(int) string { return plan })
	if err != nil || setups != 1 || joins != 26 {
		t.Fatalf("join: %v, %d setups, %d joins\n%s", err, setups, joins, stderr)
	}
	// One read for the first setup, then one per planRereadEvery polls.
	if reads > 1+(joins-2)/planRereadEvery+1 {
		t.Errorf("%d setup plan reads for %d joins", reads, joins)
	}
}

// TestGoDaemonJoinIgnoresAnInstallProposalWhileTheHelperRestarts: a helper
// that cannot be inspected makes the daemon propose an install, whose
// document differs from the one approved. That is not a widened approval.
func TestGoDaemonJoinIgnoresAnInstallProposalWhileTheHelperRestarts(t *testing.T) {
	uid := goTestUID(t)
	setups, joins, _, stderr, err := joinAfterSetup(t, 15, func(n int) string {
		return goPlan(uid, "install", widenedPolicy(uid, n))
	})
	if err != nil || setups != 1 {
		t.Fatalf("join: %v, %d setups, %d joins\n%s", err, setups, joins, stderr)
	}
}

// TestGoDaemonJoinWidensOnlyOnce: a plan that keeps changing is approved
// once more and no more; the extra prompt is the only one.
func TestGoDaemonJoinWidensOnlyOnce(t *testing.T) {
	uid := goTestUID(t)
	setups, joins, _, stderr, err := joinAfterSetup(t, 45, func(n int) string {
		if n == 0 {
			return goPlan(uid, "install", widenedPolicy(uid, 0))
		}
		return goPlan(uid, "replace", widenedPolicy(uid, n))
	})
	if err != nil || setups != 2 {
		t.Fatalf("join: %v, %d setups, %d joins\n%s", err, setups, joins, stderr)
	}
}

// TestGoDaemonJoinSetsUpTheHelperAfterWaitingForAGateway: a new gateway
// answers gateway_provisioning before the helper's approval is asked for, so
// the approval comes after the wait and must be handled as it is without one.
func TestGoDaemonJoinSetsUpTheHelperAfterWaitingForAGateway(t *testing.T) {
	uid := goTestUID(t)
	t.Setenv("DATUM_CONNECT_TOKEN", "local-test-token")
	previousGuided, previousGo, previousPoll, previousRetry := guidedSetupEnabled, ensureGoNetworking, joinPollInterval, gatewayWaitRetry
	t.Cleanup(func() {
		guidedSetupEnabled, ensureGoNetworking, joinPollInterval, gatewayWaitRetry = previousGuided, previousGo, previousPoll, previousRetry
	})
	guidedSetupEnabled = func(*cobra.Command, *options) bool { return true }
	joinPollInterval, gatewayWaitRetry = time.Millisecond, time.Millisecond
	// Signals are captured only while a request waits on the daemon: a
	// prompt or the helper install under a capturing context could not be
	// ended by Ctrl-C.
	previousCapture := captureSignals
	t.Cleanup(func() { captureSignals = previousCapture })
	capturing, captures := 0, 0
	captureSignals = func(ctx context.Context) (context.Context, context.CancelFunc) {
		capturing++
		captures++
		ctx, cancel := context.WithCancel(ctx)
		return ctx, func() { capturing--; cancel() }
	}
	setups := 0
	ensureGoNetworking = func(*cobra.Command, string, string, uint32, []byte, bool, bool) error {
		if capturing != 0 {
			t.Error("the helper install ran while signals were captured")
		}
		setups++
		return nil
	}
	joins := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/health":
			io.WriteString(w, `{"status":"ok"}`)
		case "/v1/status":
			io.WriteString(w, `{"running":true}`)
		case "/v1/networks/vpc/setup":
			io.WriteString(w, goPlan(uid, "install", goPolicyDocument(uid)))
		case "/v1/networks":
			joins++
			switch {
			case joins <= 2:
				w.WriteHeader(http.StatusServiceUnavailable)
				io.WriteString(w, provisioningBody)
			case setups == 0:
				w.WriteHeader(http.StatusConflict)
				io.WriteString(w, `{"error":"approval required","code":"network_setup_required"}`)
			default:
				io.WriteString(w, `{"network":"vpc","running":true,"connected":true}`)
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	cmd := newJoin(&options{baseURL: server.URL, timeout: time.Second})
	cmd.Flags().String("project", "demo", "")
	cmd.Flags().String("output", "json", "")
	var out bytes.Buffer
	cmd.SetOut(io.Discard)
	cmd.SetErr(&out)
	cmd.SetIn(&promptReader{Reader: strings.NewReader("y\n"), onRead: func() {
		if capturing != 0 {
			t.Error("a prompt was read while signals were captured")
		}
	}})
	cmd.SetArgs([]string{"vpc", "--create-gateway"})
	if err := cmd.Execute(); err != nil || setups != 1 || joins != 4 || captures == 0 || capturing != 0 {
		t.Fatalf("join: %v, %d setups, %d joins\n%s", err, setups, joins, out.String())
	}
	if !strings.Contains(out.String(), "is being set up") {
		t.Errorf("no progress line:\n%s", out.String())
	}
}

// promptReader calls onRead before each read, so a test sees the state the
// terminal is read in.
type promptReader struct {
	io.Reader
	onRead func()
}

func (r *promptReader) Read(p []byte) (int, error) {
	r.onRead()
	return r.Reader.Read(p)
}
