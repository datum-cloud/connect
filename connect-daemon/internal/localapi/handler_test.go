package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

const testToken = "tokenid.tokensecret"

// fakeBackend records what the handler asked for and answers from its fields.
type fakeBackend struct {
	status ProjectStatus
	plan   SetupPlan
	joined Network
	left   LeaveResult
	err    error

	calls       []string
	up          UpRequest
	interactive bool
	gateway     string
	location    string
	entered     chan struct{}
	release     chan struct{}
	active      atomic.Int32
	overlapped  atomic.Bool
}

func (f *fakeBackend) Status(_ context.Context, project string) (ProjectStatus, error) {
	f.calls = append(f.calls, "status "+project)
	return f.status, f.err
}

func (f *fakeBackend) Up(_ context.Context, request UpRequest) (ProjectStatus, error) {
	f.calls = append(f.calls, "up "+request.Project)
	f.up = request
	return f.status, f.err
}

func (f *fakeBackend) Down(_ context.Context, project string) (ProjectStatus, error) {
	f.calls = append(f.calls, "down "+project)
	return f.status, f.err
}

func (f *fakeBackend) Setup(_ context.Context, project, network, gateway string) (SetupPlan, error) {
	f.calls = append(f.calls, "setup "+project+" "+network)
	f.gateway = gateway
	return f.plan, f.err
}

func (f *fakeBackend) Join(_ context.Context, project, network string, options JoinOptions) (Network, error) {
	interactive := options.Interactive
	if f.entered != nil {
		if f.active.Add(1) > 1 {
			f.overlapped.Store(true)
		}
		f.entered <- struct{}{}
		<-f.release
		f.active.Add(-1)
		return f.joined, f.err
	}
	f.calls = append(f.calls, "join "+project+" "+network)
	f.interactive = interactive
	f.gateway = options.Gateway
	f.location = options.GatewayLocation
	return f.joined, f.err
}

func (f *fakeBackend) Leave(_ context.Context, project, network string, options LeaveOptions) (LeaveResult, error) {
	call := "leave " + project + " " + network
	if options.RemoveBinding {
		call += " remove-binding"
	}
	f.calls = append(f.calls, call)
	return f.left, f.err
}

func newTestHandler(t *testing.T, backend Backend) http.Handler {
	t.Helper()
	handler, err := NewHandler(backend, Options{Token: testToken, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

type request struct {
	method, target, body string
	token                string
	contentType          string
}

func do(handler http.Handler, r request) *httptest.ResponseRecorder {
	var body io.Reader
	if r.body != "" {
		body = strings.NewReader(r.body)
	}
	req := httptest.NewRequest(r.method, r.target, body)
	switch {
	case r.contentType != "":
		req.Header.Set("Content-Type", r.contentType)
	case r.body != "":
		req.Header.Set("Content-Type", "application/json")
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func expect(t *testing.T, recorder *httptest.ResponseRecorder, status int, body string) {
	t.Helper()
	if recorder.Code != status {
		t.Errorf("status = %d, want %d (body %s)", recorder.Code, status, recorder.Body)
	}
	if got := recorder.Body.String(); got != body {
		t.Errorf("body mismatch\n got: %s\nwant: %s", got, body)
	}
	if body != "" {
		if got := recorder.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
	}
	if id := recorder.Header().Get("X-Request-Id"); !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(id) {
		t.Errorf("X-Request-Id = %q, want 12 hex digits", id)
	}
}

func TestHealth(t *testing.T) {
	// The plugin polls health while it starts the daemon. It needs no token.
	expect(t, do(newTestHandler(t, &fakeBackend{}), request{method: "GET", target: "/v1/health"}),
		http.StatusOK, `{"status":"ok"}`)
}

func TestStatusEmptyProject(t *testing.T) {
	// A project's status, for a project the daemon does not know: the fields
	// in the Rust daemon's order, with empty lists and nulls.
	backend := &fakeBackend{}
	recorder := do(newTestHandler(t, backend), request{method: "GET", target: "/v1/status?project=p1", token: testToken})
	expect(t, recorder, http.StatusOK,
		`{"networking":{"state":"not_required"},"transport":null,"project":"p1","desired_up":false,"running":false,"enrolled":false,"credential_configured":false,"authentication":null,"connector":null,"services":[],"dials":[],"networks":[],"last_error":null,"last_error_stage":null}`)
	if len(backend.calls) != 1 || backend.calls[0] != "status p1" {
		t.Errorf("calls = %v", backend.calls)
	}
}

// A failed import of the Rust daemon's state is reported on every status,
// also of a project the daemon does not know, as an upgraded device that
// lost its projects has none.
func TestStatusReportsAFailedRustImport(t *testing.T) {
	backend := &fakeBackend{status: ProjectStatus{RustImportFailure: "the Rust daemon's state.json is not valid JSON of the expected shape"}}
	recorder := do(newTestHandler(t, backend), request{method: "GET", target: "/v1/status?project=p1", token: testToken})
	expect(t, recorder, http.StatusOK,
		`{"networking":{"state":"not_required"},"transport":null,"project":"p1","desired_up":false,"running":false,"enrolled":false,"credential_configured":false,"authentication":null,"connector":null,"services":[],"dials":[],"networks":[],"last_error":null,"last_error_stage":null,"rust_import_error":"the Rust daemon's state.json is not valid JSON of the expected shape"}`)
}

// A notice is sent as "notices", and left out when there is none, as the
// Rust daemon has no such field.
func TestStatusCarriesNotices(t *testing.T) {
	backend := &fakeBackend{status: ProjectStatus{Notices: []string{"the token endpoint was not saved"}}}
	recorder := do(newTestHandler(t, backend), request{method: "GET", target: "/v1/status?project=p1", token: testToken})
	expect(t, recorder, http.StatusOK,
		`{"networking":{"state":"not_required"},"transport":null,"project":"p1","desired_up":false,"running":false,"enrolled":false,"credential_configured":false,"authentication":null,"connector":null,"services":[],"dials":[],"networks":[],"last_error":null,"last_error_stage":null,"notices":["the token endpoint was not saved"]}`)
}

func connectedNetwork() Network {
	return Network{
		Network: "staging-vpc", Project: "p1", BindingName: "laptop-staging-vpc",
		GatewayResource: "gw-1", GatewayLocation: "us-central-1",
		Authority: "gw-example.connect.datum.net", Transport: "h3",
		AssignedAddress: "fd20:db8:4c::6:0:1/128", Routes: []string{"fd20:db8:4c::/48", "fd53::53/128"},
		InterfaceName: "dc0102030405", MTU: 1280,
		Resolver:        &Resolver{Host: "fd53::53/128", Suffix: "internal.example"},
		DesiredAttached: true, Running: true, Connected: true, State: StateConnected,
		PacketsSent: 7, PacketsReceived: 9,
	}
}

const connectedNetworkJSON = `{"assigned_address":"fd20:db8:4c::6:0:1/128","attachment_resolver":{"host":"fd53::53/128","suffix":"internal.example"},"authority":"gw-example.connect.datum.net","binding_name":"laptop-staging-vpc","connected":true,"desired_attached":true,"ephemeral":false,"gateway_location":"us-central-1","gateway_resource":"gw-1","interface_name":"dc0102030405","last_error":null,"managed_gateway":true,"mode":"gateway","mtu":1280,"network":"staging-vpc","packets_received":9,"packets_sent":7,"persistent":true,"project":"p1","routes":["fd20:db8:4c::/48","fd53::53/128"],"running":true,"state":"connected","transport":"h3","transport_type":"masque.connect.datum.net/v1"}`

func TestStatusWithNetworks(t *testing.T) {
	// A running attachment and an attachment that is only saved intent, each
	// in the form the Rust daemon gave it.
	backend := &fakeBackend{status: ProjectStatus{
		DesiredUp: true, Running: true, Enrolled: true, CredentialConfigured: true,
		Authentication: &Authentication{Kind: "oidc", Session: "work"},
		Connector:      &Connector{Name: "laptop", UID: "uid-1", PublicKey: "abcd"},
		Transport:      json.RawMessage(`{"h3":true}`),
		Networks: []Network{connectedNetwork(), {
			Network: "other", DesiredAttached: true, State: StateApprovalRequired,
			LastError: "approval <needed> & missing", LastErrorStage: "restart_network",
		}},
		LastError: "boom", LastErrorStage: "enroll",
	}}
	recorder := do(newTestHandler(t, backend), request{method: "GET", target: "/v1/status?project=p1", token: testToken})
	expect(t, recorder, http.StatusOK,
		`{"networking":{"state":"not_required"},"transport":{"h3":true},"project":"p1","desired_up":true,"running":true,"enrolled":true,"credential_configured":true,"authentication":{"kind":"oidc","session":"work"},"connector":{"name":"laptop","uid":"uid-1","public_key":"abcd"},"services":[],"dials":[],"networks":[`+
			connectedNetworkJSON+
			`,{"assigned_address":"","attachment_resolver":null,"authority":"","binding_name":"","connected":false,"desired_attached":true,"ephemeral":false,"interface_name":"","last_error":"approval <needed> & missing","last_error_stage":"restart_network","managed_gateway":true,"mode":"gateway","mtu":0,"network":"other","packets_received":0,"packets_sent":0,"persistent":true,"project":"","routes":[],"running":false,"state":"approval_required","transport":"","transport_type":"masque.connect.datum.net/v1"}`+
			`],"last_error":"boom","last_error_stage":"enroll"}`)

	// The plugin's own view of it, as connect-plugin/commands/display.go
	// decodes it.
	var view struct {
		Running  bool `json:"running"`
		Networks []struct {
			Network   string `json:"network"`
			Mode      string `json:"mode"`
			Connected *bool  `json:"connected"`
			Resolver  *struct {
				Host string `json:"host"`
			} `json:"attachment_resolver"`
			LastError string `json:"last_error"`
		} `json:"networks"`
		Networking *struct {
			State string `json:"state"`
		} `json:"networking"`
		LastError string `json:"last_error"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if !view.Running || len(view.Networks) != 2 || view.Networks[0].Mode != "gateway" ||
		view.Networks[0].Connected == nil || !*view.Networks[0].Connected ||
		view.Networks[0].Resolver.Host != "fd53::53/128" || view.Networks[1].LastError == "" ||
		view.Networking.State != "not_required" || view.LastError != "boom" {
		t.Errorf("plugin view = %+v", view)
	}
}

func TestDown(t *testing.T) {
	// down returns the project's status.
	backend := &fakeBackend{status: ProjectStatus{Enrolled: true, CredentialConfigured: true}}
	recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/down?project=p1", token: testToken})
	expect(t, recorder, http.StatusOK,
		`{"networking":{"state":"not_required"},"transport":null,"project":"p1","desired_up":false,"running":false,"enrolled":true,"credential_configured":true,"authentication":null,"connector":null,"services":[],"dials":[],"networks":[],"last_error":null,"last_error_stage":null}`)
	if len(backend.calls) != 1 || backend.calls[0] != "down p1" {
		t.Errorf("calls = %v", backend.calls)
	}
}

func TestUp(t *testing.T) {
	// The up request the plugin builds in connect-plugin/commands.
	backend := &fakeBackend{status: ProjectStatus{DesiredUp: true, Running: true, Enrolled: true, CredentialConfigured: true}}
	recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/up", token: testToken,
		body: `{"project":"p1","name_hint":"example-laptop","auth":"auto","datumctl_session":{"helper_path":"/usr/bin/datumctl","session":"work","api_endpoint":"https://api.datum.net"},"ignored":1}`})
	expect(t, recorder, http.StatusOK,
		`{"networking":{"state":"not_required"},"transport":null,"project":"p1","desired_up":true,"running":true,"enrolled":true,"credential_configured":true,"authentication":null,"connector":null,"services":[],"dials":[],"networks":[],"last_error":null,"last_error_stage":null}`)
	want := UpRequest{Project: "p1", NameHint: "example-laptop", Auth: "auto",
		Session: &DatumctlSession{HelperPath: "/usr/bin/datumctl", Session: "work", APIEndpoint: "https://api.datum.net"}}
	if backend.up.Session == nil || *backend.up.Session != *want.Session {
		t.Errorf("session = %+v", backend.up.Session)
	}
	backend.up.Session, want.Session = nil, nil
	if backend.up != want {
		t.Errorf("up request = %+v, want %+v", backend.up, want)
	}
}

func TestUpRejections(t *testing.T) {
	for name, test := range map[string]struct {
		body   string
		status int
		want   string
	}{
		"auth defaults to auto and nulls are none": {`{"project":"p1","name":null,"credentials_file":null,"datumctl_session":null}`, 200, ""},
		"missing project":                          {`{}`, 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: missing field ` + "`project`" + `"}`},
		"unknown auth mode":                        {`{"project":"p1","auth":"magic"}`, 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: auth: unknown variant, expected one of ` + "`auto`, `oidc`, `stored`" + `"}`},
		"unknown session field":                    {`{"project":"p1","datumctl_session":{"helper_path":"a","session":"b","api_endpoint":"c","token":"d"}}`, 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: datumctl_session: unknown field ` + "`token`" + `"}`},
		"incomplete session":                       {`{"project":"p1","datumctl_session":{"session":"b"}}`, 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: missing field ` + "`helper_path`" + `"}`},
		"field names are case sensitive":           {`{"Project":"p1"}`, 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: missing field ` + "`project`" + `"}`},
		"invalid project":                          {`{"project":"a/b"}`, 400, `{"code":null,"error":"invalid project: project ID must not contain '/' or '\\'"}`},
		"invalid name":                             {`{"project":"p1","name":"-bad"}`, 400, `{"code":null,"error":"Device name must contain 1–63 lowercase letters, digits, or hyphens and start and end with a letter or digit"}`},
		"invalid name hint":                        {`{"project":"p1","name_hint":"Bad_Name"}`, 400, `{"code":null,"error":"Device name must contain 1–63 lowercase letters, digits, or hyphens and start and end with a letter or digit"}`},
		"name wins over a bad hint":                {`{"project":"p1","name":"good","name_hint":"Bad_Name"}`, 200, ""},
		"credentials file with oidc":               {`{"project":"p1","credentials_file":"/c.json","auth":"oidc"}`, 400, `{"code":null,"error":"--credentials-file cannot be combined with --auth oidc or stored"}`},
	} {
		t.Run(name, func(t *testing.T) {
			backend := &fakeBackend{}
			recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/up", token: testToken, body: test.body})
			if test.status == 200 {
				if recorder.Code != 200 || len(backend.calls) != 1 || backend.up.Auth != "auto" {
					t.Errorf("status = %d, calls = %v, auth = %q, body = %s", recorder.Code, backend.calls, backend.up.Auth, recorder.Body)
				}
				return
			}
			expect(t, recorder, test.status, test.want)
			if len(backend.calls) != 0 {
				t.Errorf("backend was called: %v", backend.calls)
			}
		})
	}
}

func TestJoin(t *testing.T) {
	// The join request the plugin sends, with or without "interactive".
	for body, interactive := range map[string]bool{
		`{"network":"staging-vpc","interactive":true}`:  true,
		`{"network":"staging-vpc","interactive":false}`: false,
		`{"network":"staging-vpc"}`:                     false,
		`{"network":"staging-vpc","extra":[1,2]}`:       false,
	} {
		backend := &fakeBackend{joined: connectedNetwork()}
		recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: body})
		expect(t, recorder, http.StatusOK, connectedNetworkJSON)
		if len(backend.calls) != 1 || backend.calls[0] != "join p1 staging-vpc" || backend.interactive != interactive {
			t.Errorf("%s: calls = %v, interactive = %v", body, backend.calls, backend.interactive)
		}
	}
}

// A join and a setup may name the gateway a new binding attaches through.
func TestJoinAndSetupCarryTheGateway(t *testing.T) {
	backend := &fakeBackend{joined: connectedNetwork()}
	recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken,
		body: `{"network":"staging-vpc","gateway":"gw-east"}`})
	expect(t, recorder, http.StatusOK, connectedNetworkJSON)
	if backend.gateway != "gw-east" {
		t.Errorf("join gateway = %q", backend.gateway)
	}
	backend = &fakeBackend{}
	do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks/staging-vpc/setup?project=p1&gateway=gw-east", token: testToken})
	if backend.gateway != "gw-east" {
		t.Errorf("setup gateway = %q", backend.gateway)
	}
	for _, target := range []string{"/v1/networks/staging-vpc/setup?project=p1&gateway=GW_East"} {
		backend = &fakeBackend{}
		recorder := do(newTestHandler(t, backend), request{method: "POST", target: target, token: testToken})
		if recorder.Code != http.StatusBadRequest || len(backend.calls) != 0 {
			t.Errorf("%s: %d, calls %v", target, recorder.Code, backend.calls)
		}
	}
	backend = &fakeBackend{}
	recorder = do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken,
		body: `{"network":"staging-vpc","gateway":"GW_East"}`})
	if recorder.Code != http.StatusBadRequest || len(backend.calls) != 0 {
		t.Errorf("invalid gateway: %d, calls %v", recorder.Code, backend.calls)
	}
}

func TestJoinSetupRequired(t *testing.T) {
	// The plugin's join starts guided setup on this code, which its API
	// client reads from the error envelope.
	backend := &fakeBackend{err: SetupRequired()}
	recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: `{"network":"staging-vpc","interactive":true}`})
	expect(t, recorder, http.StatusConflict,
		`{"code":"network_setup_required","error":"One-time administrator approval is required for managed VPC networking. Run connect join interactively on this device; later compliant VPC joins will not prompt."}`)
}

func TestBackendErrors(t *testing.T) {
	for name, test := range map[string]struct {
		err    error
		status int
		want   string
	}{
		"project down":           {ProjectDown(), 409, `{"code":"project_down","error":"Project must be connected before joining a network"}`},
		"project not configured": {ProjectNotConfigured(), 404, `{"code":"project_not_configured","error":"Connect is not set up for this project"}`},
		// A quota denial keeps its code.
		"quota": {NewError(http.StatusForbidden, CodeQuotaExceeded, "project quota exceeded for /x; delete unused resources or request a higher limit"), 403,
			`{"code":"quota_exceeded","error":"project quota exceeded for /x; delete unused resources or request a higher limit"}`},
		// An error without a code has a null one.
		"no code": {NewError(http.StatusServiceUnavailable, "", "try later"), 503, `{"code":null,"error":"try later"}`},
		// A wrapped *Error keeps its place in the contract.
		"wrapped": {errors.Join(errors.New("context"), ProjectDown()), 409, `{"code":"project_down","error":"Project must be connected before joining a network"}`},
		// Anything else is ApiError::internal with the error's text.
		"internal": {errors.New("netlink: <denied>"), 500, `{"code":null,"error":"netlink: <denied>"}`},
		// A status outside the error range is not sent as a success.
		"bad status": {NewError(200, "", "odd"), 500, `{"code":null,"error":"odd"}`},
	} {
		t.Run(name, func(t *testing.T) {
			for _, r := range []request{
				{method: "GET", target: "/v1/status?project=p1"},
				{method: "POST", target: "/v1/up", body: `{"project":"p1"}`},
				{method: "POST", target: "/v1/down?project=p1"},
				{method: "POST", target: "/v1/networks?project=p1", body: `{"network":"n"}`},
				{method: "POST", target: "/v1/networks/n/setup?project=p1"},
				{method: "DELETE", target: "/v1/networks/n?project=p1"},
			} {
				r.token = testToken
				expect(t, do(newTestHandler(t, &fakeBackend{err: test.err}), r), test.status, test.want)
			}
		})
	}
}

func managedPlan() SetupPlan {
	ula := []netip.Prefix{netip.MustParsePrefix("fc00::/7")}
	return SetupPlan{
		Network: "staging-vpc", GatewayResource: "gw-1", GatewayLocation: "us-central-1",
		Approval: InterfaceApproval{
			InterfaceName:   "dc0102030405",
			AssignedAddress: netip.MustParsePrefix("fd20:db8:4c::6:0:1/128"),
			PeerAddress:     netip.MustParsePrefix("fd20:db8:4c::6:0:0/128"),
			MTU:             1280,
			Routes:          []netip.Prefix{netip.MustParsePrefix("fd20:db8:4c::/48"), netip.MustParsePrefix("fd53::53/128")},
		},
		HelperSocket: "/var/lib/datum-connect-network-1000/helper.sock",
		HelperConfig: HelperConfig{AllowedUID: 1000, ManagedPolicy: ManagedPolicy{
			ClientOnly: true, AddressRanges: ula, RouteRanges: ula,
			MinimumRoutePrefix: 16, MinimumMTU: 1280, MaximumMTU: 1500,
			InterfacePrefix: "dc", InterfaceBehavior: "ephemeral_exclusive",
			MaximumActiveAttachments: 8, MaximumRoutesPerAttachment: 32, DenyConnectRouteOverlap: true,
		}},
		ApprovalAction: ActionInstall,
	}
}

const managedPolicyJSON = `{"client_only":true,"address_ranges":["fc00::/7"],"route_ranges":["fc00::/7"],"minimum_route_prefix":16,"minimum_mtu":1280,"maximum_mtu":1500,"interface_prefix":"dc","interface_behavior":"ephemeral_exclusive","maximum_active_attachments":8,"maximum_routes_per_attachment":32,"deny_connect_route_overlap":true}`

const managedApprovalJSON = `{"interface_name":"dc0102030405","assigned_address":"fd20:db8:4c::6:0:1/128","peer_address":"fd20:db8:4c::6:0:0/128","mtu":1280,"routes":["fd20:db8:4c::/48","fd53::53/128"],"advertise_routes":[]}`

func TestSetupPlan(t *testing.T) {
	// The plan in the form the Rust daemon gave it, with approval_action and
	// approval_changes. helper_config is in the form the Rust network helper
	// took, with its approval and managed policy keys in that helper's order.
	backend := &fakeBackend{plan: managedPlan()}
	recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks/staging-vpc/setup?project=p1", token: testToken})
	expect(t, recorder, http.StatusOK,
		`{"approval_action":"install","approval_changes":[],"binding":{"advertise_routes":[],"assigned_address":"fd20:db8:4c::6:0:1/128","interface_name":"dc0102030405","mtu":1280,"peer_address":"fd20:db8:4c::6:0:0/128","routes":["fd20:db8:4c::/48","fd53::53/128"]},"gateway_location":"us-central-1","gateway_resource":"gw-1","helper_config":{"allowed_uid":1000,"approvals":[],"managed_policy":`+
			managedPolicyJSON+`},"helper_socket":"/var/lib/datum-connect-network-1000/helper.sock","managed_approval":`+
			managedApprovalJSON+`,"managed_gateway":true,"network":"staging-vpc","site_approval":null}`)
	if len(backend.calls) != 1 || backend.calls[0] != "setup p1 staging-vpc" {
		t.Errorf("calls = %v", backend.calls)
	}

	// Plugin releases from before this daemon checked a managed plan this way
	// before they elevated; the plan still passes those checks.
	type approval struct {
		InterfaceName   string   `json:"interface_name"`
		AssignedAddress string   `json:"assigned_address"`
		PeerAddress     string   `json:"peer_address"`
		MTU             uint16   `json:"mtu"`
		Routes          []string `json:"routes,omitempty"`
		AdvertiseRoutes []string `json:"advertise_routes,omitempty"`
	}
	var plan struct {
		Network        string `json:"network"`
		ManagedGateway bool   `json:"managed_gateway"`
		ApprovalAction string `json:"approval_action"`
		HelperConfig   struct {
			AllowedUID    uint32     `json:"allowed_uid"`
			Approvals     []approval `json:"approvals"`
			ManagedPolicy *struct {
				AddressRanges []string `json:"address_ranges"`
			} `json:"managed_policy,omitempty"`
		} `json:"helper_config"`
		ManagedApproval *approval `json:"managed_approval,omitempty"`
		SiteApproval    *approval `json:"site_approval,omitempty"`
		Binding         struct {
			Address     string   `json:"assigned_address"`
			PeerAddress string   `json:"peer_address"`
			Interface   string   `json:"interface_name"`
			MTU         uint16   `json:"mtu"`
			Routes      []string `json:"routes"`
		} `json:"binding"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	managed := plan.ManagedApproval
	if plan.Network != "staging-vpc" || !plan.ManagedGateway || plan.HelperConfig.ManagedPolicy == nil || managed == nil ||
		plan.SiteApproval != nil || len(plan.HelperConfig.Approvals) != 0 ||
		managed.InterfaceName != plan.Binding.Interface || managed.AssignedAddress != plan.Binding.Address ||
		managed.PeerAddress != plan.Binding.PeerAddress || managed.MTU != plan.Binding.MTU ||
		strings.Join(managed.Routes, ",") != strings.Join(plan.Binding.Routes, ",") || len(managed.AdvertiseRoutes) != 0 {
		t.Errorf("an earlier plugin would refuse this plan: %+v", plan)
	}
}

func TestSetupPlanChangesAndNulls(t *testing.T) {
	plan := managedPlan()
	plan.GatewayResource, plan.GatewayLocation = "", ""
	plan.ApprovalAction, plan.ApprovalChanges = ActionReplace, []string{"managed VPC policy"}
	plan.Approval.Routes = nil
	recorder := do(newTestHandler(t, &fakeBackend{plan: plan}), request{method: "POST", target: "/v1/networks/staging-vpc/setup?project=p1", token: testToken})
	body := recorder.Body.String()
	for _, want := range []string{
		`"approval_action":"replace","approval_changes":["managed VPC policy"]`,
		`"gateway_location":null,"gateway_resource":null`,
		`"peer_address":"fd20:db8:4c::6:0:0/128","routes":[]}`,
		`"mtu":1280,"routes":[],"advertise_routes":[]}`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s\n%s", want, body)
		}
	}
}

func TestSetupNotConfigured(t *testing.T) {
	// No plan for this network.
	backend := &fakeBackend{err: NewError(http.StatusNotFound, CodeNetworkNotConfigured, "No saved peer attachment; supply --peer CONNECTOR on the first join")}
	expect(t, do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks/friend/setup?project=p1", token: testToken}),
		http.StatusNotFound, `{"code":"network_not_configured","error":"No saved peer attachment; supply --peer CONNECTOR on the first join"}`)
}

func TestLeave(t *testing.T) {
	// A leave of a network whose intent was saved.
	backend := &fakeBackend{left: LeaveResult{BindingRemoved: true, IntentCleared: true}}
	expect(t, do(newTestHandler(t, backend), request{method: "DELETE", target: "/v1/networks/staging-vpc?project=p1", token: testToken}),
		http.StatusOK, `{"control_plane_binding_removed":true,"left":true,"network":"staging-vpc","persistent_intent_cleared":true}`)
	if len(backend.calls) != 1 || backend.calls[0] != "leave p1 staging-vpc" {
		t.Errorf("calls = %v", backend.calls)
	}

	expect(t, do(newTestHandler(t, &fakeBackend{}), request{method: "DELETE", target: "/v1/networks/a.b-c?project=p1", token: testToken}),
		http.StatusOK, `{"control_plane_binding_removed":false,"left":true,"network":"a.b-c"}`)

	// Only remove_binding=true asks for the binding to be deleted.
	backend = &fakeBackend{}
	do(newTestHandler(t, backend), request{method: "DELETE", target: "/v1/networks/staging-vpc?project=p1&remove_binding=true", token: testToken})
	if len(backend.calls) != 1 || backend.calls[0] != "leave p1 staging-vpc remove-binding" {
		t.Errorf("leave with remove_binding: calls = %v", backend.calls)
	}
	// A leave that kept the binding it was asked to remove says why.
	backend = &fakeBackend{left: LeaveResult{BindingNotRemoved: "the project is not connected", IntentCleared: true}}
	expect(t, do(newTestHandler(t, backend), request{method: "DELETE", target: "/v1/networks/staging-vpc?project=p1&remove_binding=true", token: testToken}),
		http.StatusOK, `{"control_plane_binding_not_removed_reason":"the project is not connected","control_plane_binding_removed":false,"left":true,"network":"staging-vpc","persistent_intent_cleared":true}`)
	backend = &fakeBackend{}
	if recorder := do(newTestHandler(t, backend), request{method: "DELETE", target: "/v1/networks/staging-vpc?project=p1&remove_binding=yes", token: testToken}); recorder.Code != http.StatusBadRequest || len(backend.calls) != 0 {
		t.Errorf("remove_binding=yes: %d, calls %v", recorder.Code, backend.calls)
	}

	// A plain leave that kept a binding says so; the field is left out
	// when false, as above.
	backend = &fakeBackend{left: LeaveResult{BindingKept: true, IntentCleared: true}}
	expect(t, do(newTestHandler(t, backend), request{method: "DELETE", target: "/v1/networks/staging-vpc?project=p1", token: testToken}),
		http.StatusOK, `{"control_plane_binding_removed":false,"control_plane_binding_kept":true,"left":true,"network":"staging-vpc","persistent_intent_cleared":true}`)

	// A network named "prepare" is still a network to leave, as in axum.
	expect(t, do(newTestHandler(t, &fakeBackend{}), request{method: "DELETE", target: "/v1/networks/prepare?project=p1", token: testToken}),
		http.StatusOK, `{"control_plane_binding_removed":false,"left":true,"network":"prepare"}`)
}

func TestAuthentication(t *testing.T) {
	// Every route but health needs the setup token.
	routes := []request{
		{method: "GET", target: "/v1/status?project=p1"},
		{method: "POST", target: "/v1/up", body: `{"project":"p1"}`},
		{method: "POST", target: "/v1/down?project=p1"},
		{method: "POST", target: "/v1/networks?project=p1", body: `{"network":"n"}`},
		{method: "POST", target: "/v1/networks/n/setup?project=p1"},
		{method: "DELETE", target: "/v1/networks/n?project=p1"},
		{method: "POST", target: "/v1/networks/prepare?project=p1", body: `{}`},
		{method: "POST", target: "/v1/services?project=p1", body: `{}`},
	}
	for token, want := range map[string]string{
		"":                       `{"code":null,"error":"bearer token required"}`,
		"nodot":                  `{"code":null,"error":"invalid bearer token"}`,
		"otherid.tokensecret":    `{"code":null,"error":"invalid bearer token"}`,
		"tokenid.wrong":          `{"code":null,"error":"invalid, revoked, or expired bearer token"}`,
		"tokenid.tokensecret.x":  `{"code":null,"error":"invalid, revoked, or expired bearer token"}`,
		"tokenid.tokensecret\tx": `{"code":null,"error":"invalid, revoked, or expired bearer token"}`,
	} {
		for _, r := range routes {
			backend := &fakeBackend{}
			r.token = token
			expect(t, do(newTestHandler(t, backend), r), http.StatusUnauthorized, want)
			if len(backend.calls) != 0 {
				t.Errorf("%s %s reached the backend with token %q", r.method, r.target, token)
			}
		}
	}

	// The scheme is "Bearer" exactly, as strip_prefix requires.
	req := httptest.NewRequest("GET", "/v1/status?project=p1", nil)
	req.Header.Set("Authorization", "bearer "+testToken)
	recorder := httptest.NewRecorder()
	newTestHandler(t, &fakeBackend{}).ServeHTTP(recorder, req)
	expect(t, recorder, http.StatusUnauthorized, `{"code":null,"error":"bearer token required"}`)
}

func TestNewHandlerRejectsBadInput(t *testing.T) {
	if _, err := NewHandler(nil, Options{Token: testToken}); err == nil {
		t.Error("a nil backend was accepted")
	}
	for _, token := range []string{"", "nodot", ".secret", "id.", "id.sec ret"} {
		if _, err := NewHandler(&fakeBackend{}, Options{Token: token}); err == nil {
			t.Errorf("token %q was accepted", token)
		}
	}
}

func TestProjectQuery(t *testing.T) {
	for target, want := range map[string]string{
		"/v1/status":                   `{"code":null,"error":"Failed to deserialize query string: missing field ` + "`project`" + `"}`,
		"/v1/status?other=1":           `{"code":null,"error":"Failed to deserialize query string: missing field ` + "`project`" + `"}`,
		"/v1/status?project=":          `{"code":null,"error":"invalid project: project ID must not be empty"}`,
		"/v1/status?project=..":        `{"code":null,"error":"invalid project: project ID must not be '..'"}`,
		"/v1/status?project=.":         `{"code":null,"error":"invalid project: project ID must not be '.'"}`,
		"/v1/status?project=%2Fetc":    `{"code":null,"error":"invalid project: project ID must not be absolute"}`,
		"/v1/status?project=a%5Cb":     `{"code":null,"error":"invalid project: project ID must not contain '/' or '\\'"}`,
		"/v1/status?project=c:x":       `{"code":null,"error":"invalid project: project ID must not contain ':'"}`,
		"/v1/status?project=p.":        `{"code":null,"error":"invalid project: project ID must not end in a dot or space"}`,
		"/v1/status?project=com1.txt":  `{"code":null,"error":"invalid project: project ID must not use reserved Windows device name 'com1'"}`,
		"/v1/status?project=NUL":       `{"code":null,"error":"invalid project: project ID must not use reserved Windows device name 'NUL'"}`,
		"/v1/status?project=a%00b":     `{"code":null,"error":"invalid project: project ID must not contain NUL (at byte 1)"}`,
		"/v1/status?project=ab%0Ac":    `{"code":null,"error":"invalid project: project ID must not contain control characters (at byte 2)"}`,
		"/v1/down?project=a/b":         `{"code":null,"error":"invalid project: project ID must not contain '/' or '\\'"}`,
		"/v1/networks/n?project=..":    `{"code":null,"error":"invalid project: project ID must not be '..'"}`,
		"/v1/networks/n/setup":         `{"code":null,"error":"Failed to deserialize query string: missing field ` + "`project`" + `"}`,
		"/v1/networks?project=a%2F..b": `{"code":null,"error":"invalid project: project ID must not contain '/' or '\\'"}`,
	} {
		method := "POST"
		switch {
		case strings.HasPrefix(target, "/v1/status"):
			method = "GET"
		case strings.HasPrefix(target, "/v1/networks/n?"):
			method = "DELETE"
		}
		backend := &fakeBackend{}
		// The project is checked before the token, as the Rust daemon did.
		expect(t, do(newTestHandler(t, backend), request{method: method, target: target, body: ""}), http.StatusBadRequest, want)
		if len(backend.calls) != 0 {
			t.Errorf("%s reached the backend", target)
		}
	}
	for _, project := range []string{"p1", "my-project", "com10", "a.b", "pro ject"} {
		backend := &fakeBackend{}
		recorder := do(newTestHandler(t, backend), request{method: "GET", target: "/v1/status?project=" + strings.ReplaceAll(project, " ", "+"), token: testToken})
		if recorder.Code != 200 || len(backend.calls) != 1 || backend.calls[0] != "status "+project {
			t.Errorf("project %q: status %d, calls %v", project, recorder.Code, backend.calls)
		}
	}
}

func TestNetworkNames(t *testing.T) {
	// The Rust daemon's network name rules, applied by join and leave.
	const invalid = `{"code":null,"error":"Invalid network name"}`
	long := strings.Repeat("a", 64)
	for _, name := range []string{"", "UPPER", "-a", "a-", "a..b", ".a", "a.", "a_b", "a b", long, "a/b", "é"} {
		backend := &fakeBackend{}
		handler := newTestHandler(t, backend)
		body, _ := json.Marshal(map[string]string{"network": name})
		expect(t, do(handler, request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: string(body)}), http.StatusBadRequest, invalid)
		if len(backend.calls) != 0 {
			t.Errorf("join %q reached the backend", name)
		}
	}
	for _, segment := range []string{"UPPER", "-a", "a_b", "a%2Fb", "a%20b", "%2E%2E", long} {
		backend := &fakeBackend{}
		handler := newTestHandler(t, backend)
		expect(t, do(handler, request{method: "DELETE", target: "/v1/networks/" + segment + "?project=p1", token: testToken}), http.StatusBadRequest, invalid)
		expect(t, do(handler, request{method: "POST", target: "/v1/networks/" + segment + "/setup?project=p1", token: testToken}), http.StatusBadRequest, invalid)
		if len(backend.calls) != 0 {
			t.Errorf("segment %q reached the backend: %v", segment, backend.calls)
		}
	}
	// An escaped name is decoded, as the plugin escapes it with PathEscape.
	backend := &fakeBackend{}
	do(newTestHandler(t, backend), request{method: "DELETE", target: "/v1/networks/a%2Db?project=p1", token: testToken})
	if len(backend.calls) != 1 || backend.calls[0] != "leave p1 a-b" {
		t.Errorf("calls = %v", backend.calls)
	}
}

func TestMalformedBodies(t *testing.T) {
	const syntax = `{"code":null,"error":"Failed to parse the request body as JSON"}`
	missing := `{"code":null,"error":"Failed to deserialize the JSON body into the target type: missing field ` + "`network`" + `"}`
	for name, test := range map[string]struct {
		body, contentType string
		status            int
		want              string
	}{
		"empty":                {"", "application/json", 400, syntax},
		"not json":             {"network=x", "application/json", 400, syntax},
		"truncated":            {`{"network":"n"`, "application/json", 400, syntax},
		"trailing data":        {`{"network":"n"} {}`, "application/json", 400, syntax},
		"array":                {`["n"]`, "application/json", 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: body: invalid type, expected an object"}`},
		"null":                 {`null`, "application/json", 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: body: invalid type, expected an object"}`},
		"missing network":      {`{"interactive":true}`, "application/json", 422, missing},
		"wrong case":           {`{"Network":"n"}`, "application/json", 422, missing},
		"network not a string": {`{"network":7}`, "application/json", 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: network: invalid type, expected a string"}`},
		"network null":         {`{"network":null}`, "application/json", 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: network: invalid type, expected a string"}`},
		"interactive a string": {`{"network":"n","interactive":"yes"}`, "application/json", 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: interactive: invalid type, expected a boolean"}`},
		"interactive null":     {`{"network":"n","interactive":null}`, "application/json", 422, `{"code":null,"error":"Failed to deserialize the JSON body into the target type: interactive: invalid type, expected a boolean"}`},
		"no content type":      {`{"network":"n"}`, "-", 415, `{"code":null,"error":"Expected request with ` + "`Content-Type: application/json`" + `"}`},
		"form content type":    {`{"network":"n"}`, "application/x-www-form-urlencoded", 415, `{"code":null,"error":"Expected request with ` + "`Content-Type: application/json`" + `"}`},
	} {
		t.Run(name, func(t *testing.T) {
			backend := &fakeBackend{}
			req := httptest.NewRequest("POST", "/v1/networks?project=p1", strings.NewReader(test.body))
			if test.contentType != "-" {
				req.Header.Set("Content-Type", test.contentType)
			}
			req.Header.Set("Authorization", "Bearer "+testToken)
			recorder := httptest.NewRecorder()
			newTestHandler(t, backend).ServeHTTP(recorder, req)
			expect(t, recorder, test.status, test.want)
			if len(backend.calls) != 0 {
				t.Errorf("backend was called: %v", backend.calls)
			}
		})
	}

	// A charset parameter and a +json type are JSON, as axum accepts them.
	for _, contentType := range []string{"application/json; charset=utf-8", "application/vnd.datum+json"} {
		backend := &fakeBackend{}
		recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: `{"network":"n"}`, contentType: contentType})
		if recorder.Code != 200 || len(backend.calls) != 1 {
			t.Errorf("%s: status %d", contentType, recorder.Code)
		}
	}
}

func TestOversizedBody(t *testing.T) {
	const want = `{"code":null,"error":"Failed to buffer the request body: length limit exceeded"}`
	padding := strings.Repeat("a", maxBody)
	for _, r := range []request{
		{method: "POST", target: "/v1/networks?project=p1", body: `{"network":"n","pad":"` + padding + `"}`},
		{method: "POST", target: "/v1/up", body: `{"project":"p1","pad":"` + padding + `"}`},
	} {
		backend := &fakeBackend{}
		r.token = testToken
		expect(t, do(newTestHandler(t, backend), r), http.StatusRequestEntityTooLarge, want)
		if len(backend.calls) != 0 {
			t.Errorf("backend was called: %v", backend.calls)
		}
	}
	// A body of exactly the limit is read.
	body := `{"network":"n","pad":"` + strings.Repeat("a", maxBody-len(`{"network":"n","pad":""}`)) + `"}`
	backend := &fakeBackend{}
	if recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: body}); recorder.Code != 200 {
		t.Errorf("a %d byte body: status %d", len(body), recorder.Code)
	}
}

func TestRouting(t *testing.T) {
	for _, test := range []struct {
		method, target string
		status         int
		allow          string
	}{
		{"HEAD", "/v1/health", 200, ""},
		{"POST", "/v1/health", 405, "GET"},
		{"POST", "/v1/status?project=p1", 405, "GET"},
		{"GET", "/v1/up", 405, "POST"},
		{"GET", "/v1/down?project=p1", 405, "POST"},
		{"GET", "/v1/networks?project=p1", 405, "POST"},
		{"DELETE", "/v1/networks?project=p1", 405, "POST"},
		{"GET", "/v1/networks/n?project=p1", 405, "DELETE"},
		{"POST", "/v1/networks/n?project=p1", 405, "DELETE"},
		{"GET", "/v1/networks/n/setup?project=p1", 405, "POST"},
		{"GET", "/v1/networks/prepare?project=p1", 405, "POST,DELETE"},
		{"GET", "/v1/services", 405, "POST"},
		{"PUT", "/v1/tokens", 405, "GET,POST"},
		{"GET", "/", 404, ""},
		{"GET", "/v1", 404, ""},
		{"GET", "/v1/", 404, ""},
		{"GET", "/v2/health", 404, ""},
		{"GET", "/v1/health/", 404, ""},
		{"GET", "/v1/healthz", 404, ""},
		{"GET", "/v1//health", 404, ""},
		{"POST", "/v1/networks/", 404, ""},
		{"POST", "/v1/networks/n/setup/x", 404, ""},
		{"POST", "/v1/networks/n/other", 404, ""},
		{"POST", "/v1/services/a/b/c", 404, ""},
		{"POST", "/v1/services/a/other", 404, ""},
		{"GET", "/v1/unknown", 404, ""},
		{"GET", "/health", 404, ""},
	} {
		backend := &fakeBackend{}
		recorder := do(newTestHandler(t, backend), request{method: test.method, target: test.target, token: testToken})
		if recorder.Code != test.status {
			t.Errorf("%s %s: status %d, want %d", test.method, test.target, recorder.Code, test.status)
		}
		// The Rust daemon answered an unknown route or method with an empty
		// body, which the plugin's API client turns into the status text.
		if test.status != 200 && recorder.Body.Len() != 0 {
			t.Errorf("%s %s: body %q, want none", test.method, test.target, recorder.Body)
		}
		if got := recorder.Header().Get("Allow"); got != test.allow {
			t.Errorf("%s %s: Allow %q, want %q", test.method, test.target, got, test.allow)
		}
		if recorder.Header().Get("X-Request-Id") == "" {
			t.Errorf("%s %s: no request ID", test.method, test.target)
		}
		if len(backend.calls) != 0 {
			t.Errorf("%s %s reached the backend", test.method, test.target)
		}
	}
}

func TestOutOfScopeEndpoints(t *testing.T) {
	scope := func(feature string) string {
		return `{"code":"not_supported","error":"` + feature + ` is not supported by this daemon. It joins managed VPC networks only."}`
	}
	for _, test := range []struct{ method, target, want string }{
		{"POST", "/v1/networks/prepare?project=p1", `{"code":"not_supported","error":"Direct peer attachments are not supported by this daemon. Join a managed VPC network without --peer."}`},
		{"POST", "/v1/services?project=p1", scope("Sharing a service")},
		{"DELETE", "/v1/services/web?project=p1", scope("Sharing a service")},
		{"POST", "/v1/services/web/pause?project=p1", scope("Sharing a service")},
		{"POST", "/v1/services/web/resume?project=p1", scope("Sharing a service")},
		{"POST", "/v1/dials?project=p1", scope("Dialing a Connector")},
		{"DELETE", "/v1/dials/8080?project=p1", scope("Dialing a Connector")},
		{"POST", "/v1/ping?project=p1", scope("Pinging a Connector")},
		{"POST", "/v1/tokens?project=p1", scope("Minting daemon tokens")},
		{"GET", "/v1/tokens?project=p1", scope("Minting daemon tokens")},
		{"DELETE", "/v1/tokens/abc?project=p1", scope("Minting daemon tokens")},
		{"GET", "/v1/audit?project=p1", scope("The audit log")},
	} {
		backend := &fakeBackend{}
		expect(t, do(newTestHandler(t, backend), request{method: test.method, target: test.target, token: testToken, body: `{"anything":true}`}),
			http.StatusNotImplemented, test.want)
		if len(backend.calls) != 0 {
			t.Errorf("%s %s reached the backend", test.method, test.target)
		}
	}
}

func TestMutationsAreSerialized(t *testing.T) {
	backend := &fakeBackend{entered: make(chan struct{}), release: make(chan struct{})}
	handler := newTestHandler(t, backend)
	join := request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: `{"network":"n"}`}
	done := make(chan int, 2)
	for range 2 {
		go func() { done <- do(handler, join).Code }()
	}
	<-backend.entered

	// A read is not held up by the join in progress.
	backend2 := do(handler, request{method: "POST", target: "/v1/networks/n/setup?project=p1", token: testToken})
	if backend2.Code != 200 {
		t.Errorf("setup during a join: status %d", backend2.Code)
	}

	// A mutation whose caller gives up while waiting never reaches the
	// backend.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest("DELETE", "/v1/networks/n?project=p1", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+testToken)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	expect(t, recorder, http.StatusServiceUnavailable, `{"code":null,"error":"The request was cancelled while another change was in progress"}`)

	backend.release <- struct{}{}
	<-backend.entered
	backend.release <- struct{}{}
	for range 2 {
		if code := <-done; code != 200 {
			t.Errorf("join status %d", code)
		}
	}
	if backend.overlapped.Load() {
		t.Error("two joins ran in the backend at once")
	}
}

// The Go daemon adds two members the Rust daemon does not send. Both are
// left out when empty, so the Rust shapes above are unchanged, and the
// plugin ignores members it does not know.
func TestGoDaemonAdditions(t *testing.T) {
	const approval = `{"version":1,"allowed_uid":1000,"networks":[{"interface_name":"dc0102030405","address_prefixes":["fd20:db8:4c::6:0:0/96"],"routes":["fd20:db8:4c::/48"],"mtu":1280}]}`
	plan := managedPlan()
	plan.HelperApproval = json.RawMessage(approval)
	recorder := do(newTestHandler(t, &fakeBackend{plan: plan}), request{method: "POST", target: "/v1/networks/staging-vpc/setup?project=p1", token: testToken})
	var body struct {
		HelperApproval json.RawMessage `json:"helper_approval"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || string(body.HelperApproval) != approval {
		t.Errorf("helper_approval = %s (%v), want %s", body.HelperApproval, err, approval)
	}

	joined := connectedNetwork()
	joined.Warnings = []string{"private DNS is not set up"}
	recorder = do(newTestHandler(t, &fakeBackend{joined: joined}), request{
		method: "POST", target: "/v1/networks?project=p1", token: testToken,
		body: `{"network":"staging-vpc"}`, contentType: "application/json",
	})
	if recorder.Code != http.StatusOK || !strings.HasSuffix(recorder.Body.String(), `,"warnings":["private DNS is not set up"]}`) {
		t.Errorf("join with a warning: %d %s", recorder.Code, recorder.Body)
	}
}

func TestSiteStatusShape(t *testing.T) {
	// A site router's attachment carries the Rust daemon's site fields, after
	// the others, and site_counters.
	network := connectedNetwork()
	network.Site = &SiteStatus{
		InterfaceName:     "ds0102030405",
		ForwardedNetworks: []string{"192.168.1.0/24"},
		Counters:          SiteCounters{ToHost: 1, ToLAN: 2, FromLAN: 3, ToSite: 4, FromSite: 5, Dropped: 6, SiteDropped: 7, NATFlows: 8},
	}
	recorder := do(newTestHandler(t, &fakeBackend{joined: network}), request{
		method: "POST", target: "/v1/networks?project=p1", token: testToken,
		body: `{"network":"staging-vpc"}`, contentType: "application/json",
	})
	want := strings.TrimSuffix(connectedNetworkJSON, "}") +
		`,"forwarded_networks":["192.168.1.0/24"],"forwarder_packets_dropped":6,` +
		`"site_counters":{"to_host":1,"to_lan":2,"from_lan":3,"to_site":4,"from_site":5,"dropped":6,"site_dropped":7,"nat_flows":8},` +
		`"site_error":null,"site_interface_name":"ds0102030405","site_networks":[],"site_packets_dropped":7}`
	expect(t, recorder, http.StatusOK, want)

	// Site routing that failed to open has no interface and says why.
	network.Site = &SiteStatus{Error: "no administrator approved site routing"}
	recorder = do(newTestHandler(t, &fakeBackend{joined: network}), request{
		method: "POST", target: "/v1/networks?project=p1", token: testToken,
		body: `{"network":"staging-vpc"}`, contentType: "application/json",
	})
	if !strings.HasSuffix(recorder.Body.String(), `,"forwarded_networks":[],"forwarder_packets_dropped":0,`+
		`"site_counters":{"to_host":0,"to_lan":0,"from_lan":0,"to_site":0,"from_site":0,"dropped":0,"site_dropped":0,"nat_flows":0},`+
		`"site_error":"no administrator approved site routing","site_interface_name":null,"site_networks":[],"site_packets_dropped":0}`) {
		t.Errorf("failed site: %s", recorder.Body)
	}
}

func TestSetupPlanWithSiteApproval(t *testing.T) {
	plan := managedPlan()
	plan.SiteApproval = &InterfaceApproval{
		InterfaceName:   "ds0102030405",
		AssignedAddress: netip.MustParsePrefix("192.0.0.2/32"),
		PeerAddress:     netip.MustParsePrefix("192.0.0.1/32"),
		MTU:             1260,
		Routes:          []netip.Prefix{netip.MustParsePrefix("10.0.5.0/24")},
		AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
	}
	recorder := do(newTestHandler(t, &fakeBackend{plan: plan}), request{method: "POST", target: "/v1/networks/staging-vpc/setup?project=p1", token: testToken})
	const site = `{"interface_name":"ds0102030405","assigned_address":"192.0.0.2/32","peer_address":"192.0.0.1/32","mtu":1260,"routes":["10.0.5.0/24"],"advertise_routes":["192.168.1.0/24"]}`
	expect(t, recorder, http.StatusOK,
		`{"approval_action":"install","approval_changes":[],"binding":{"advertise_routes":[],"assigned_address":"fd20:db8:4c::6:0:1/128","interface_name":"dc0102030405","mtu":1280,"peer_address":"fd20:db8:4c::6:0:0/128","routes":["fd20:db8:4c::/48","fd53::53/128"]},"gateway_location":"us-central-1","gateway_resource":"gw-1","helper_config":{"allowed_uid":1000,"approvals":[`+
			site+`],"managed_policy":`+
			managedPolicyJSON+`},"helper_socket":"/var/lib/datum-connect-network-1000/helper.sock","managed_approval":`+
			managedApprovalJSON+`,"managed_gateway":true,"network":"staging-vpc","site_approval":`+site+`}`)
}

// A join may name the Location to create a gateway in, which is the user's
// consent to create it.
func TestJoinCarriesTheGatewayLocation(t *testing.T) {
	backend := &fakeBackend{joined: connectedNetwork()}
	recorder := do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken,
		body: `{"network":"staging-vpc","gateway_location":"loc-a"}`})
	expect(t, recorder, http.StatusOK, connectedNetworkJSON)
	if backend.location != "loc-a" {
		t.Errorf("join location = %q", backend.location)
	}
	backend = &fakeBackend{joined: connectedNetwork()}
	do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: `{"network":"staging-vpc"}`})
	if backend.location != "" {
		t.Errorf("a join without a location sent %q", backend.location)
	}
	backend = &fakeBackend{}
	recorder = do(newTestHandler(t, backend), request{method: "POST", target: "/v1/networks?project=p1", token: testToken,
		body: `{"network":"staging-vpc","gateway_location":"Loc_A"}`})
	expect(t, recorder, http.StatusBadRequest, `{"code":"gateway_location_not_found","error":"Invalid gateway location name"}`)
	if len(backend.calls) != 0 {
		t.Errorf("an invalid location reached the backend: %v", backend.calls)
	}
}

// The coded errors that carry details send them as "details"; an error
// without any has no such member.
func TestErrorDetails(t *testing.T) {
	setup := NewError(http.StatusConflict, CodeGatewaySetupRequired, "No gateway.")
	setup.Details = &GatewaySetupDetails{Network: "net-a", Locations: []GatewayLocation{
		{Name: "loc-a", Region: "region-one", City: "Example City", CityCode: "eca", CountryCode: "aa", Latitude: "1.5", Longitude: "2.5"},
		{Name: "loc-b", Region: "region-two"},
	}}
	recorder := do(newTestHandler(t, &fakeBackend{err: setup}), request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: `{"network":"net-a"}`})
	expect(t, recorder, http.StatusConflict, `{"code":"gateway_setup_required","error":"No gateway.","details":{"network":"net-a","locations":[`+
		`{"name":"loc-a","region":"region-one","city":"Example City","city_code":"eca","country_code":"aa","latitude":"1.5","longitude":"2.5"},`+
		`{"name":"loc-b","region":"region-two"}]}}`)

	provisioning := NewError(http.StatusServiceUnavailable, CodeGatewayProvisioning, "Still being set up.")
	provisioning.Details = &GatewayProvisioningDetails{Network: "net-a", Gateway: "gw-new"}
	recorder = do(newTestHandler(t, &fakeBackend{err: provisioning}), request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: `{"network":"net-a"}`})
	expect(t, recorder, http.StatusServiceUnavailable, `{"code":"gateway_provisioning","error":"Still being set up.","details":{"network":"net-a","gateway":"gw-new"}}`)

	recorder = do(newTestHandler(t, &fakeBackend{err: NewError(http.StatusConflict, CodeGatewayRequired, "Choose one.")}), request{method: "POST", target: "/v1/networks?project=p1", token: testToken, body: `{"network":"net-a"}`})
	expect(t, recorder, http.StatusConflict, `{"code":"gateway_required","error":"Choose one."}`)
}
