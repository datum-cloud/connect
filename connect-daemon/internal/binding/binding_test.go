package binding

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

const (
	testProject   = "proj-1"
	testNetwork   = "staging-vpc"
	testConnector = "macbook"
	testBinding   = "binding-431e95b98fac3da2"

	controlPlane = "/apis/resourcemanager.miloapis.com/v1alpha1/projects/" + testProject + "/control-plane"
	connectBase  = controlPlane + "/apis/connect.datumapis.com/v1alpha1/namespaces/default/"
)

// fakeTokens hands out tokens[0], then the next one after each Invalidate.
type fakeTokens struct {
	mu           sync.Mutex
	tokens       []string
	index        int
	invalidated  int
	err          error
	tokenFetches int
}

func (f *fakeTokens) Token(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenFetches++
	if f.err != nil {
		return "", f.err
	}
	return f.tokens[min(f.index, len(f.tokens)-1)], nil
}

func (f *fakeTokens) Invalidate() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.invalidated++
	f.index++
}

// fakeAPI is a project control plane that serves Connect resources.
type fakeAPI struct {
	t *testing.T

	mu sync.Mutex
	// accept is the bearer token the API takes. Any other gets a 401 whose
	// body echoes the Authorization header, as a hostile server might.
	accept string
	// status, when not zero, is returned for every authorized request.
	status int
	// objects maps "plural/name", or "plural" for a list, to its JSON.
	objects  map[string]any
	requests []string
}

func newFakeAPI(t *testing.T) (*fakeAPI, *httptest.Server) {
	api := &fakeAPI{t: t, accept: "token-1", objects: map[string]any{}}
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	return api, server
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	authorization := r.Header.Get("Authorization")
	if authorization != "Bearer "+f.accept {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"message":"bad credential %s"}`, authorization)
		return
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
		fmt.Fprintf(w, `{"message":"refused %s"}`, authorization)
		return
	}
	key, ok := strings.CutPrefix(r.URL.Path, connectBase)
	object, found := f.objects[key]
	if !ok || !found || r.Method != http.MethodGet {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if raw, isRaw := object.(string); isRaw {
		fmt.Fprint(w, raw)
		return
	}
	if err := json.NewEncoder(w).Encode(object); err != nil {
		f.t.Errorf("encode %s: %v", key, err)
	}
}

func (f *fakeAPI) set(key string, object any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if object == nil {
		delete(f.objects, key)
		return
	}
	f.objects[key] = object
}

func (f *fakeAPI) setStatus(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
}

func (f *fakeAPI) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// object is a JSON object under construction.
type object = map[string]any

// readyBinding returns a Ready binding as the controller publishes it in
// demand mode. Each edit changes it before it is returned.
func readyBinding(edits ...func(binding object)) object {
	binding := object{
		"metadata": object{"name": testBinding, "generation": 3},
		"spec":     object{"networkRef": testNetwork, "gatewayRef": "gw-1", "connectorRef": testConnector},
		"status": object{
			"observedGeneration":      3,
			"selectedPlacementRef":    "gw-1-us-central-1",
			"location":                "region-one",
			"effectivePolicyRevision": "rev-7",
			"conditions": []any{object{
				"type": "Ready", "status": "True", "reason": "Authorized", "observedGeneration": 3,
				"message": "the gateway accepts this Connector's key for the network",
			}},
			"networkPlan": object{
				"expectedPrefix":      "fd20:db8:4c:0:6::/96",
				"destinationPrefixes": []any{"fd53::53/128", "fd20:db8:4c::/48"},
				"mtu":                 1280,
				"resolverIntent": object{
					"project": testProject, "network": testNetwork, "binding": testBinding,
					"policyRevision": "rev-7", "vpcSelector": "ns-example/default-us-central-1",
					"authority": "gw-example.connect.datum.net", "host": "fd53::53/128", "suffix": "internal.example",
				},
			},
			"transport": object{
				"type": TransportType, "authority": "gw-example.connect.datum.net",
				"vpcSelector": "ns-example/default-us-central-1", "transports": []any{"h3", "h2"},
			},
		},
	}
	for _, edit := range edits {
		edit(binding)
	}
	return binding
}

func status(binding object) object      { return binding["status"].(object) }
func networkPlan(binding object) object { return status(binding)["networkPlan"].(object) }
func transport(binding object) object   { return status(binding)["transport"].(object) }

func setConditions(conditions ...object) func(object) {
	return func(binding object) {
		list := make([]any, len(conditions))
		for i, c := range conditions {
			list[i] = c
		}
		status(binding)["conditions"] = list
	}
}

func newResolver(t *testing.T, server *httptest.Server, tokens TokenSource, edit func(*Config)) *Resolver {
	t.Helper()
	cfg := Config{APIURL: server.URL, Project: testProject, Connector: testConnector, Tokens: tokens,
		Logger: slog.New(slog.DiscardHandler)}
	if edit != nil {
		edit(&cfg)
	}
	resolver, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return resolver
}

func prefixes(texts ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(texts))
	for i, text := range texts {
		out[i] = netip.MustParsePrefix(text)
	}
	return out
}

func TestName(t *testing.T) {
	tests := []struct {
		network, connector, want string
	}{
		{"staging-vpc", "macbook", "binding-431e95b98fac3da2"},
		{"net-a", "alice-laptop", "binding-62764226219d7d83"},
	}
	for _, tt := range tests {
		if got := Name(tt.network, tt.connector); got != tt.want {
			t.Errorf("Name(%q, %q) = %q, want %q", tt.network, tt.connector, got, tt.want)
		}
	}
	if Name("a", "bc") == Name("ab", "c") {
		t.Error("the separator must keep network and connector apart")
	}
}

func TestConnectorName(t *testing.T) {
	key := ed25519.PublicKey(bytes.Repeat([]byte{0xab}, ed25519.PublicKeySize))
	if got, want := ConnectorName(key), "connect-"+strings.Repeat("ab", 20); got != want {
		t.Errorf("ConnectorName = %q, want %q", got, want)
	}
	key = make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := range key {
		key[i] = byte(i)
	}
	if got, want := ConnectorName(key), "connect-000102030405060708090a0b0c0d0e0f10111213"; got != want {
		t.Errorf("ConnectorName = %q, want %q", got, want)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	tokens := &fakeTokens{tokens: []string{"token-1"}}
	good := Config{APIURL: "https://api.example.com", Project: testProject, Connector: testConnector, Tokens: tokens}
	if _, err := New(good); err != nil {
		t.Fatalf("New(good): %v", err)
	}
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"http off loopback", func(c *Config) { c.APIURL = "http://api.example.com" }},
		{"credentials in URL", func(c *Config) { c.APIURL = "https://user:hunter2@api.example.com" }},
		{"query in URL", func(c *Config) { c.APIURL = "https://api.example.com?token=hunter2" }},
		{"not a URL", func(c *Config) { c.APIURL = "api.example.com" }},
		{"empty project", func(c *Config) { c.Project = "" }},
		{"project path traversal", func(c *Config) { c.Project = "../other" }},
		{"bad connector name", func(c *Config) { c.Connector = "Mac/Book" }},
		{"no token source", func(c *Config) { c.Tokens = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := good
			tt.edit(&cfg)
			_, err := New(cfg)
			if err == nil {
				t.Fatal("New accepted the config")
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("the error quotes the URL's secret: %v", err)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	api, server := newFakeAPI(t)
	api.set("connectnetworkbindings/"+testBinding, readyBinding())
	resolver := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil)

	plan, err := resolver.Resolve(t.Context(), testNetwork)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	want := Plan{
		Network:        testNetwork,
		Connector:      testConnector,
		Binding:        testBinding,
		Gateway:        "gw-1",
		Placement:      "gw-1-us-central-1",
		Location:       "region-one",
		PolicyRevision: "rev-7",
		Authority:      "gw-example.connect.datum.net",
		VPC:            "ns-example/default-us-central-1",
		Transports:     []string{"h3", "h2"},
		AllowedAddress: netip.MustParsePrefix("fd20:db8:4c:0:6::/96"),
		AllowedRoutes:  prefixes("fd20:db8:4c::/48", "fd53::53/128"),
		MTU:            1280,
		DNS:            &DNS{Resolver: netip.MustParseAddr("fd53::53"), Domains: []string{"internal.example"}},
	}
	if !plan.Equal(want) {
		t.Errorf("Resolve returned\n%+v\nwant\n%+v", plan, want)
	}
	if got, want := api.requests, []string{"GET " + connectBase + "connectnetworkbindings/" + testBinding}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

// A binding an administrator created under another name is the
// Connector's binding when its connectorRef and networkRef say so. One of
// another Connector never is, and two of this one are refused by name.
func TestResolveFindsTheBindingByItsFields(t *testing.T) {
	renamed := func(name, connector string) object {
		return readyBinding(func(b object) {
			b["metadata"].(object)["name"] = name
			b["spec"].(object)["connectorRef"] = connector
		})
	}
	t.Run("another name", func(t *testing.T) {
		api, server := newFakeAPI(t)
		api.set("connectnetworkbindings", object{"items": []any{renamed("chosen-by-admin", testConnector), renamed("routers", "router")}})
		api.set("connectnetworkbindings/chosen-by-admin", renamed("chosen-by-admin", testConnector))
		resolver := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil)
		plan, err := resolver.Resolve(t.Context(), testNetwork)
		if err != nil || plan.Binding != "chosen-by-admin" || plan.Gateway != "gw-1" {
			t.Fatalf("Resolve = %+v, %v", plan, err)
		}
		// The next read goes to the name found, without a list.
		before := api.requestCount()
		if _, err := resolver.Resolve(t.Context(), testNetwork); err != nil {
			t.Fatal(err)
		}
		if got := api.requests[before:]; len(got) != 1 || got[0] != "GET "+connectBase+"connectnetworkbindings/chosen-by-admin" {
			t.Errorf("second Resolve asked %q", got)
		}
	})
	t.Run("another Connector's under another name", func(t *testing.T) {
		api, server := newFakeAPI(t)
		api.set("connectnetworkbindings", object{"items": []any{renamed("routers", "router")}})
		_, err := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil).Resolve(t.Context(), testNetwork)
		if !errors.Is(err, ErrBindingNotFound) {
			t.Errorf("Resolve = %v, want no binding", err)
		}
	})
	t.Run("two of this Connector", func(t *testing.T) {
		api, server := newFakeAPI(t)
		api.set("connectnetworkbindings", object{"items": []any{renamed("b-two", testConnector), renamed("a-one", testConnector)}})
		_, err := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil).Resolve(t.Context(), testNetwork)
		var duplicate *DuplicateBindingError
		if !errors.As(err, &duplicate) || !errors.Is(err, ErrNotOwned) || strings.Join(duplicate.Bindings, ",") != "a-one,b-two" {
			t.Errorf("Resolve = %v", err)
		}
	})
}

func TestResolveDNS(t *testing.T) {
	intent := func(binding object) object { return networkPlan(binding)["resolverIntent"].(object) }
	tests := []struct {
		name    string
		edit    func(object)
		wantDNS bool
	}{
		{"published resolver", func(object) {}, true},
		{"no resolver intent", func(b object) { delete(networkPlan(b), "resolverIntent") }, false},
		{"scoped to another binding", func(b object) { intent(b)["binding"] = "binding-other" }, false},
		{"scoped to another authority", func(b object) { intent(b)["authority"] = "other.example" }, false},
		{"scoped to another VPC", func(b object) { intent(b)["vpcSelector"] = "ns/other" }, false},
		{"scoped to another revision", func(b object) { intent(b)["policyRevision"] = "rev-6" }, false},
		{"host is not a /128", func(b object) { intent(b)["host"] = "fd53::/64" }, false},
		{"host is not routed", func(b object) { intent(b)["host"] = "fd54::53/128" }, false},
		{"host is loopback", func(b object) {
			intent(b)["host"] = "::1/128"
			networkPlan(b)["destinationPrefixes"] = []any{"::1/128", "fd20:db8:4c::/48"}
		}, false},
		{"bad suffix", func(b object) { intent(b)["suffix"] = "Internal_Example" }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, server := newFakeAPI(t)
			api.set("connectnetworkbindings/"+testBinding, readyBinding(tt.edit))
			plan, err := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil).Resolve(t.Context(), testNetwork)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got := plan.DNS != nil; got != tt.wantDNS {
				t.Errorf("DNS present = %v, want %v", got, tt.wantDNS)
			}
		})
	}
}

func TestResolveErrors(t *testing.T) {
	managed := func(name, network string) object {
		return object{"metadata": object{"name": name}, "spec": object{"contractVersion": "managed-network-v1", "networkRef": network}}
	}
	defaultGateway := func(name, value string) object {
		g := managed(name, testNetwork)
		g["metadata"].(object)["labels"] = object{DefaultGatewayLabel: value}
		return g
	}
	type check func(t *testing.T, err error)
	is := func(target error) check {
		return func(t *testing.T, err error) {
			if !errors.Is(err, target) {
				t.Errorf("error %q does not match %q", err, target)
			}
		}
	}
	notReady := func(want NotReadyError) check {
		return func(t *testing.T, err error) {
			var got *NotReadyError
			if !errors.As(err, &got) {
				t.Fatalf("error %q is not a NotReadyError", err)
			}
			want.Binding = testBinding
			if *got != want {
				t.Errorf("NotReadyError = %+v, want %+v", *got, want)
			}
		}
	}
	tests := []struct {
		name   string
		setup  func(api *fakeAPI)
		checks []check
	}{
		{
			name:   "binding not found",
			setup:  func(*fakeAPI) {},
			checks: []check{is(ErrBindingNotFound)},
		},
		{
			name: "binding not found with one gateway",
			setup: func(api *fakeAPI) {
				api.set("connectgateways", object{"items": []any{managed("gw-1", testNetwork)}})
			},
			checks: []check{is(ErrBindingNotFound), func(t *testing.T, err error) {
				var ambiguous *AmbiguousGatewayError
				if errors.As(err, &ambiguous) {
					t.Errorf("one gateway is not ambiguous: %v", err)
				}
			}},
		},
		{
			// A gateway that names no network cannot serve one, so it does
			// not make the only gateway for the network ambiguous.
			name: "binding not found beside a gateway with no network",
			setup: func(api *fakeAPI) {
				api.set("connectgateways", object{"items": []any{managed("gw-1", testNetwork), managed("gw-no-network", "")}})
			},
			checks: []check{is(ErrBindingNotFound), func(t *testing.T, err error) {
				var ambiguous *AmbiguousGatewayError
				if errors.As(err, &ambiguous) {
					t.Errorf("a gateway with no network made the choice ambiguous: %v", err)
				}
			}},
		},
		{
			name: "ambiguous gateway",
			setup: func(api *fakeAPI) {
				api.set("connectgateways", object{"items": []any{
					managed("gw-b", testNetwork),
					managed("gw-a", testNetwork),
					managed("gw-no-network", ""),
					managed("gw-other-network", "other-vpc"),
					object{"metadata": object{"name": "gw-legacy"}, "spec": object{"contractVersion": "legacy-v1", "networkRef": testNetwork}},
				}})
			},
			checks: []check{is(ErrBindingNotFound), func(t *testing.T, err error) {
				var ambiguous *AmbiguousGatewayError
				if !errors.As(err, &ambiguous) {
					t.Fatalf("error %q is not an AmbiguousGatewayError", err)
				}
				if got := strings.Join(ambiguous.Gateways, ","); got != "gw-a,gw-b" || ambiguous.Network != testNetwork {
					t.Errorf("AmbiguousGatewayError = %+v", *ambiguous)
				}
			}},
		},
		{
			// A join picks the one default, so its absence is a plain
			// missing binding.
			name: "binding not found with one default among several",
			setup: func(api *fakeAPI) {
				api.set("connectgateways", object{"items": []any{managed("gw-a", testNetwork), defaultGateway("gw-b", "true")}})
			},
			checks: []check{is(ErrBindingNotFound), func(t *testing.T, err error) {
				var ambiguous *AmbiguousGatewayError
				if errors.As(err, &ambiguous) {
					t.Errorf("one default is not ambiguous: %v", err)
				}
			}},
		},
		{
			name: "several defaults",
			setup: func(api *fakeAPI) {
				api.set("connectgateways", object{"items": []any{
					defaultGateway("gw-c", "true"), defaultGateway("gw-b", "true"), defaultGateway("gw-a", "yes"),
				}})
			},
			checks: []check{is(ErrBindingNotFound), func(t *testing.T, err error) {
				var ambiguous *AmbiguousGatewayError
				if !errors.As(err, &ambiguous) {
					t.Fatalf("error %q is not an AmbiguousGatewayError", err)
				}
				if got := strings.Join(ambiguous.Defaults, ","); got != "gw-b,gw-c" || strings.Join(ambiguous.Gateways, ",") != "gw-a,gw-b,gw-c" {
					t.Errorf("AmbiguousGatewayError = %+v", *ambiguous)
				}
			}},
		},
		{
			name: "not authorized",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(setConditions(object{
					"type": "Ready", "status": "False", "reason": "PolicyDenied", "observedGeneration": 3,
					"message": "no applicable connection policy grants access",
				})))
			},
			checks: []check{notReady(NotReadyError{Condition: "Ready", Status: "False", Reason: "PolicyDenied",
				Message: "no applicable connection policy grants access"})},
		},
		{
			name: "ready for an earlier generation",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(setConditions(object{
					"type": "Ready", "status": "True", "reason": "Authorized", "observedGeneration": 2,
				})))
			},
			checks: []check{notReady(NotReadyError{Condition: "Ready", Status: "True", Reason: "Authorized", Stale: true})},
		},
		{
			name: "no condition yet",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(setConditions()))
			},
			checks: []check{notReady(NotReadyError{})},
		},
		{
			name: "rejected under Accepted",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(setConditions(object{
					"type": "Accepted", "status": "False", "reason": "GatewayProvisioning", "observedGeneration": 3,
				})))
			},
			checks: []check{notReady(NotReadyError{Condition: "Accepted", Status: "False", Reason: "GatewayProvisioning"})},
		},
		{
			name: "another Connector's binding",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) {
					b["spec"].(object)["connectorRef"] = "router"
				}))
			},
			checks: []check{is(ErrNotOwned)},
		},
		{
			name: "another network's binding",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) {
					b["spec"].(object)["networkRef"] = "other-vpc"
				}))
			},
			checks: []check{is(ErrNotOwned)},
		},
		{
			name: "no transport published",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { status(b)["transport"] = nil }))
			},
			checks: []check{is(ErrUnsupported)},
		},
		{
			name: "no network plan",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { delete(status(b), "networkPlan") }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "no policy revision",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { delete(status(b), "effectivePolicyRevision") }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "unknown transport type",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { transport(b)["type"] = "masque.connect.datum.net/v2" }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "h2 before h3",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { transport(b)["transports"] = []any{"h2", "h3"} }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "IPv6 literal authority",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { transport(b)["authority"] = "[2001:db8::1]:443" }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "empty VPC selector",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { transport(b)["vpcSelector"] = "" }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "assigned prefix is not a /96",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { networkPlan(b)["expectedPrefix"] = "fd20:db8:4c::/64" }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "wrong MTU",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { networkPlan(b)["mtu"] = 1400 }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "default route",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { networkPlan(b)["destinationPrefixes"] = []any{"::/0"} }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name: "IPv4 route",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, readyBinding(func(b object) { networkPlan(b)["destinationPrefixes"] = []any{"10.0.0.0/8"} }))
			},
			checks: []check{is(ErrInvalidStatus)},
		},
		{
			name:  "forbidden",
			setup: func(api *fakeAPI) { api.setStatus(http.StatusForbidden) },
			checks: []check{is(ErrRefused), func(t *testing.T, err error) {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
					t.Errorf("error %q is not a 403 APIError", err)
				}
			}},
		},
		{
			name:  "server error",
			setup: func(api *fakeAPI) { api.setStatus(http.StatusInternalServerError) },
			checks: []check{func(t *testing.T, err error) {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.Status != http.StatusInternalServerError {
					t.Errorf("error %q is not a 500 APIError", err)
				}
				if definitive(err) {
					t.Errorf("a server error must not count as the control plane's answer: %v", err)
				}
			}},
		},
		{
			name: "response is not JSON",
			setup: func(api *fakeAPI) {
				api.set("connectnetworkbindings/"+testBinding, "<html>token-1</html>")
			},
			checks: []check{func(t *testing.T, err error) {
				if definitive(err) {
					t.Errorf("a garbled response must not count as the control plane's answer: %v", err)
				}
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, server := newFakeAPI(t)
			tt.setup(api)
			_, err := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil).Resolve(t.Context(), testNetwork)
			if err == nil {
				t.Fatal("Resolve succeeded")
			}
			for _, check := range tt.checks {
				check(t, err)
			}
			if strings.Contains(err.Error(), "token-1") {
				t.Errorf("the error holds the token: %v", err)
			}
		})
	}
}

func TestResolveRejectsBadNetworkName(t *testing.T) {
	api, server := newFakeAPI(t)
	resolver := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil)
	for _, network := range []string{"", "../other", "a/b", "Staging", "a?x=y"} {
		if _, err := resolver.Resolve(t.Context(), network); err == nil {
			t.Errorf("Resolve(%q) succeeded", network)
		}
	}
	if n := api.requestCount(); n != 0 {
		t.Errorf("a bad name reached the API %d times", n)
	}
}

func TestTokenRefreshOn401(t *testing.T) {
	tests := []struct {
		name            string
		tokens          []string
		wantErr         error
		wantInvalidated int
		wantRequests    int
	}{
		{"fresh token is accepted", []string{"token-old", "token-1"}, nil, 1, 2},
		{"fresh token is refused too", []string{"token-old", "token-older"}, ErrRefused, 1, 2},
		{"first token is accepted", []string{"token-1"}, nil, 0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, server := newFakeAPI(t)
			api.set("connectnetworkbindings/"+testBinding, readyBinding())
			tokens := &fakeTokens{tokens: tt.tokens}
			_, err := newResolver(t, server, tokens, nil).Resolve(t.Context(), testNetwork)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Resolve error = %v, want %v", err, tt.wantErr)
			}
			if tokens.invalidated != tt.wantInvalidated {
				t.Errorf("Invalidate called %d times, want %d", tokens.invalidated, tt.wantInvalidated)
			}
			if n := api.requestCount(); n != tt.wantRequests {
				t.Errorf("%d requests, want %d", n, tt.wantRequests)
			}
		})
	}
}

func TestTokenSourceErrorIsWrapped(t *testing.T) {
	api, server := newFakeAPI(t)
	sourceErr := errors.New("login session expired")
	_, err := newResolver(t, server, &fakeTokens{err: sourceErr}, nil).Resolve(t.Context(), testNetwork)
	if !errors.Is(err, sourceErr) {
		t.Errorf("Resolve error = %v, want it to wrap %v", err, sourceErr)
	}
	if definitive(err) {
		t.Error("a token source failure must not count as the control plane's answer")
	}
	if n := api.requestCount(); n != 0 {
		t.Errorf("%d requests were sent without a token", n)
	}
}

func TestNoRedirectWithToken(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirecting.Close()

	_, err := newResolver(t, redirecting, &fakeTokens{tokens: []string{"token-1"}}, nil).Resolve(t.Context(), testNetwork)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTemporaryRedirect {
		t.Errorf("Resolve error = %v, want a 307 APIError", err)
	}
	if elsewhere != 0 {
		t.Error("the client followed a redirect")
	}
}

func TestSite(t *testing.T) {
	accepted := func(generation int) object {
		return object{"observedGeneration": generation, "conditions": []any{object{"type": "Accepted", "status": "True"}}}
	}
	with := func(base object, key string, value any) object {
		base[key] = value
		return base
	}
	api, server := newFakeAPI(t)
	api.set("connectnetworkbindings/"+testBinding, readyBinding())
	api.set("connectoradvertisements", object{"items": []any{
		// This Connector's own accepted networks.
		object{"metadata": object{"generation": 2}, "spec": object{"connectorRef": testConnector, "networks": []any{"192.168.10.0/24", "10.1.0.0/16"}}, "status": accepted(2)},
		// Another Connector: one route inside the VPC, one in another VPC.
		object{"metadata": object{"generation": 1}, "spec": object{"connectorRef": "router"}, "status": with(accepted(1), "routes", []any{
			object{"network": "10.2.0.0/16", "binding": "binding-x", "prefix": "fd20:db8:4c:0:7:0:a02:0/112"},
			object{"network": "10.2.0.0/16", "binding": "binding-y", "prefix": "fd20:db8:99:0:7:0:a02:0/112"},
		})},
		// Accepted for an earlier generation only.
		object{"metadata": object{"generation": 5}, "spec": object{"connectorRef": "stale"}, "status": with(accepted(4), "routes", []any{
			object{"network": "10.3.0.0/16", "prefix": "fd20:db8:4c:0:8:0:a03:0/112"},
		})},
		// Not accepted.
		object{"metadata": object{"generation": 1}, "spec": object{"connectorRef": "refused"}, "status": object{
			"observedGeneration": 1, "conditions": []any{object{"type": "Accepted", "status": "False"}},
			"routes": []any{object{"network": "10.4.0.0/16", "prefix": "fd20:db8:4c:0:9:0:a04:0/112"}},
		}},
	}})
	tokens := &fakeTokens{tokens: []string{"token-1"}}

	plan, err := newResolver(t, server, tokens, func(c *Config) { c.Site = true }).Resolve(t.Context(), testNetwork)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	want := &Site{
		Networks: prefixes("10.1.0.0/16", "192.168.10.0/24"),
		Routes: []SiteRoute{{
			Connector: "router",
			Network:   netip.MustParsePrefix("10.2.0.0/16"),
			Prefix:    netip.MustParsePrefix("fd20:db8:4c:0:7:0:a02:0/112"),
		}},
	}
	if plan.Site == nil || fmt.Sprint(*plan.Site) != fmt.Sprint(*want) {
		t.Errorf("Site = %+v, want %+v", plan.Site, want)
	}

	// Without Config.Site the advertisements are not read.
	plain, err := newResolver(t, server, tokens, nil).Resolve(t.Context(), testNetwork)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if plain.Site != nil {
		t.Errorf("Site = %+v without Config.Site", plain.Site)
	}
	if !plan.SameAttachment(plain) || plan.Equal(plain) {
		t.Error("site networking must change the fingerprint and not the attachment")
	}
}

func TestPlanIdentity(t *testing.T) {
	resolve := func(edit func(object)) Plan {
		t.Helper()
		api, server := newFakeAPI(t)
		api.set("connectnetworkbindings/"+testBinding, readyBinding(edit))
		plan, err := newResolver(t, server, &fakeTokens{tokens: []string{"token-1"}}, nil).Resolve(t.Context(), testNetwork)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		return plan
	}
	base := resolve(func(object) {})
	tests := []struct {
		name           string
		edit           func(object)
		equal          bool
		sameAttachment bool
	}{
		{"same status", func(object) {}, true, true},
		{"routes in another order", func(b object) {
			networkPlan(b)["destinationPrefixes"] = []any{"fd20:db8:4c::/48", "fd53::53/128"}
		}, true, true},
		{"status noise", func(b object) { status(b)["somethingNew"] = "x" }, true, true},
		{"another placement", func(b object) { status(b)["selectedPlacementRef"] = "gw-1-eu-west-1" }, false, true},
		{"resolver gone", func(b object) { delete(networkPlan(b), "resolverIntent") }, false, true},
		{"another prefix", func(b object) { networkPlan(b)["expectedPrefix"] = "fd20:db8:4c:0:7::/96" }, false, false},
		{"another route", func(b object) {
			networkPlan(b)["destinationPrefixes"] = []any{"fd20:db8:4c::/48", "fd53::53/128", "fd20:db8:4d::/48"}
		}, false, false},
		{"another authority", func(b object) {
			transport(b)["authority"] = "gw-2.connect.datum.net"
		}, false, false},
		{"another revision", func(b object) { status(b)["effectivePolicyRevision"] = "rev-8" }, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			other := resolve(tt.edit)
			if got := base.Equal(other); got != tt.equal {
				t.Errorf("Equal = %v, want %v", got, tt.equal)
			}
			if got := base.Fingerprint() == other.Fingerprint(); got != tt.equal {
				t.Errorf("same fingerprint = %v, want %v", got, tt.equal)
			}
			if got := base.SameAttachment(other); got != tt.sameAttachment {
				t.Errorf("SameAttachment = %v, want %v", got, tt.sameAttachment)
			}
		})
	}
}

// TestNoTokenInErrorsOrLogs drives every failure the client has against a
// server that echoes the Authorization header, and looks for the token in
// what comes back and in what is logged.
func TestNoTokenInErrorsOrLogs(t *testing.T) {
	const secret = "s3cr3t-bearer-value"
	tests := []struct {
		name  string
		setup func(api *fakeAPI)
	}{
		{"unauthorized twice", func(api *fakeAPI) { api.accept = "something-else" }},
		{"forbidden", func(api *fakeAPI) { api.setStatus(http.StatusForbidden) }},
		{"server error", func(api *fakeAPI) { api.setStatus(http.StatusBadGateway) }},
		{"body echoes the token", func(api *fakeAPI) {
			api.set("connectnetworkbindings/"+testBinding, `{"metadata": "Bearer `+secret+`"`)
		}},
		{"not found", func(*fakeAPI) {}},
		{"gateway list fails", func(api *fakeAPI) {
			api.set("connectgateways", `{"items": "Bearer `+secret+`"}`)
		}},
		{"not ready", func(api *fakeAPI) {
			api.set("connectnetworkbindings/"+testBinding, readyBinding(setConditions()))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, server := newFakeAPI(t)
			api.accept = secret
			tt.setup(api)
			var logs bytes.Buffer
			resolver := newResolver(t, server, &fakeTokens{tokens: []string{secret}}, func(c *Config) {
				c.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
				c.Interval = 1
				c.MaxBackoff = 1
				c.StaleAfter = 2
			})
			_, err := resolver.Resolve(t.Context(), testNetwork)
			if err == nil {
				t.Fatal("Resolve succeeded")
			}
			texts := []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)}

			// Run the watch loop over the same failure until it reports.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if err := resolver.Watch(ctx, testNetwork, func(event Event) {
				texts = append(texts, fmt.Sprintf("%v %+v", event.Err, event))
				cancel()
			}); err != nil {
				t.Fatalf("Watch: %v", err)
			}

			texts = append(texts, logs.String())
			for _, text := range texts {
				if strings.Contains(text, secret) {
					t.Errorf("the token appears in: %s", text)
				}
			}
		})
	}
}
