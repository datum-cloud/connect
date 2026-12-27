package binding

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	writerNetwork   = "example-net"
	writerConnector = "laptop"

	connectorsPath  = connectBase + "connectors"
	bindingsPath    = connectBase + "connectnetworkbindings"
	gatewaysPath    = connectBase + "connectgateways"
	classesPath     = controlPlane + "/apis/connect.datumapis.com/v1alpha1/connectorclasses"
	networksPath    = controlPlane + "/apis/networking.datumapis.com/v1alpha/namespaces/default/networks"
	quotaMessage    = `admission webhook denied the request: exceeded quota: connectnetworkbindings`
	validationError = `{"kind":"Status","reason":"Invalid","message":"spec.gatewayRef: Invalid value: \"secret-value\"","details":{"causes":[{"field":"spec.gatewayRef","message":"secret-value"}]}}`
)

var writerKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)

func bindingName() string { return Name(writerNetwork, writerConnector) }

// fakeCluster is a project control plane that stores objects, assigns their
// uid, resourceVersion and generation, and runs a controller over them on
// every read. It speaks only the parts of the API the Writer uses.
type fakeCluster struct {
	t *testing.T

	mu      sync.Mutex
	objects map[string]object // by path
	serial  int
	// controller runs on an object before it is served or listed, as the
	// controller would have reconciled it by then.
	controller func(path string, obj object)
	// refuse answers "METHOD path" with a status and body instead.
	refuse map[string]refusalAnswer
	// beforeDelete runs before a delete's preconditions are checked.
	beforeDelete func(path string)
	// patchConflicts is how many patches are answered 409, each after
	// another writer changed the object, before one is applied.
	patchConflicts int
	// patchTypes are the content types of the patches received.
	patchTypes []string
	// requests are "METHOD path" of every request; bodies the decoded
	// bodies of writes.
	requests []string
	bodies   []object
}

type refusalAnswer struct {
	status int
	body   string
}

func newFakeCluster(t *testing.T) (*fakeCluster, *httptest.Server) {
	f := &fakeCluster{t: t, objects: map[string]object{}, refuse: map[string]refusalAnswer{}}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	return f, server
}

// put stores an object as a client would have created it.
func (f *fakeCluster) put(path string, obj object) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.store(path, obj)
}

func (f *fakeCluster) store(path string, obj object) {
	f.serial++
	meta, _ := obj["metadata"].(object)
	if meta == nil {
		meta = object{}
		obj["metadata"] = meta
	}
	if meta["uid"] == nil {
		meta["uid"] = fmt.Sprintf("uid-%d", f.serial)
	}
	if meta["generation"] == nil {
		meta["generation"] = 1
	}
	meta["resourceVersion"] = strconv.Itoa(f.serial)
	f.objects[path] = obj
}

func (f *fakeCluster) get(path string) object {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objects[path]
}

func (f *fakeCluster) writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.requests {
		if !strings.HasPrefix(r, http.MethodGet) {
			out = append(out, r)
		}
	}
	return out
}

func (f *fakeCluster) lastBody() object {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bodies) == 0 {
		return nil
	}
	return f.bodies[len(f.bodies)-1]
}

func (f *fakeCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	request := r.Method + " " + r.URL.Path
	f.requests = append(f.requests, request)
	if r.Header.Get("Authorization") != "Bearer token-1" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var body object
	var data []byte
	if r.Method != http.MethodGet {
		data, _ = io.ReadAll(r.Body)
		if err := json.Unmarshal(data, &body); err != nil {
			f.t.Errorf("%s: body is not JSON: %v", request, err)
		}
		want := "application/json"
		if r.Method == http.MethodPatch {
			want = mergePatchType
			f.patchTypes = append(f.patchTypes, r.Header.Get("Content-Type"))
		}
		if r.Header.Get("Content-Type") != want {
			f.t.Errorf("%s: content type %q", request, r.Header.Get("Content-Type"))
		}
		f.bodies = append(f.bodies, body)
	}
	if answer, ok := f.refuse[request]; ok {
		w.WriteHeader(answer.status)
		fmt.Fprint(w, answer.body)
		return
	}
	reply := func(status int, obj any) {
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(obj); err != nil {
			f.t.Errorf("encode: %v", err)
		}
	}
	switch r.Method {
	case http.MethodGet:
		if obj, ok := f.objects[r.URL.Path]; ok {
			f.reconcile(r.URL.Path, obj)
			reply(http.StatusOK, obj)
			return
		}
		var items []object
		for path, obj := range f.objects {
			if strings.HasPrefix(path, r.URL.Path+"/") && !strings.Contains(strings.TrimPrefix(path, r.URL.Path+"/"), "/") {
				f.reconcile(path, obj)
				items = append(items, obj)
			}
		}
		if items == nil && !slices.Contains([]string{gatewaysPath, classesPath}, r.URL.Path) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		reply(http.StatusOK, object{"items": items})
	case http.MethodPost:
		name, _ := body["metadata"].(map[string]any)["name"].(string)
		path := r.URL.Path + "/" + name
		if _, exists := f.objects[path]; exists {
			reply(http.StatusConflict, object{"kind": "Status", "reason": "AlreadyExists"})
			return
		}
		var stored object
		if err := json.Unmarshal(data, &stored); err != nil {
			f.t.Errorf("%s: %v", request, err)
		}
		f.store(path, stored)
		f.reconcile(path, stored)
		reply(http.StatusCreated, stored)
	case http.MethodPatch:
		obj, ok := f.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if f.patchConflicts > 0 {
			f.patchConflicts--
			f.store(r.URL.Path, obj) // another writer got in first
			reply(http.StatusConflict, object{"kind": "Status", "reason": "Conflict"})
			return
		}
		meta := obj["metadata"].(object)
		if sent, _ := body["metadata"].(map[string]any)["resourceVersion"].(string); sent != "" && sent != meta["resourceVersion"] {
			reply(http.StatusConflict, object{"kind": "Status", "reason": "Conflict"})
			return
		}
		spec, _ := obj["spec"].(object)
		if spec == nil {
			spec = object{}
			obj["spec"] = spec
		}
		for key, value := range body["spec"].(map[string]any) {
			spec[key] = value
		}
		switch g := meta["generation"].(type) {
		case int:
			meta["generation"] = g + 1
		case float64:
			meta["generation"] = g + 1
		}
		f.store(r.URL.Path, obj)
		f.reconcile(r.URL.Path, obj)
		reply(http.StatusOK, obj)
	case http.MethodDelete:
		if f.beforeDelete != nil {
			f.beforeDelete(r.URL.Path)
		}
		obj, ok := f.objects[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		meta := obj["metadata"].(object)
		pre, _ := body["preconditions"].(map[string]any)
		if pre == nil || pre["uid"] != meta["uid"] || pre["resourceVersion"] != meta["resourceVersion"] {
			reply(http.StatusConflict, object{"kind": "Status", "reason": "Conflict"})
			return
		}
		delete(f.objects, r.URL.Path)
		reply(http.StatusOK, object{"kind": "Status", "status": "Success"})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakeCluster) reconcile(path string, obj object) {
	if f.controller != nil {
		f.controller(path, obj)
	}
}

// markReady makes an object Ready at its generation, as the controller does.
func markReady(obj object, kind string) {
	generation := obj["metadata"].(object)["generation"]
	status, _ := obj["status"].(object)
	if status == nil {
		status = object{}
	}
	status["conditions"] = []any{object{"type": kind, "status": "True", "reason": "Ready", "observedGeneration": generation}}
	obj["status"] = status
}

func readyClass(name string, transports ...string) object {
	obj := object{"metadata": object{"name": name, "generation": 2}, "spec": object{"transports": transports}}
	markReady(obj, "Ready")
	return obj
}

func managedGateway(name, network string) object {
	spec := object{"contractVersion": managedContract, "placement": object{"locationSelector": object{"matchLabels": object{"a": "b"}}}}
	if network != "" {
		spec["networkRef"] = network
	}
	return object{"metadata": object{"name": name}, "spec": spec}
}

func legacyGateway(name, network string) object {
	return object{"metadata": object{"name": name}, "spec": object{"contractVersion": "legacy-v1", "networkRef": network, "locationRef": "loc-1"}}
}

func ownConnector() object {
	return object{"metadata": object{"name": writerConnector}, "spec": object{"classRef": "masque", "publicKey": hex.EncodeToString(writerKey)}}
}

// readyController makes every Connector, binding and gateway Ready.
func readyController(path string, obj object) {
	if strings.HasPrefix(path, connectorsPath+"/") || strings.HasPrefix(path, bindingsPath+"/") || strings.HasPrefix(path, gatewaysPath+"/") {
		markReady(obj, "Ready")
	}
}

// project sets up a project with a Ready masque class, the network and one
// managed gateway for it.
func project(f *fakeCluster) {
	f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
	f.put(networksPath+"/"+writerNetwork, object{"metadata": object{"name": writerNetwork}})
	f.put(gatewaysPath+"/gw-managed", managedGateway("gw-managed", writerNetwork))
	f.controller = readyController
}

func newWriter(t *testing.T, server *httptest.Server, edit func(*WriterConfig)) *Writer {
	t.Helper()
	cfg := WriterConfig{
		APIURL: server.URL, Project: testProject, Connector: writerConnector, PublicKey: writerKey,
		Tokens:       &fakeTokens{tokens: []string{"token-1"}},
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		PollInterval: time.Millisecond, ConnectorTimeout: 50 * time.Millisecond, ConnectorClassTimeout: 50 * time.Millisecond, BindingTimeout: 50 * time.Millisecond,
	}
	if edit != nil {
		edit(&cfg)
	}
	w, err := NewWriter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The tests wait for tens of milliseconds, not seconds.
	w.minMeasure = 0
	return w
}

func TestNewWriterRejectsBadConfig(t *testing.T) {
	_, server := newFakeCluster(t)
	for name, edit := range map[string]func(*WriterConfig){
		"no key":         func(c *WriterConfig) { c.PublicKey = nil },
		"bad name":       func(c *WriterConfig) { c.Connector = "Bad_Name" },
		"no tokens":      func(c *WriterConfig) { c.Tokens = nil },
		"plain http API": func(c *WriterConfig) { c.APIURL = "http://api.example.com" },
	} {
		cfg := WriterConfig{APIURL: server.URL, Project: testProject, Connector: writerConnector, PublicKey: writerKey, Tokens: &fakeTokens{tokens: []string{"t"}}}
		edit(&cfg)
		if _, err := NewWriter(cfg); err == nil {
			t.Errorf("%s: NewWriter accepted it", name)
		}
	}
}

func TestEnsureConnector(t *testing.T) {
	ctx := context.Background()

	t.Run("creates it with the device key and the one Ready masque class", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
		f.put(classesPath+"/other", readyClass("other", "other-v1"))
		notReady := readyClass("stale", "masque-v1")
		notReady["status"].(object)["conditions"].([]any)[0].(object)["observedGeneration"] = 1
		f.put(classesPath+"/stale", notReady)
		f.controller = readyController
		w := newWriter(t, server, nil)

		identity, err := w.EnsureConnector(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if identity.Name != writerConnector || identity.UID == "" || identity.PublicKey != hex.EncodeToString(writerKey) {
			t.Errorf("identity %+v", identity)
		}
		if got := f.writes(); !slices.Equal(got, []string{"POST " + connectorsPath}) {
			t.Fatalf("writes %q", got)
		}
		want := object{
			"apiVersion": "connect.datumapis.com/v1alpha1", "kind": "Connector",
			"metadata": map[string]any{"name": writerConnector},
			"spec":     map[string]any{"classRef": "masque", "publicKey": hex.EncodeToString(writerKey)},
		}
		if got := f.lastBody(); !reflect.DeepEqual(got, want) {
			t.Errorf("created\n%v\nwant\n%v", got, want)
		}

		// Running it again changes nothing.
		again, err := w.EnsureConnector(ctx)
		if err != nil || again != identity || len(f.writes()) != 1 {
			t.Errorf("second EnsureConnector: %+v, %v, writes %q", again, err, f.writes())
		}
	})

	t.Run("an existing Connector of this key is used", func(t *testing.T) {
		f, server := newFakeCluster(t)
		existing := ownConnector()
		existing["spec"].(object)["publicKey"] = strings.ToUpper(hex.EncodeToString(writerKey))
		f.put(connectorsPath+"/"+writerConnector, existing)
		f.controller = readyController
		if _, err := newWriter(t, server, nil).EnsureConnector(ctx); err != nil || len(f.writes()) != 0 {
			t.Errorf("EnsureConnector: %v, writes %q", err, f.writes())
		}
	})

	t.Run("another key's Connector is not adopted", func(t *testing.T) {
		f, server := newFakeCluster(t)
		other := ownConnector()
		other["spec"].(object)["publicKey"] = strings.Repeat("ab", 32)
		f.put(connectorsPath+"/"+writerConnector, other)
		f.controller = readyController
		_, err := newWriter(t, server, nil).EnsureConnector(ctx)
		var owned *OwnershipError
		if !errors.As(err, &owned) || len(f.writes()) != 0 {
			t.Errorf("EnsureConnector: %v, writes %q", err, f.writes())
		}
		if f.get(connectorsPath + "/" + writerConnector)["spec"].(object)["publicKey"] != strings.Repeat("ab", 32) {
			t.Error("the other Connector was changed")
		}
	})

	t.Run("a create race reads the winner and checks its key", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
		// Another writer creates the Connector between the read and the
		// create, so the create answers 409. It is installed while the
		// class list is read.
		other := ownConnector()
		other["spec"].(object)["publicKey"] = strings.Repeat("cd", 32)
		f.controller = func(path string, obj object) {
			readyController(path, obj)
			if path == classesPath+"/masque" {
				if _, ok := f.objects[connectorsPath+"/"+writerConnector]; !ok {
					f.store(connectorsPath+"/"+writerConnector, other)
				}
			}
		}
		_, err := newWriter(t, server, nil).EnsureConnector(ctx)
		var owned *OwnershipError
		if !errors.As(err, &owned) || !slices.Equal(f.writes(), []string{"POST " + connectorsPath}) {
			t.Errorf("EnsureConnector after losing the race to another key: %v, writes %q", err, f.writes())
		}
		if f.get(connectorsPath + "/" + writerConnector)["spec"].(object)["publicKey"] != strings.Repeat("cd", 32) {
			t.Error("the winner was changed")
		}
	})

	t.Run("class problems", func(t *testing.T) {
		for name, tc := range map[string]struct {
			classes []object
			want    string
		}{
			"none":     {nil, "connector class is not ready yet; retry in a minute"},
			"two":      {[]object{readyClass("a", "masque-v1"), readyClass("b", "masque-v1")}, "expected one Ready Connect ConnectorClass advertising masque-v1"},
			"no ready": {[]object{func() object { c := readyClass("a", "masque-v1"); delete(c, "status"); return c }()}, "connector class is not ready yet; retry in a minute"},
		} {
			f, server := newFakeCluster(t)
			for _, class := range tc.classes {
				f.put(classesPath+"/"+class["metadata"].(object)["name"].(string), class)
			}
			_, err := newWriter(t, server, nil).EnsureConnector(ctx)
			var unavailable *UnavailableError
			if !errors.As(err, &unavailable) || !strings.Contains(err.Error(), tc.want) || len(f.writes()) != 0 {
				t.Errorf("%s: %v, writes %q", name, err, f.writes())
			}
		}
	})

	t.Run("two classes fail without waiting", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(classesPath+"/a", readyClass("a", "masque-v1"))
		f.put(classesPath+"/b", readyClass("b", "masque-v1"))
		start := time.Now()
		_, err := newWriter(t, server, func(c *WriterConfig) {
			c.PollInterval, c.ConnectorClassTimeout = time.Hour, time.Hour
		}).EnsureConnector(ctx)
		if err == nil || time.Since(start) > 5*time.Second {
			t.Errorf("EnsureConnector with two classes: %v after %v", err, time.Since(start))
		}
	})

	t.Run("waits for the class on a fresh project", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.controller = readyController
		lists := 0
		_, err := newWriter(t, server, func(c *WriterConfig) {
			c.ConnectorClassTimeout = 10 * time.Second
			c.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/connectorclasses") {
					if lists++; lists == 3 {
						f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
					}
				}
				return http.DefaultTransport.RoundTrip(r)
			})}
		}).EnsureConnector(ctx)
		if err != nil || lists < 3 {
			t.Errorf("EnsureConnector: %v after %d class lists", err, lists)
		}
	})

	t.Run("not Ready in time", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
		f.controller = func(path string, obj object) {
			if strings.HasPrefix(path, connectorsPath+"/") {
				obj["status"] = object{"conditions": []any{object{"type": "Ready", "status": "False", "reason": "NotReady", "observedGeneration": 1}}}
			}
		}
		_, err := newWriter(t, server, nil).EnsureConnector(ctx)
		var unavailable *UnavailableError
		if !errors.As(err, &unavailable) || !strings.Contains(err.Error(), "is not Ready (NotReady)") {
			t.Errorf("EnsureConnector: %v", err)
		}
	})

	t.Run("refresh never creates", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
		w := newWriter(t, server, nil)
		if _, err := w.RefreshConnector(ctx); !errors.Is(err, ErrConnectorNotFound) || len(f.writes()) != 0 {
			t.Errorf("RefreshConnector of a missing Connector: %v, writes %q", err, f.writes())
		}
		f.put(connectorsPath+"/"+writerConnector, ownConnector())
		f.controller = readyController
		if identity, err := w.RefreshConnector(ctx); err != nil || identity.UID == "" {
			t.Errorf("RefreshConnector: %+v, %v", identity, err)
		}
		// A saved name without a UID takes the UID only from a Connector of
		// this device's key.
		other := ownConnector()
		other["spec"].(object)["publicKey"] = strings.Repeat("ab", 32)
		f.put(connectorsPath+"/"+writerConnector, other)
		var owned *OwnershipError
		if identity, err := w.RefreshConnector(ctx); !errors.As(err, &owned) || identity.UID != "" || len(f.writes()) != 0 {
			t.Errorf("RefreshConnector of another key's Connector: %+v, %v, writes %q", identity, err, f.writes())
		}
	})

	t.Run("refusals", func(t *testing.T) {
		tests := []struct {
			name  string
			reply refusalAnswer
			check func(error) bool
		}{
			{"quota", refusalAnswer{http.StatusForbidden, `{"message":"` + quotaMessage + `"}`}, func(err error) bool {
				var quota *QuotaError
				return errors.As(err, &quota) && quota.Resource == "/apis/connect.datumapis.com/v1alpha1/namespaces/default/connectors"
			}},
			{"quota, platform wording", refusalAnswer{http.StatusForbidden, `{"message":"denied: You've reached your quota for this resource type. Ask for more"}`}, func(err error) bool {
				var quota *QuotaError
				return errors.As(err, &quota)
			}},
			{"permission denied", refusalAnswer{http.StatusForbidden, `{"message":"connectors is forbidden: User cannot create"}`}, func(err error) bool {
				var api *APIError
				return errors.As(err, &api) && api.Status == http.StatusForbidden && errors.Is(err, ErrRefused)
			}},
			{"validation", refusalAnswer{http.StatusUnprocessableEntity, validationError}, func(err error) bool {
				var invalid *ValidationError
				return errors.As(err, &invalid) && invalid.Reason == "Invalid" && slices.Equal(invalid.Fields, []string{"spec.gatewayRef"}) &&
					!strings.Contains(err.Error(), "secret-value")
			}},
			{"server error", refusalAnswer{http.StatusInternalServerError, `{}`}, func(err error) bool {
				var api *APIError
				return errors.As(err, &api) && api.Status == http.StatusInternalServerError
			}},
		}
		for _, tt := range tests {
			f, server := newFakeCluster(t)
			f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
			f.refuse["POST "+connectorsPath] = tt.reply
			_, err := newWriter(t, server, nil).EnsureConnector(ctx)
			if !tt.check(err) {
				t.Errorf("%s: %v", tt.name, err)
			}
		}
	})
}

func TestEnsureBinding(t *testing.T) {
	ctx := context.Background()

	t.Run("creates the Connector and the binding and waits for Ready", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.put(gatewaysPath+"/gw-legacy", legacyGateway("gw-legacy", "other-net"))
		f.put(gatewaysPath+"/gw-other", managedGateway("gw-other", "other-net"))
		// The binding becomes Ready on the third read.
		reads := 0
		f.controller = func(path string, obj object) {
			if strings.HasPrefix(path, connectorsPath+"/") {
				markReady(obj, "Ready")
			}
			if path == bindingsPath+"/"+bindingName() {
				reads++
				if reads < 3 {
					obj["status"] = object{"conditions": []any{object{"type": "Accepted", "status": "False", "reason": "ConnectorNotReady", "observedGeneration": 1}}}
				} else {
					markReady(obj, "Ready")
				}
			}
		}
		w := newWriter(t, server, func(c *WriterConfig) { c.BindingTimeout = 5 * time.Second })
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil {
			t.Fatal(err)
		}
		if joined != (Joined{Binding: bindingName(), Gateway: "gw-managed", Created: true, GatewaySource: GatewayFromOnly}) {
			t.Errorf("joined %+v", joined)
		}
		if got := f.writes(); !slices.Equal(got, []string{"POST " + connectorsPath, "POST " + bindingsPath}) {
			t.Fatalf("writes %q", got)
		}
		want := object{
			"apiVersion": "connect.datumapis.com/v1alpha1", "kind": "ConnectNetworkBinding",
			"metadata": map[string]any{"name": bindingName()},
			"spec":     map[string]any{"gatewayRef": "gw-managed", "connectorRef": writerConnector, "networkRef": writerNetwork},
		}
		if got := f.lastBody(); !reflect.DeepEqual(got, want) {
			t.Errorf("created\n%v\nwant\n%v", got, want)
		}

		// Running it again is a no-op.
		again, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil || again.Created || again.Gateway != "gw-managed" || len(f.writes()) != 2 {
			t.Errorf("second EnsureBinding: %+v, %v, writes %q", again, err, f.writes())
		}
	})

	t.Run("an existing binding pins one of several managed gateways", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.put(gatewaysPath+"/gw-second", managedGateway("gw-second", writerNetwork))
		f.put(connectorsPath+"/"+writerConnector, ownConnector())
		f.put(bindingsPath+"/"+bindingName(), object{"metadata": object{"name": bindingName()},
			"spec": object{"gatewayRef": "gw-second", "connectorRef": writerConnector, "networkRef": writerNetwork}})
		joined, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil || joined.Gateway != "gw-second" || joined.Created || len(f.writes()) != 0 {
			t.Errorf("EnsureBinding: %+v, %v, writes %q", joined, err, f.writes())
		}
	})

	t.Run("conflicts and missing objects create nothing", func(t *testing.T) {
		tests := []struct {
			name  string
			setup func(f *fakeCluster)
			check func(error) bool
		}{
			{"no Network", func(f *fakeCluster) {
				f.mu.Lock()
				delete(f.objects, networksPath+"/"+writerNetwork)
				f.mu.Unlock()
			}, func(err error) bool { return errors.Is(err, ErrNetworkNotFound) }},
			{"no managed gateway", func(f *fakeCluster) {
				f.mu.Lock()
				delete(f.objects, gatewaysPath+"/gw-managed")
				f.mu.Unlock()
				f.put(gatewaysPath+"/gw-legacy", legacyGateway("gw-legacy", writerNetwork))
			}, func(err error) bool {
				var need *GatewaySetupRequiredError
				return errors.As(err, &need) && strings.Contains(err.Error(), "no managed ConnectGateway")
			}},
			{"only a managed gateway that names no network", func(f *fakeCluster) {
				// The demand controller refuses a binding to it with
				// NetworkNotReady, so join offers to create one instead.
				f.put(gatewaysPath+"/gw-managed", managedGateway("gw-managed", ""))
			}, func(err error) bool {
				var need *GatewaySetupRequiredError
				return errors.As(err, &need) && need.Network == writerNetwork && need.Gateway == GatewayName(writerNetwork)
			}},
			{"binding pinned to a managed gateway that names no network", func(f *fakeCluster) {
				f.put(gatewaysPath+"/gw-shared", managedGateway("gw-shared", ""))
				f.put(bindingsPath+"/"+bindingName(), object{"metadata": object{"name": bindingName()},
					"spec": object{"gatewayRef": "gw-shared", "connectorRef": writerConnector, "networkRef": writerNetwork}})
			}, func(err error) bool {
				var unavailable *UnavailableError
				return errors.As(err, &unavailable) && strings.Contains(err.Error(), "names no network") &&
					strings.Contains(err.Error(), "leave "+writerNetwork+" --remove-binding")
			}},
			{"two managed gateways", func(f *fakeCluster) {
				f.put(gatewaysPath+"/gw-second", managedGateway("gw-second", writerNetwork))
			}, func(err error) bool {
				var ambiguous *AmbiguousGatewayError
				return errors.As(err, &ambiguous) && slices.Equal(ambiguous.Gateways, []string{"gw-managed", "gw-second"})
			}},
			{"binding of another gateway", func(f *fakeCluster) {
				f.put(connectorsPath+"/"+writerConnector, ownConnector())
				f.put(bindingsPath+"/"+bindingName(), object{"metadata": object{"name": bindingName()},
					"spec": object{"gatewayRef": "gw-elsewhere", "connectorRef": writerConnector, "networkRef": writerNetwork}})
			}, func(err error) bool {
				var owned *OwnershipError
				return errors.As(err, &owned) && strings.Contains(err.Error(), "references an unavailable or incompatible gateway")
			}},
			{"binding of another Connector among several gateways", func(f *fakeCluster) {
				f.put(gatewaysPath+"/gw-legacy", legacyGateway("gw-legacy", writerNetwork))
				f.put(bindingsPath+"/"+bindingName(), object{"metadata": object{"name": bindingName()},
					"spec": object{"gatewayRef": "gw-managed", "connectorRef": "someone-else", "networkRef": writerNetwork}})
			}, func(err error) bool {
				var owned *OwnershipError
				return errors.As(err, &owned)
			}},
			{"binding pinned to a legacy gateway", func(f *fakeCluster) {
				f.put(gatewaysPath+"/gw-legacy", legacyGateway("gw-legacy", writerNetwork))
				f.put(bindingsPath+"/"+bindingName(), object{"metadata": object{"name": bindingName()},
					"spec": object{"gatewayRef": "gw-legacy", "connectorRef": writerConnector, "networkRef": writerNetwork}})
			}, func(err error) bool {
				var unavailable *UnavailableError
				return errors.As(err, &unavailable) && strings.Contains(err.Error(), "not a managed-network-v1 gateway")
			}},
			{"permission denied listing gateways", func(f *fakeCluster) {
				f.refuse["GET "+gatewaysPath] = refusalAnswer{http.StatusForbidden, `{}`}
			}, func(err error) bool { return errors.Is(err, ErrRefused) }},
		}
		for _, tt := range tests {
			f, server := newFakeCluster(t)
			project(f)
			tt.setup(f)
			_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{})
			if !tt.check(err) {
				t.Errorf("%s: %v", tt.name, err)
			}
			if len(f.writes()) != 0 {
				t.Errorf("%s: writes %q", tt.name, f.writes())
			}
		}
	})

	t.Run("a chosen gateway among several", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.put(gatewaysPath+"/gw-second", managedGateway("gw-second", writerNetwork))
		f.controller = readyController
		w := newWriter(t, server, nil)
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{Name: "gw-second", Explicit: true})
		if err != nil || joined != (Joined{Binding: bindingName(), Gateway: "gw-second", Created: true, GatewaySource: GatewayFromFlag}) {
			t.Fatalf("EnsureBinding: %+v, %v", joined, err)
		}
		if got := f.get(bindingsPath + "/" + bindingName())["spec"].(object)["gatewayRef"]; got != "gw-second" {
			t.Errorf("gatewayRef %v", got)
		}
		// The binding keeps its gateway; choosing another is a conflict.
		_, err = w.EnsureBinding(ctx, writerNetwork, GatewayChoice{Name: "gw-managed", Explicit: true})
		var conflict *GatewayConflictError
		if !errors.As(err, &conflict) || conflict.Gateway != "gw-second" {
			t.Errorf("another explicit gateway: %v", err)
		}
		// A saved choice is not explicit: the binding's gateway wins.
		if joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{Name: "gw-managed"}); err != nil || joined.Gateway != "gw-second" {
			t.Errorf("saved choice over an existing binding: %+v, %v", joined, err)
		}
	})

	t.Run("the project's default gateway among several", func(t *testing.T) {
		labelled := func(name, value string) object {
			g := managedGateway(name, writerNetwork)
			g["metadata"].(object)["labels"] = object{DefaultGatewayLabel: value}
			return g
		}
		join := func(setup func(f *fakeCluster), choice GatewayChoice) (Joined, *fakeCluster, error) {
			f, server := newFakeCluster(t)
			project(f)
			f.put(gatewaysPath+"/gw-third", managedGateway("gw-third", writerNetwork))
			setup(f)
			joined, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, choice)
			return joined, f, err
		}

		// Three gateways serve the network, which is a 409 without a
		// default ("two managed gateways" above).
		joined, f, err := join(func(f *fakeCluster) { f.put(gatewaysPath+"/gw-second", labelled("gw-second", "true")) }, GatewayChoice{})
		if err != nil || joined != (Joined{Binding: bindingName(), Gateway: "gw-second", Created: true, GatewaySource: GatewayFromDefault}) {
			t.Fatalf("one default: %+v, %v", joined, err)
		}
		if got := f.get(bindingsPath + "/" + bindingName())["spec"].(object)["gatewayRef"]; got != "gw-second" {
			t.Errorf("one default: gatewayRef %v", got)
		}

		// A saved or a named gateway wins over the default.
		for _, choice := range []GatewayChoice{{Name: "gw-third"}, {Name: "gw-third", Explicit: true}} {
			want := GatewayFromSaved
			if choice.Explicit {
				want = GatewayFromFlag
			}
			joined, _, err := join(func(f *fakeCluster) { f.put(gatewaysPath+"/gw-second", labelled("gw-second", "true")) }, choice)
			if err != nil || joined.Gateway != "gw-third" || joined.GatewaySource != want {
				t.Errorf("choice %+v over the default: %+v, %v", choice, joined, err)
			}
		}

		// Two defaults pick none, and the error names them.
		_, f, err = join(func(f *fakeCluster) {
			f.put(gatewaysPath+"/gw-second", labelled("gw-second", "true"))
			f.put(gatewaysPath+"/gw-managed", labelled("gw-managed", "true"))
		}, GatewayChoice{})
		var ambiguous *AmbiguousGatewayError
		if !errors.As(err, &ambiguous) || !slices.Equal(ambiguous.Defaults, []string{"gw-managed", "gw-second"}) ||
			!strings.Contains(err.Error(), "gw-managed, gw-second are all marked "+DefaultGatewayLabel+"=true") {
			t.Errorf("two defaults: %v", err)
		}
		if len(f.writes()) != 0 {
			t.Errorf("two defaults: writes %q", f.writes())
		}

		// Only the value "true" marks a default.
		_, _, err = join(func(f *fakeCluster) { f.put(gatewaysPath+"/gw-second", labelled("gw-second", "false")) }, GatewayChoice{})
		if !errors.As(err, &ambiguous) || ambiguous.Defaults != nil || !strings.Contains(err.Error(), "have an administrator label one") {
			t.Errorf("label false: %v", err)
		}
	})

	t.Run("a gateway that names no network beside one for the network", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.put(gatewaysPath+"/gw-shared", managedGateway("gw-shared", ""))
		joined, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil || joined.Gateway != "gw-managed" {
			t.Fatalf("EnsureBinding: %+v, %v", joined, err)
		}
		if got := f.get(bindingsPath + "/" + bindingName())["spec"].(object)["gatewayRef"]; got != "gw-managed" {
			t.Errorf("gatewayRef %v", got)
		}
	})

	t.Run("a chosen gateway that cannot serve the network", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.put(gatewaysPath+"/gw-second", managedGateway("gw-second", writerNetwork))
		f.put(gatewaysPath+"/gw-legacy", legacyGateway("gw-legacy", writerNetwork))
		f.put(gatewaysPath+"/gw-other", managedGateway("gw-other", "other-net"))
		f.put(gatewaysPath+"/gw-shared", managedGateway("gw-shared", ""))
		for _, name := range []string{"gw-legacy", "gw-other", "gw-shared", "gw-missing", "Not_A_Name"} {
			_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Name: name, Explicit: true})
			var missing *GatewayNotFoundError
			if !errors.As(err, &missing) || (name != "Not_A_Name" && !slices.Equal(missing.Candidates, []string{"gw-managed", "gw-second"})) {
				t.Errorf("%s: %v", name, err)
			}
		}
		// A saved choice that no longer serves it is passed over: with two
		// gateways left the user must choose.
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Name: "gw-missing"})
		var ambiguous *AmbiguousGatewayError
		if !errors.As(err, &ambiguous) || !strings.Contains(err.Error(), "--gateway") {
			t.Errorf("stale saved choice: %v", err)
		}
		if len(f.writes()) != 0 {
			t.Errorf("writes %q", f.writes())
		}
	})

	t.Run("a binding under another name is used and never another Connector's", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.put(gatewaysPath+"/gw-second", managedGateway("gw-second", writerNetwork))
		f.put(connectorsPath+"/"+writerConnector, ownConnector())
		f.controller = readyController
		f.put(bindingsPath+"/theirs", object{"metadata": object{"name": "theirs"},
			"spec": object{"gatewayRef": "gw-managed", "connectorRef": "someone-else", "networkRef": writerNetwork}})
		f.put(bindingsPath+"/by-hand", object{"metadata": object{"name": "by-hand"},
			"spec": object{"gatewayRef": "gw-second", "connectorRef": writerConnector, "networkRef": writerNetwork}})
		w := newWriter(t, server, nil)
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if err != nil || joined != (Joined{Binding: "by-hand", Gateway: "gw-second", GatewaySource: GatewayFromBinding}) || len(f.writes()) != 0 {
			t.Fatalf("EnsureBinding: %+v, %v, writes %q", joined, err, f.writes())
		}
		f.put(bindingsPath+"/by-hand-too", object{"metadata": object{"name": "by-hand-too"},
			"spec": object{"gatewayRef": "gw-managed", "connectorRef": writerConnector, "networkRef": writerNetwork}})
		_, err = w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		var duplicate *DuplicateBindingError
		if !errors.As(err, &duplicate) || !slices.Equal(duplicate.Bindings, []string{"by-hand", "by-hand-too"}) {
			t.Errorf("two bindings: %v", err)
		}
		if _, err := w.RemoveBinding(ctx, writerNetwork); !errors.As(err, &duplicate) {
			t.Errorf("RemoveBinding of two bindings: %v", err)
		}
		f.mu.Lock()
		delete(f.objects, bindingsPath+"/by-hand-too")
		f.mu.Unlock()
		if removed, err := w.RemoveBinding(ctx, writerNetwork); err != nil || !removed || f.get(bindingsPath+"/by-hand") != nil {
			t.Errorf("RemoveBinding: %v, %v", removed, err)
		}
		if f.get(bindingsPath+"/theirs") == nil {
			t.Error("another Connector's binding was removed")
		}
	})

	t.Run("quota on the binding", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.refuse["POST "+bindingsPath] = refusalAnswer{http.StatusForbidden, `{"message":"` + quotaMessage + `"}`}
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		var quota *QuotaError
		if !errors.As(err, &quota) {
			t.Errorf("EnsureBinding: %v", err)
		}
	})

	t.Run("rejected or not Ready in time", func(t *testing.T) {
		tests := []struct {
			name       string
			conditions []any
			want       string
		}{
			{"policy denies", []any{object{"type": "Accepted", "status": "False", "reason": "PolicyDenied", "observedGeneration": 1}}, "was rejected (PolicyDenied)"},
			{"Connector never Ready", []any{object{"type": "Accepted", "status": "False", "reason": "ConnectorNotReady", "observedGeneration": 1}}, "is still rejected because Connector laptop is not Ready"},
			{"gateway still starting", []any{
				object{"type": "Accepted", "status": "True", "reason": "GatewayProvisioning", "observedGeneration": 1},
				object{"type": "Ready", "status": "False", "reason": "NoReadyPlacement", "message": "starting", "observedGeneration": 1},
			}, "timed out waiting for ConnectNetworkBinding " + bindingName() + " approval (Ready=False, reason NoReadyPlacement: starting); the gateway may still be starting. Inspect"},
			{"Ready for an earlier generation", []any{object{"type": "Ready", "status": "True", "reason": "Ready", "observedGeneration": 0}}, "(reported for an earlier generation)"},
		}
		for _, tt := range tests {
			f, server := newFakeCluster(t)
			project(f)
			f.controller = func(path string, obj object) {
				if strings.HasPrefix(path, connectorsPath+"/") || strings.HasPrefix(path, gatewaysPath+"/") {
					markReady(obj, "Ready")
				}
				if path == bindingsPath+"/"+bindingName() {
					obj["status"] = object{"conditions": tt.conditions}
				}
			}
			_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{})
			var unavailable *UnavailableError
			if !errors.As(err, &unavailable) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%s: %v", tt.name, err)
			}
		}
	})

	t.Run("a cancelled wait stops", func(t *testing.T) {
		f, server := newFakeCluster(t)
		project(f)
		f.controller = func(path string, obj object) {
			if strings.HasPrefix(path, connectorsPath+"/") {
				markReady(obj, "Ready")
			}
		}
		ctx, cancel := context.WithCancel(ctx)
		time.AfterFunc(20*time.Millisecond, cancel)
		defer cancel()
		_, err := newWriter(t, server, func(c *WriterConfig) { c.BindingTimeout = time.Minute }).EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("EnsureBinding: %v", err)
		}
	})
}

func TestRemoveBinding(t *testing.T) {
	ctx := context.Background()
	path := bindingsPath + "/" + bindingName()
	own := func() object {
		return object{"metadata": object{"name": bindingName()},
			"spec": object{"gatewayRef": "gw-managed", "connectorRef": writerConnector, "networkRef": writerNetwork}}
	}

	t.Run("deletes with the uid and resourceVersion it read", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(path, own())
		meta := f.get(path)["metadata"].(object)
		removed, err := newWriter(t, server, nil).RemoveBinding(ctx, writerNetwork)
		if err != nil || !removed || f.get(path) != nil {
			t.Fatalf("RemoveBinding: %v, %v", removed, err)
		}
		want := object{"apiVersion": "v1", "kind": "DeleteOptions",
			"preconditions": map[string]any{"uid": meta["uid"], "resourceVersion": meta["resourceVersion"]}}
		if got := f.lastBody(); !reflect.DeepEqual(got, want) {
			t.Errorf("delete options %v, want %v", got, want)
		}
		// Nothing left to remove.
		if removed, err := newWriter(t, server, nil).RemoveBinding(ctx, writerNetwork); err != nil || removed || len(f.writes()) != 1 {
			t.Errorf("second RemoveBinding: %v, %v, writes %q", removed, err, f.writes())
		}
	})

	t.Run("a binding changed in between is kept", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(path, own())
		f.beforeDelete = func(p string) {
			if p == path {
				f.store(p, f.objects[p]) // a new resourceVersion
			}
		}
		removed, err := newWriter(t, server, nil).RemoveBinding(ctx, writerNetwork)
		if !errors.Is(err, ErrBindingChanged) || removed || f.get(path) == nil {
			t.Errorf("RemoveBinding: %v, %v", removed, err)
		}
	})

	t.Run("a binding replaced in between is kept", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(path, own())
		f.beforeDelete = func(p string) {
			replacement := own()
			replacement["metadata"].(object)["uid"] = "uid-replacement"
			f.store(p, replacement)
		}
		if _, err := newWriter(t, server, nil).RemoveBinding(ctx, writerNetwork); !errors.Is(err, ErrBindingChanged) || f.get(path) == nil {
			t.Errorf("RemoveBinding: %v", err)
		}
	})

	t.Run("a binding gone in between counts as removed", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(path, own())
		f.beforeDelete = func(p string) { delete(f.objects, p) }
		if removed, err := newWriter(t, server, nil).RemoveBinding(ctx, writerNetwork); err != nil || !removed {
			t.Errorf("RemoveBinding: %v, %v", removed, err)
		}
	})

	t.Run("another Connector's binding is left alone", func(t *testing.T) {
		f, server := newFakeCluster(t)
		other := own()
		other["spec"].(object)["connectorRef"] = "someone-else"
		f.put(path, other)
		_, err := newWriter(t, server, nil).RemoveBinding(ctx, writerNetwork)
		var owned *OwnershipError
		if !errors.As(err, &owned) || len(f.writes()) != 0 {
			t.Errorf("RemoveBinding: %v, writes %q", err, f.writes())
		}
	})

	t.Run("permission denied", func(t *testing.T) {
		f, server := newFakeCluster(t)
		f.put(path, own())
		f.refuse["DELETE "+path] = refusalAnswer{http.StatusForbidden, `{"message":"forbidden"}`}
		_, err := newWriter(t, server, nil).RemoveBinding(ctx, writerNetwork)
		var quota *QuotaError
		if !errors.Is(err, ErrRefused) || errors.As(err, &quota) || f.get(path) == nil {
			t.Errorf("RemoveBinding: %v", err)
		}
	})
}

func TestWriterRetriesOnceWithAFreshToken(t *testing.T) {
	f, server := newFakeCluster(t)
	project(f)
	tokens := &fakeTokens{tokens: []string{"stale", "token-1"}}
	w := newWriter(t, server, func(c *WriterConfig) { c.Tokens = tokens })
	if _, err := w.EnsureConnector(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tokens.invalidated != 1 {
		t.Errorf("invalidated %d times", tokens.invalidated)
	}
}

func TestQuotaDenial(t *testing.T) {
	for message, want := range map[string]bool{
		quotaMessage: true,
		"admission webhook denied the request: You've reached your quota for this resource type (connectors)": true,
		"forbidden: exceeded quota soon":            false,
		"connectors is forbidden: User cannot list": false,
		"": false,
	} {
		if got := quotaDenial(message); got != want {
			t.Errorf("quotaDenial(%q) = %v", message, got)
		}
	}
}

// controllerTags reads the JSON names of the controller's API types from its
// source in this repository, as type -> json name -> Go field. It skips the
// test when that source is not there.
func controllerTags(t *testing.T) map[string]map[string]string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "connect-controller", "api", "v1alpha1", "types.go")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("controller API source not found: %v", err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	tags := map[string]map[string]string{} // type -> json name -> Go field
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.TypeSpec)
		if !ok {
			return true
		}
		st, ok := spec.Type.(*ast.StructType)
		if !ok {
			return false
		}
		fields := map[string]string{}
		for _, field := range st.Fields.List {
			if field.Tag == nil || len(field.Names) == 0 {
				continue
			}
			tag, _ := strconv.Unquote(field.Tag.Value)
			name, _, _ := strings.Cut(reflect.StructTag(tag).Get("json"), ",")
			fields[name] = field.Names[0].Name
		}
		tags[spec.Name.Name] = fields
		return false
	})
	return tags
}

// TestAPITypesMatchController checks the JSON names the Writer sends against
// the controller's API types, read from the controller's source in this
// repository. It is skipped when that source is not there.
func TestAPITypesMatchController(t *testing.T) {
	tags := controllerTags(t)
	check := func(controllerType string, typ reflect.Type) {
		t.Helper()
		want := tags[controllerType]
		if want == nil {
			t.Errorf("the controller has no type %s", controllerType)
			return
		}
		for i := range typ.NumField() {
			name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			if _, ok := want[name]; !ok {
				t.Errorf("%s has no JSON field %q", controllerType, name)
			}
		}
	}
	check("ConnectorSpec", reflect.TypeFor[connectorSpec]())
	check("ConnectNetworkBindingSpec", reflect.TypeFor[bindingSpec]())
	class, _ := reflect.TypeFor[connectorClassList]().Field(0).Type.Elem().FieldByName("Spec")
	check("ConnectorClassSpec", class.Type)
	check("ConnectGatewaySpec", reflect.TypeFor[gatewaySpec]())
	check("ConnectGatewayPlacementPolicy", reflect.TypeFor[gatewayPlacement]())
	check("ConnectGatewayAvailability", reflect.TypeFor[gatewayAvailability]())
	if _, ok := tags["ConnectGatewaySpec"]["contractVersion"]; !ok {
		t.Error("ConnectGatewaySpec has no contractVersion")
	}
	if _, ok := tags["ConnectGatewaySpec"]["networkRef"]; !ok {
		t.Error("ConnectGatewaySpec has no networkRef")
	}
}

// TestPlacementTypesMatchController checks the JSON names of the
// ConnectGatewayPlacement fields the daemon reads.
func TestPlacementTypesMatchController(t *testing.T) {
	tags := controllerTags(t)
	item := reflect.TypeFor[placementList]().Field(0).Type.Elem()
	for field, controllerType := range map[string]string{"Spec": "ConnectGatewayPlacementSpec", "Status": "ConnectGatewayPlacementStatus"} {
		typ, _ := item.FieldByName(field)
		want := tags[controllerType]
		if want == nil {
			t.Errorf("the controller has no type %s", controllerType)
			continue
		}
		for i := range typ.Type.NumField() {
			name, _, _ := strings.Cut(typ.Type.Field(i).Tag.Get("json"), ",")
			if _, ok := want[name]; !ok {
				t.Errorf("%s has no JSON field %q", controllerType, name)
			}
		}
	}
}

// TestPreferredLocationMatchesController checks the two fields the nearest
// location feature adds: ConnectNetworkBindingSpec's preferredLocation, which
// the daemon sets, and ConnectNetworkBindingStatus's location, which it
// reads.
func TestPreferredLocationMatchesController(t *testing.T) {
	tags := controllerTags(t)
	if _, ok := tags["ConnectNetworkBindingSpec"]["preferredLocation"]; !ok {
		t.Error("ConnectNetworkBindingSpec has no preferredLocation")
	}
	if _, ok := reflect.TypeFor[bindingSpec]().FieldByName("PreferredLocation"); !ok {
		t.Error("the daemon's bindingSpec has no PreferredLocation")
	}
	patch, _ := reflect.TypeFor[bindingPatch]().FieldByName("Spec")
	if got, _, _ := strings.Cut(patch.Type.Field(0).Tag.Get("json"), ","); tags["ConnectNetworkBindingSpec"][got] == "" {
		t.Errorf("the patch sets %q, which ConnectNetworkBindingSpec does not have", got)
	}
	if _, ok := tags["ConnectNetworkBindingStatus"]["location"]; !ok {
		t.Error("ConnectNetworkBindingStatus has no location")
	}
	status, _ := reflect.TypeFor[bindingObject]().FieldByName("Status")
	location, _ := status.Type.FieldByName("Location")
	if got, _, _ := strings.Cut(location.Tag.Get("json"), ","); tags["ConnectNetworkBindingStatus"][got] == "" {
		t.Errorf("the daemon reads status.%s, which ConnectNetworkBindingStatus does not have", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
