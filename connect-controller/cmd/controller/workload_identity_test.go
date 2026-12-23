package main

import (
	"context"
	"flag"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"go.datum.net/connect-controller/internal/workloadidentity"
)

// Every Location is delivered to only when * asks for it: a value that names
// none, as an unset variable leaves, is refused.
func TestWorkloadIdentityLocations(t *testing.T) {
	for value, want := range map[string]struct {
		allowed map[string]bool
		refused bool
	}{
		"location-a":              {allowed: map[string]bool{"location-a": true}},
		" location-a, location-b": {allowed: map[string]bool{"location-a": true, "location-b": true}},
		"*":                       {},
		"":                        {refused: true},
		",":                       {refused: true},
		" , ":                     {refused: true},
		"*,location-a":            {refused: true},
	} {
		got, err := workloadIdentityFlags{Locations: value}.locations()
		if (err != nil) != want.refused || !maps.Equal(got, want.allowed) || (value == "*") != (err == nil && got == nil) {
			t.Errorf("%q: %v (%v)", value, got, err)
		}
	}
}

// The renderer is off by default, and on needs gateway demand.
func TestWorkloadIdentityNeedsGatewayDemand(t *testing.T) {
	var options workloadIdentityFlags
	options.register(flag.NewFlagSet("test", flag.ContinueOnError))
	if renderer, err := options.renderer(endpointFlags{}, nil, nil); err != nil || renderer != nil {
		t.Fatalf("off by default: %v (%v)", renderer, err)
	}
	options.Enabled, options.Locations = true, "*"
	if _, err := options.renderer(endpointFlags{}, nil, nil); err == nil {
		t.Fatal("on without gateway demand")
	}
	if options.MaxKeyAge != workloadidentity.DefaultMaxKeyAge {
		t.Fatalf("keys count for %v by default", options.MaxKeyAge)
	}
	for _, age := range []time.Duration{0, -time.Hour} {
		options.MaxKeyAge = age
		if _, err := options.renderer(endpointFlags{Demand: true}, &projectWriter{}, nil); err == nil ||
			!strings.Contains(err.Error(), "max-key-age") {
			t.Fatalf("keys counting for %v: %v", age, err)
		}
	}
}

// The renderer isn't held to client-go's default of 5 requests a second, at
// which these 60 to the hub and to the root would each take 10 seconds. Nobody
// else's client changes.
func TestTheRendererHasItsOwnLimits(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		answers := map[string]string{
			"/api":  `{"kind":"APIVersions","versions":[]}`,
			"/apis": `{"kind":"APIGroupList","apiVersion":"v1","groups":[]}`,
			"/apis/galactic.datumapis.com/v1alpha1": `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"galactic.datumapis.com/v1alpha1",` +
				`"resources":[{"name":"networkworkloadidentities","namespaced":true,"kind":"NetworkWorkloadIdentity","verbs":["list"]}]}`,
			"/apis/galactic.datumapis.com": `{"kind":"APIGroup","apiVersion":"v1","name":"galactic.datumapis.com",` +
				`"versions":[{"groupVersion":"galactic.datumapis.com/v1alpha1","version":"v1alpha1"}]}`,
			"/apis/galactic.datumapis.com/v1alpha1/namespaces/masque-system/networkworkloadidentities": `{"apiVersion":"galactic.datumapis.com/v1alpha1",` +
				`"kind":"NetworkWorkloadIdentityList","metadata":{},"items":[]}`,
		}
		if answer, ok := answers[r.URL.Path]; ok {
			_, _ = w.Write([]byte(answer))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(kubeconfig, []byte(`{"apiVersion":"v1","kind":"Config","current-context":"c","users":[{"name":"u","user":{}}],`+
		`"clusters":[{"name":"c","cluster":{"server":"`+server.URL+`"}}],"contexts":[{"name":"c","context":{"cluster":"c","user":"u"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	root := &rest.Config{Host: server.URL}
	renderer, err := workloadIdentityFlags{Enabled: true, Locations: "*", MaxKeyAge: time.Hour}.renderer(endpointFlags{Demand: true, KarmadaConfig: kubeconfig,
		RuntimeNamespace: "masque-system"}, &projectWriter{}, root)
	if err != nil {
		t.Fatal(err)
	}
	if root.QPS != 0 || root.Burst != 0 {
		t.Fatalf("the shared configuration changed: %v, %d", root.QPS, root.Burst)
	}
	if renderer.MaxKeyAge != time.Hour {
		t.Fatalf("keys count for %v, want what the flag says", renderer.MaxKeyAge)
	}
	for name, c := range map[string]client.Client{"hub": renderer.Hub, "writer": renderer.Writer.Hub, "root": renderer.Root} {
		began := time.Now()
		for range 60 {
			var list unstructured.UnstructuredList
			list.SetGroupVersionKind(schema.GroupVersionKind{Group: "galactic.datumapis.com", Version: "v1alpha1", Kind: "NetworkWorkloadIdentityList"})
			if err := c.List(context.Background(), &list, client.InNamespace("masque-system")); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("%s: 60 requests took %s", name, took)
		}
	}
	if renderer.HubNames == nil {
		t.Error("the renderer has no watch of the hub's objects")
	}
}
