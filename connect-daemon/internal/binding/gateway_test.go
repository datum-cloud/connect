package binding

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// noGatewayProject is a project with the Network and a class and no gateway.
func noGatewayProject(f *fakeCluster) {
	f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
	f.put(networksPath+"/"+writerNetwork, object{"metadata": object{"name": writerNetwork}})
	f.controller = readyController
}

func TestGatewayName(t *testing.T) {
	long := strings.Repeat("n", 63)
	tests := []struct{ network, want string }{
		{"net-a", "net-a"},
		{"net.a", "net.a"},
		{long, long}, // 63, kept
	}
	for _, tt := range tests {
		if got := GatewayName(tt.network); got != tt.want {
			t.Errorf("GatewayName(%q) = %q, want %q", tt.network, got, tt.want)
		}
	}
	// Longer names are cut and get a hash suffix, still a valid label.
	a, b := GatewayName(long+"a"), GatewayName(long+"b")
	for _, got := range []string{a, b, GatewayName(strings.Repeat("a.", 100)), GatewayName(strings.Repeat("a-", 40))} {
		if len(got) > 63 || !validLabel(got) {
			t.Errorf("name %q is not a DNS label of at most 63 characters", got)
		}
	}
	if a == b {
		t.Errorf("two long networks share the name %q", a)
	}
	if a != GatewayName(long+"a") {
		t.Error("the name is not deterministic")
	}
	if !strings.HasPrefix(a, strings.Repeat("n", 54)) || len(a) != 63 {
		t.Errorf("long name %q", a)
	}
	// A cut that lands on a hyphen does not leave two in a row.
	if got := GatewayName(strings.Repeat("a", 53) + "-" + strings.Repeat("b", 20)); strings.Contains(got, "--") {
		t.Errorf("name %q has a double hyphen", got)
	}
}

func TestEnsureBindingGatewaySetup(t *testing.T) {
	ctx := context.Background()
	wantName := GatewayName(writerNetwork)

	t.Run("without consent it creates nothing and names the gateway", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		var need *GatewaySetupRequiredError
		if !errors.As(err, &need) || need.Network != writerNetwork || need.Gateway != wantName {
			t.Fatalf("EnsureBinding: %v", err)
		}
		if len(f.writes()) != 0 {
			t.Errorf("writes %q", f.writes())
		}
		for _, r := range f.requests {
			if strings.Contains(r, "locations") {
				t.Errorf("the Locations were read: %s", r)
			}
		}
	})

	t.Run("with consent it creates one gateway, then the Connector and the binding", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		w := newWriter(t, server, nil)
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
		if err != nil {
			t.Fatal(err)
		}
		if joined != (Joined{Binding: bindingName(), Gateway: wantName, Created: true}) {
			t.Errorf("joined %+v", joined)
		}
		if got := f.writes(); !slices.Equal(got, []string{"POST " + gatewaysPath, "POST " + connectorsPath, "POST " + bindingsPath}) {
			t.Fatalf("writes %q", got)
		}
		want := object{
			"apiVersion": "connect.datumapis.com/v1alpha1", "kind": "ConnectGateway",
			"metadata": map[string]any{"name": wantName},
			"spec": map[string]any{
				"contractVersion": "managed-network-v1", "networkRef": writerNetwork,
				"placement": map[string]any{
					"locationSelector": map[string]any{"matchExpressions": []any{
						map[string]any{"key": "topology.datum.net/region", "operator": "Exists"},
					}},
					"availability": map[string]any{"minReady": float64(1)},
				},
			},
		}
		f.mu.Lock()
		got := f.bodies[0]
		f.mu.Unlock()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("created gateway\n%v\nwant\n%v", got, want)
		}

		// A second join finds the gateway and the binding and creates nothing.
		again, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
		if err != nil || again.Created || again.Gateway != wantName || len(f.writes()) != 3 {
			t.Errorf("second EnsureBinding: %+v, %v, writes %q", again, err, f.writes())
		}
	})

	t.Run("an existing managed gateway is used and none is created", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		f.put(gatewaysPath+"/gw-managed", managedGateway("gw-managed", ""))
		joined, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
		if err != nil || joined.Gateway != "gw-managed" {
			t.Fatalf("EnsureBinding: %+v, %v", joined, err)
		}
		if got := f.writes(); !slices.Equal(got, []string{"POST " + connectorsPath, "POST " + bindingsPath}) {
			t.Errorf("writes %q", got)
		}
	})

	t.Run("an existing binding is never given a new gateway", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		f.put(connectorsPath+"/"+writerConnector, ownConnector())
		f.put(bindingsPath+"/"+bindingName(), object{"metadata": object{"name": bindingName()},
			"spec": object{"gatewayRef": "gw-gone", "connectorRef": writerConnector, "networkRef": writerNetwork}})
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
		var owned *OwnershipError
		if !errors.As(err, &owned) || len(f.writes()) != 0 {
			t.Errorf("EnsureBinding: %v, writes %q", err, f.writes())
		}
	})

	t.Run("a named gateway that does not exist is not replaced by a new one", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Name: "gw-x", Explicit: true, Create: true})
		var missing *GatewayNotFoundError
		if !errors.As(err, &missing) || len(f.writes()) != 0 {
			t.Errorf("EnsureBinding: %v, writes %q", err, f.writes())
		}
	})

	// raced makes another device create the gateway between the listing of
	// the gateways and this call's create, so the create answers 409.
	raced := func(f *fakeCluster, gateway object) {
		f.controller = func(path string, obj object) {
			readyController(path, obj)
			if path == networksPath+"/"+writerNetwork {
				if _, ok := f.objects[gatewaysPath+"/"+wantName]; !ok {
					f.store(gatewaysPath+"/"+wantName, gateway)
				}
			}
		}
	}

	t.Run("a create race reads the winner and uses a managed gateway for the network", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		raced(f, managedGateway(wantName, writerNetwork))
		joined, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
		if err != nil || joined.Gateway != wantName || !joined.Created {
			t.Fatalf("EnsureBinding: %+v, %v", joined, err)
		}
		if got := f.writes(); !slices.Equal(got, []string{"POST " + gatewaysPath, "POST " + connectorsPath, "POST " + bindingsPath}) {
			t.Errorf("writes %q", got)
		}
	})

	t.Run("a create race lost to another network's or a legacy gateway is refused", func(t *testing.T) {
		for name, other := range map[string]object{
			"another network": managedGateway(wantName, "other-net"),
			"legacy":          legacyGateway(wantName, writerNetwork),
		} {
			f, server := newFakeCluster(t)
			noGatewayProject(f)
			raced(f, other)
			_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
			var owned *OwnershipError
			if !errors.As(err, &owned) || !strings.Contains(err.Error(), "connectgateways/"+wantName) {
				t.Errorf("%s: %v", name, err)
			}
			if got := f.writes(); !slices.Equal(got, []string{"POST " + gatewaysPath}) {
				t.Errorf("%s: writes %q", name, got)
			}
		}
	})

	t.Run("quota and permission refusals keep their types", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		f.refuse["POST "+gatewaysPath] = refusalAnswer{http.StatusForbidden, `{"message":"` + quotaMessage + `"}`}
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
		var quota *QuotaError
		if !errors.As(err, &quota) || !strings.Contains(quota.Resource, "connectgateways") {
			t.Errorf("quota: %v", err)
		}
		f, server = newFakeCluster(t)
		noGatewayProject(f)
		f.refuse["POST "+gatewaysPath] = refusalAnswer{http.StatusForbidden, `{"message":"forbidden"}`}
		_, err = newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Create: true})
		if !errors.Is(err, ErrRefused) || errors.As(err, &quota) {
			t.Errorf("permission: %v", err)
		}
	})
}

func TestEnsureBindingWaitsForTheGateway(t *testing.T) {
	ctx := context.Background()
	// gatewayStatus sets the gateway's conditions; the binding is never Ready.
	setup := func(t *testing.T, conditions []any, timeout time.Duration) (*Writer, *fakeCluster) {
		f, server := newFakeCluster(t)
		project(f)
		f.controller = func(path string, obj object) {
			if strings.HasPrefix(path, connectorsPath+"/") {
				markReady(obj, "Ready")
			}
			if path == gatewaysPath+"/gw-managed" && conditions != nil {
				obj["status"] = object{"conditions": conditions}
			}
			if path == bindingsPath+"/"+bindingName() {
				obj["status"] = object{"conditions": []any{object{"type": "Ready", "status": "False", "reason": "GatewayProvisioning", "observedGeneration": 1}}}
			}
		}
		return newWriter(t, server, func(c *WriterConfig) { c.BindingTimeout = timeout }), f
	}

	t.Run("a gateway that is not Ready when the wait runs out is still being set up", func(t *testing.T) {
		w, _ := setup(t, []any{object{"type": "Ready", "status": "False", "reason": "InsufficientReady", "observedGeneration": 1}}, 50*time.Millisecond)
		_, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		var provisioning *GatewayProvisioningError
		var unavailable *UnavailableError
		if !errors.As(err, &provisioning) || errors.As(err, &unavailable) {
			t.Fatalf("EnsureBinding: %v", err)
		}
		if provisioning.Gateway != "gw-managed" || provisioning.Network != writerNetwork || provisioning.Binding != bindingName() {
			t.Errorf("error %+v", provisioning)
		}
	})

	t.Run("a Ready gateway with a binding that is not Ready keeps the old error", func(t *testing.T) {
		w, _ := setup(t, []any{object{"type": "Ready", "status": "True", "reason": "MinimumReady", "observedGeneration": 1}}, 50*time.Millisecond)
		_, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		var unavailable *UnavailableError
		var provisioning *GatewayProvisioningError
		if !errors.As(err, &unavailable) || errors.As(err, &provisioning) {
			t.Errorf("EnsureBinding: %v", err)
		}
	})

	t.Run("a gateway that matches no location fails at once", func(t *testing.T) {
		for name, conditions := range map[string][]any{
			"degraded": {object{"type": "Degraded", "status": "True", "reason": "NoMatchingLocations", "observedGeneration": 1}},
			"selector": {object{"type": "SelectorResolved", "status": "False", "reason": "Invalid", "observedGeneration": 1}},
		} {
			w, _ := setup(t, conditions, 2*time.Second)
			started := time.Now()
			_, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
			var unavailable *UnavailableError
			if !errors.As(err, &unavailable) || !strings.Contains(err.Error(), "no location available") || time.Since(started) > time.Second {
				t.Errorf("%s: %v after %s", name, err, time.Since(started))
			}
		}
	})

	t.Run("a condition from an earlier generation does not fail the wait", func(t *testing.T) {
		w, _ := setup(t, []any{object{"type": "Degraded", "status": "True", "reason": "NoMatchingLocations", "observedGeneration": 7}}, 50*time.Millisecond)
		_, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		var provisioning *GatewayProvisioningError
		if !errors.As(err, &provisioning) {
			t.Errorf("EnsureBinding: %v", err)
		}
	})
}
