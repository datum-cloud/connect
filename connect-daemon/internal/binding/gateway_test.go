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

const locationsPath = controlPlane + locationsAPIPath

func location(name, region string, ready bool, more map[string]any) object {
	topology := object{}
	if region != "" {
		topology[regionKey] = region
	}
	spec := object{"topology": topology}
	for k, v := range more {
		if k == "coordinates" {
			spec[k] = v
		} else {
			topology[k] = v
		}
	}
	status := "False"
	if ready {
		status = "True"
	}
	return object{
		"metadata": object{"name": name}, "spec": spec,
		"status": object{"conditions": []any{object{"type": "Ready", "status": status}}},
	}
}

// noGatewayProject is a project with the Network and a class, no gateway
// and three Locations: two eligible, one not Ready and one without a region.
func noGatewayProject(f *fakeCluster) {
	f.put(classesPath+"/masque", readyClass("masque", "masque-v1"))
	f.put(networksPath+"/"+writerNetwork, object{"metadata": object{"name": writerNetwork}})
	f.put(locationsPath+"/loc-b", location("loc-b", "region-two", true, map[string]any{
		cityKey: "Example City Two", cityCode: "ecb", countryCd: "bb",
		"coordinates": object{"latitude": "10.5", "longitude": "-20.25"},
	}))
	f.put(locationsPath+"/loc-a", location("loc-a", "region-one", true, map[string]any{cityKey: "Example City", cityCode: "eca", countryCd: "aa"}))
	f.put(locationsPath+"/loc-down", location("loc-down", "region-three", false, nil))
	f.put(locationsPath+"/loc-bare", location("loc-bare", "", true, nil))
	f.controller = readyController
}

func TestGatewayName(t *testing.T) {
	long := strings.Repeat("n", 60)
	tests := []struct{ network, location, want string }{
		{"net-a", "loc-a", "net-a-loc-a"},
		{"net.a", "loc.a", "net-a-loc-a"},
		{strings.Repeat("n", 30), strings.Repeat("l", 32), strings.Repeat("n", 30) + "-" + strings.Repeat("l", 32)}, // 63, kept
	}
	for _, tt := range tests {
		if got := GatewayName(tt.network, tt.location); got != tt.want {
			t.Errorf("GatewayName(%q, %q) = %q, want %q", tt.network, tt.location, got, tt.want)
		}
	}
	// Longer names are cut and get a hash suffix, still a valid label.
	a, b := GatewayName(long, "loc-a"), GatewayName(long, "loc-b")
	for _, got := range []string{a, b, GatewayName("n", strings.Repeat("l", 70)), GatewayName(strings.Repeat("a-", 40), "x")} {
		if len(got) > 63 || !validLabel(got) {
			t.Errorf("name %q is not a DNS label of at most 63 characters", got)
		}
	}
	if a == b {
		t.Errorf("two locations of a long network share the name %q", a)
	}
	if a != GatewayName(long, "loc-a") {
		t.Error("the name is not deterministic")
	}
	if !strings.HasPrefix(a, strings.Repeat("n", 54)) || len(a) != 63 {
		t.Errorf("long name %q", a)
	}
	// A cut that lands on a hyphen does not leave two in a row.
	if got := GatewayName(strings.Repeat("a", 53)+"-b", "loc"); strings.Contains(got, "--") {
		t.Errorf("name %q has a double hyphen", got)
	}
}

func TestEnsureBindingGatewaySetup(t *testing.T) {
	ctx := context.Background()
	wantName := GatewayName(writerNetwork, "loc-a")

	t.Run("without consent it lists the eligible locations and creates nothing", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{})
		var need *GatewaySetupRequiredError
		if !errors.As(err, &need) {
			t.Fatalf("EnsureBinding: %v", err)
		}
		want := []GatewayLocation{
			{Name: "loc-a", Region: "region-one", City: "Example City", CityCode: "eca", CountryCode: "aa"},
			{Name: "loc-b", Region: "region-two", City: "Example City Two", CityCode: "ecb", CountryCode: "bb", Latitude: "10.5", Longitude: "-20.25"},
		}
		if need.Network != writerNetwork || !reflect.DeepEqual(need.Locations, want) {
			t.Errorf("error %+v, want locations %+v", need, want)
		}
		if len(f.writes()) != 0 {
			t.Errorf("writes %q", f.writes())
		}
	})

	t.Run("with consent it creates the gateway, then the Connector and the binding", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		w := newWriter(t, server, nil)
		joined, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: "loc-a"})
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
						map[string]any{"key": "topology.datum.net/region", "operator": "In", "values": []any{"region-one"}},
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
		again, err := w.EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: "loc-b"})
		if err != nil || again.Created || again.Gateway != wantName || len(f.writes()) != 3 {
			t.Errorf("second EnsureBinding: %+v, %v, writes %q", again, err, f.writes())
		}
	})

	t.Run("a location that is not eligible is refused with the list", func(t *testing.T) {
		for _, name := range []string{"loc-down", "loc-bare", "nowhere"} {
			f, server := newFakeCluster(t)
			noGatewayProject(f)
			_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: name})
			var bad *LocationNotEligibleError
			if !errors.As(err, &bad) || !strings.Contains(err.Error(), "loc-a, loc-b") || len(f.writes()) != 0 {
				t.Errorf("%s: %v, writes %q", name, err, f.writes())
			}
		}
	})

	t.Run("no eligible location or no permission to list them needs an administrator", func(t *testing.T) {
		tests := map[string]func(f *fakeCluster){
			"none": func(f *fakeCluster) {
				f.mu.Lock()
				delete(f.objects, locationsPath+"/loc-a")
				delete(f.objects, locationsPath+"/loc-b")
				f.mu.Unlock()
			},
			"forbidden": func(f *fakeCluster) { f.refuse["GET "+locationsPath] = refusalAnswer{http.StatusForbidden, `{}`} },
		}
		for name, setup := range tests {
			for _, choice := range []GatewayChoice{{}, {CreateIn: "loc-a"}} {
				f, server := newFakeCluster(t)
				noGatewayProject(f)
				setup(f)
				_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, choice)
				var unavailable *UnavailableError
				if !errors.As(err, &unavailable) || !strings.Contains(err.Error(), "an administrator must create the gateway") || len(f.writes()) != 0 {
					t.Errorf("%s %+v: %v, writes %q", name, choice, err, f.writes())
				}
			}
		}
	})

	t.Run("an existing managed gateway is used and none is created", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		f.put(gatewaysPath+"/gw-managed", managedGateway("gw-managed", ""))
		joined, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: "loc-a"})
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
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: "loc-a"})
		var owned *OwnershipError
		if !errors.As(err, &owned) || len(f.writes()) != 0 {
			t.Errorf("EnsureBinding: %v, writes %q", err, f.writes())
		}
	})

	t.Run("a named gateway that does not exist is not replaced by a new one", func(t *testing.T) {
		f, server := newFakeCluster(t)
		noGatewayProject(f)
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{Name: "gw-x", Explicit: true, CreateIn: "loc-a"})
		var missing *GatewayNotFoundError
		if !errors.As(err, &missing) || len(f.writes()) != 0 {
			t.Errorf("EnsureBinding: %v, writes %q", err, f.writes())
		}
	})

	// raced makes another device create the gateway between the listing of
	// the Locations and this call's create, so the create answers 409.
	raced := func(f *fakeCluster, gateway object) {
		f.controller = func(path string, obj object) {
			readyController(path, obj)
			if path == locationsPath+"/loc-a" {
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
		joined, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: "loc-a"})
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
			_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: "loc-a"})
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
		_, err := newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: "loc-a"})
		var quota *QuotaError
		if !errors.As(err, &quota) || !strings.Contains(quota.Resource, "connectgateways") {
			t.Errorf("quota: %v", err)
		}
		f, server = newFakeCluster(t)
		noGatewayProject(f)
		f.refuse["POST "+gatewaysPath] = refusalAnswer{http.StatusForbidden, `{"message":"forbidden"}`}
		_, err = newWriter(t, server, nil).EnsureBinding(ctx, writerNetwork, GatewayChoice{CreateIn: "loc-a"})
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
			if !errors.As(err, &unavailable) || !strings.Contains(err.Error(), "can not come up") || time.Since(started) > time.Second {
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
