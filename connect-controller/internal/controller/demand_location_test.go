package controller

import (
	"context"
	"testing"
	"time"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// selectionWorld builds a gateway with one placement per location. A
// location listed in notReady has a placement that is not Ready, and one
// listed in noMetro has not been assigned a metro yet.
func selectionWorld(t *testing.T, locations, notReady, noMetro []string) (client.Client, *connectv1alpha1.ConnectGateway) {
	t.Helper()
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}}
	var objects []client.Object
	for _, location := range locations {
		placement := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "gw-" + location, Labels: map[string]string{"connect.datum.net/gateway": "gw"},
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))},
		}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: location}}
		status := metav1.ConditionTrue
		for _, name := range notReady {
			if name == location {
				status = metav1.ConditionFalse
			}
		}
		placement.Status.Metro = location
		for _, name := range noMetro {
			if name == location {
				placement.Status.Metro = ""
			}
		}
		meta.SetStatusCondition(&placement.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: "Test"})
		objects = append(objects, placement)
	}
	return testClient(t).WithObjects(objects...).Build(), gateway
}

func TestSelectDemandPlacement(t *testing.T) {
	for _, test := range []struct {
		name               string
		locations          []string
		notReady, noMetro  []string
		preferred, current string // Location, and placement the binding is on
		want               string
	}{
		{name: "unset keeps the first Ready Location", locations: []string{"region-two", "region-one"}, want: "gw-region-one"},
		{name: "unset keeps the current placement while Ready", locations: []string{"region-one", "region-two"}, current: "gw-region-two", want: "gw-region-two"},
		{name: "unset leaves a not Ready current for the first Ready", locations: []string{"region-one", "region-two", "region-three"}, notReady: []string{"region-three"}, current: "gw-region-three", want: "gw-region-one"},
		{name: "unset keeps the current when none is Ready", locations: []string{"region-one", "region-two"}, notReady: []string{"region-one", "region-two"}, current: "gw-region-two", want: "gw-region-two"},
		{name: "preferred and Ready is chosen first", locations: []string{"region-one", "region-two"}, preferred: "region-two", want: "gw-region-two"},
		{name: "preferred moves a binding that is Ready elsewhere", locations: []string{"region-one", "region-two"}, preferred: "region-two", current: "gw-region-one", want: "gw-region-two"},
		{name: "preferred equal to current stays", locations: []string{"region-one", "region-two"}, preferred: "region-two", current: "gw-region-two", want: "gw-region-two"},
		{name: "preferred not Ready keeps the current", locations: []string{"region-one", "region-two"}, notReady: []string{"region-two"}, preferred: "region-two", current: "gw-region-one", want: "gw-region-one"},
		{name: "preferred not Ready falls back to the first Ready", locations: []string{"region-one", "region-two", "region-three"}, notReady: []string{"region-three"}, preferred: "region-three", want: "gw-region-one"},
		{name: "preferred without a metro is not chosen", locations: []string{"region-one", "region-two"}, noMetro: []string{"region-two"}, preferred: "region-two", want: "gw-region-one"},
		{name: "preferred naming no placement is ignored", locations: []string{"region-one", "region-two"}, preferred: "region-nine", current: "gw-region-two", want: "gw-region-two"},
		{name: "preferred naming no placement picks the first Ready", locations: []string{"region-one", "region-two"}, preferred: "region-nine", want: "gw-region-one"},
		{name: "no Ready placement and no previous", locations: []string{"region-one"}, notReady: []string{"region-one"}, preferred: "region-one"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c, gateway := selectionWorld(t, test.locations, test.notReady, test.noMetro)
			binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "b"}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{PreferredLocation: test.preferred}, Status: connectv1alpha1.ConnectNetworkBindingStatus{SelectedPlacementRef: test.current}}
			got, err := selectDemandPlacement(context.Background(), c, binding, gateway)
			if err != nil {
				t.Fatal(err)
			}
			name := ""
			if got != nil {
				name = got.Name
			}
			if name != test.want {
				t.Fatalf("selected %q, want %q", name, test.want)
			}
		})
	}
}

// A placement the gateway does not own is never chosen, even when preferred.
func TestSelectDemandPlacementIgnoresForeignAndDeletingPlacements(t *testing.T) {
	c, gateway := selectionWorld(t, []string{"region-one", "region-two"}, nil, nil)
	other := &connectv1alpha1.ConnectGatewayPlacement{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "default", Name: "gw-region-two"}, other); err != nil {
		t.Fatal(err)
	}
	other.OwnerReferences[0].UID = "someone-else"
	if err := c.Update(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "b"}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{PreferredLocation: "region-two"}}
	got, err := selectDemandPlacement(context.Background(), c, binding, gateway)
	if err != nil || got == nil || got.Name != "gw-region-one" {
		t.Fatalf("selected %v, %v", got, err)
	}
}

// at runs fn as the endpoint at location, which has its own request,
// certificate, VPC and hostname, then switches the world back.
func (world *keyWorld) at(location string, fn func()) {
	world.t.Helper()
	name, vpc, hostname, member, created := world.name, world.vpc, world.hostname, world.member, world.memberCreated
	defer func() {
		world.name, world.vpc, world.hostname, world.member, world.memberCreated = name, vpc, hostname, member, created
	}()
	world.name = endpoints.Name("customer-uid", "gw-uid", location)
	world.vpc.Name = "default-" + location
	world.hostname, world.member = "", nil
	fn()
}

// addLocation gives the gateway a placement at location and serves its
// endpoint, as another Location of the same gateway.
func (world *keyWorld) addLocation(location string) *connectv1alpha1.ConnectGatewayPlacement {
	world.t.Helper()
	placement := world.matchLocation(location)
	world.serveLocation(location, placement)
	return placement
}

// matchLocation gives the gateway a placement and an endpoint at location,
// whose cell has reported nothing.
func (world *keyWorld) matchLocation(location string) *connectv1alpha1.ConnectGatewayPlacement {
	world.t.Helper()
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		world.t.Fatal(err)
	}
	placement := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "gw-" + location, Labels: map[string]string{"connect.datum.net/gateway": "gw"},
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))},
	}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: location}}
	if err := world.customer.Create(world.ctx, placement); err != nil {
		world.t.Fatal(err)
	}
	// The gateway selects the new Location too, or its endpoint is withdrawn.
	place := unstructuredObject(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", location)
	place.SetUID(types.UID(location + "-uid"))
	place.Object["spec"] = map[string]any{"topology": map[string]any{"region": location}}
	if err := world.customer.Create(world.ctx, place); err != nil {
		world.t.Fatal(err)
	}
	world.locations = append(world.locations, location)
	gateway.Spec.Placement.LocationSelector = metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "region", Operator: metav1.LabelSelectorOpIn, Values: append([]string{"dfw"}, world.locations...)}}}
	if err := world.customer.Update(world.ctx, gateway); err != nil {
		world.t.Fatal(err)
	}
	world.syncPlacements(gateway)
	return placement
}

// serveLocation has the cell at location serve the gateway's endpoint.
func (world *keyWorld) serveLocation(location string, placement *connectv1alpha1.ConnectGatewayPlacement) {
	world.t.Helper()
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
		world.t.Fatal(err)
	}
	world.at(location, func() {
		world.sweep(2)
		world.hostname = world.endpoint().Spec.Hostname
		world.sweep(2)
		world.issue()
		world.sweep(2)
		world.observe("Serving", "", nil)
		world.sweep(1)
	})
	world.syncPlacements(gateway)
	if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(placement), placement); err != nil {
		world.t.Fatal(err)
	}
	if !meta.IsStatusConditionTrue(placement.Status.Conditions, "Ready") || placement.Status.Metro != location {
		world.t.Fatalf("placement at %s not Ready: %+v", location, placement.Status)
	}
}

func (world *keyWorld) syncPlacements(gateway *connectv1alpha1.ConnectGateway) {
	world.t.Helper()
	selected := map[string]string{"dfw": "dfw", "iad": "iad"}
	for _, location := range world.locations {
		selected[location] = location
	}
	if err := world.service.Sync(world.ctx, world.customer, "customer", gateway, selected); err != nil {
		world.t.Fatal(err)
	}
	if err := updateManagedEndpointStatus(world.ctx, world.customer, gateway, selected); err != nil {
		world.t.Fatal(err)
	}
}

func (world *keyWorld) setPreferred(name, location string) {
	world.t.Helper()
	binding := &connectv1alpha1.ConnectNetworkBinding{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: name}, binding); err != nil {
		world.t.Fatal(err)
	}
	binding.Spec.PreferredLocation = location
	if err := world.customer.Update(world.ctx, binding); err != nil {
		world.t.Fatal(err)
	}
}

// A binding moves to its preferred Location only once its key there is Ready,
// and until then keeps working from the Location it is on.
func TestDemandBindingMovesOnlyOnceThePreferredGrantIsReady(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	binding := world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || binding.Status.Location != "dfw" || binding.Status.SelectedPlacementRef != "gw-dfw" {
		t.Fatalf("binding before a second Location: %+v", binding.Status)
	}
	world.addLocation("iad")
	hostnames := map[string]string{"dfw": world.hostname}
	world.at("iad", func() { hostnames["iad"] = world.endpoint().Spec.Hostname })
	if hostnames["dfw"] == hostnames["iad"] || hostnames["iad"] == "" {
		t.Fatalf("hostnames %v", hostnames)
	}

	serving := func(context string, location string) *connectv1alpha1.ConnectNetworkBinding {
		t.Helper()
		binding := world.reconcile("laptop-default")
		condition := readyCondition(binding)
		if condition == nil || condition.Status != metav1.ConditionTrue || binding.Status.Location != location || binding.Status.SelectedPlacementRef != "gw-"+location || binding.Status.Transport == nil || binding.Status.Transport.Authority != hostnames[location] || binding.Status.Transport.VPCSelector != "ns-"+mappedNamespaceUID+"/default-"+location {
			t.Fatalf("%s: want Ready at %s, got %+v", context, location, binding.Status)
		}
		return binding
	}

	// Both Locations Ready, but the key at the preferred one is not placed:
	// the binding stays Ready where it is, however often it is reconciled.
	world.sweep(1)
	world.setPreferred("laptop-default", "iad")
	for range 3 {
		serving("preferred key not delivered", "dfw")
	}
	world.at("iad", func() {
		world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(false, "VPCNotFound", 4))
	})
	serving("preferred key refused by the cell", "dfw")
	world.at("iad", func() {
		world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 3))
	})
	serving("preferred key reported for an old generation", "dfw")

	// The cell reports the preferred key Ready: now it moves.
	world.at("iad", func() {
		world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	})
	moved := serving("preferred key Ready", "iad")
	if again := world.reconcile("laptop-default"); again.ResourceVersion != moved.ResourceVersion {
		t.Fatal("unchanged binding status rewritten")
	}

	// Both keys are Ready, so a change of preference moves the binding.
	world.setPreferred("laptop-default", "dfw")
	serving("preferred moved back", "dfw")

	// Unset keeps the binding where it is rather than moving it again.
	world.setPreferred("laptop-default", "iad")
	serving("preferred again", "iad")
	world.setPreferred("laptop-default", "")
	serving("preference cleared", "iad")

	// A preferred Location the gateway has no placement in changes nothing.
	world.setPreferred("laptop-default", "region-nine")
	serving("unknown preferred Location", "iad")
}

// A preferred placement that is not Ready is not chosen, and the binding
// keeps working from its current one.
func TestDemandBindingIgnoresAPreferredPlacementThatIsNotReady(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	placement := world.addLocation("iad")
	world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	world.at("iad", func() {
		world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	})
	meta.SetStatusCondition(&placement.Status.Conditions, metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "EndpointPending"})
	if err := world.customer.Status().Update(world.ctx, placement); err != nil {
		t.Fatal(err)
	}
	world.setPreferred("laptop-default", "iad")
	binding := world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || binding.Status.Location != "dfw" {
		t.Fatalf("binding with a preferred placement that is not Ready: %+v", binding.Status)
	}
}

// A new binding waits for its preferred Location for a minute, then is served
// from another Location rather than stranded, and moves once the preferred
// key is Ready.
func TestDemandNewBindingFallsBackAfterTheGracePeriod(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	world.addLocation("iad")
	world.setPreferred("laptop-default", "iad")
	world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	binding := world.reconcile("laptop-default")
	created := binding.CreationTimestamp.Time
	at := func(age time.Duration) *connectv1alpha1.ConnectNetworkBinding {
		world.clock = created.Add(age)
		return world.reconcile("laptop-default")
	}

	// Only the preferred Location's key is missing: wait for it.
	for _, age := range []time.Duration{10 * time.Second, 59 * time.Second} {
		binding = at(age)
		if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionFalse || binding.Status.Transport != nil || binding.Status.Location == "dfw" {
			t.Fatalf("at %s: want not Ready and not served from dfw, got %+v", age, binding.Status)
		}
	}
	binding = at(61 * time.Second)
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || binding.Status.Location != "dfw" || binding.Status.SelectedPlacementRef != "gw-dfw" {
		t.Fatalf("after the grace period: want Ready at dfw, got %+v", binding.Status)
	}
	// Still waiting for the preferred key: it stays where it is.
	if binding = at(90 * time.Second); binding.Status.Location != "dfw" || readyCondition(binding).Status != metav1.ConditionTrue {
		t.Fatalf("fallback not kept: %+v", binding.Status)
	}
	world.at("iad", func() {
		world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	})
	binding = at(95 * time.Second)
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || binding.Status.Location != "iad" || binding.Status.SelectedPlacementRef != "gw-iad" {
		t.Fatalf("after the preferred key is Ready: want Ready at iad, got %+v", binding.Status)
	}
}

// After the grace period a new binding is served from any other Ready
// placement whose key is usable, whichever way the Locations sort, and
// returns to its preferred Location once the key there is Ready.
func TestDemandNewBindingFallsBackToAnyUsablePlacement(t *testing.T) {
	for _, test := range []struct {
		name      string
		locations []string // added after dfw
		preferred string
		keyed     string // the only Location whose key is Ready before the preferred one
	}{
		{name: "preferred sorts last", locations: []string{"iad"}, preferred: "iad", keyed: "dfw"},
		{name: "preferred sorts first", locations: []string{"atl"}, preferred: "atl", keyed: "dfw"},
		{name: "three placements, preferred first, only the last keyed", locations: []string{"atl", "iad"}, preferred: "atl", keyed: "iad"},
		{name: "three placements, preferred in the middle, only the last keyed", locations: []string{"atl", "iad"}, preferred: "dfw", keyed: "iad"},
	} {
		t.Run(test.name, func(t *testing.T) {
			world := newKeyWorld(t)
			world.bind("laptop-default", "laptop")
			world.sweep(1)
			for _, location := range test.locations {
				world.addLocation(location)
			}
			world.setPreferred("laptop-default", test.preferred)
			placeKey := func(location string) {
				if location == "dfw" {
					world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
					return
				}
				world.at(location, func() {
					world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
				})
			}
			placeKey(test.keyed)
			binding := world.reconcile("laptop-default")
			created := binding.CreationTimestamp.Time
			at := func(age time.Duration) *connectv1alpha1.ConnectNetworkBinding {
				world.clock = created.Add(age)
				return world.reconcile("laptop-default")
			}
			for _, age := range []time.Duration{10 * time.Second, 59 * time.Second} {
				binding = at(age)
				if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionFalse || binding.Status.Transport != nil || binding.Status.Location == test.keyed {
					t.Fatalf("at %s: want not Ready and not served from %s, got %+v", age, test.keyed, binding.Status)
				}
			}
			for _, age := range []time.Duration{61 * time.Second, 90 * time.Second} {
				binding = at(age)
				if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || binding.Status.Transport == nil || binding.Status.Location != test.keyed || binding.Status.SelectedPlacementRef != "gw-"+test.keyed {
					t.Fatalf("at %s: want Ready at %s, got %+v", age, test.keyed, binding.Status)
				}
			}
			placeKey(test.preferred)
			binding = at(95 * time.Second)
			if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || binding.Status.Location != test.preferred || binding.Status.SelectedPlacementRef != "gw-"+test.preferred {
				t.Fatalf("after the preferred key is Ready: want Ready at %s, got %+v", test.preferred, binding.Status)
			}
		})
	}
}

// A binding with no preference stays on its placement when the key there
// stops being Ready, however old the binding is: only a binding waiting for
// the Location it prefers is served from another one.
func TestDemandBindingWithNoPreferenceStaysOnItsPlacement(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	world.addLocation("iad")
	world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	world.at("iad", func() {
		world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	})
	world.setPreferred("laptop-default", "iad")
	binding := world.reconcile("laptop-default")
	if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionTrue || binding.Status.Location != "iad" {
		t.Fatalf("binding at its preferred Location: %+v", binding.Status)
	}
	created := binding.CreationTimestamp.Time
	world.at("iad", func() {
		world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(false, "VPCNotFound", 4))
	})
	for _, preferred := range []string{"", "region-nine"} {
		world.setPreferred("laptop-default", preferred)
		world.clock = created.Add(10 * time.Minute)
		binding = world.reconcile("laptop-default")
		if condition := readyCondition(binding); condition == nil || condition.Status != metav1.ConditionFalse || binding.Status.SelectedPlacementRef != "gw-iad" || binding.Status.Location != "iad" {
			t.Fatalf("preferred %q: want not Ready and still at iad, got %+v", preferred, binding.Status)
		}
	}
}
