package controller

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-controller/internal/endpoints"
	galactic "go.datum.net/galactic/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The hub key must decode into Galactic's own MASQUEAuthorizedKeySpec with no
// unknown field, so a renamed or removed Galactic field fails here rather
// than on the cell.
func TestDemandKeyMatchesGalacticSchema(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	encoded, err := json.Marshal(key.Object["spec"])
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(encoded)))
	decoder.DisallowUnknownFields()
	var spec galactic.MASQUEAuthorizedKeySpec
	if err := decoder.Decode(&spec); err != nil {
		t.Fatalf("hub key spec is not Galactic's schema: %v\n%s", err, encoded)
	}
	allow := []galactic.TrafficRule{{Name: "allow-private", Action: galactic.ActionAllow, Match: &galactic.TrafficRuleMatch{Path: new(galactic.PathPrivate)}}}
	if spec.PublicKey != laptopKey || spec.EndpointRef.Name == "" || spec.VPCRef.Namespace != world.vpc.Namespace || spec.VPCRef.Name != world.vpc.Name || !spec.Enabled || spec.Prefix == "" || spec.ClientPool == "" || spec.TrafficPolicy == nil || !equalJSON(spec.TrafficPolicy.Ingress.Rules, allow) || !equalJSON(spec.TrafficPolicy.Egress.Rules, allow) {
		t.Fatalf("hub key spec: %+v", spec)
	}
}

// Transports follow the endpoint's listener: Galactic serves HTTP/2 only on a
// listener with a TCP port.
func TestDemandBindingAdvertisesListenerTransports(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	world.placeKey(world.keyNamed(laptopKey), "cell-a", galacticStatus(true, "Authorized", 4))
	binding := world.reconcile("laptop-default")
	if binding.Status.Transport == nil || strings.Join(binding.Status.Transport.Transports, ",") != "h3,h2" {
		t.Fatalf("transports with TCP and UDP: %+v", binding.Status.Transport)
	}

	endpoint := world.endpoint()
	endpoint.Spec.Assignment.ListenerRef.TCPBackendPort = 0
	if err := world.store.Update(world.ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	binding = world.reconcile("laptop-default")
	if binding.Status.Transport == nil || strings.Join(binding.Status.Transport.Transports, ",") != "h3" {
		t.Fatalf("transports without a TCP port: %+v", binding.Status.Transport)
	}
}

// A key the cell never reports is AuthorizationPending at first and
// AuthorizationStalled once it has waited KeyPendingDeadline, keeping the
// pending message. A report clears it.
func TestDemandKeyPendingDeadline(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	world.placeKey(key, "cell-a", nil)
	start := world.clock
	at := func(age time.Duration) *metav1.Condition {
		world.clock = start.Add(age)
		return readyCondition(world.reconcile("laptop-default"))
	}
	for _, age := range []time.Duration{0, endpoints.KeyPendingDeadline - time.Second} {
		if condition := at(age); condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != endpoints.ReasonAuthorizationPending {
			t.Fatalf("at %s: want AuthorizationPending, got %+v", age, condition)
		}
	}
	condition := at(endpoints.KeyPendingDeadline)
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != endpoints.ReasonAuthorizationStalled || !strings.Contains(condition.Message, "pending for over 5m0s") || !strings.Contains(condition.Message, "the cell has not reported the current authorized key") {
		t.Fatalf("at the deadline: want AuthorizationStalled with the pending message, got %+v", condition)
	}
	before := world.reconcile("laptop-default").ResourceVersion
	if again := world.reconcile("laptop-default"); again.ResourceVersion != before {
		t.Fatal("stalled binding status rewritten without a change")
	}

	world.placeKey(key, "cell-a", galacticStatus(false, "VPCNotFound", 4))
	if condition := at(endpoints.KeyPendingDeadline + time.Minute); condition == nil || condition.Reason != "VPCNotFound" || condition.Message != "from galactic" {
		t.Fatalf("after the cell reports: %+v", condition)
	}
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	if condition := at(endpoints.KeyPendingDeadline + 2*time.Minute); condition == nil || condition.Status != metav1.ConditionTrue {
		t.Fatalf("after the key is Ready: %+v", condition)
	}
}
