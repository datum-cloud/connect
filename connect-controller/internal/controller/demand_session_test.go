package controller

import (
	"bytes"
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	galactic "go.datum.net/galactic/api/v1alpha1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

var sessionStart = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// sessionStatus is a Ready key status with a session, encoded from Galactic's
// own type so that a renamed or removed session field fails here rather than
// on the hub.
func sessionStatus(t *testing.T, ready bool, session galactic.MASQUEAuthorizedKeySession) map[string]any {
	t.Helper()
	encoded, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&galactic.MASQUEAuthorizedKeyStatus{Session: &session})
	if err != nil {
		t.Fatal(err)
	}
	reason := "Authorized"
	if !ready {
		reason = "Disabled"
	}
	status := galacticStatus(ready, reason, 4)
	status["session"] = encoded["session"]
	return status
}

func openSession(transport string, heartbeat time.Duration) galactic.MASQUEAuthorizedKeySession {
	return galactic.MASQUEAuthorizedKeySession{Instance: "edge-0", Transport: transport, Since: new(metav1.NewTime(sessionStart)), LastHeartbeatTime: metav1.NewTime(sessionStart.Add(heartbeat))}
}

func connectedOf(binding *connectv1alpha1.ConnectNetworkBinding) *metav1.Condition {
	return meta.FindStatusCondition(binding.Status.Conditions, ConditionConnected)
}

// keyBinding returns the hub ResourceBinding placeKey wrote for the key.
func (world *keyWorld) keyBinding(name string) *bindingapi.ResourceBinding {
	world.t.Helper()
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: name + "-masqueauthorizedkey"}}
	if err := world.hubGet(binding); err != nil {
		world.t.Fatal(err)
	}
	return binding
}

// A binding reports the session Galactic records on its Connector's key:
// whether a client is connected, since when and over which transport. The
// report goes when the session does, and never changes whether the binding
// is Ready.
func TestDemandBindingReportsItsSession(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	key := world.keyNamed(laptopKey)
	expect := func(step string, binding *connectv1alpha1.ConnectNetworkBinding, ready bool, want *connectv1alpha1.ConnectNetworkBindingSession) {
		t.Helper()
		if condition := readyCondition(binding); condition == nil || (condition.Status == metav1.ConditionTrue) != ready {
			t.Fatalf("%s: Ready condition %+v, want ready=%v", step, condition, ready)
		}
		connected := connectedOf(binding)
		if connected == nil || connected.ObservedGeneration != binding.Generation {
			t.Fatalf("%s: Connected condition %+v", step, connected)
		}
		got := binding.Status.Session
		if !ready {
			// A binding that is not Ready has no report to go by.
			if got != nil || want != nil || connected.Status != metav1.ConditionUnknown || connected.Reason != "NotReady" {
				t.Fatalf("%s: session %+v, Connected %+v, want Unknown", step, got, connected)
			}
			return
		}
		if want == nil {
			if got != nil || connected.Status != metav1.ConditionFalse || connected.Reason != "NoSession" {
				t.Fatalf("%s: session %+v, Connected %+v, want no session", step, got, connected)
			}
			return
		}
		if got == nil || connected.Status != metav1.ConditionTrue || connected.Reason != "SessionOpen" {
			t.Fatalf("%s: session %+v, Connected %+v, want an open session", step, got, connected)
		}
		if got.Transport != want.Transport || (got.Since == nil) != (want.Since == nil) || (want.Since != nil && !got.Since.Equal(want.Since)) {
			t.Fatalf("%s: session %+v, want %+v", step, got, want)
		}
	}
	since := new(metav1.NewTime(sessionStart))

	// Before the cell reports the key, and once it reports the key Ready
	// with no session, no client is connected.
	expect("pending key", world.reconcile("laptop-default"), false, nil)
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	expect("no session", world.reconcile("laptop-default"), true, nil)

	// A client connects.
	world.placeKey(key, "cell-a", sessionStatus(t, true, openSession("h3", 0)))
	binding := world.reconcile("laptop-default")
	expect("connected", binding, true, &connectv1alpha1.ConnectNetworkBindingSession{Transport: "h3", Since: since})
	if again := world.reconcile("laptop-default"); again.ResourceVersion != binding.ResourceVersion {
		t.Fatal("unchanged session rewrote the binding status")
	}

	// Galactic renews the session's heartbeat every 30 s. The renewal changes
	// nothing the hub holds, so it wakes nothing and rewrites nothing.
	reflected := world.keyBinding(key.GetName()).Status.AggregatedStatus[0].Status.Raw
	world.placeKey(key, "cell-a", sessionStatus(t, true, openSession("h3", 30*time.Second)))
	if renewed := world.keyBinding(key.GetName()).Status.AggregatedStatus[0].Status.Raw; !bytes.Equal(reflected, renewed) {
		t.Fatalf("a heartbeat changed the reflected status:\n%s\n%s", reflected, renewed)
	}
	if again := world.reconcile("laptop-default"); again.ResourceVersion != binding.ResourceVersion {
		t.Fatal("a heartbeat rewrote the binding status")
	}

	// The client reconnects over TCP.
	world.placeKey(key, "cell-a", sessionStatus(t, true, openSession("h2", time.Minute)))
	expect("reconnected", world.reconcile("laptop-default"), true, &connectv1alpha1.ConnectNetworkBindingSession{Transport: "h2", Since: since})

	// A session Galactic knows only from its heartbeats has no transport and
	// no start. The client is connected all the same.
	world.placeKey(key, "cell-a", sessionStatus(t, true, galactic.MASQUEAuthorizedKeySession{Instance: "edge-0", LastHeartbeatTime: metav1.NewTime(sessionStart)}))
	expect("heartbeats only", world.reconcile("laptop-default"), true, &connectv1alpha1.ConnectNetworkBindingSession{})

	// A key that is not Ready has no session to report, whatever its status
	// still holds.
	world.placeKey(key, "cell-a", sessionStatus(t, false, openSession("h3", 0)))
	expect("key not Ready", world.reconcile("laptop-default"), false, nil)

	// The client disconnects and Galactic removes the session.
	world.placeKey(key, "cell-a", sessionStatus(t, true, openSession("h3", 0)))
	expect("connected again", world.reconcile("laptop-default"), true, &connectv1alpha1.ConnectNetworkBindingSession{Transport: "h3", Since: since})
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	expect("disconnected", world.reconcile("laptop-default"), true, nil)

	// A binding the demand path stops serving says nothing about a session.
	world.placeKey(key, "cell-a", sessionStatus(t, true, openSession("h3", 0)))
	binding = world.reconcile("laptop-default")
	expect("connected before leaving", binding, true, &connectv1alpha1.ConnectNetworkBindingSession{Transport: "h3", Since: since})
	clearSession(binding)
	if binding.Status.Session != nil || connectedOf(binding) != nil {
		t.Fatalf("cleared binding still reports a session: %+v", binding.Status)
	}

	// A session of a shape Galactic does not write costs the key nothing:
	// the binding stays Ready and reports what it can read.
	odd := galacticStatus(true, "Authorized", 4)
	odd["session"] = map[string]any{"transport": "h9", "since": "yesterday"}
	world.placeKey(key, "cell-a", odd)
	expect("unknown transport and start", world.reconcile("laptop-default"), true, &connectv1alpha1.ConnectNetworkBindingSession{})
	odd = galacticStatus(true, "Authorized", 4)
	odd["session"] = "open"
	world.placeKey(key, "cell-a", odd)
	expect("session that is no object", world.reconcile("laptop-default"), true, nil)
}

// A session that opens or closes on the cell reaches the binding through the
// hub key watch, with no timer. A heartbeat passes no event on.
func TestKeySessionChangeUpdatesBinding(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.sweep(1)
	manager := fixedManager{clients: map[multicluster.ClusterName]client.Client{"customer": world.customer}}
	fixture := newExternalFixture(t, world.store)
	queue := startSource(t, fixture.watches.hubKeyBindingSource(projectsOf(manager)))
	informer := fixture.hubInformer(t)
	reconciler := &ConnectReconciler{mgr: manager, kind: "connectnetworkbinding", Endpoints: world.service}
	key := world.keyNamed(laptopKey)
	want := requestFor("customer", "default", "laptop-default")
	// report writes the cell's status and delivers the ResourceBinding
	// update to the watch, as the hub informer would.
	report := func(status map[string]any) map[mcreconcile.Request]bool {
		t.Helper()
		var old *bindingapi.ResourceBinding
		if status != nil {
			old = world.keyBinding(key.GetName())
		}
		world.placeKey(key, "cell-a", status)
		if old == nil {
			return nil
		}
		informer.Update(old, world.keyBinding(key.GetName()))
		return queued(queue)
	}
	reconcileBinding := func() *connectv1alpha1.ConnectNetworkBinding {
		t.Helper()
		result, err := reconciler.Reconcile(t.Context(), want)
		if err != nil {
			t.Fatal(err)
		}
		if result.RequeueAfter != 0 {
			t.Fatalf("a Ready binding requeues after %s, want none", result.RequeueAfter)
		}
		return world.getBinding("laptop-default")
	}
	report(nil)
	if woken := report(galacticStatus(true, "Authorized", 4)); !woken[want] {
		t.Fatalf("a Ready key woke %v", woken)
	}
	if connected := connectedOf(reconcileBinding()); connected == nil || connected.Status != metav1.ConditionFalse {
		t.Fatalf("Connected with no session: %+v", connected)
	}

	if woken := report(sessionStatus(t, true, openSession("h3", 0))); !woken[want] {
		t.Fatalf("an opened session woke %v, want the binding", woken)
	}
	binding := reconcileBinding()
	if connected := connectedOf(binding); connected == nil || connected.Status != metav1.ConditionTrue || binding.Status.Session == nil || binding.Status.Session.Transport != "h3" {
		t.Fatalf("binding after the session opened: %+v", binding.Status)
	}

	if woken := report(sessionStatus(t, true, openSession("h3", 30*time.Second))); len(woken) != 0 {
		t.Fatalf("a heartbeat woke %v", woken)
	}

	if woken := report(galacticStatus(true, "Authorized", 4)); !woken[want] {
		t.Fatalf("a closed session woke %v, want the binding", woken)
	}
	binding = reconcileBinding()
	if connected := connectedOf(binding); connected == nil || connected.Status != metav1.ConditionFalse || binding.Status.Session != nil {
		t.Fatalf("binding after the session closed: %+v", binding.Status)
	}
}
