package endpoints

import (
	"context"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/event"
)

// A key that is pending is reported stalled once KeyPendingDeadline passes,
// and no object announces that moment, so the look that reports it asks to be
// woken then. Without that wake a stalled key is never reported. The first
// look at a pending key also wakes the endpoint that delivers it, once.
func TestPendingKeyAsksForAWakeAtItsDeadline(t *testing.T) {
	ctx := context.Background()
	store := resourceClient(t)
	endpoint, err := reserve(ctx, store, "service", "example.test", connect.ConnectEndpointSpec{CustomerProject: "tenant", CustomerProjectUID: "p", GatewayUID: "g", GatewayNamespace: "default", GatewayName: "gw", Metro: "west"}, demandScope)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	svc := &Service{Reconciler: &Reconciler{Project: store, Now: func() time.Time { return now }}, Demand: &KubernetesDriver{Karmada: resourceClient(t), RuntimeNamespace: "runtime"}}
	svc.kicks = make(chan event.GenericEvent, 8)
	key := AuthorizedKey{PublicKey: "key", Routes: []string{"fd00::/64"}}

	look := func(age time.Duration) (KeyState, time.Duration) {
		t.Helper()
		now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(age)
		lookCtx, earliest := CollectWakes(ctx)
		state, err := svc.AuthorizedKeyState(lookCtx, endpoint, key)
		if err != nil {
			t.Fatal(err)
		}
		return state, earliest()
	}
	state, wake := look(0)
	if state.Reason != ReasonAuthorizationPending || wake != KeyPendingDeadline {
		t.Fatalf("first look: %q, wake %v; want pending and a wake at the deadline %v", state.Reason, wake, KeyPendingDeadline)
	}
	if len(svc.kicks) != 1 {
		t.Fatalf("the first look kicked %d times, want 1", len(svc.kicks))
	}
	state, wake = look(2 * time.Minute)
	if state.Reason != ReasonAuthorizationPending || wake != KeyPendingDeadline-2*time.Minute {
		t.Fatalf("second look: %q, wake %v; want pending and a wake at what is left of the deadline", state.Reason, wake)
	}
	if len(svc.kicks) != 1 {
		t.Fatalf("a later look kicked again: %d kicks, want 1", len(svc.kicks))
	}
	state, wake = look(KeyPendingDeadline)
	if state.Reason != ReasonAuthorizationStalled || wake != 0 {
		t.Fatalf("at the deadline: %q, wake %v; want stalled and no further wake", state.Reason, wake)
	}
}
