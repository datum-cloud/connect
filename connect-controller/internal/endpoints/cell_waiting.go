package endpoints

import (
	"sync"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// cellWaiting remembers what the last round was waiting for, so the watches
// can pass the one heartbeat or renewal that ends the wait.
//
// Provider heartbeats and lease renewals arrive every few seconds and mostly
// change nothing, so the watches drop them. A round does compare them with
// other times, though: an acknowledgment or renewal must be newer than the
// instance, its lease and the backend attachment it vouches for, or it
// belongs to an earlier incarnation. When a round rejects evidence for that
// reason alone, only a later heartbeat can change the answer, and it is
// otherwise indistinguishable from the noise. The round records the time it
// needs one after; the watch passes a heartbeat or renewal that is.
type cellWaiting struct {
	mu sync.Mutex
	// active is true while a round reads. A heartbeat that lands then may be
	// newer than what the round read but older than what it records, so it is
	// passed rather than judged against a record that is about to change.
	active bool
	// ack and renew hold, per provider instance, the time a MASQUEEndpoint
	// acknowledgment or a Lease renewal must be after.
	ack, renew map[string]time.Time
}

func (w *cellWaiting) begin() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.active = true
}

// finish ends a round and keeps what it waits for.
func (w *cellWaiting) finish(plan *roundPlan) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.active = false
	w.ack, w.renew = nil, nil
	if plan != nil {
		w.ack, w.renew = plan.ack, plan.renew
	}
}

// endpointHeartbeat reports whether an update of a MASQUEEndpoint that only
// moved heartbeat times moved one the last round waits for.
func (w *cellWaiting) endpointHeartbeat(object client.Object) bool {
	endpoint, ok := object.(*unstructured.Unstructured)
	if w == nil || !ok {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active {
		return true
	}
	entries, _, _ := unstructured.NestedSlice(endpoint.Object, "status", "instances")
	for _, entry := range entries {
		instance, _ := entry.(map[string]any)
		name, _ := instance["instanceName"].(string)
		stamp, _ := instance["lastHeartbeatTime"].(string)
		heartbeat, err := time.Parse(time.RFC3339, stamp)
		if after, waiting := w.ack[name]; waiting && err == nil && heartbeat.After(after) {
			return true
		}
	}
	return false
}

// leaseRenewal reports whether a renewal-only update of a provider Lease is
// one the last round waits for.
func (w *cellWaiting) leaseRenewal(object client.Object) bool {
	lease, ok := object.(*coordinationv1.Lease)
	if w == nil || !ok {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active {
		return true
	}
	after, waiting := w.renew[lease.Name]
	return waiting && lease.Spec.RenewTime != nil && lease.Spec.RenewTime.After(after)
}
