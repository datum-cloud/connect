package controller

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// projectKicks counts the times a project reconcile woke the endpoints of a
// gateway, by the kind it reconciled and why. Together with
// connect_endpoint_reconciles_total{cause="kick"} it shows whether kicks are
// doing work or only repeating it.
var projectKicks = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "connect_project_kicks_total",
	Help: "Times a project reconcile woke a gateway's endpoints, by the kind reconciled and the reason: gone, deleting, failed, wrote or spec.",
}, []string{"kind", "reason"})

func init() { metrics.Registry.MustRegister(projectKicks) }

func recordKick(kind, reason string) { projectKicks.WithLabelValues(kind, reason).Inc() }

// writeTracker wraps a project client and records whether a reconcile wrote
// anything through it. A reconcile that wrote nothing found the project as it
// already wanted it, so nothing the endpoint layer reads has changed. The
// reconcilers skip status writes that would change nothing, so a write that
// reaches the tracker is a change.
type writeTracker struct {
	client.Client
	writes atomic.Int64
}

func trackWrites(c client.Client) *writeTracker { return &writeTracker{Client: c} }

// wrote reports whether anything was created, updated, patched or deleted.
func (t *writeTracker) wrote() bool { return t.writes.Load() > 0 }

func (t *writeTracker) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	err := t.Client.Create(ctx, obj, opts...)
	if err == nil {
		t.writes.Add(1)
	}
	return err
}

func (t *writeTracker) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	err := t.Client.Update(ctx, obj, opts...)
	if err == nil {
		t.writes.Add(1)
	}
	return err
}

func (t *writeTracker) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	err := t.Client.Patch(ctx, obj, patch, opts...)
	if err == nil {
		t.writes.Add(1)
	}
	return err
}

func (t *writeTracker) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	err := t.Client.Delete(ctx, obj, opts...)
	if err == nil {
		t.writes.Add(1)
	}
	return err
}

func (t *writeTracker) DeleteAllOf(ctx context.Context, obj client.Object, opts ...client.DeleteAllOfOption) error {
	err := t.Client.DeleteAllOf(ctx, obj, opts...)
	if err == nil {
		t.writes.Add(1)
	}
	return err
}

func (t *writeTracker) Status() client.SubResourceWriter {
	return trackedSubResource{SubResourceWriter: t.Client.Status(), tracker: t}
}

func (t *writeTracker) SubResource(name string) client.SubResourceClient {
	return trackedSubResourceClient{SubResourceClient: t.Client.SubResource(name), tracker: t}
}

type trackedSubResource struct {
	client.SubResourceWriter
	tracker *writeTracker
}

func (s trackedSubResource) Create(ctx context.Context, obj, sub client.Object, opts ...client.SubResourceCreateOption) error {
	err := s.SubResourceWriter.Create(ctx, obj, sub, opts...)
	if err == nil {
		s.tracker.writes.Add(1)
	}
	return err
}

func (s trackedSubResource) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	err := s.SubResourceWriter.Update(ctx, obj, opts...)
	if err == nil {
		s.tracker.writes.Add(1)
	}
	return err
}

func (s trackedSubResource) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	err := s.SubResourceWriter.Patch(ctx, obj, patch, opts...)
	if err == nil {
		s.tracker.writes.Add(1)
	}
	return err
}

type trackedSubResourceClient struct {
	client.SubResourceClient
	tracker *writeTracker
}

func (s trackedSubResourceClient) Create(ctx context.Context, obj, sub client.Object, opts ...client.SubResourceCreateOption) error {
	err := s.SubResourceClient.Create(ctx, obj, sub, opts...)
	if err == nil {
		s.tracker.writes.Add(1)
	}
	return err
}

func (s trackedSubResourceClient) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	err := s.SubResourceClient.Update(ctx, obj, opts...)
	if err == nil {
		s.tracker.writes.Add(1)
	}
	return err
}

func (s trackedSubResourceClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	err := s.SubResourceClient.Patch(ctx, obj, patch, opts...)
	if err == nil {
		s.tracker.writes.Add(1)
	}
	return err
}

// Why a project reconcile woke the endpoints of a gateway.
const (
	// kickGone is an object that no longer exists.
	kickGone = "gone"
	// kickDeleting is an object whose deletion has started.
	kickDeleting = "deleting"
	// kickFailed is a reconcile that returned an error, which may have
	// stopped before it changed what the endpoints read.
	kickFailed = "failed"
	// kickWrote is a reconcile that wrote or deleted an object, or changed a
	// status.
	kickWrote = "wrote"
	// kickSpec is an object whose spec changed since the last reconcile this
	// process made, or that this process has not reconciled yet.
	kickSpec = "spec"
)

// seenGenerations remembers the last generation of each object a reconcile
// kicked for, so that a reconcile an edit started kicks even when it writes
// nothing, and one that only repeats the last does not.
type seenGenerations struct {
	mu   sync.Mutex
	last map[string]seenGeneration
}

type seenGeneration struct {
	uid        types.UID
	generation int64
}

// changed records the object's identity and generation and reports whether
// either differs from the last one recorded.
func (s *seenGenerations) changed(key string, uid types.UID, generation int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]seenGeneration{}
	}
	now := seenGeneration{uid: uid, generation: generation}
	previous, ok := s.last[key]
	s.last[key] = now
	return !ok || previous != now
}

func (s *seenGenerations) forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.last, key)
}

// kickReason decides whether a finished reconcile of obj wakes the endpoints
// that read what it maintains, and why. It wakes them when the object is
// deleting, the reconcile failed, the reconcile changed the project, or the
// object's spec changed. A reconcile that only finds everything as it was,
// such as one that a watch on a related object started, wakes nothing: the
// endpoints have already seen every change that mattered.
func (r *ConnectReconciler) kickReason(key string, obj client.Object, tracker *writeTracker, err error) (string, bool) {
	// Evaluate every condition so the generation is always recorded.
	spec := r.seen.changed(key, obj.GetUID(), obj.GetGeneration())
	switch {
	case !obj.GetDeletionTimestamp().IsZero():
		return kickDeleting, true
	case err != nil:
		return kickFailed, true
	case tracker != nil && tracker.wrote():
		return kickWrote, true
	case spec:
		return kickSpec, true
	}
	return "", false
}
