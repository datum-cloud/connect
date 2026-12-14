package controller

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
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
	Help: "Times a project reconcile woke a gateway's endpoints, by the kind reconciled and the reason: gone, deleting, failed, wrote, observed or spec.",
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
	own    atomic.Int64
	target atomic.Pointer[client.Object]
}

func trackWrites(c client.Client) *writeTracker { return &writeTracker{Client: c} }

// reconciling names the object the reconcile is about, so that writes to it
// are told apart from writes to anything else.
func (t *writeTracker) reconciling(obj client.Object) { t.target.Store(&obj) }

// note counts a successful write, and counts it as the reconciled object's
// own when it is one.
func (t *writeTracker) note(obj client.Object) {
	t.writes.Add(1)
	if target := t.target.Load(); target != nil && reflect.TypeOf(*target) == reflect.TypeOf(obj) && client.ObjectKeyFromObject(*target) == client.ObjectKeyFromObject(obj) {
		t.own.Add(1)
	}
}

// wrote reports whether anything was created, updated, patched or deleted.
func (t *writeTracker) wrote() bool { return t.writes.Load() > 0 }

// wroteElsewhere reports whether anything but the reconciled object itself
// was written. Those writes are what other objects' readers see through
// their own watches; a write to the object itself comes back to the
// reconciler as its own watch event, which is when the cache has it.
func (t *writeTracker) wroteElsewhere() bool { return t.writes.Load() > t.own.Load() }

// wroteSelf reports whether the reconciled object itself was written.
func (t *writeTracker) wroteSelf() bool { return t.own.Load() > 0 }

func (t *writeTracker) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	err := t.Client.Create(ctx, obj, opts...)
	if err == nil {
		t.note(obj)
	}
	return err
}

func (t *writeTracker) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	err := t.Client.Update(ctx, obj, opts...)
	if err == nil {
		t.note(obj)
	}
	return err
}

func (t *writeTracker) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	err := t.Client.Patch(ctx, obj, patch, opts...)
	if err == nil {
		t.note(obj)
	}
	return err
}

func (t *writeTracker) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	err := t.Client.Delete(ctx, obj, opts...)
	if err == nil {
		t.note(obj)
	}
	return err
}

func (t *writeTracker) DeleteAllOf(ctx context.Context, obj client.Object, opts ...client.DeleteAllOfOption) error {
	err := t.Client.DeleteAllOf(ctx, obj, opts...)
	if err == nil {
		t.note(obj)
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
		s.tracker.note(obj)
	}
	return err
}

func (s trackedSubResource) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	err := s.SubResourceWriter.Update(ctx, obj, opts...)
	if err == nil {
		s.tracker.note(obj)
	}
	return err
}

func (s trackedSubResource) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	err := s.SubResourceWriter.Patch(ctx, obj, patch, opts...)
	if err == nil {
		s.tracker.note(obj)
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
		s.tracker.note(obj)
	}
	return err
}

func (s trackedSubResourceClient) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	err := s.SubResourceClient.Update(ctx, obj, opts...)
	if err == nil {
		s.tracker.note(obj)
	}
	return err
}

func (s trackedSubResourceClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	err := s.SubResourceClient.Patch(ctx, obj, patch, opts...)
	if err == nil {
		s.tracker.note(obj)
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
	// kickObserved is a reconcile that read its own earlier write back from
	// the cache, which is when the endpoints can read it too.
	kickObserved = "observed"
	// kickSpec is an object whose spec changed since the last reconcile this
	// process made, or that this process has not reconciled yet. For a
	// gateway it is also a labels change: policies select gateways by label,
	// and a label edit bumps no generation.
	kickSpec = "spec"
)

// seenGenerations remembers the last generation of each object a reconcile
// kicked for, so that a reconcile an edit started kicks even when it writes
// nothing, and one that only repeats the last does not.
type seenGenerations struct {
	mu   sync.Mutex
	last map[string]seenGeneration
	// written holds, for an object whose own write a reconcile has made, the
	// resourceVersion the reconcile read before writing it. The endpoints'
	// cache has the write once a read returns another one.
	written map[string]string
}

type seenGeneration struct {
	uid        types.UID
	generation int64
	// labels is the object's labels as one string, for the kinds whose labels
	// the endpoints read; empty for the rest.
	labels string
}

// labelSignature is the labels a policy's gatewaySelector can match, in one
// comparable string sorted by key. Those are the labels under policyLabelPrefix;
// an edit to any other label changes nothing the endpoints read.
func labelSignature(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for key := range labels {
		if strings.HasPrefix(key, policyLabelPrefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&out, "%q=%q,", key, labels[key])
	}
	return out.String()
}

// changed records the object's identity, generation and labels and reports
// whether any differs from the last one recorded.
func (s *seenGenerations) changed(key string, uid types.UID, generation int64, labels string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]seenGeneration{}
	}
	now := seenGeneration{uid: uid, generation: generation, labels: labels}
	previous, ok := s.last[key]
	s.last[key] = now
	return !ok || previous != now
}

func (s *seenGenerations) forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.last, key)
	delete(s.written, key)
}

// observed reports whether the cache has moved past the resourceVersion a
// reconcile read before it wrote the object, and so holds that write, and
// clears the record when it has. It records the next own write when wrote
// is set.
func (s *seenGenerations) observed(key, read string, wrote bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.written == nil {
		s.written = map[string]string{}
	}
	before, pending := s.written[key]
	observed := pending && before != read
	if observed {
		delete(s.written, key)
	}
	if wrote {
		s.written[key] = read
	}
	return observed
}

// kickReason decides whether a finished reconcile of obj wakes the endpoints
// that read what it maintains, and why. It wakes them when the object is
// deleting, the reconcile failed, the reconcile changed something besides
// the object, or the object's spec changed. A reconcile that only finds
// everything as it was, such as one that a watch on a related object
// started, wakes nothing: the endpoints have already seen every change that
// mattered.
//
// A write to the object itself does not wake them yet. The endpoints read
// the object through a cache that has not seen the write, and the reconcile
// the write's own watch event starts finds nothing to change. That reconcile
// reads the new resourceVersion, which shows the cache holds the write, and
// wakes them then. read is the resourceVersion the reconcile read before it
// wrote.
func (r *ConnectReconciler) kickReason(key string, obj client.Object, tracker *writeTracker, err error, read string) (string, bool) {
	return r.kickReasonWithLabels(key, obj, tracker, err, read, false)
}

// kickReasonWithLabels is kickReason for an object whose labels the endpoints
// read. A label edit bumps no generation and the reconcile it starts may
// write nothing, so a changed label counts as a changed spec.
func (r *ConnectReconciler) kickReasonWithLabels(key string, obj client.Object, tracker *writeTracker, err error, read string, labelled bool) (string, bool) {
	labels := ""
	if labelled {
		labels = labelSignature(obj.GetLabels())
	}
	// Evaluate every condition so the state is always recorded.
	spec := r.seen.changed(key, obj.GetUID(), obj.GetGeneration(), labels)
	observed := r.seen.observed(key, read, tracker != nil && tracker.wroteSelf())
	switch {
	case !obj.GetDeletionTimestamp().IsZero():
		return kickDeleting, true
	case err != nil:
		return kickFailed, true
	case tracker != nil && tracker.wroteElsewhere():
		return kickWrote, true
	case observed:
		return kickObserved, true
	case spec:
		return kickSpec, true
	}
	return "", false
}
