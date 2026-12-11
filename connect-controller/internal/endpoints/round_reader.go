package endpoints

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
)

// roundReuse bounds how long one round reuses a shared read. It stays well
// inside the lease and heartbeat freshness checks, so a long round still
// judges membership on current leases.
const roundReuse = 5 * time.Second

// roundShared lists the kinds every request of a round reads again: the
// pinned listener and its provider and service, the provider instances,
// their leases and the listener's backend attachments. The agent never
// writes them.
var roundShared = map[schema.GroupKind]bool{
	{Group: registrationGVK.Group, Kind: "EdgeProvider"}:   true,
	{Group: registrationGVK.Group, Kind: "EdgeService"}:    true,
	{Group: registrationGVK.Group, Kind: "EdgeListener"}:   true,
	{Group: registrationGVK.Group, Kind: "EdgeAttachment"}: true,
	{Group: registrationGVK.Group, Kind: "EdgeInstance"}:   true,
	{Group: "coordination.k8s.io", Kind: "Lease"}:          true,
}

type roundKey struct {
	gvk  schema.GroupVersionKind
	key  client.ObjectKey
	list bool
}

type roundEntry struct {
	object runtime.Object
	at     time.Time
}

// roundReader shares reads of the roundShared kinds across the requests of
// one cell agent round. Every other read and every write goes to the cell.
type roundReader struct {
	client.Client
	now     func() time.Time
	mu      sync.Mutex
	entries map[roundKey]roundEntry
}

func newRoundReader(cell client.Client, now func() time.Time) *roundReader {
	return &roundReader{Client: cell, now: now, entries: map[roundKey]roundEntry{}}
}

func (r *roundReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	gvk, err := apiutil.GVKForObject(obj, r.Scheme())
	if err != nil || !roundShared[gvk.GroupKind()] || len(opts) != 0 {
		return r.Client.Get(ctx, key, obj, opts...)
	}
	return r.read(roundKey{gvk: gvk, key: key}, obj, func() error { return r.Client.Get(ctx, key, obj) })
}

func (r *roundReader) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	gvk, err := apiutil.GVKForObject(list, r.Scheme())
	options := (&client.ListOptions{}).ApplyOptions(opts)
	kind := schema.GroupKind{Group: gvk.Group, Kind: trimList(gvk.Kind)}
	if err != nil || !roundShared[kind] || options.LabelSelector != nil || options.FieldSelector != nil || options.Limit != 0 || options.Continue != "" {
		return r.Client.List(ctx, list, opts...)
	}
	return r.read(roundKey{gvk: gvk, key: client.ObjectKey{Namespace: options.Namespace}, list: true}, list, func() error { return r.Client.List(ctx, list, opts...) })
}

// read copies a recent shared result into target, or fetches and keeps one.
// Failed reads are not kept, so the next request retries them.
func (r *roundReader) read(key roundKey, target runtime.Object, fetch func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry, ok := r.entries[key]; ok && r.now().Sub(entry.at) < roundReuse {
		return assign(target, entry.object.DeepCopyObject())
	}
	at := r.now()
	if err := fetch(); err != nil {
		return err
	}
	r.entries[key] = roundEntry{object: target.DeepCopyObject(), at: at}
	return nil
}

func assign(target, source runtime.Object) error {
	to, from := reflect.ValueOf(target), reflect.ValueOf(source)
	if to.Kind() != reflect.Pointer || from.Type() != to.Type() {
		return fmt.Errorf("round reader: cannot copy %T into %T", source, target)
	}
	to.Elem().Set(from.Elem())
	return nil
}

func trimList(kind string) string {
	if len(kind) > 4 && kind[len(kind)-4:] == "List" {
		return kind[:len(kind)-4]
	}
	return kind
}
