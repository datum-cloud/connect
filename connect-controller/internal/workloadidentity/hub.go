package workloadidentity

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The kinds written on the Karmada hub.
var (
	NetworkWorkloadIdentityGVK = schema.GroupVersionKind{Group: "galactic.datumapis.com", Version: "v1alpha1",
		Kind: "NetworkWorkloadIdentity"}
	propagationPolicyGVK = schema.GroupVersionKind{Group: "policy.karmada.io", Version: "v1alpha1",
		Kind: "PropagationPolicy"}
	resourceBindingGVK = schema.GroupVersionKind{Group: "work.karmada.io", Version: "v1alpha2",
		Kind: "ResourceBinding"}
)

// AnnotationNetwork names, on each delivered object, the network it delivers:
// "<project>/<namespace>/<network>/<location>". The object's name is a hash,
// so this is how a sweep finds what an object is for.
const AnnotationNetwork = "connect.datumapis.com/workload-identity-network"

// RefreshAfter is how old a delivered configuration's renderedAt may grow
// before it is stamped again with nothing changed. Cells stop admitting with
// a configuration over an hour old, so a stopped writer stops admissions.
const RefreshAfter = 15 * time.Minute

// SettledAfter is how long after its renderedAt a configuration no cell has
// refreshed can still have a session: cells admit no one with settings over an
// hour old, and no token lives over a day. The last hour is a margin: for a
// token issued a little ahead of a cell's clock, for clocks that differ, and for
// a cell to clean up, before the addresses go to someone else.
const SettledAfter = 26 * time.Hour

// ReleaseAfter is how long after every cell has removed a network's settings
// its addresses are given back. A gateway ends the sessions of a pool that is
// gone within its drain time, five minutes at most, and not at once.
const ReleaseAfter = 10 * time.Minute

// Settled reports whether object's settings are too old at now to have a
// session left, wherever they were applied.
func Settled(object *unstructured.Unstructured, now time.Time) bool {
	settings, err := settingsOf(object)
	if err != nil {
		return false
	}
	renderedAt, err := time.Parse(time.RFC3339, settings.RenderedAt)
	return err == nil && now.Sub(renderedAt) >= SettledAfter
}

// Pool is the address pool a network's workload sessions take their
// addresses from at one Location: prefix is the /96 that holds every session's
// /112, and clientPool the range the gateway's own attachments use.
type Pool struct {
	Prefix     string
	ClientPool string
}

// Target is one network at one Location to deliver: what Render needs, the
// cell's VPC as the cell names it, and the network's identity.
type Target struct {
	// Project is the Milo project the network belongs to.
	Project string
	Network Network
	// VPCNamespace and VPCName name the VPC in each cell serving the
	// Location: the project's mapped namespace and "<network>-<Location>".
	VPCNamespace string
	VPCName      string
	// NetworkUID is the network's UID in its project, which the cell checks
	// against the VPC's network context, so a re-created network never
	// inherits these settings.
	NetworkUID string
	// Pool is empty when the network's claims can't be read or don't give it
	// one: an object already delivered then keeps the pool it has.
	Pool Pool
	// Unread says the network's claims couldn't be read. Write then leaves what
	// is delivered as it is, renderedAt included, so nothing is added while
	// nobody can say whose the addresses are.
	Unread bool
	// Unconfirmed says the network's claims were read and don't give it a
	// pool. Write then leaves renderedAt as it is, so cells stop admitting into
	// addresses the network may no longer hold within the hour.
	Unconfirmed bool
	Issuers     []Issuer
}

// Writer delivers each network's settings to the cells serving it, through
// the Karmada hub: a NetworkWorkloadIdentity in the runtime namespace and a
// same-named PropagationPolicy that places it as an authorized key is placed,
// on the one gateway cell of the Location.
type Writer struct {
	Hub client.Client
	// Namespace is the runtime namespace on the hub.
	Namespace string
	// Provider is the Galactic EdgeProvider that admits the workloads.
	Provider string
	Now      func() time.Time
	// Names returns the names of the objects on the hub that deliver a network,
	// from a watch, and false when that isn't ready. Nil means there is none.
	Names func(ctx context.Context, network NetworkRef) ([]string, bool)

	// noted holds the objects, by the network they deliver, that Names may not
	// have yet, and since when: this writer's own, and those a listing found.
	notedMu sync.Mutex
	noted   map[NetworkRef]map[string]time.Time

	// ended holds, by object name, when Revoke first found an object withdrawn
	// everywhere, and that object's UID. It lives in memory, so a restart starts
	// the wait for ReleaseAfter over: addresses can go back later, never sooner.
	endedMu sync.Mutex
	ended   map[string]endedSince
}

type endedSince struct {
	uid   types.UID
	since time.Time
}

// Result says what Write did.
type Result struct {
	Name     string
	Revision int64
	// Written is false when the delivered object was already current.
	Written bool
	// Waiting is true when there is nothing to deliver yet: no object exists,
	// and the target admits no one or has no addresses.
	Waiting bool
	// Revoking says the object delivers a re-created network's predecessor, or
	// was already being revoked. The network is delivered once it is gone.
	Revoking bool
	// Held says the delivered settings were left as they are, since the
	// network's claims couldn't be read (Target.Unread). Reduce still withdraws
	// from them.
	Held bool
	// LeftOut names the gateway rules of the issuers left out of the
	// network's settings because they don't fit in them (Fit).
	LeftOut []string
}

// Write delivers t. The revision rises only when the configuration's content
// changes, so a restart never lowers it; renderedAt is stamped again once it
// is RefreshAfter old. An object for a network re-created under the same name
// is never rewritten in place: its network UID differs, so it is revoked
// first, and the cell removes what it wrote for the old network. One already
// being revoked is never enabled again either, but revoked to its end: a cell's
// Disabled report then always describes the one time the object was disabled,
// and never stands for a later one. An object of
// t's name that delivers another network is never written or revoked. Issuers
// the settings can't hold are left out (Fit), those the delivered settings
// list kept first, so what fits, and every withdrawal, is still delivered.
func (w *Writer) Write(ctx context.Context, t Target) (Result, error) {
	name := ObjectName(t.Project, t.Network.Namespace, t.Network.Name, t.Network.Location)
	now := w.Now().UTC().Truncate(time.Second)
	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(NetworkWorkloadIdentityGVK)
	err := w.Hub.Get(ctx, client.ObjectKey{Namespace: w.Namespace, Name: name}, current)
	exists := err == nil
	if err != nil && !apierrors.IsNotFound(err) {
		return Result{}, err
	}
	revision, renderedAt := int64(1), now
	var previous string
	var stamp struct {
		Revision   int64     `json:"revision"`
		RenderedAt time.Time `json:"renderedAt"`
		Rules      []struct {
			Name string `json:"name"`
		} `json:"rules"`
	}
	if exists {
		// Every project's objects share the runtime namespace, so this one
		// must be t's network's before a differing UID revokes it.
		if delivers := current.GetAnnotations()[AnnotationNetwork]; delivers != t.key() {
			return Result{}, fmt.Errorf("%s/%s delivers %q, not %q", w.Namespace, name, delivers, t.key())
		}
		uid, _, _ := unstructured.NestedString(current.Object, "spec", "networkUID")
		if uid != t.NetworkUID {
			// Only the sweep ends this one: it also gives the earlier network's
			// addresses back.
			_, err := w.disable(ctx, current)
			return Result{Name: name, Revoking: true}, err
		}
		if enabled, _, _ := unstructured.NestedBool(current.Object, "spec", "enabled"); !enabled {
			// The network keeps its addresses, for the object that replaces this.
			_, err := w.Revoke(ctx, name, nil)
			return Result{Name: name, Revoking: true}, err
		}
		if t.Unread {
			return Result{Name: name, Held: true}, nil
		}
		previous, _, _ = unstructured.NestedString(current.Object, "spec", "configuration")
		if err := json.Unmarshal([]byte(previous), &stamp); err != nil {
			return Result{}, fmt.Errorf("%s/%s: the delivered configuration: %w", w.Namespace, name, err)
		}
	} else if len(t.Issuers) == 0 || t.Pool == (Pool{}) {
		return Result{Name: name, Waiting: true}, nil
	}
	if t.Pool == (Pool{}) {
		t.Pool.Prefix, _, _ = unstructured.NestedString(current.Object, "spec", "pool", "prefix")
		t.Pool.ClientPool, _, _ = unstructured.NestedString(current.Object, "spec", "pool", "clientPool")
	}
	delivered := make(map[string]bool, len(stamp.Rules))
	for _, rule := range stamp.Rules {
		delivered[rule.Name] = true
	}
	issuers, left, err := Fit(t.Network, t.Issuers, func(issuer Issuer) bool { return delivered[issuer.Rule] })
	if err != nil {
		return Result{}, err
	}
	leftOut := make([]string, 0, len(left))
	for _, issuer := range left {
		leftOut = append(leftOut, issuer.Rule)
	}
	if exists {
		candidate, err := Render(t.Network, issuers, stamp.Revision, stamp.RenderedAt)
		if err != nil {
			return Result{}, err
		}
		same, err := SameContent([]byte(previous), candidate)
		if err != nil {
			return Result{}, err
		}
		revision = stamp.Revision
		switch {
		case !same:
			revision++
		case now.Sub(stamp.RenderedAt) < RefreshAfter:
			renderedAt = stamp.RenderedAt
		}
		if t.Unconfirmed {
			renderedAt = stamp.RenderedAt
		}
	}
	configuration, err := Render(t.Network, issuers, revision, renderedAt)
	if err != nil {
		return Result{}, err
	}
	desired := w.object(name, t, configuration)
	written := false
	switch {
	case !exists:
		// Noted before and after: a listing that runs meanwhile may not have it,
		// and an answer that gets lost doesn't say whether it is there.
		network := NetworkRef{Project: t.Project, Namespace: t.Network.Namespace, Name: t.Network.Name}
		w.note(network, name, w.Now())
		err := w.Hub.Create(ctx, desired)
		w.note(network, name, w.Now())
		if err != nil {
			return Result{}, err
		}
		written = true
	case !covers(current.Object["spec"], desired.Object["spec"]):
		current.Object["spec"] = desired.Object["spec"]
		if err := w.Hub.Update(ctx, current); err != nil {
			return Result{}, err
		}
		written = true
	}
	if err := w.place(ctx, name, t.Network.Location); err != nil {
		return Result{}, err
	}
	return Result{Name: name, Revision: revision, Written: written, LeftOut: leftOut}, nil
}

// object is the NetworkWorkloadIdentity that delivers t.
func (w *Writer) object(name string, t Target, configuration []byte) *unstructured.Unstructured {
	allow := map[string]any{"rules": []any{map[string]any{"name": "allow-private", "action": "Allow",
		"match": map[string]any{"path": "Private"}}}}
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{
			"providerRef":   map[string]any{"name": w.Provider},
			"vpcRef":        map[string]any{"namespace": t.VPCNamespace, "name": t.VPCName},
			"networkUID":    t.NetworkUID,
			"pool":          map[string]any{"prefix": t.Pool.Prefix, "clientPool": t.Pool.ClientPool},
			"trafficPolicy": map[string]any{"ingress": allow, "egress": allow},
			"configuration": string(configuration),
			"enabled":       true,
		},
	}}
	u.SetGroupVersionKind(NetworkWorkloadIdentityGVK)
	u.SetNamespace(w.Namespace)
	u.SetName(name)
	u.SetAnnotations(map[string]string{AnnotationNetwork: t.key()})
	return u
}

// key is what the object delivering t names in AnnotationNetwork:
// "<project>/<namespace>/<network>/<location>".
func (t Target) key() string {
	return t.Project + "/" + t.Network.Namespace + "/" + t.Network.Name + "/" + t.Network.Location
}

// place writes the same-named PropagationPolicy, in an authorized key's
// shape: it selects only its own object, and places it on the one cluster
// serving the Location's gateways.
func (w *Writer) place(ctx context.Context, name, location string) error {
	desired := map[string]any{
		"priority": int64(0), "preemption": "Never", "schedulerName": "default-scheduler", "conflictResolution": "Abort",
		"resourceSelectors": []any{map[string]any{"apiVersion": NetworkWorkloadIdentityGVK.GroupVersion().String(),
			"kind": NetworkWorkloadIdentityGVK.Kind, "namespace": w.Namespace, "name": name}},
		"placement": map[string]any{
			"clusterAffinity": map[string]any{"labelSelector": map[string]any{"matchLabels": map[string]any{
				"topology.datum.net/location": location, "infra.datum.net/gateways": "enabled"}}},
			"spreadConstraints": []any{map[string]any{"spreadByField": "cluster", "minGroups": int64(1),
				"maxGroups": int64(1)}},
		},
	}
	policy := &unstructured.Unstructured{}
	policy.SetGroupVersionKind(propagationPolicyGVK)
	switch err := w.Hub.Get(ctx, client.ObjectKey{Namespace: w.Namespace, Name: name}, policy); {
	case apierrors.IsNotFound(err):
		policy = &unstructured.Unstructured{Object: map[string]any{"spec": desired}}
		policy.SetGroupVersionKind(propagationPolicyGVK)
		policy.SetNamespace(w.Namespace)
		policy.SetName(name)
		return w.Hub.Create(ctx, policy)
	case err != nil:
		return err
	case covers(policy.Object["spec"], desired):
		return nil
	}
	policy.Object["spec"] = desired
	return w.Hub.Update(ctx, policy)
}

// covers reports whether have holds every field of want with the same value.
// The hub's API server and Karmada's webhook add defaults the writer never
// sets, so comparing whole specs would rewrite them on every pass.
func covers(have, want any) bool {
	switch w := want.(type) {
	case map[string]any:
		h, ok := have.(map[string]any)
		if !ok {
			return false
		}
		for key, value := range w {
			if !covers(h[key], value) {
				return false
			}
		}
		return true
	case []any:
		h, ok := have.([]any)
		if !ok || len(h) != len(w) {
			return false
		}
		for i := range w {
			if !covers(h[i], w[i]) {
				return false
			}
		}
		return true
	}
	return equality.Semantic.DeepEqual(have, want)
}

// Revoke ends a delivered network's admission and removes its object, as an
// authorized key is revoked: it sets enabled false, waits until the settings are
// withdrawn everywhere (withdrawn), and only then deletes the object and its
// policy. It reports whether both are gone; call it again until they are.
// Gateways end the network's sessions within seconds of a cell's removing its
// settings. release, when set, gives back the network's addresses. It is called
// once no session can be using them, ReleaseAfter later (sessionsEnded), and
// before the object goes, so a failure is tried again.
func (w *Writer) Revoke(ctx context.Context, name string, release func(context.Context) error) (bool, error) {
	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(NetworkWorkloadIdentityGVK)
	switch err := w.Hub.Get(ctx, client.ObjectKey{Namespace: w.Namespace, Name: name}, current); {
	case apierrors.IsNotFound(err):
		w.forget(name)
		return true, w.deletePolicy(ctx, name)
	case err != nil:
		return false, err
	}
	if changed, err := w.disable(ctx, current); err != nil || changed {
		return false, err
	}
	withdrawn, err := w.withdrawn(ctx, current)
	if err != nil {
		return false, err
	}
	if !withdrawn {
		w.forget(name)
		return false, nil
	}
	if release != nil {
		if !w.sessionsEnded(current) {
			return false, nil
		}
		if err := release(ctx); err != nil {
			return false, err
		}
	}
	if err := w.Hub.Delete(ctx, current, client.Preconditions{UID: ptr(current.GetUID()),
		ResourceVersion: ptr(current.GetResourceVersion())}); err != nil && !apierrors.IsNotFound(err) {
		return false, err
	}
	w.forget(name)
	return true, w.deletePolicy(ctx, name)
}

// disable sets object's enabled false, and reports whether it wasn't already.
func (w *Writer) disable(ctx context.Context, object *unstructured.Unstructured) (bool, error) {
	if enabled, _, _ := unstructured.NestedBool(object.Object, "spec", "enabled"); !enabled {
		return false, nil
	}
	if err := unstructured.SetNestedField(object.Object, false, "spec", "enabled"); err != nil {
		return false, err
	}
	return true, w.Hub.Update(ctx, object)
}

// sessionsEnded reports whether no session is left on the addresses of object,
// whose settings are withdrawn everywhere: ReleaseAfter has passed since that was
// first seen, or the settings are too old for one (Settled). When a cell removed
// them can't be read from its report, whose time doesn't move when only its
// reason changes.
func (w *Writer) sessionsEnded(object *unstructured.Unstructured) bool {
	now := w.Now()
	if Settled(object, now) {
		return true
	}
	w.endedMu.Lock()
	defer w.endedMu.Unlock()
	seen, found := w.ended[object.GetName()]
	if !found || seen.uid != object.GetUID() {
		if w.ended == nil {
			w.ended = map[string]endedSince{}
		}
		seen = endedSince{uid: object.GetUID(), since: now}
		w.ended[object.GetName()] = seen
	}
	return now.Sub(seen.since) >= ReleaseAfter
}

// forget starts the object name's wait for ReleaseAfter over.
func (w *Writer) forget(name string) {
	w.endedMu.Lock()
	defer w.endedMu.Unlock()
	delete(w.ended, name)
}

// withdrawn reports whether no cell holds object's settings, which are disabled.
// Every cluster its binding schedules it to must report Ready with reason
// Disabled, by which the cell's authority has removed the pool and the
// configuration. That isn't enough when the binding schedules it nowhere, is
// missing or another object's, or evicts it: a cell Karmada can't reach leaves
// the binding, yet goes on using what it was given. The settings are then
// withdrawn only once they are too old to have a session left (Settled).
func (w *Writer) withdrawn(ctx context.Context, object *unstructured.Unstructured) (bool, error) {
	at, err := w.placement(ctx, object.GetName())
	if err != nil {
		return false, err
	}
	for _, cell := range at.cells {
		if cell.reason != "Disabled" {
			return false, nil
		}
	}
	if len(at.cells) == 0 || at.evicting || at.object != object.GetUID() {
		return Settled(object, w.Now()), nil
	}
	return true, nil
}

// Applied reports whether every cell the object name is placed on applies its
// settings at revision, and why not.
func (w *Writer) Applied(ctx context.Context, name string, revision int64) (bool, string, error) {
	at, err := w.placement(ctx, name)
	if err != nil {
		return false, "", err
	}
	if len(at.cells) == 0 {
		return false, "the settings aren't placed at the Location yet", nil
	}
	for _, cell := range at.cells {
		switch {
		case !cell.ready && cell.reason != "":
			return false, "the Location's gateway reports " + cell.reason, nil
		case !cell.ready || cell.revision != revision:
			return false, "the Location's gateway hasn't applied the latest settings yet", nil
		}
	}
	return true, "", nil
}

// cell is what one cell says of an object: its Ready condition, and the
// revision of the settings it applied.
type cell struct {
	ready    bool
	reason   string
	revision int64
}

// placement is what an object's ResourceBinding says of it.
type placement struct {
	// object is the UID of the object the binding is for.
	object types.UID
	// cells are what each cluster the object is scheduled to says.
	cells []cell
	// evicting says Karmada is taking the object off another cluster.
	evicting bool
}

// placement reads the object name's ResourceBinding, into which Karmada
// reflects each cell's status, and is empty when there is none. The binding is
// listed by name: the hub identity may list and watch bindings, not get one.
func (w *Writer) placement(ctx context.Context, name string) (placement, error) {
	var bindings unstructured.UnstructuredList
	bindings.SetGroupVersionKind(resourceBindingGVK.GroupVersion().WithKind(resourceBindingGVK.Kind + "List"))
	if err := w.Hub.List(ctx, &bindings, client.InNamespace(w.Namespace), client.MatchingFields{
		"metadata.name": name + "-" + strings.ToLower(NetworkWorkloadIdentityGVK.Kind)}); err != nil {
		return placement{}, err
	}
	if len(bindings.Items) == 0 {
		return placement{}, nil
	}
	binding := &bindings.Items[0]
	uid, _, _ := unstructured.NestedString(binding.Object, "spec", "resource", "uid")
	evictions, _, _ := unstructured.NestedSlice(binding.Object, "spec", "gracefulEvictionTasks")
	at := placement{object: types.UID(uid), evicting: len(evictions) > 0}
	reported := map[string]cell{}
	aggregated, _, _ := unstructured.NestedSlice(binding.Object, "status", "aggregatedStatus")
	for _, raw := range aggregated {
		item, _ := raw.(map[string]any)
		cluster, _ := item["clusterName"].(string)
		var says cell
		says.revision, _, _ = unstructured.NestedInt64(item, "status", "revision")
		conditions, _, _ := unstructured.NestedSlice(item, "status", "conditions")
		for _, c := range conditions {
			if condition, _ := c.(map[string]any); condition["type"] == "Ready" {
				says.ready = condition["status"] == "True"
				says.reason, _ = condition["reason"].(string)
			}
		}
		reported[cluster] = says
	}
	clusters, _, _ := unstructured.NestedSlice(binding.Object, "spec", "clusters")
	for _, raw := range clusters {
		target, _ := raw.(map[string]any)
		if cluster, _ := target["name"].(string); cluster != "" {
			at.cells = append(at.cells, reported[cluster])
		}
	}
	return at, nil
}

// deletePolicy deletes the object's policy, pinned to the UID and
// resourceVersion it read, as the hub's admission requires of every delete.
func (w *Writer) deletePolicy(ctx context.Context, name string) error {
	policy := &unstructured.Unstructured{}
	policy.SetGroupVersionKind(propagationPolicyGVK)
	if err := w.Hub.Get(ctx, client.ObjectKey{Namespace: w.Namespace, Name: name}, policy); err != nil {
		return client.IgnoreNotFound(err)
	}
	return client.IgnoreNotFound(w.Hub.Delete(ctx, policy, client.Preconditions{UID: ptr(policy.GetUID()),
		ResourceVersion: ptr(policy.GetResourceVersion())}))
}

func ptr[T any](v T) *T { return &v }
