package workloadidentity

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// NetworkRef names a network: its project, and its namespace and name there.
type NetworkRef struct {
	Project, Namespace, Name string
}

// DeliveredNetwork returns the network that an object with annotations
// delivers, and the Location, and whether they name one (AnnotationNetwork).
func DeliveredNetwork(annotations map[string]string) (NetworkRef, string, bool) {
	parts := strings.Split(annotations[AnnotationNetwork], "/")
	if len(parts) != 4 {
		return NetworkRef{}, "", false
	}
	return NetworkRef{Project: parts[0], Namespace: parts[1], Name: parts[2]}, parts[3], true
}

// networkObjects returns the objects on the hub that deliver a network, one
// for each Location, read now. A watch only says which objects those are, since
// what they hold decides who is let in and whose sessions end. Each is listed by
// its name: a listing fails when the kind isn't served, where a read finds
// nothing. Without a watch that is ready the whole hub is listed.
func (w *Writer) networkObjects(ctx context.Context, network NetworkRef) ([]unstructured.Unstructured, error) {
	names, ready := w.names(ctx, network)
	if !ready {
		return w.listedObjects(ctx, network)
	}
	var objects []unstructured.Unstructured
	for _, name := range names {
		named, err := w.listedObjects(ctx, network, client.MatchingFields{"metadata.name": name})
		if err != nil {
			return nil, err
		}
		objects = append(objects, named...)
	}
	return objects, nil
}

// listedObjects lists the hub's objects that options select, and returns those
// that deliver network.
func (w *Writer) listedObjects(ctx context.Context, network NetworkRef, options ...client.ListOption) (
	[]unstructured.Unstructured, error) {
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(NetworkWorkloadIdentityGVK.GroupVersion().WithKind(NetworkWorkloadIdentityGVK.Kind + "List"))
	if err := w.Hub.List(ctx, &list, append(options, client.InNamespace(w.Namespace))...); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list.Items, func(object unstructured.Unstructured) bool {
		delivers, _, ok := DeliveredNetwork(object.GetAnnotations())
		return !ok || delivers != network
	}), nil
}

// names returns the names of the objects known to deliver network, from the
// watch and those it may not have yet (note), and false when there is no watch
// or it isn't ready.
func (w *Writer) names(ctx context.Context, network NetworkRef) ([]string, bool) {
	if w.Names == nil {
		return nil, false
	}
	// The noted ones come first: Observe forgets one once the watch has it, so a
	// name forgotten before this is in the watch by the time that is asked.
	w.notedMu.Lock()
	names := slices.Collect(maps.Keys(w.noted[network]))
	w.notedMu.Unlock()
	watched, ready := w.Names(ctx, network)
	if !ready {
		return nil, false
	}
	names = append(names, watched...)
	slices.Sort(names)
	return slices.Compact(names), true
}

// note remembers that the object name delivers network, for as long as the
// watch may not have it.
func (w *Writer) note(network NetworkRef, name string, since time.Time) {
	w.notedMu.Lock()
	defer w.notedMu.Unlock()
	if w.noted == nil {
		w.noted = map[NetworkRef]map[string]time.Time{}
	}
	if w.noted[network] == nil {
		w.noted[network] = map[string]time.Time{}
	}
	w.noted[network][name] = since
}

// Observe takes in a listing of all the hub's objects that began at began. It
// notes each object that the watch lacks, such as one a former leader wrote
// last, and returns the networks of those that nothing here knew of: only a
// check of such a network after this finds them. It forgets the names noted
// before the listing began that it lacks, or that the watch has.
func (w *Writer) Observe(ctx context.Context, began time.Time, objects []unstructured.Unstructured) []NetworkRef {
	listed := map[NetworkRef][]string{}
	for i := range objects {
		if network, _, ok := DeliveredNetwork(objects[i].GetAnnotations()); ok {
			listed[network] = append(listed[network], objects[i].GetName())
		}
	}
	if w.Names == nil {
		return nil
	}
	missed := map[NetworkRef][]string{}
	for network, names := range listed {
		watched, ready := w.Names(ctx, network)
		if !ready {
			// Every check lists the whole hub.
			return nil
		}
		for _, name := range names {
			if !slices.Contains(watched, name) {
				missed[network] = append(missed[network], name)
			}
		}
	}
	var unknown []NetworkRef
	w.notedMu.Lock()
	for network, names := range w.noted {
		for name, since := range names {
			if since.Before(began) && !slices.Contains(missed[network], name) {
				delete(names, name)
			}
		}
		if len(names) == 0 {
			delete(w.noted, network)
		}
	}
	for network, names := range missed {
		if slices.ContainsFunc(names, func(name string) bool { _, known := w.noted[network][name]; return !known }) {
			unknown = append(unknown, network)
		}
	}
	w.notedMu.Unlock()
	for _, network := range unknown {
		for _, name := range missed[network] {
			w.note(network, name, began)
		}
	}
	return unknown
}
