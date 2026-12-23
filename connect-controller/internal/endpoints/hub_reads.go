package endpoints

import (
	"context"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// hubCachedKinds are the hub objects a reconcile reads on every pass and the
// controller already watches as whole objects: the gateway request, its
// policy and the authorized keys. Everything else the driver reads on the hub
// goes to the API server: Secrets and Namespaces because the demand identity
// has no list or watch on them, and presence placements and NetworkBindings
// because their namespaces are not the cached one.
var hubCachedKinds = map[schema.GroupVersionKind]bool{demandGVK: true, policyGVK: true, authorizedKeyGVK: true}

// hubCached reports whether a read of obj may come from the hub cache.
func (d *KubernetesDriver) hubCached(obj *unstructured.Unstructured) bool {
	return d.HubCache != nil && (obj.GetNamespace() == d.RuntimeNamespace || (d.ServingNamespace != "" && obj.GetNamespace() == d.ServingNamespace)) && hubCachedKinds[obj.GroupVersionKind()]
}

// getHubChild reads a request, policy or authorized key the reconcile is
// about to compare with what it wants. It reads the cache, and reports
// whether it did. The comparison that follows is safe on a stale copy: its
// writes carry the object's UID and resourceVersion, so a write from a stale
// read conflicts and is retried. Absence is the exception, since it leads to
// a create: a cache that has not seen an object made a moment ago says
// NotFound, so absence is confirmed on the API server before anything is
// created. A cache error is answered on the API server as well.
func (d *KubernetesDriver) getHubChild(ctx context.Context, obj *unstructured.Unstructured) (fromCache bool, err error) {
	if !d.hubCached(obj) {
		return false, d.Karmada.Get(ctx, client.ObjectKeyFromObject(obj), obj)
	}
	if err := d.HubCache.Get(ctx, client.ObjectKeyFromObject(obj), obj); err == nil {
		return true, nil
	}
	// NotFound is confirmed on the API server before anything is created. Any
	// other error, including the cache's wait for a sync that is not coming
	// when its watch does not run, is answered there too, so a cache that is
	// down costs one live read and not the cache's whole timeout on every
	// reconcile.
	return false, d.Karmada.Get(ctx, client.ObjectKeyFromObject(obj), obj)
}

// settleHubChild runs check on a hub child read by getHubChild. A check that
// fails on a copy from the cache may only have found the cache behind a write
// this reconcile or the last one made, so it is run once more on the API
// server's copy, unless that copy is the one the cache held.
func (d *KubernetesDriver) settleHubChild(ctx context.Context, current *unstructured.Unstructured, fromCache bool, check func(*unstructured.Unstructured) error) error {
	err := check(current)
	if err == nil || !fromCache {
		return err
	}
	fresh := object(current.GroupVersionKind(), current.GetNamespace(), current.GetName())
	if readErr := d.Karmada.Get(ctx, client.ObjectKeyFromObject(fresh), fresh); readErr != nil || fresh.GetResourceVersion() == current.GetResourceVersion() {
		return err
	}
	*current = *fresh
	return check(current)
}
