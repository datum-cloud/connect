package controller

import (
	"context"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"go.datum.net/connect-controller/internal/workloadidentity"
)

// hubNamesTimeout bounds one question to the watch. Until it is ready every
// check lists the hub itself, so an answer isn't worth waiting for.
const hubNamesTimeout = 2 * time.Second

// HubNames says which objects on the hub deliver a network, from a watch of
// their metadata alone. It has a cache of its own: a manager waits for the
// caches of its clusters at its start, and one that lacks a permission never
// syncs, which would keep the rest of Connect from starting.
type HubNames struct {
	cache     cache.Cache
	namespace string
}

// NewHubNames returns the names of the objects in namespace on the hub that
// config reaches. It makes no request, so an unreachable hub fails nothing here.
func NewHubNames(config *rest.Config, namespace string) (*HubNames, error) {
	names, err := cache.New(config, cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}},
		DefaultTransform: cache.TransformStripManagedFields()})
	if err != nil {
		return nil, err
	}
	return &HubNames{cache: names, namespace: namespace}, nil
}

func (n *HubNames) addTo(mgr manager.Manager) error { return mgr.Add(n.cache) }

// Names returns the names of the objects that deliver network, and false when
// the watch hasn't synced. It never waits for that.
func (n *HubNames) Names(ctx context.Context, network workloadidentity.NetworkRef) ([]string, bool) {
	ctx, cancel := context.WithTimeout(ctx, hubNamesTimeout)
	defer cancel()
	object := &metav1.PartialObjectMetadata{}
	object.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK)
	informer, err := n.cache.GetInformer(ctx, object, cache.BlockUntilSynced(false))
	if err != nil || !informer.HasSynced() {
		return nil, false
	}
	var list metav1.PartialObjectMetadataList
	list.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK.GroupVersion().
		WithKind(workloadidentity.NetworkWorkloadIdentityGVK.Kind + "List"))
	// The objects are only read, so they needn't be copied for every question.
	if err := n.cache.List(ctx, &list, client.InNamespace(n.namespace), client.UnsafeDisableDeepCopy); err != nil {
		return nil, false
	}
	var names []string
	for i := range list.Items {
		if delivers, _, ok := workloadidentity.DeliveredNetwork(list.Items[i].Annotations); ok && delivers == network {
			names = append(names, list.Items[i].Name)
		}
	}
	return names, true
}
