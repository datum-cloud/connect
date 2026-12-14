package endpoints

import (
	"context"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// bindingReadTimeout bounds a read of the hub's ResourceBindings. A cached
// read waits for the cache to sync, which never happens while the hub is
// unreachable, and a reconcile must not hang on that.
const bindingReadTimeout = 10 * time.Second

// listBindings lists the ResourceBindings of the runtime namespace and, when
// one is configured, the serving namespace. By default it
// reads the hub cache, which lags the hub and wakes the endpoint when it
// changes. A caller about to delete something because a binding is absent,
// mismatched or settled passes live, and the read goes to the API server: a
// stale cache must never decide a delete.
func (d *KubernetesDriver) listBindings(ctx context.Context, live bool) ([]bindingapi.ResourceBinding, error) {
	var reader client.Reader = d.Karmada
	if live && d.KarmadaReader != nil {
		reader = d.KarmadaReader
	}
	ctx, cancel := context.WithTimeout(ctx, bindingReadTimeout)
	defer cancel()
	var items []bindingapi.ResourceBinding
	for _, namespace := range d.bindingNamespaces() {
		list := new(bindingapi.ResourceBindingList)
		if err := reader.List(ctx, list, client.InNamespace(namespace)); err != nil {
			return nil, err
		}
		items = append(items, list.Items...)
	}
	return items, nil
}

// bindingNamespaces are the hub namespaces that hold objects the endpoint
// controller delivers: the request lives in the runtime namespace, and
// certificate Secrets in the serving namespace when there is one.
func (d *KubernetesDriver) bindingNamespaces() []string {
	if d.ServingNamespace == "" || d.ServingNamespace == d.RuntimeNamespace {
		return []string{d.RuntimeNamespace}
	}
	return []string{d.RuntimeNamespace, d.ServingNamespace}
}

// secretNamespace is the hub namespace new certificate Secrets are written to.
func (d *KubernetesDriver) secretNamespace() string {
	if d.ServingNamespace != "" {
		return d.ServingNamespace
	}
	return d.RuntimeNamespace
}
