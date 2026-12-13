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

// listBindings lists the runtime namespace's ResourceBindings. By default it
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
	list := new(bindingapi.ResourceBindingList)
	if err := reader.List(ctx, list, client.InNamespace(d.RuntimeNamespace)); err != nil {
		return nil, err
	}
	return list.Items, nil
}
