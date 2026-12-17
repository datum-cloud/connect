package endpoints

import (
	"context"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Release is the consumer provider's teardown of the endpoints. When a
// project stops using Connect, it moves the project's Active endpoints to
// Deleting. The endpoint controller then drains each one, as it drains any
// endpoint that goes Deleting. Release does not wait for the drain: its state
// is in the service project, so the project's deletion cannot strand it.
type Release struct {
	// Project reads and writes the endpoints in the service project. It is
	// a live client, not a cache.
	Project client.Client
	// Namespace holds the endpoints.
	Namespace string
	// Demand selects the endpoints of gateway demand. Otherwise Release
	// selects the endpoints of managed endpoints.
	Demand bool
}

// TeardownConsumer moves each Active endpoint of the project, in the scope of
// the controller's mode, to Deleting. It returns the first error, and the
// provider retries. A second run finds no Active endpoint and writes nothing.
// It does not use the consumer project's client: the endpoints are in the
// service project.
func (r *Release) TeardownConsumer(ctx context.Context, project string, _ client.Client, _ []string) error {
	var endpoints connect.ConnectEndpointList
	if err := r.Project.List(ctx, &endpoints, client.InNamespace(r.Namespace)); err != nil {
		return err
	}
	for index := range endpoints.Items {
		endpoint := &endpoints.Items[index]
		if endpoint.Spec.CustomerProject != project || endpoint.Spec.Lifecycle != "Active" || (endpoint.Annotations[allocationScopeAnnotation] == demandScope) != r.Demand {
			continue
		}
		endpoint.Spec.Lifecycle = "Deleting"
		if err := r.Project.Update(ctx, endpoint); err != nil {
			return err
		}
	}
	return nil
}
