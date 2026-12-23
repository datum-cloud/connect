package main

import (
	"go.datum.net/connect-controller/internal/controller"
	"go.datum.net/connect-controller/internal/endpoints"
)

// externalWatches shares the endpoint controller's caches with the
// project-side reconcilers: the service project's endpoints and, in demand
// mode, the hub's ResourceBindings. The endpoint controller adds them to the
// manager. It returns nil when no endpoint service runs, since nothing writes
// endpoints then.
func (options endpointFlags) externalWatches(service *endpoints.Service) *controller.ExternalWatches {
	if service == nil {
		return nil
	}
	sources := service.Sources()
	watches := &controller.ExternalWatches{ServiceProject: sources.Project, Namespace: service.Namespace}
	if sources.Hub != nil {
		watches.Hub = sources.Hub.GetCache()
	}
	return watches
}
