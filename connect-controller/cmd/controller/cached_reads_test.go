package main

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"go.datum.net/connect-controller/internal/endpoints"
)

// readRecorder is a cache that records the reads it answers.
type readRecorder struct {
	cache.Cache
	reads int
}

func (r *readRecorder) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	r.reads++
	return nil
}

// The endpoint service reads its repeated inputs from the caches the watches
// fill. This proves the reads are pointed at them, each at its own cache.
func TestCachedReadsAreWired(t *testing.T) {
	project, hub, projects := &readRecorder{}, &readRecorder{}, &readRecorder{}
	service := &endpoints.Service{Demand: &endpoints.KubernetesDriver{}}
	wireCachedReads(service, project, hub, projects)
	if service.Demand.HubCache == nil || service.Demand.ProjectReader == nil || service.ProjectMetadata == nil {
		t.Fatalf("reads not wired: hub %v, project %v, metadata %v", service.Demand.HubCache, service.Demand.ProjectReader, service.ProjectMetadata)
	}
	obj := &metav1.PartialObjectMetadata{}
	for name, reader := range map[string]client.Reader{"hub": service.Demand.HubCache, "project": service.Demand.ProjectReader, "metadata": service.ProjectMetadata} {
		if err := reader.Get(t.Context(), client.ObjectKey{Name: "x"}, obj); err != nil {
			t.Fatalf("%s read: %v", name, err)
		}
	}
	if hub.reads != 1 || project.reads != 1 || projects.reads != 1 {
		t.Fatalf("reads went to hub %d, project %d, projects %d; want one each", hub.reads, project.reads, projects.reads)
	}

	// Without a hub the hub reads stay live.
	service = &endpoints.Service{Demand: &endpoints.KubernetesDriver{}}
	wireCachedReads(service, project, nil, nil)
	if service.Demand.HubCache != nil || service.Demand.ProjectReader != nil || service.ProjectMetadata != nil {
		t.Fatal("reads wired without their caches")
	}
}
