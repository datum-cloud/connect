package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"

	servicesv1alpha1 "go.miloapis.com/service-catalog/api/v1alpha1"
	consumer "go.miloapis.com/service-catalog/pkg/multicluster-runtime/consumer"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	crconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"
	mccontroller "sigs.k8s.io/multicluster-runtime/pkg/controller"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	"go.datum.net/connect-controller/internal/controller"
)

// unreachable is an API server address that refuses every request, so a test
// that builds a manager on it shows the build makes no request.
var unreachable = &rest.Config{Host: "https://127.0.0.1:1"}

// The manager engages projects through service-catalog's consumer provider
// only. A project with no active Connect ServiceConsumer is no cluster of the
// manager.
func TestManagerEngagesOnlyConnectConsumers(t *testing.T) {
	providerProject, err := manager.New(unreachable, manager.Options{
		Scheme:     scheme,
		Metrics:    server.Options{BindAddress: "0"},
		Controller: crconfig.Controller{SkipNameValidation: ptr.To(true)},
		// The provider indexes ServiceConsumers when it is built, which needs
		// their mapping and no request.
		MapperProvider: func(*rest.Config, *http.Client) (meta.RESTMapper, error) {
			mapper := meta.NewDefaultRESTMapper(nil)
			mapper.Add(servicesv1alpha1.GroupVersion.WithKind("ServiceConsumer"), meta.RESTScopeNamespace)
			return mapper, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := newManager(unreachable, ctrl.Options{Scheme: scheme, Metrics: server.Options{BindAddress: "0"}}, providerProject, fake.NewClientBuilder().WithScheme(scheme).Build(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mgr.GetProvider().(*consumer.Provider); !ok {
		t.Fatalf("projects are engaged by %T, want service-catalog's consumer provider", mgr.GetProvider())
	}
	if _, err := customerClient(mgr)(t.Context(), "project-b"); !errors.Is(err, multicluster.ErrClusterNotFound) {
		t.Fatalf("customer client of a project with no Connect consumer: %v, want ErrClusterNotFound", err)
	}
}

// engagedProjects is a provider that has engaged only the projects it holds,
// as the consumer provider has engaged only the projects that use Connect.
type engagedProjects map[multicluster.ClusterName]cluster.Cluster

func (p engagedProjects) Get(_ context.Context, name multicluster.ClusterName) (cluster.Cluster, error) {
	if engaged, ok := p[name]; ok {
		return engaged, nil
	}
	return nil, fmt.Errorf("project %q not engaged: %w", name, multicluster.ErrClusterNotFound)
}

func (engagedProjects) IndexField(context.Context, client.Object, string, client.IndexerFunc) error {
	return nil
}

// addedControllers keeps each multicluster controller added to a manager.
type addedControllers struct {
	mcmanager.Manager
	added []mccontroller.Controller
}

func (m *addedControllers) Add(runnable mcmanager.Runnable) error {
	if added, ok := runnable.(mccontroller.Controller); ok {
		m.added = append(m.added, added)
	}
	return m.Manager.Add(runnable)
}

// projectControllers holds the one build of the project controllers.
// Multicluster controller names are unique per process, so every run of the
// test, -count above 1 included, checks that one build.
var (
	projectControllersOnce sync.Once
	projectControllers     struct {
		mgr   mcmanager.Manager
		names []string
		err   error
	}
)

// buildProjectControllers registers the project controllers on a manager
// whose provider has engaged project-a only. It reads each controller's name
// from the logger that the builder gives the controller.
func buildProjectControllers() {
	result := &projectControllers
	project, err := cluster.New(&rest.Config{Host: "https://project-a.invalid"}, func(o *cluster.Options) { o.Scheme = scheme })
	if err != nil {
		result.err = err
		return
	}
	var logged bytes.Buffer
	mgr, err := mcmanager.New(unreachable, engagedProjects{"project-a": project}, ctrl.Options{Scheme: scheme, Metrics: server.Options{BindAddress: "0"}, Logger: zap.New(zap.WriteTo(&logged))})
	if err != nil {
		result.err = err
		return
	}
	recorded := &addedControllers{Manager: mgr}
	if result.err = setupProjectControllers(recorded, endpointFlags{}, controller.ConsumerPlacement{}, nil, unreachable, nil); result.err != nil {
		return
	}
	logged.Reset()
	for _, added := range recorded.added {
		added.GetLogger().Info("added")
	}
	lines := bufio.NewScanner(&logged)
	for lines.Scan() {
		var line struct{ Controller string }
		if result.err = json.Unmarshal(lines.Bytes(), &line); result.err != nil {
			return
		}
		result.names = append(result.names, line.Controller)
	}
	result.mgr = mgr
}

// Every project controller is on the one manager, so each follows the
// projects that its provider engages. The endpoint service reads a customer
// project through the same manager.
func TestProjectControllersShareTheManager(t *testing.T) {
	projectControllersOnce.Do(buildProjectControllers)
	if projectControllers.err != nil {
		t.Fatal(projectControllers.err)
	}
	want := []string{
		"connectconnectionpolicy", "connectgateway", "connectgatewayclass", "connectnetworkbinding", "connector", "connectoradvertisement",
		"connectorclass-projected", "consumer-gateway-placement",
	}
	got := slices.Sorted(slices.Values(projectControllers.names))
	if !slices.Equal(got, want) {
		t.Fatalf("project controllers on the manager:\n got %q\nwant %q", got, want)
	}
	customer := customerClient(projectControllers.mgr)
	if project, err := customer(t.Context(), "project-a"); err != nil || project == nil {
		t.Fatalf("customer client of the engaged project: %v, %v", project, err)
	}
	if _, err := customer(t.Context(), "project-b"); !errors.Is(err, multicluster.ErrClusterNotFound) {
		t.Fatalf("customer client of a project not engaged: %v, want ErrClusterNotFound", err)
	}
}
