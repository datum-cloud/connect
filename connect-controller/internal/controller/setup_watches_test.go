package controller

import (
	"context"
	"slices"
	"sync"
	"testing"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

// noProvider engages no project clusters.
type noProvider struct{}

func (noProvider) Get(context.Context, multicluster.ClusterName) (cluster.Cluster, error) {
	return nil, multicluster.ErrClusterNotFound
}

func (noProvider) IndexField(context.Context, client.Object, string, client.IndexerFunc) error {
	return nil
}

// registeredWatches holds the watches of every controller this package
// registers. Controller names are unique per process, so the controllers are
// built once and every run of the test, including -count above 1, checks that
// one build.
var (
	registeredOnce    sync.Once
	registeredWatches []string
	registeredErr     error
)

func buildAllControllers() ([]string, error) {
	scheme := runtime.NewScheme()
	if err := connectv1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	if err := policyapi.Install(scheme); err != nil {
		return nil, err
	}
	config := &rest.Config{Host: "https://127.0.0.1:1"}
	local, err := ctrl.NewManager(config, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		return nil, err
	}
	mgr, err := mcmanager.WithMultiCluster(local, noProvider{})
	if err != nil {
		return nil, err
	}
	service := &endpoints.Service{Namespace: "service", Demand: &endpoints.KubernetesDriver{}}
	r := &ConnectReconciler{Endpoints: service, Watches: &ExternalWatches{ServiceProject: &informertest.FakeInformers{}, Hub: &informertest.FakeInformers{}}}
	if err := r.SetupWithManager(mgr); err != nil {
		return nil, err
	}
	all := slices.Clone(r.registered)
	projected, err := setupProjectedConnectorClasses(mgr)
	if err != nil {
		return nil, err
	}
	all = append(all, projected...)
	placement := ConsumerPlacement{Enabled: true, Project: "project", SourceNamespace: "default", Gateway: "gw", Location: "dfw", Member: "member", Domain: "example.test"}
	placement.HubCache = &informertest.FakeInformers{}
	consumer, err := placement.setup(mgr)
	if err != nil {
		return nil, err
	}
	return append(all, consumer...), nil
}

// Every input the controllers read is watched. The reconcilers no longer poll
// for these, so a watch that is not registered leaves its reconciler waiting
// for an event that never comes. This builds every controller on a manager
// and lists the watches each registered, including the projected class and
// consumer placement controllers.
func TestSetupWithManagerRegistersEveryWatch(t *testing.T) {
	registeredOnce.Do(func() { registeredWatches, registeredErr = buildAllControllers() })
	if registeredErr != nil {
		t.Fatal(registeredErr)
	}
	want := []string{
		"connectgateway/owns ConnectGatewayPlacement", "connectgateway/endpoints", "connectgateway/hub requests", "connectgateway/tlscertificate conditions", "connectgateway/dnsrecordset conditions", "connectgateway/location",
		"connectnetworkbinding/endpoints", "connectnetworkbinding/hub keys", "connectnetworkbinding/placement", "connectnetworkbinding/gateway", "connectnetworkbinding/connector", "connectnetworkbinding/policy", "connectnetworkbinding/network", "connectnetworkbinding/networkcontext", "connectnetworkbinding/ipclaim",
		"connector/platform classes", "connector/connector-key-holders",
		"connectoradvertisement/connector", "connectoradvertisement/advertisement", "connectoradvertisement/binding",
		"connectconnectionpolicy/gateway",
		"connectorclass-projected/platform classes",
		"consumer-gateway-placement/hub placements", "consumer-gateway-placement/hub policies",
	}
	got := slices.Clone(registeredWatches)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("registered watches:\n got %q\nwant %q", got, want)
	}
}
