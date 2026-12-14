package controller

import (
	"context"
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/config"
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

// Every input the controllers read is watched. The reconcilers no longer poll
// for these, so a watch that is not registered leaves its reconciler waiting
// for an event that never comes. This builds the controllers on a manager and
// lists the watches SetupWithManager registered. Controller names are unique
// per process, so only the demand configuration is built.
func TestSetupWithManagerRegistersEveryWatch(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := connectv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	skip := true
	local, err := ctrl.NewManager(&rest.Config{Host: "https://127.0.0.1:1"}, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, Controller: config.Controller{SkipNameValidation: &skip}})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := mcmanager.WithMultiCluster(local, noProvider{})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		demand bool
		want   []string
	}{
		{"demand", true, []string{
			"connectgateway/owns ConnectGatewayPlacement", "connectgateway/endpoints", "connectgateway/hub requests", "connectgateway/location",
			"connectnetworkbinding/endpoints", "connectnetworkbinding/hub keys", "connectnetworkbinding/placement", "connectnetworkbinding/gateway", "connectnetworkbinding/connector", "connectnetworkbinding/policy", "connectnetworkbinding/network", "connectnetworkbinding/networkcontext", "connectnetworkbinding/ipclaim",
			"connector/platform classes", "connector/connector-key-holders",
			"connectoradvertisement/connector", "connectoradvertisement/advertisement", "connectoradvertisement/binding",
			"connectconnectionpolicy/gateway",
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &endpoints.Service{Namespace: "service"}
			if test.demand {
				service.Demand = &endpoints.KubernetesDriver{}
			}
			r := &ConnectReconciler{Endpoints: service, Watches: &ExternalWatches{ServiceProject: &informertest.FakeInformers{}}}
			if test.demand {
				r.Watches.Hub = &informertest.FakeInformers{}
			}
			if err := r.SetupWithManager(mgr); err != nil {
				t.Fatal(err)
			}
			got := slices.Clone(r.registered)
			slices.Sort(got)
			want := slices.Clone(test.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("registered watches:\n got %q\nwant %q", got, want)
			}
		})
	}
}
