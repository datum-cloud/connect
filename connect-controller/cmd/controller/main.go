package main

import (
	"flag"
	"fmt"
	"os"

	servicesv1alpha1 "go.miloapis.com/service-catalog/api/v1alpha1"
	consumer "go.miloapis.com/service-catalog/pkg/multicluster-runtime/consumer"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/controller"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(coordinationv1.AddToScheme(scheme))
	utilruntime.Must(connectv1alpha1.AddToScheme(scheme))
	utilruntime.Must(servicesv1alpha1.AddToScheme(scheme))
}

func main() {
	var managedEndpoints endpointFlags
	managedEndpoints.register(flag.CommandLine)
	var workloadIdentity workloadIdentityFlags
	workloadIdentity.register(flag.CommandLine)
	var discoveryKubeconfig, projectKubeconfig, providerProject string
	var placement controller.ConsumerPlacement
	flag.BoolVar(&placement.Enabled, "consumer-gateway-placement", false, "project selected placements; disabling drains existing projections using --karmada-kubeconfig")
	flag.StringVar(&placement.Project, "placement-project", "", "exact consumer project enabled for placement delivery")
	flag.StringVar(&placement.SourceNamespace, "placement-source-namespace", "", "exact consumer namespace enabled for placement delivery")
	flag.StringVar(&placement.Gateway, "placement-gateway", "", "exact consumer gateway enabled for placement delivery")
	flag.StringVar(&placement.Location, "placement-location", "", "exact source Location enabled for placement delivery")
	flag.StringVar(&placement.Member, "placement-member", "", "Karmada member assigned to the enabled Location")
	flag.StringVar(&discoveryKubeconfig, "discovery-kubeconfig", "", "kubeconfig for Milo project discovery (defaults to in-cluster credentials)")
	flag.StringVar(&projectKubeconfig, "project-kubeconfig", "", "kubeconfig template for project control planes (defaults to in-cluster credentials)")
	flag.StringVar(&providerProject, "provider-project", "datum-cloud", "project that owns the Connect ServiceConsumer records")
	registerRetiredFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseDevMode(false)))
	if err := exclusiveHubWriters(managedEndpoints.Demand, placement.Enabled); err != nil {
		ctrl.Log.Error(err, "invalid hub writer flags")
		os.Exit(1)
	}

	discoveryConfig, err := restConfig(discoveryKubeconfig)
	if err != nil {
		ctrl.Log.Error(err, "load discovery config")
		os.Exit(1)
	}
	projectConfig, err := restConfig(projectKubeconfig)
	if err != nil {
		ctrl.Log.Error(err, "load project config")
		os.Exit(1)
	}

	discoveryMgr, err := manager.New(discoveryConfig, manager.Options{
		Scheme:  scheme,
		Metrics: server.Options{BindAddress: "0"},
		Cache:   cache.Options{DefaultTransform: cache.TransformStripManagedFields()},
	})
	if err != nil {
		ctrl.Log.Error(err, "create Milo discovery manager")
		os.Exit(1)
	}
	rootClient, err := client.New(discoveryConfig, client.Options{Scheme: scheme})
	if err != nil {
		ctrl.Log.Error(err, "create Milo root client")
		os.Exit(1)
	}
	providerProjectConfig, err := consumer.ProjectRestConfig(projectConfig, providerProject)
	if err != nil {
		ctrl.Log.Error(err, "build Connect provider-project config", "providerProject", providerProject)
		os.Exit(1)
	}
	providerProjectManager, err := manager.New(providerProjectConfig, manager.Options{
		Scheme:  scheme,
		Metrics: server.Options{BindAddress: "0"},
		Cache:   cache.Options{DefaultTransform: cache.TransformStripManagedFields()},
	})
	if err != nil {
		ctrl.Log.Error(err, "create Connect provider-project manager", "providerProject", providerProject)
		os.Exit(1)
	}
	writer, err := managedEndpoints.projectWriter()
	if err != nil {
		ctrl.Log.Error(err, "configure the endpoint service project")
		os.Exit(1)
	}
	renderer, err := workloadIdentity.renderer(managedEndpoints, writer, discoveryConfig)
	if err != nil {
		ctrl.Log.Error(err, "configure the workload identity renderer")
		os.Exit(1)
	}
	teardowns := managedEndpoints.teardowns(writer)
	if renderer != nil {
		// Last: it waits for the cells, and the endpoints' doesn't.
		teardowns = append(teardowns, renderer)
	}
	mgr, err := newManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                server.Options{BindAddress: ":8080"},
		HealthProbeBindAddress: ":8081",
		LeaderElection:         true,
		LeaderElectionID:       "connect-controller.connect.datumapis.com",
	}, providerProjectManager, rootClient, teardowns)
	if err != nil {
		ctrl.Log.Error(err, "create controller manager")
		os.Exit(1)
	}
	if err := mgr.GetLocalManager().Add(discoveryMgr); err != nil {
		ctrl.Log.Error(err, "add discovery manager")
		os.Exit(1)
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		ctrl.Log.Error(err, "add health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		ctrl.Log.Error(err, "add readiness check")
		os.Exit(1)
	}
	if renderer != nil {
		if err := renderer.SetupWithManager(mgr); err != nil {
			ctrl.Log.Error(err, "setup the workload identity renderer")
			os.Exit(1)
		}
	}
	if err := setupProjectControllers(mgr, managedEndpoints, writer, placement, rootClient, discoveryMgr.GetCache(), renderer); err != nil {
		ctrl.Log.Error(err, "setup project controllers")
		os.Exit(1)
	}
	ctx := ctrl.SetupSignalHandler()
	go func() {
		if err := consumer.WaitProviderProjectReady(ctx, discoveryConfig, providerProject); err != nil {
			if ctx.Err() == nil {
				ctrl.Log.Error(err, "Connect provider project did not become ready", "providerProject", providerProject)
				os.Exit(1)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-mgr.Elected():
		}
		if err := providerProjectManager.Start(ctx); err != nil {
			if ctx.Err() == nil {
				ctrl.Log.Error(err, "run Connect provider-project manager")
				os.Exit(1)
			}
		}
	}()
	if err := mgr.Start(ctx); err != nil {
		ctrl.Log.Error(err, "run manager")
		os.Exit(1)
	}
}

// newManager builds the controller's one multicluster manager. Its provider
// is service-catalog's consumer provider, which reads the Connect
// ServiceConsumers through providerProjectManager. It engages a project only
// while that project has an active Connect ServiceConsumer, and runs
// teardowns when the project stops using Connect.
func newManager(config *rest.Config, options ctrl.Options, providerProjectManager manager.Manager, rootClient client.Client, teardowns []consumer.Teardown) (mcmanager.Manager, error) {
	provider, err := consumer.New(providerProjectManager, connectConsumerProviderOptions(rootClient, teardowns))
	if err != nil {
		return nil, fmt.Errorf("create Connect consumer-project provider: %w", err)
	}
	return mcmanager.New(config, provider, options)
}

// setupProjectControllers registers every controller that reads a project on
// mgr: the endpoint service, whose cache also serves the workload identity
// renderer when there is one, the Connect controllers, the projected
// ConnectorClass controller and the consumer gateway placement.
func setupProjectControllers(mgr mcmanager.Manager, managedEndpoints endpointFlags, writer *projectWriter, placement controller.ConsumerPlacement, rootClient client.Client, projects cache.Cache, renderer *controller.WorkloadIdentityRenderer) error {
	endpointService, err := managedEndpoints.setup(mgr, writer, rootClient, projects)
	if err != nil {
		return fmt.Errorf("setup managed endpoints: %w", err)
	}
	if renderer != nil && endpointService != nil {
		renderer.Reservations = endpointService.GatewayReservations
	}
	if err := (&controller.ConnectReconciler{Endpoints: endpointService, Watches: managedEndpoints.externalWatches(endpointService)}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("setup Connect controllers: %w", err)
	}
	if err := controller.SetupProjectedConnectorClassesWithManager(mgr); err != nil {
		return fmt.Errorf("setup projected ConnectorClass controller: %w", err)
	}
	placement.Domain = managedEndpoints.Domain
	if err := registerConsumerPlacement(placement, managedEndpoints.KarmadaConfig, func(configured controller.ConsumerPlacement) error { return configured.Setup(mgr) }); err != nil {
		return fmt.Errorf("setup consumer gateway placements: %w", err)
	}
	return nil
}

// registerRetiredFlags accepts the flags that no longer do anything, so
// existing deployments start.
func registerRetiredFlags(set *flag.FlagSet) {
	set.Bool("internal-service-discovery", false, "deprecated and ignored: the controller reaches each project through the Milo API server; accepted so existing deployments start")
}

// connectConsumerProviderOptions selects the projects with an active Connect
// ServiceConsumer. When a project stops using Connect, the provider deletes
// its gateway Workloads, which carry the service-name label, then runs
// teardowns. service-catalog removes the classes it provisions.
func connectConsumerProviderOptions(rootClient client.Client, teardowns []consumer.Teardown) consumer.Options {
	return consumer.Options{
		RootClient:   rootClient,
		Scheme:       scheme,
		ServiceNames: []string{controller.ServiceName},
		ClusterOptions: []cluster.Option{func(o *cluster.Options) {
			o.Scheme = scheme
			o.Cache.DefaultTransform = cache.TransformStripManagedFields()
		}},
		ManagedResources: []schema.GroupVersionKind{controller.WorkloadGVK},
		Teardowns:        teardowns,
	}
}

func restConfig(path string) (*rest.Config, error) {
	if path == "" {
		return ctrl.GetConfig()
	}
	return clientcmd.BuildConfigFromFlags("", path)
}

// exclusiveHubWriters refuses gateway demand together with the consumer
// placement canary. Both write through the one --karmada-kubeconfig identity,
// and the demand hub admission policy denies the canary's cluster-pinned
// policies, so running both would fail every canary write.
func exclusiveHubWriters(demand, consumerPlacement bool) error {
	if demand && consumerPlacement {
		return fmt.Errorf("--gateway-demand and --consumer-gateway-placement share the --karmada-kubeconfig identity; enable only one")
	}
	return nil
}

func registerConsumerPlacement(placement controller.ConsumerPlacement, kubeconfig string, register func(controller.ConsumerPlacement) error) error {
	if placement.Enabled {
		if err := placement.Validate(); err != nil {
			return err
		}
		if kubeconfig == "" {
			return fmt.Errorf("consumer placement requires explicit --karmada-kubeconfig")
		}
	}
	if kubeconfig != "" {
		config, err := restConfig(kubeconfig)
		if err != nil {
			return fmt.Errorf("load placement hub config: %w", err)
		}
		placement.Hub, err = client.New(config, client.Options{Scheme: scheme})
		if err != nil {
			return fmt.Errorf("create placement hub client: %w", err)
		}
		if placement.Enabled {
			// Only an enabled placement projects, and only it is given the
			// hub rights to watch its children.
			hubTypes, err := demandHubScheme()
			if err != nil {
				return err
			}
			if placement.HubCache, err = placement.NewHubCache(config, hubTypes); err != nil {
				return fmt.Errorf("create placement hub cache: %w", err)
			}
		}
	}
	return register(placement)
}
