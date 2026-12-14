package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	milo "go.miloapis.com/milo/pkg/multicluster-runtime/milo"
	servicesv1alpha1 "go.miloapis.com/service-catalog/api/v1alpha1"
	consumer "go.miloapis.com/service-catalog/pkg/multicluster-runtime/consumer"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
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
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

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
	var discoveryKubeconfig, projectKubeconfig, providerProject string
	var internalServiceDiscovery bool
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
	flag.BoolVar(&internalServiceDiscovery, "internal-service-discovery", false, "use internal project control-plane service addresses")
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
	provider, err := milo.New(discoveryMgr, milo.Options{
		InternalServiceDiscovery: internalServiceDiscovery,
		ProjectRestConfig:        projectConfig,
		ClusterOptions: []cluster.Option{func(o *cluster.Options) {
			o.Scheme = scheme
			o.Cache.DefaultTransform = cache.TransformStripManagedFields()
		}},
	})
	if err != nil {
		ctrl.Log.Error(err, "create Milo project provider")
		os.Exit(1)
	}

	// Do not let multicluster-runtime leader-gate per-process project discovery.
	// Milo cluster engagement is local watch/cache setup and must run on each pod.
	mcProvider := struct{ multicluster.Provider }{provider}
	mgr, err := mcmanager.New(ctrl.GetConfigOrDie(), mcProvider, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                server.Options{BindAddress: ":8080"},
		HealthProbeBindAddress: ":8081",
		LeaderElection:         true,
		LeaderElectionID:       "connect-controller.connect.datumapis.com",
	})
	if err != nil {
		ctrl.Log.Error(err, "create controller manager")
		os.Exit(1)
	}
	if err := mgr.GetLocalManager().Add(discoveryMgr); err != nil {
		ctrl.Log.Error(err, "add discovery manager")
		os.Exit(1)
	}
	if err := mgr.GetLocalManager().Add(nonLeaderElectionRunnable{Runnable: manager.RunnableFunc(func(ctx context.Context) error { return provider.Start(ctx, mgr) })}); err != nil {
		ctrl.Log.Error(err, "add Milo provider")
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
	rootClient, err := client.New(discoveryConfig, client.Options{Scheme: scheme})
	if err != nil {
		ctrl.Log.Error(err, "create Milo root client")
		os.Exit(1)
	}
	endpointService, err := managedEndpoints.setup(mgr, rootClient, projectConfig, discoveryMgr.GetCache())
	if err != nil {
		ctrl.Log.Error(err, "setup managed endpoints")
		os.Exit(1)
	}
	if err := (&controller.ConnectReconciler{Endpoints: endpointService, Watches: managedEndpoints.externalWatches(endpointService)}).SetupWithManager(mgr); err != nil {
		ctrl.Log.Error(err, "setup Connect controllers")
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
	consumerProvider, err := consumer.New(providerProjectManager, connectConsumerProviderOptions(rootClient))
	if err != nil {
		ctrl.Log.Error(err, "create Connect consumer-project provider")
		os.Exit(1)
	}
	consumerManager, err := mcmanager.New(ctrl.GetConfigOrDie(), consumerProvider, ctrl.Options{
		Scheme:           scheme,
		Metrics:          server.Options{BindAddress: "0"},
		LeaderElection:   true,
		LeaderElectionID: "connect-consumer-projection.connect.datumapis.com",
	})
	if err != nil {
		ctrl.Log.Error(err, "create Connect consumer-project manager")
		os.Exit(1)
	}
	if err := controller.SetupProjectedConnectorClassesWithManager(consumerManager, mgr.GetLocalManager().GetClient(), mgr.GetLocalManager().GetCache()); err != nil {
		ctrl.Log.Error(err, "setup projected ConnectorClass controller")
		os.Exit(1)
	}

	placement.Domain = managedEndpoints.Domain
	if err := registerConsumerPlacement(placement, managedEndpoints.KarmadaConfig, func(configured controller.ConsumerPlacement) error { return configured.Setup(consumerManager) }); err != nil {
		ctrl.Log.Error(err, "setup consumer gateway placements")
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
		case <-consumerManager.Elected():
		}
		if err := providerProjectManager.Start(ctx); err != nil {
			if ctx.Err() == nil {
				ctrl.Log.Error(err, "run Connect provider-project manager")
				os.Exit(1)
			}
		}
	}()
	go func() {
		if err := consumerManager.Start(ctx); err != nil {
			if ctx.Err() == nil {
				ctrl.Log.Error(err, "run Connect consumer-project manager")
				os.Exit(1)
			}
		}
	}()

	if err := mgr.Start(ctx); err != nil {
		ctrl.Log.Error(err, "run manager")
		os.Exit(1)
	}
}

const connectServiceName = "connect.datumapis.com"

func connectConsumerProviderOptions(rootClient client.Client) consumer.Options {
	return consumer.Options{
		RootClient:   rootClient,
		Scheme:       scheme,
		ServiceNames: []string{connectServiceName},
		ClusterOptions: []cluster.Option{func(o *cluster.Options) {
			o.Scheme = scheme
			o.Cache.DefaultTransform = cache.TransformStripManagedFields()
		}},
	}
}

type nonLeaderElectionRunnable struct{ manager.Runnable }

func (nonLeaderElectionRunnable) NeedLeaderElection() bool { return false }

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
