package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

// The agent supports up to 50 serving requests per cell. A round then makes
// about 4 calls per request (status, certificate, endpoint and registration)
// plus the shared reads, about 220 calls in all: 11 seconds at 20 QPS, inside
// the 45-second round.
const (
	defaultQPS   = 20
	defaultBurst = 40
)

const (
	defaultProbeAddress = ":8081"
	defaultMetricsAddr  = ":8080"
	leaderElectionID    = "connect-cell-capacity.connect.datumapis.com"
)

type options struct {
	qps            float64
	burst          int
	leaderElect    bool
	probeAddress   string
	metricsAddress string
	// servingNamespace is where the certificate Secrets are read from; empty
	// reads them from the cell namespace.
	servingNamespace string
}

func parseOptions(args []string) (options, error) {
	var parsed options
	flags := flag.NewFlagSet("cell-capacity", flag.ContinueOnError)
	flags.Float64Var(&parsed.qps, "kube-api-qps", defaultQPS, "sustained requests per second to the cell API server")
	flags.IntVar(&parsed.burst, "kube-api-burst", defaultBurst, "request burst allowed above --kube-api-qps")
	// Rounds no longer repeat on a timer. The flag is still accepted so a
	// Deployment that sets it keeps starting.
	flags.Duration("resync-interval", 0, "deprecated and ignored: rounds start only when a watched object changes")
	flags.BoolVar(&parsed.leaderElect, "leader-elect", true, "hold a Lease in the cell namespace so only one replica runs rounds")
	flags.StringVar(&parsed.probeAddress, "health-probe-bind-address", defaultProbeAddress, "address of the /healthz and /readyz endpoints; 0 disables them")
	flags.StringVar(&parsed.metricsAddress, "metrics-bind-address", defaultMetricsAddr, "address of the metrics endpoint; 0 disables it")
	flags.StringVar(&parsed.servingNamespace, "serving-certificate-namespace", "", "namespace the certificate Secrets are read from, instead of the cell namespace; empty keeps the cell namespace")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if parsed.qps <= 0 || parsed.burst <= 0 {
		return options{}, fmt.Errorf("--kube-api-qps and --kube-api-burst must be positive")
	}
	if parsed.servingNamespace != "" {
		if problems := validation.IsDNS1123Label(parsed.servingNamespace); len(problems) != 0 {
			return options{}, fmt.Errorf("--serving-certificate-namespace %q is not a namespace name: %s", parsed.servingNamespace, strings.Join(problems, "; "))
		}
		if parsed.servingNamespace == endpoints.CellNamespace {
			return options{}, fmt.Errorf("--serving-certificate-namespace must differ from the cell namespace %s; leave it empty to keep it", endpoints.CellNamespace)
		}
	}
	return parsed, nil
}

func main() {
	// Without a logger controller-runtime drops what it logs, including why a
	// source cannot sync.
	ctrl.SetLogger(zap.New(zap.UseDevMode(false)))
	opts, err := parseOptions(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	var config endpoints.Capacity
	raw, err := os.ReadFile("/etc/connect/capacity.json")
	if err != nil {
		log.Fatal(err)
	}
	if err = json.Unmarshal(raw, &config); err != nil {
		log.Fatal(err)
	}
	if len(validation.IsDNS1123Label(config.Metro)) != 0 {
		log.Fatal("invalid local location")
	}
	if err = endpoints.ValidateAssignment(config.Assignment); err != nil {
		log.Fatal(err)
	}
	config.ServingCertificateNamespace = opts.servingNamespace
	kube, err := rest.InClusterConfig()
	if err != nil {
		log.Fatal(err)
	}
	kube.QPS, kube.Burst = float32(opts.qps), opts.burst
	// The manager's cache holds only the cell namespace, only the kinds the
	// controller watches, of the Secrets only the delivered ones, and of the
	// provider, service and listener only the pinned objects.
	// Unstructured reads go through it too.
	mgr, err := ctrl.NewManager(kube, ctrl.Options{
		Cache:                   endpoints.CellCacheOptionsFor(config.Assignment, opts.servingNamespace),
		Client:                  client.Options{Cache: &client.CacheOptions{Unstructured: true}},
		Metrics:                 metricsserver.Options{BindAddress: opts.metricsAddress},
		HealthProbeBindAddress:  opts.probeAddress,
		LeaderElection:          opts.leaderElect,
		LeaderElectionID:        leaderElectionID,
		LeaderElectionNamespace: endpoints.CellNamespace,
		// Hand the Lease over at shutdown so a replacement starts at once.
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	reconciler := &endpoints.CellReconciler{Client: mgr.GetClient(), Reader: mgr.GetAPIReader(), Config: config}
	if err = mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		log.Fatal(err)
	}
	leaseName := ""
	if opts.leaderElect {
		leaseName = leaderElectionID
	}
	access := &endpoints.AccessCheck{Client: mgr.GetClient(), Required: endpoints.RequiredAccessFor(config.Assignment, leaseName, opts.servingNamespace)}
	// Permissions are confirmed at start, and again only when a round is
	// refused.
	reconciler.AccessRecheck = access.Recheck
	if err = reconciler.SetupWithManager(mgr); err != nil {
		log.Fatal(err)
	}
	// The check runs on every replica, leader or not, and the probe only reads
	// its answer.
	if err = mgr.Add(nonLeaderElection{manager.RunnableFunc(access.Run)}); err != nil {
		log.Fatal(err)
	}
	ready := reconciler.ReadyCheck(endpoints.ReadyConfig{
		Elected: mgr.Elected(),
		Caches:  func(ctx context.Context) error { return endpoints.CachesSynced(ctx, mgr.GetCache()) },
		Access:  access.Result,
	})
	if err = mgr.AddReadyzCheck("readyz", ready); err != nil {
		log.Fatal(err)
	}
	if err = mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		log.Fatal(err)
	}
}

// nonLeaderElection runs on every replica.
type nonLeaderElection struct{ manager.Runnable }

func (nonLeaderElection) NeedLeaderElection() bool { return false }
