package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/controller"
	"go.datum.net/connect-controller/internal/endpointprobe"
	"go.datum.net/connect-controller/internal/endpoints"
	consumer "go.miloapis.com/service-catalog/pkg/multicluster-runtime/consumer"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
)

type endpointFlags struct {
	PrivateDNS           bool
	Demand               bool
	DemandReachability   bool
	observeWithdrawal    func(context.Context, *connect.ConnectEndpoint) (endpoints.WithdrawalObservation, error)
	Enabled              bool
	Provision            bool
	ProjectConfig        string
	Namespace            string
	Domain               string
	Zone                 string
	KarmadaConfig        string
	CertificateConfig    string
	CertificateWriterUID string
	OrdinaryDNS01        bool
	CertificateNamespace string
	RuntimeNamespace     string
	ServingNamespace     string
	ConfigFile           string
	ProbeCA              string
	ProbeCertificate     string
	ProbeKey             string
	Workers              int
	Resync               time.Duration
}

func (options *endpointFlags) register(set *flag.FlagSet) {
	set.BoolVar(&options.PrivateDNS, "demand-private-dns", false, "authorize the configured NetworkContext resolver on demand attachments")
	set.BoolVar(&options.Demand, "gateway-demand", false, "deliver project-selected gateway provisioning requests through Karmada (no cell credentials)")
	set.BoolVar(&options.DemandReachability, "gateway-demand-reachability-check", false, "deprecated and ignored: the controller no longer checks reachability, which is left to external monitoring; accepted so existing deployments start")
	set.StringVar(&options.ProbeCA, "endpoint-probe-ca", "", "trusted probe serving CA")
	set.StringVar(&options.ProbeCertificate, "endpoint-probe-client-cert", "", "probe mTLS client certificate")
	set.StringVar(&options.ProbeKey, "endpoint-probe-client-key", "", "probe mTLS client key")
	set.BoolVar(&options.Enabled, "managed-endpoints", false, "reconcile durable managed endpoints")
	set.BoolVar(&options.Provision, "endpoint-provisioning", true, "allow new reservations; disabling preserves renewal and cleanup")
	set.StringVar(&options.ProjectConfig, "endpoint-project-kubeconfig", "", "explicit dedicated service-project kubeconfig")
	set.StringVar(&options.Namespace, "endpoint-namespace", "", "service-project endpoint namespace")
	set.StringVar(&options.Domain, "endpoint-domain", "", "managed DNS domain")
	set.StringVar(&options.Zone, "endpoint-zone", "", "existing shared DNSZone name")
	set.StringVar(&options.KarmadaConfig, "karmada-kubeconfig", "", "Karmada delivery kubeconfig")
	set.StringVar(&options.CertificateConfig, "certificate-kubeconfig", "", "read-only central stored certificate kubeconfig")
	set.StringVar(&options.CertificateWriterUID, "certificate-writer-uid", "", "authenticated service Project writer UID")
	set.BoolVar(&options.OrdinaryDNS01, "endpoint-ordinary-dns01", false, "request ordinary DNS01 certificates instead of writer-bound certificates; incompatible with certificate-writer-uid")
	set.StringVar(&options.CertificateNamespace, "certificate-namespace", "", "stored certificate namespace")
	set.StringVar(&options.RuntimeNamespace, "endpoint-runtime-namespace", "masque-system", "existing shared provider namespace")
	set.StringVar(&options.ServingNamespace, "serving-certificate-namespace", "", "gateway-demand only: hub namespace for endpoint TLS Secrets, instead of the runtime namespace; empty keeps them in the runtime namespace")
	set.IntVar(&options.Workers, "endpoint-workers", endpoints.DefaultWorkers, "endpoints reconciled at once")
	set.DurationVar(&options.Resync, "endpoint-resync", time.Minute, "deprecated and ignored: endpoints are reconciled when something they depend on changes, never on a timer; accepted so existing deployments start")
	set.StringVar(&options.ConfigFile, "endpoint-config", "", "operator capacity, cell readers and external probe JSON configuration")
}

// validateServingNamespace checks --serving-certificate-namespace. Managed
// endpoints deliver through the shared runtime namespace and do not support it.
func (options endpointFlags) validateServingNamespace() error {
	if options.ServingNamespace == "" {
		return nil
	}
	if !options.Demand {
		return fmt.Errorf("serving-certificate-namespace requires gateway-demand")
	}
	if problems := validation.IsDNS1123Label(options.ServingNamespace); len(problems) != 0 {
		return fmt.Errorf("serving-certificate-namespace %q is not a namespace name: %s", options.ServingNamespace, strings.Join(problems, "; "))
	}
	if options.ServingNamespace == options.RuntimeNamespace {
		return fmt.Errorf("serving-certificate-namespace must differ from the runtime namespace %s", options.RuntimeNamespace)
	}
	return nil
}

// validate checks every precondition of the endpoint flags. It reads no file,
// so a missing flag fails with its own message before any step reads the
// files that the flags name.
func (options endpointFlags) validate() error {
	if err := options.validateServingNamespace(); err != nil {
		return err
	}
	if options.Demand {
		return options.validateDemand()
	}
	if options.Enabled {
		return options.validateManaged()
	}
	return nil
}

func (options endpointFlags) validateDemand() error {
	if options.Enabled || options.ConfigFile != "" {
		return fmt.Errorf("gateway-demand cannot use legacy managed endpoints or endpoint-config")
	}
	if options.ProbeCA+options.ProbeCertificate+options.ProbeKey+options.CertificateWriterUID != "" {
		return fmt.Errorf("gateway-demand cannot use probe or writer-bound certificate flags")
	}
	if !options.OrdinaryDNS01 {
		return fmt.Errorf("gateway-demand requires endpoint-ordinary-dns01")
	}
	if options.RuntimeNamespace != endpoints.CellNamespace {
		return fmt.Errorf("gateway-demand requires runtime namespace %s, the only namespace the cell agent serves", endpoints.CellNamespace)
	}
	if slices.Contains([]string{options.ProjectConfig, options.Namespace, options.Domain, options.Zone, options.KarmadaConfig, options.CertificateConfig, options.CertificateNamespace}, "") {
		return fmt.Errorf("gateway-demand requires the service Project, namespace, domain, zone, Karmada hub, and certificate store flags")
	}
	return nil
}

func (options endpointFlags) validateManaged() error {
	if options.OrdinaryDNS01 == (options.CertificateWriterUID != "") {
		return fmt.Errorf("select exactly one of endpoint-ordinary-dns01 and certificate-writer-uid")
	}
	if options.observeWithdrawal == nil {
		return fmt.Errorf("managed endpoints require an authoritative DNS withdrawal observer; none is configured")
	}
	if slices.Contains([]string{options.ProjectConfig, options.Namespace, options.Domain, options.Zone, options.KarmadaConfig, options.CertificateConfig, options.CertificateNamespace, options.ConfigFile}, "") {
		return fmt.Errorf("managed endpoints require explicit project, certificate, Karmada and configuration flags")
	}
	return nil
}

// projectWriter is the endpoint service's identity in the service project:
// its configuration and its live client. The endpoint service and its
// teardown share it.
type projectWriter struct {
	config *rest.Config
	client client.Client
}

// projectWriter checks the endpoint flags, then builds the service-project
// writer. It is the first step that reads a file the flags name. It returns
// nil without gateway demand or managed endpoints.
func (options endpointFlags) projectWriter() (*projectWriter, error) {
	if err := options.validate(); err != nil {
		return nil, err
	}
	if !options.Demand && !options.Enabled {
		return nil, nil
	}
	config, err := serviceProjectWriterConfig(options.ProjectConfig, options.Namespace)
	if err != nil {
		return nil, fmt.Errorf("service Project writer configuration: %w", err)
	}
	project, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		return nil, err
	}
	return &projectWriter{config: config, client: project}, nil
}

// teardowns are the endpoint service's consumer teardowns. With a writer,
// Release moves the endpoints of a project that stops using Connect to
// Deleting, with the identity and namespace of the endpoint service.
func (options endpointFlags) teardowns(writer *projectWriter) []consumer.Teardown {
	if writer == nil {
		return nil
	}
	return []consumer.Teardown{&endpoints.Release{Project: writer.client, Namespace: options.Namespace, Demand: options.Demand}}
}

// setup builds the endpoint service on writer and registers it on mgr. The
// flags passed projectWriter's checks. A nil writer means no endpoint
// service.
func (options endpointFlags) setup(mgr mcmanager.Manager, writer *projectWriter, root client.Client, projects cache.Cache) (*endpoints.Service, error) {
	if writer == nil {
		return nil, nil
	}
	project := writer.client
	if options.Demand {
		hubConfig, err := restConfig(options.KarmadaConfig)
		if err != nil {
			return nil, err
		}
		hubTypes, err := demandHubScheme()
		if err != nil {
			return nil, err
		}
		hub, err := demandHubCluster(hubConfig, hubTypes, options.RuntimeNamespace, options.ServingNamespace)
		if err != nil {
			return nil, err
		}
		certificateConfig, err := restConfig(options.CertificateConfig)
		if err != nil {
			return nil, err
		}
		certificates, err := client.New(certificateConfig, client.Options{Scheme: scheme})
		if err != nil {
			return nil, err
		}
		driver := &endpoints.KubernetesDriver{Project: project, Karmada: hub.GetClient(), KarmadaReader: hub.GetAPIReader(), Certificates: certificates, CertificateNamespace: options.CertificateNamespace, RuntimeNamespace: options.RuntimeNamespace, ServingNamespace: options.ServingNamespace, Zone: options.Zone, Domain: options.Domain, Now: time.Now}
		service := &endpoints.Service{Workers: options.Workers, Demand: driver, Reconciler: &endpoints.Reconciler{Project: project, Now: time.Now, ExpiryMargin: 5 * time.Minute}, Root: root, Namespace: options.Namespace, Domain: options.Domain, Provision: options.Provision}
		service.PresenceNetworks = controller.GatewayPresenceNetworks
		service.PrivateDNS = options.PrivateDNS
		service.AuthorizedKeys = func(ctx context.Context, customer client.Client, endpoint *connect.ConnectEndpoint) (endpoints.DesiredKeys, error) {
			return controller.DemandAuthorizedKeys(ctx, customer, service, endpoint)
		}
		if err := registerEndpointService(mgr, service, writer.config, options.Namespace, hub, hubConfig, projects); err != nil {
			return nil, err
		}
		return service, nil
	}
	encoded, err := os.ReadFile(options.ConfigFile)
	if err != nil {
		return nil, err
	}
	var config endpoints.Config
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return nil, err
	}
	makeClient := func(path string) (client.Client, error) {
		if path == "" {
			return nil, fmt.Errorf("explicit kubeconfig required")
		}
		rest, err := restConfig(path)
		if err != nil {
			return nil, err
		}
		return client.New(rest, client.Options{Scheme: scheme})
	}
	certificates, err := makeClient(options.CertificateConfig)
	if err != nil {
		return nil, err
	}
	karmada, err := makeClient(options.KarmadaConfig)
	if err != nil {
		return nil, err
	}
	cells := map[string]client.Client{}
	for name, cell := range config.Cells {
		reader, err := makeClient(cell.Kubeconfig)
		if err != nil {
			return nil, err
		}
		cells[name] = reader
	}
	for _, capacity := range config.Capacity {
		assignment := capacity.Assignment
		if err := endpoints.ValidateAssignment(assignment); err != nil {
			return nil, err
		}
		if capacity.Metro == "" || assignment.Cell == "" || assignment.Provider == "" || assignment.Frontend == "" || cells[assignment.Cell] == nil {
			return nil, fmt.Errorf("incomplete operator capacity mapping")
		}
	}
	seenReachability := map[string]bool{}
	for _, mapping := range config.Reachability {
		key := mapping.NetworkUID + "/" + mapping.Cell
		if mapping.NetworkUID == "" || cells[mapping.Cell] == nil || mapping.VPC.Name == "" || mapping.VPC.Namespace == "" || mapping.VPC.UID == "" || seenReachability[key] {
			return nil, fmt.Errorf("incomplete or ambiguous operator reachability mapping")
		}
		seenReachability[key] = true
	}
	sort.Slice(config.Capacity, func(left, right int) bool {
		return config.Capacity[left].Assignment.Cell < config.Capacity[right].Assignment.Cell
	})
	driver := &endpoints.KubernetesDriver{CertificateWriterUID: options.CertificateWriterUID, Project: project, Certificates: certificates, Karmada: karmada, Cells: cells, CertificateNamespace: options.CertificateNamespace, RuntimeNamespace: options.RuntimeNamespace, Zone: options.Zone, Domain: options.Domain, Now: time.Now}
	if config.ProbeURL != "" {
		probeTLS, tlsErr := endpointprobe.ClientTLS(options.ProbeCA, options.ProbeCertificate, options.ProbeKey)
		if tlsErr != nil {
			return nil, tlsErr
		}
		driver.ProbeEndpoint, err = endpoints.HTTPProbe(config.ProbeURL, options.RuntimeNamespace, &http.Client{Transport: &http.Transport{TLSClientConfig: probeTLS}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, time.Now)
		if err != nil {
			return nil, err
		}
	}
	service := &endpoints.Service{Reconciler: &endpoints.Reconciler{Project: project, Driver: driver, Now: time.Now, ExpiryMargin: 5 * time.Minute, DNSDrain: 2 * time.Minute, ObserveWithdrawal: options.observeWithdrawal}, Root: root, Namespace: options.Namespace, Domain: options.Domain, Capacity: config.Capacity, Reachability: config.Reachability, Provision: options.Provision, Workers: options.Workers}
	if err := registerEndpointService(mgr, service, writer.config, options.Namespace, nil, nil, projects); err != nil {
		return nil, err
	}
	return service, nil
}

// demandHubScheme adds the Karmada types the demand sweep reads (policies and
// bindings) to the controller's types for the hub client. It has no Work or
// Cluster types: the demand identity reads neither.
func demandHubScheme() (*runtime.Scheme, error) {
	hub := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, connect.AddToScheme, bindingapi.AddToScheme, policyapi.AddToScheme} {
		if err := add(hub); err != nil {
			return nil, err
		}
	}
	return hub, nil
}

// demandHubNamespaces are the namespaces the hub cache holds: the runtime
// namespace, plus the serving namespace when one is configured. The serving
// namespace holds the certificate Secrets, their placement policy and
// Karmada's bindings for them, whose scheduling wakes the endpoint. Every
// watched kind is listed there too, since a namespace is cached for all of
// them.
func demandHubNamespaces(runtimeNamespace, servingNamespace string) map[string]cache.Config {
	namespaces := map[string]cache.Config{runtimeNamespace: {}}
	if servingNamespace != "" {
		namespaces[servingNamespace] = cache.Config{}
	}
	return namespaces
}

// demandHubCluster is the Karmada hub as the demand identity sees it. Its
// cache holds only what that identity may list and watch: the runtime
// namespace, plus the serving namespace when one is configured. The cluster's
// client reads typed ResourceBindings from that cache and sends every other read to the API server, since it does not cache
// unstructured objects. The driver does not read through that client for the
// gateway request, its policy and the authorized keys: it reads them from the
// cache directly (see endpoints.KubernetesDriver.HubCache). Secrets, which
// carry private keys, and Namespaces are always read live, because the
// identity has no list or watch on them. Building the cluster makes no request
// to the hub, so an unreachable hub does not stop the controller from starting.
func demandHubCluster(config *rest.Config, types *runtime.Scheme, runtimeNamespace, servingNamespace string) (cluster.Cluster, error) {
	return cluster.New(config, func(o *cluster.Options) {
		o.Scheme = types
		o.Cache.DefaultNamespaces = demandHubNamespaces(runtimeNamespace, servingNamespace)
		o.Cache.DefaultTransform = cache.TransformStripManagedFields()
		o.Client.Cache = &client.CacheOptions{DisableFor: []client.Object{&corev1.Secret{}, &corev1.Namespace{}}}
	})
}

// presenceCache watches the gateway presence NetworkBindings the controller
// manages in the hub's mapped namespaces, as metadata, in every namespace. It
// is separate from the hub cluster's cache, which is restricted to the runtime
// namespace, so that building either needs no request to the hub.
func presenceCache(config *rest.Config, types *runtime.Scheme) (cache.Cache, error) {
	return cache.New(config, cache.Options{
		Scheme:               types,
		DefaultLabelSelector: labels.SelectorFromSet(labels.Set(endpoints.PresenceLabels())),
		DefaultTransform:     cache.TransformStripManagedFields(),
	})
}

// placementCache watches the gateway presence placements the controller
// creates in the hub's mapped namespaces, as metadata, to learn that a deleted
// one is gone. Like presenceCache it is separate from the hub cluster's cache,
// which is restricted to the runtime namespace.
func placementCache(config *rest.Config, types *runtime.Scheme) (cache.Cache, error) {
	return cache.New(config, cache.Options{
		Scheme:           types,
		DefaultTransform: cache.TransformStripManagedFields(),
	})
}

// wireCachedReads points the endpoint service's repeated reads at the caches
// its watches already fill: the Project metadata cache for the owner check,
// the service project cache for certificates and records, and the hub cache,
// which watches the gateway request, its policy and the authorized keys as
// whole objects, for the hub children. A nil cache leaves that read live.
func wireCachedReads(service *endpoints.Service, project, hub, projects cache.Cache) {
	if projects != nil {
		service.ProjectMetadata = cachedReads{cache: projects}
	}
	if hub != nil && service.Demand != nil {
		service.Demand.ProjectReader = cachedReads{cache: project}
		service.Demand.HubCache = cachedReads{cache: hub}
	}
}

// registerEndpointService adds the endpoint controller and the clusters it
// watches to the manager, so their caches start and stop with it. A source
// that cannot sync, because its RBAC or CRD is missing or its cluster is
// unreachable, retries and logs; it does not stop the manager. Roll out the
// hub and service project permissions first (see the gateway-demand README).
func registerEndpointService(mgr mcmanager.Manager, service *endpoints.Service, projectConfig *rest.Config, namespace string, hub cluster.Cluster, hubConfig *rest.Config, projects cache.Cache) error {
	local := mgr.GetLocalManager()
	// The service project is a different cluster from the manager's own. Its
	// cache feeds events and serves the reads of certificate and DNS record
	// requests; the reconciler writes, and reads the endpoint it is about to
	// write, through its live client.
	project, err := cluster.New(projectConfig, func(o *cluster.Options) {
		o.Scheme = scheme
		o.Cache.DefaultNamespaces = map[string]cache.Config{namespace: {}}
		o.Cache.DefaultTransform = cache.TransformStripManagedFields()
	})
	if err != nil {
		return err
	}
	if err := local.Add(project); err != nil {
		return err
	}
	sources := endpoints.Sources{Project: project.GetCache(), Projects: projects}
	var hubCache cache.Cache
	if hub != nil {
		hubCache = hub.GetCache()
	}
	wireCachedReads(service, project.GetCache(), hubCache, projects)
	if hub != nil {
		hubTypes, err := demandHubScheme()
		if err != nil {
			return err
		}
		presence, err := presenceCache(hubConfig, hubTypes)
		if err != nil {
			return err
		}
		if err := local.Add(hub); err != nil {
			return err
		}
		if err := local.Add(presence); err != nil {
			return err
		}
		placements, err := placementCache(hubConfig, hubTypes)
		if err != nil {
			return err
		}
		if err := local.Add(placements); err != nil {
			return err
		}
		sources.Hub, sources.Presence, sources.Placements = hub, presence, placements
	}
	service.Customer = customerClient(mgr)
	return service.SetupWithManager(local, sources)
}

// customerClient reads a customer project through mgr.
func customerClient(mgr mcmanager.Manager) func(context.Context, string) (client.Client, error) {
	return func(ctx context.Context, name string) (client.Client, error) {
		cluster, err := mgr.GetCluster(ctx, multicluster.ClusterName(name))
		if err != nil {
			return nil, err
		}
		// The cluster's client reads from its cache, which the Connect
		// reconcilers already keep. Namespaces are the exception: the
		// project identity reads them one at a time, and a cache would list
		// and watch every Namespace of the project.
		return liveNamespaces{Client: cluster.GetClient(), reader: cluster.GetAPIReader()}, nil
	}
}

// liveNamespaces reads Namespaces from the API server and everything else
// from the wrapped client.
type liveNamespaces struct {
	client.Client
	reader client.Reader
}

func (c liveNamespaces) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.Namespace); ok {
		return c.reader.Get(ctx, key, obj, opts...)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// cachedReadTimeout bounds a read from the project cache. A cache read waits
// for its informer to sync, and one whose RBAC or CRD is missing never does;
// after the timeout the read fails and the endpoint retries with backoff
// instead of holding a worker. The same informer wakes the endpoint, so a read
// that follows a wake sees at least what the wake announced.
const cachedReadTimeout = 10 * time.Second

type cachedReads struct{ cache cache.Cache }

func (r cachedReads) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	ctx, cancel := context.WithTimeout(ctx, cachedReadTimeout)
	defer cancel()
	return r.cache.Get(ctx, key, obj, opts...)
}

func (r cachedReads) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	ctx, cancel := context.WithTimeout(ctx, cachedReadTimeout)
	defer cancel()
	return r.cache.List(ctx, list, opts...)
}
