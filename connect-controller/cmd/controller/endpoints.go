package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"sort"
	"time"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/controller"
	"go.datum.net/connect-controller/internal/endpointprobe"
	"go.datum.net/connect-controller/internal/endpoints"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
)

type endpointFlags struct {
	PrivateDNS            bool
	Demand                bool
	DemandReachability    bool
	observeWithdrawal     func(context.Context, *connect.ConnectEndpoint) (endpoints.WithdrawalObservation, error)
	CredentialAddress     string
	CredentialCertificate string
	CredentialKey         string
	Enabled               bool
	Provision             bool
	ProjectConfig         string
	Namespace             string
	Domain                string
	Zone                  string
	KarmadaConfig         string
	CertificateConfig     string
	CertificateWriterUID  string
	OrdinaryDNS01         bool
	CertificateNamespace  string
	RuntimeNamespace      string
	ConfigFile            string
	ProbeCA               string
	ProbeCertificate      string
	ProbeKey              string
}

func (options *endpointFlags) register() {
	flag.BoolVar(&options.PrivateDNS, "demand-private-dns", false, "authorize the configured NetworkContext resolver on demand attachments")
	flag.BoolVar(&options.Demand, "gateway-demand", false, "deliver project-selected gateway provisioning requests through Karmada (no cell credentials)")
	flag.BoolVar(&options.DemandReachability, "gateway-demand-reachability-check", false, "check each demand gateway over public HTTP/3 and HTTP/2 before publishing its DNS and reporting it Serving; needs outbound UDP and TCP 443 from the controller, so enable it per environment once that egress is confirmed (off trusts provider acknowledgments alone)")
	flag.StringVar(&options.ProbeCA, "endpoint-probe-ca", "", "trusted probe serving CA")
	flag.StringVar(&options.ProbeCertificate, "endpoint-probe-client-cert", "", "probe mTLS client certificate")
	flag.StringVar(&options.ProbeKey, "endpoint-probe-client-key", "", "probe mTLS client key")
	flag.StringVar(&options.CredentialAddress, "credential-listen-address", "", "optional TLS credential broker address")
	flag.StringVar(&options.CredentialCertificate, "credential-tls-cert", "", "credential broker TLS certificate file")
	flag.StringVar(&options.CredentialKey, "credential-tls-key", "", "credential broker TLS key file")
	flag.BoolVar(&options.Enabled, "managed-endpoints", false, "reconcile durable managed endpoints")
	flag.BoolVar(&options.Provision, "endpoint-provisioning", true, "allow new reservations; disabling preserves renewal and cleanup")
	flag.StringVar(&options.ProjectConfig, "endpoint-project-kubeconfig", "", "explicit dedicated service-project kubeconfig")
	flag.StringVar(&options.Namespace, "endpoint-namespace", "", "service-project endpoint namespace")
	flag.StringVar(&options.Domain, "endpoint-domain", "", "managed DNS domain")
	flag.StringVar(&options.Zone, "endpoint-zone", "", "existing shared DNSZone name")
	flag.StringVar(&options.KarmadaConfig, "karmada-kubeconfig", "", "Karmada delivery kubeconfig")
	flag.StringVar(&options.CertificateConfig, "certificate-kubeconfig", "", "read-only central stored certificate kubeconfig")
	flag.StringVar(&options.CertificateWriterUID, "certificate-writer-uid", "", "authenticated service Project writer UID")
	flag.BoolVar(&options.OrdinaryDNS01, "endpoint-ordinary-dns01", false, "request ordinary DNS01 certificates instead of writer-bound certificates; incompatible with certificate-writer-uid")
	flag.StringVar(&options.CertificateNamespace, "certificate-namespace", "", "stored certificate namespace")
	flag.StringVar(&options.RuntimeNamespace, "endpoint-runtime-namespace", "masque-system", "existing shared provider namespace")
	flag.StringVar(&options.ConfigFile, "endpoint-config", "", "operator capacity, cell readers and external probe JSON configuration")
}

func (options endpointFlags) setup(mgr mcmanager.Manager, root client.Client, projectConfig *rest.Config) (*endpoints.Service, error) {
	if options.Demand {
		if options.Enabled || options.ConfigFile != "" || options.CredentialAddress != "" {
			return nil, fmt.Errorf("gateway-demand cannot use legacy managed endpoints, endpoint-config, or a credential broker")
		}
		if options.ProbeCA != "" || options.ProbeCertificate != "" || options.ProbeKey != "" || options.CertificateWriterUID != "" {
			return nil, fmt.Errorf("gateway-demand cannot use probe or writer-bound certificate flags")
		}
		if !options.OrdinaryDNS01 {
			return nil, fmt.Errorf("gateway-demand requires endpoint-ordinary-dns01")
		}
		if options.RuntimeNamespace != endpoints.CellNamespace {
			return nil, fmt.Errorf("gateway-demand requires runtime namespace %s, the only namespace the cell agent serves", endpoints.CellNamespace)
		}
		if options.ProjectConfig == "" || options.Namespace == "" || options.Domain == "" || options.Zone == "" || options.KarmadaConfig == "" || options.CertificateConfig == "" || options.CertificateNamespace == "" {
			return nil, fmt.Errorf("gateway-demand requires the service Project, namespace, domain, zone, Karmada hub, and certificate store flags")
		}
		writerConfig, err := serviceProjectWriterConfig(options.ProjectConfig, options.Namespace)
		if err != nil {
			return nil, err
		}
		project, err := client.New(writerConfig, client.Options{Scheme: scheme})
		if err != nil {
			return nil, err
		}
		hubConfig, err := restConfig(options.KarmadaConfig)
		if err != nil {
			return nil, err
		}
		hubTypes, err := demandHubScheme()
		if err != nil {
			return nil, err
		}
		hub, err := client.NewWithWatch(hubConfig, client.Options{Scheme: hubTypes})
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
		driver := &endpoints.KubernetesDriver{Project: project, Karmada: hub, Certificates: certificates, CertificateNamespace: options.CertificateNamespace, RuntimeNamespace: options.RuntimeNamespace, Zone: options.Zone, Domain: options.Domain, Now: time.Now}
		service := &endpoints.Service{Demand: driver, Reconciler: &endpoints.Reconciler{Project: project, Now: time.Now, ExpiryMargin: 5 * time.Minute}, Root: root, Namespace: options.Namespace, Domain: options.Domain, Provision: options.Provision}
		service.PresenceNetworks = controller.GatewayPresenceNetworks
		service.PrivateDNS = options.PrivateDNS
		service.CheckReachability = demandReachabilityCheck(options.DemandReachability)
		service.ReachabilityDisabled = !options.DemandReachability
		service.AuthorizedKeys = func(ctx context.Context, customer client.Client, endpoint *connect.ConnectEndpoint) (endpoints.DesiredKeys, error) {
			return controller.DemandAuthorizedKeys(ctx, customer, service, endpoint)
		}
		if err := registerEndpointService(mgr, service); err != nil {
			return nil, err
		}
		return service, nil
	}
	if !options.Enabled {
		return nil, nil
	}
	if options.OrdinaryDNS01 == (options.CertificateWriterUID != "") {
		return nil, fmt.Errorf("select exactly one of endpoint-ordinary-dns01 and certificate-writer-uid")
	}
	if options.observeWithdrawal == nil {
		return nil, fmt.Errorf("managed endpoints require an authoritative DNS withdrawal observer; none is configured")
	}
	if options.ProjectConfig == "" || options.Namespace == "" || options.Domain == "" || options.Zone == "" || options.KarmadaConfig == "" || options.CertificateConfig == "" || options.CertificateNamespace == "" || options.ConfigFile == "" {
		return nil, fmt.Errorf("managed endpoints require explicit project, certificate, Karmada and configuration flags")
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
	writerConfig, err := serviceProjectWriterConfig(options.ProjectConfig, options.Namespace)
	if err != nil {
		return nil, fmt.Errorf("service Project writer configuration: %w", err)
	}
	project, err := client.New(writerConfig, client.Options{Scheme: scheme})
	if err != nil {
		return nil, err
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
	service := &endpoints.Service{Reconciler: &endpoints.Reconciler{Project: project, Driver: driver, Now: time.Now, ExpiryMargin: 5 * time.Minute, DNSDrain: 2 * time.Minute, ObserveWithdrawal: options.observeWithdrawal}, Root: root, Namespace: options.Namespace, Domain: options.Domain, Capacity: config.Capacity, Reachability: config.Reachability, Provision: options.Provision}
	if err := registerEndpointService(mgr, service); err != nil {
		return nil, err
	}
	if err := setupCredentials(mgr, service, config, options, projectConfig); err != nil {
		return nil, err
	}
	return service, nil
}

// demandReachabilityCheck returns the external check demand mode runs before
// it publishes a gateway's DNS and reports it Serving. When disabled, provider
// acknowledgments alone establish Serving, as the gateway-demand README
// records.
func demandReachabilityCheck(enabled bool) func(context.Context, string, string, connect.EndpointAddresses) error {
	if !enabled {
		return func(context.Context, string, string, connect.EndpointAddresses) error { return nil }
	}
	return func(ctx context.Context, hostname, certificateRevision string, addresses connect.EndpointAddresses) error {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return endpointprobe.CheckPublicListener(ctx, hostname, []string{certificateRevision}, addresses)
	}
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

func registerEndpointService(mgr mcmanager.Manager, service *endpoints.Service) error {
	service.Customer = func(ctx context.Context, project string) (client.Client, error) {
		cluster, err := mgr.GetCluster(ctx, multicluster.ClusterName(project))
		if err != nil {
			return nil, err
		}
		return client.New(cluster.GetConfig(), client.Options{Scheme: scheme})
	}
	return mgr.GetLocalManager().Add(service)
}
