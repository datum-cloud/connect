package main

import (
	"fmt"
	"go.datum.net/connect-controller/internal/controller"
	"net/url"
	"os"
	"path/filepath"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

func configureStagingWriter(settings *controller.ConsumerPlacement, filename string) error {
	if err := settings.ValidateStagingDNS(); err != nil {
		return err
	}
	config, err := serviceProjectWriterConfig(filename, "default")
	if err != nil {
		return err
	}
	if config.Host != "https://milo-apiserver.datum-system.svc.cluster.local:6443/apis/resourcemanager.miloapis.com/v1alpha1/projects/connect-managed-svc-staging/control-plane" || config.CertFile != "/etc/connect/endpoint-project-client/tls.crt" || config.KeyFile != "/etc/connect/endpoint-project-client/tls.key" || config.CAFile != "/etc/kubernetes/pki/trust/ca.crt" {
		return fmt.Errorf("unexpected staging service Project writer endpoint or mount")
	}
	settings.StagingWriter, err = client.New(config, client.Options{Scheme: scheme})
	return err
}

func serviceProjectWriterConfig(filename, namespace string) (*rest.Config, error) {
	encoded, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	raw, err := clientcmd.Load(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid writer kubeconfig")
	}
	current := raw.Contexts[raw.CurrentContext]
	if current == nil || namespace == "" || current.Namespace != namespace || len(raw.Contexts) != 1 || len(raw.AuthInfos) != 1 || len(raw.Clusters) != 1 {
		return nil, fmt.Errorf("expected one explicit writer context for the endpoint namespace")
	}
	cluster, identity := raw.Clusters[current.Cluster], raw.AuthInfos[current.AuthInfo]
	if cluster == nil || identity == nil || !filepath.IsAbs(cluster.CertificateAuthority) || !filepath.IsAbs(identity.ClientCertificate) || !filepath.IsAbs(identity.ClientKey) {
		return nil, fmt.Errorf("writer requires mounted CA, certificate and key files")
	}
	if !equality.Semantic.DeepEqual(*identity, clientapi.AuthInfo{ClientCertificate: identity.ClientCertificate, ClientKey: identity.ClientKey}) || !equality.Semantic.DeepEqual(*cluster, clientapi.Cluster{Server: cluster.Server, CertificateAuthority: cluster.CertificateAuthority}) {
		return nil, fmt.Errorf("alternate writer credentials and transport overrides are not permitted")
	}
	endpoint, err := url.Parse(cluster.Server)
	const prefix = "/apis/resourcemanager.miloapis.com/v1alpha1/projects/"
	const suffix = "/control-plane"
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || endpoint.RawPath != "" || !strings.HasPrefix(endpoint.Path, prefix) || !strings.HasSuffix(endpoint.Path, suffix) || len(validation.IsDNS1123Subdomain(strings.TrimSuffix(strings.TrimPrefix(endpoint.Path, prefix), suffix))) != 0 {
		return nil, fmt.Errorf("writer requires an HTTPS Milo Project control-plane endpoint")
	}
	return &rest.Config{Host: cluster.Server, TLSClientConfig: rest.TLSClientConfig{CAFile: cluster.CertificateAuthority, CertFile: identity.ClientCertificate, KeyFile: identity.ClientKey}}, nil
}
