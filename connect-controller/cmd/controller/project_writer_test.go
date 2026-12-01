package main

import (
	"os"
	"path/filepath"
	"testing"

	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

func TestServiceProjectWriterCredentialBoundary(t *testing.T) {
	const server = "https://milo.example.test/apis/resourcemanager.miloapis.com/v1alpha1/projects/service-project/control-plane"
	for _, fixture := range []struct {
		name  string
		alter func(*clientapi.Cluster, *clientapi.AuthInfo, *clientapi.Context)
	}{
		{"mounted", nil},
		{"token", func(_ *clientapi.Cluster, identity *clientapi.AuthInfo, _ *clientapi.Context) {
			identity.Token = "example"
		}},
		{"token file", func(_ *clientapi.Cluster, identity *clientapi.AuthInfo, _ *clientapi.Context) {
			identity.TokenFile = "/token"
		}},
		{"impersonation", func(_ *clientapi.Cluster, identity *clientapi.AuthInfo, _ *clientapi.Context) {
			identity.Impersonate = "example"
		}},
		{"exec", func(_ *clientapi.Cluster, identity *clientapi.AuthInfo, _ *clientapi.Context) {
			identity.Exec = &clientapi.ExecConfig{Command: "unused"}
		}},
		{"inline key", func(_ *clientapi.Cluster, identity *clientapi.AuthInfo, _ *clientapi.Context) {
			identity.ClientKeyData = []byte("invalid")
		}},
		{"insecure", func(cluster *clientapi.Cluster, _ *clientapi.AuthInfo, _ *clientapi.Context) {
			cluster.InsecureSkipTLSVerify = true
		}},
		{"server alias", func(cluster *clientapi.Cluster, _ *clientapi.AuthInfo, _ *clientapi.Context) {
			cluster.TLSServerName = "alias.example.test"
		}},
		{"root endpoint", func(cluster *clientapi.Cluster, _ *clientapi.AuthInfo, _ *clientapi.Context) {
			cluster.Server = "https://milo.example.test"
		}},
		{"namespace mismatch", func(_ *clientapi.Cluster, _ *clientapi.AuthInfo, current *clientapi.Context) {
			current.Namespace = "other"
		}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			cluster := &clientapi.Cluster{Server: server, CertificateAuthority: "/trust/ca.crt"}
			identity := &clientapi.AuthInfo{ClientCertificate: "/writer/tls.crt", ClientKey: "/writer/tls.key"}
			current := &clientapi.Context{Cluster: "project", Namespace: "service", AuthInfo: "writer"}
			if fixture.alter != nil {
				fixture.alter(cluster, identity, current)
			}
			raw := clientapi.NewConfig()
			raw.Contexts["writer"], raw.CurrentContext = current, "writer"
			raw.Clusters["project"], raw.AuthInfos["writer"] = cluster, identity
			encoded, err := clientcmd.Write(*raw)
			if err != nil {
				t.Fatal(err)
			}
			filename := filepath.Join(t.TempDir(), "writer.conf")
			if err := os.WriteFile(filename, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			config, err := serviceProjectWriterConfig(filename, "service")
			if fixture.alter != nil {
				if err == nil {
					t.Fatal("accepted forbidden writer configuration")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if config.Host != server || config.CertFile != identity.ClientCertificate || config.KeyFile != identity.ClientKey || config.CAFile != cluster.CertificateAuthority {
				t.Fatal("did not preserve mounted credentials and Project endpoint")
			}
		})
	}
}
