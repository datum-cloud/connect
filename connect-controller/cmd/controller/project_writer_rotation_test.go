package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/clientcmd"
	clientapi "k8s.io/client-go/tools/clientcmd/api"
)

func TestServiceProjectWriterRuntimeTLS(t *testing.T) {
	const namespace = "gateways"
	const prefix = "/apis/resourcemanager.miloapis.com/v1alpha1/projects/test-project/control-plane"
	dir := t.TempDir()
	write := func(t *testing.T, path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ca, caKey := writerTestCertificate(t, "client-ca", 1, nil, nil)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != prefix+"/api/v1/namespaces/"+namespace+"/configmaps/probe" {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"probe"},"data":{"peer":%q}}`, req.TLS.VerifiedChains[0][0].Subject.CommonName)
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.Config.SetKeepAlivesEnabled(false)
	server.StartTLS()
	t.Cleanup(server.Close)

	active := filepath.Join(dir, "active")
	publish := func(t *testing.T, name string, serial int64) {
		t.Helper()
		cert, key := writerTestCertificate(t, name, serial, ca, caKey)
		version := filepath.Join(dir, name)
		if err := os.Mkdir(version, 0700); err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(version, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
		write(t, filepath.Join(version, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
		if err := os.Symlink(version, active+".next"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(active+".next", active); err != nil {
			t.Fatal(err)
		}
	}
	publish(t, "first", 2)
	newClient := func(t *testing.T, root *x509.Certificate) *coreclient.CoreV1Client {
		t.Helper()
		configDir := t.TempDir()
		rootPath := filepath.Join(configDir, "ca.crt")
		write(t, rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
		filename := filepath.Join(configDir, "kubeconfig")
		err := clientcmd.WriteToFile(clientapi.Config{
			CurrentContext: "writer",
			Contexts:       map[string]*clientapi.Context{"writer": {Cluster: "project", AuthInfo: "writer", Namespace: namespace}},
			Clusters:       map[string]*clientapi.Cluster{"project": {Server: server.URL + prefix, CertificateAuthority: rootPath}},
			AuthInfos:      map[string]*clientapi.AuthInfo{"writer": {ClientCertificate: filepath.Join(active, "tls.crt"), ClientKey: filepath.Join(active, "tls.key")}},
		}, filename)
		if err != nil {
			t.Fatal(err)
		}
		config, err := serviceProjectWriterConfig(filename, namespace)
		if err != nil {
			t.Fatal(err)
		}
		client, err := coreclient.NewForConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	t.Run("untrusted server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		_, err := newClient(t, ca).ConfigMaps(namespace).Get(ctx, "probe", metav1.GetOptions{})
		var unknownCA x509.UnknownAuthorityError
		if !errors.As(err, &unknownCA) {
			t.Fatalf("expected untrusted server CA, got %v", err)
		}
	})
	t.Run("rotated client", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		maps := newClient(t, server.Certificate()).ConfigMaps(namespace)
		peer := func() string {
			t.Helper()
			result, err := maps.Get(ctx, "probe", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return result.Data["peer"]
		}
		if got := peer(); got != "first" {
			t.Fatalf("initial peer = %q, want first", got)
		}
		publish(t, "second", 3)
		for {
			switch got := peer(); got {
			case "second":
				return
			case "first":
			default:
				t.Fatalf("unexpected peer after rotation: %q", got)
			}
			select {
			case <-ctx.Done():
				t.Fatal("server still observed the old client certificate")
			case <-time.After(150 * time.Millisecond):
			}
		}
	})
}

func writerTestCertificate(t *testing.T, name string, serial int64, issuer *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if issuer == nil {
		cert.IsCA, cert.BasicConstraintsValid = true, true
		cert.KeyUsage |= x509.KeyUsageCertSign
		issuer, signer = cert, key
	} else {
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return parsed, key
}
