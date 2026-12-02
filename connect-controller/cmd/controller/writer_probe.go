package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"time"

	authn "k8s.io/api/authentication/v1"
	authz "k8s.io/api/authorization/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	kjson "sigs.k8s.io/json"
)

const (
	projectPrefix = "https://milo-apiserver.datum-system.svc.cluster.local:6443/apis/resourcemanager.miloapis.com/v1alpha1/projects/"
	providerURL   = projectPrefix + "connect-managed-svc-staging/control-plane"
	customerURL   = projectPrefix + "datum-cloud/control-plane"
	writerCA      = "/etc/kubernetes/pki/trust/ca.crt"
	writerCert    = "/etc/connect/endpoint-project-client/tls.crt"
	writerKey     = "/etc/connect/endpoint-project-client/tls.key"
	writerName    = "connect-endpoint-controller@connect-managed-svc-staging.identity.miloapis.com"
	writerUID     = "ae9d44e0-2710-4f42-a48d-1963d27822c7"
)

func verifyStagingWriter() error {
	config, err := serviceProjectWriterConfig("/etc/connect/endpoint-project/kubeconfig.yaml", "default")
	if err != nil || config.Host != providerURL || config.CAFile != writerCA || config.CertFile != writerCert || config.KeyFile != writerKey {
		return errors.New("unexpected staging writer configuration")
	}
	cert, err := tls.LoadX509KeyPair(writerCert, writerKey)
	if err != nil {
		return errors.New("cannot load mounted writer key pair")
	}
	pem, err := os.ReadFile(writerCA)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return errors.New("cannot load mounted writer CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{cert}}}
	defer transport.CloseIdleConnections()
	client := writerProbeClient(transport)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return checkWriterReviews(ctx, client)
}

func writerProbeClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func postWriterReview(ctx context.Context, client *http.Client, url string, review, result any) bool {
	payload, err := json.Marshal(review)
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		return false
	}
	const maxSize = 64 << 10
	body, err := io.ReadAll(io.LimitReader(response.Body, maxSize+1))
	if err != nil || len(body) > maxSize {
		return false
	}
	violations, err := kjson.UnmarshalStrict(body, result, kjson.DisallowDuplicateFields)
	return err == nil && len(violations) == 0
}

func checkWriterReviews(ctx context.Context, client *http.Client) error {
	identity := authn.SelfSubjectReview{TypeMeta: meta.TypeMeta{APIVersion: "authentication.k8s.io/v1", Kind: "SelfSubjectReview"}}
	var who authn.SelfSubjectReview
	if !postWriterReview(ctx, client, providerURL+"/apis/authentication.k8s.io/v1/selfsubjectreviews", identity, &who) || who.TypeMeta != identity.TypeMeta {
		return errors.New("writer identity review failed")
	}
	user := who.Status.UserInfo
	if user.Username != writerName || user.UID != writerUID || !slices.Equal(user.Groups, []string{"system:authenticated"}) {
		return errors.New("writer identity mismatch")
	}
	access := authz.SelfSubjectAccessReview{TypeMeta: meta.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SelfSubjectAccessReview"}, Spec: authz.SelfSubjectAccessReviewSpec{ResourceAttributes: &authz.ResourceAttributes{Group: "connect.datumapis.com", Version: "v1alpha1", Resource: "connectendpoints", Verb: "create", Namespace: "default"}}}
	for _, project := range []string{providerURL, customerURL} {
		var result struct {
			meta.TypeMeta
			Spec   authz.SelfSubjectAccessReviewSpec `json:"spec"`
			Status struct {
				Allowed         *bool  `json:"allowed"`
				Denied          bool   `json:"denied"`
				EvaluationError string `json:"evaluationError"`
			} `json:"status"`
		}
		if !postWriterReview(ctx, client, project+"/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", access, &result) || result.TypeMeta != access.TypeMeta || !reflect.DeepEqual(result.Spec, access.Spec) || result.Status.Allowed == nil || result.Status.EvaluationError != "" || *result.Status.Allowed && result.Status.Denied {
			return errors.New("inconclusive writer authorization review")
		}
		if *result.Status.Allowed != (project == providerURL) || project == customerURL && !result.Status.Denied {
			return errors.New("unexpected writer authorization decision")
		}
	}
	return nil
}
