package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/credentials"
	"go.datum.net/connect-controller/internal/endpoints"
	cloud "go.datum.net/galactic/api/cloud/v1alpha1"
	"go.datum.net/galactic/pkg/masquegrant"
	auth "k8s.io/api/authorization/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const gateProjectPath = "/apis/resourcemanager.miloapis.com/v1alpha1/projects/customer/control-plane"
const gateBindingPath = "/apis/connect.datumapis.com/v1alpha1/namespaces/default/connectnetworkbindings/binding"

type gateIssuer struct {
	credentials.Issuer
	calls int
}

func (issuer *gateIssuer) Mint(ctx context.Context, binding credentials.Binding) (credentials.IssuedTransport, error) {
	issuer.calls++
	return issuer.Issuer.Mint(ctx, binding)
}

type gateAuthority struct{ credentials.GrantAPI }

type gateProjectReader struct {
	client.Client
	outage *atomic.Bool
}

func (reader gateProjectReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if reader.outage.Load() {
		return apierrors.NewTimeoutError("resolver timeout", 0)
	}
	return reader.Client.Get(ctx, key, obj, opts...)
}

func (gateAuthority) Create(_ context.Context, request masquegrant.CreateRequest) (masquegrant.Issued, error) {
	return masquegrant.Issued{Connector: request.Connector, VPC: request.VPC.Namespace + "/" + request.VPC.Name, Prefix: netip.MustParsePrefix("fd00::/96"), Expires: time.Now().Add(time.Minute), Credential: "fixture-issued"}, nil
}

func TestCredentialHandlerAuthorization(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must provide KUBEBUILDER_ASSETS")
		}
		t.Skip("requires disposable envtest API server")
	}
	for _, err := range []error{auth.AddToScheme(scheme), rbac.AddToScheme(scheme), cloud.AddToScheme(scheme)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	tokenFile := filepath.Join(t.TempDir(), "users.csv")
	if err := os.WriteFile(tokenFile, []byte("fixture-allowed,fixture-caller,1\nfixture-other,fixture-other,2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	useExistingCluster := false
	environment := &envtest.Environment{UseExistingCluster: &useExistingCluster, CRDDirectoryPaths: []string{"../../config/base/crd/bases"}, ErrorIfCRDPathMissing: true}
	environment.ControlPlane.GetAPIServer().Configure().Set("token-auth-file", tokenFile)
	config, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	})
	admin, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	meta := metav1.ObjectMeta{Name: "binding", Namespace: "default"}
	binding := &connect.ConnectNetworkBinding{ObjectMeta: meta, Spec: connect.ConnectNetworkBindingSpec{ConnectorRef: "laptop", GatewayRef: "shared", NetworkRef: "blue"}}
	for _, obj := range []client.Object{binding, &rbac.Role{ObjectMeta: meta, Rules: []rbac.PolicyRule{{APIGroups: []string{connect.GroupVersion.Group}, Resources: []string{"connectnetworkbindings/connection-credentials"}, ResourceNames: []string{"binding"}, Verbs: []string{"create"}}, {APIGroups: []string{connect.GroupVersion.Group}, Resources: []string{"connectnetworkbindings"}, ResourceNames: []string{"binding"}, Verbs: []string{"get"}}}}, &rbac.RoleBinding{ObjectMeta: meta, RoleRef: rbac.RoleRef{APIGroup: rbac.GroupName, Kind: "Role", Name: "binding"}, Subjects: []rbac.Subject{{Kind: "User", Name: "fixture-caller"}}}} {
		if err := admin.Create(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
	}
	upstream, err := url.Parse(config.Host)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.Transport, err = rest.TransportFor(rest.AnonymousClientConfig(config))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, token, path    string
		want, reviews, reads int
	}{
		{"authorized", "fixture-allowed", "", 200, 1, 1},
		{"wrong identity", "fixture-other", "", 403, 1, 0},
		{"bad bearer", "invalid", "", 403, 1, 0},
		{"invalid binding", "fixture-allowed", strings.ReplaceAll(gateBindingPath, "/binding", "/BAD") + "/connection-credentials", 403, 0, 0},
		{"invalid namespace", "fixture-allowed", strings.ReplaceAll(gateBindingPath, "/default/", "/BAD/") + "/connection-credentials", 403, 0, 0},
		{"query", "fixture-allowed", gateBindingPath + "/connection-credentials?extra=1", 403, 0, 0},
		{"wrong network", "fixture-allowed", "", 403, 1, 1},
		{"unowned placement", "fixture-allowed", "", 403, 1, 1},
		{"withdrawn", "fixture-allowed", "", 403, 1, 1},
		{"missing evidence", "fixture-allowed", "", 403, 1, 1},
		{"review outage", "fixture-allowed", "", 503, 1, 0},
		{"unknown review error", "fixture-allowed", "", 403, 1, 0},
		{"binding outage", "fixture-allowed", "", 503, 1, 1},
		{"resolver outage", "fixture-allowed", "", 503, 1, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var upstreamReads, reviews atomic.Int32
			var outage atomic.Bool
			outage.Store(test.want == 503)
			projectAPI := httptest.NewTLSServer(http.StripPrefix(gateProjectPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/selfsubjectaccessreviews") && r.Method == http.MethodPost {
					reviews.Add(1)
					if test.name == "unknown review error" {
						http.Error(w, "unknown", http.StatusInternalServerError)
						return
					}
					if test.name == "review outage" && outage.Load() {
						http.Error(w, "unavailable", 503)
						return
					}
				} else if test.name == "bad bearer" && r.Method == http.MethodGet && !strings.Contains(r.URL.Path, "/connectnetworkbindings/") {
					r.Header.Set("Authorization", "Bearer fixture-allowed")
				}
				if strings.Contains(r.URL.Path, "/connectnetworkbindings/") && r.Method == http.MethodGet {
					upstreamReads.Add(1)
					if test.name == "binding outage" && outage.Load() {
						http.Error(w, "unavailable", 503)
						return
					}
				}
				proxy.ServeHTTP(w, r)
			})))
			defer projectAPI.Close()
			callerConfig := &rest.Config{Host: projectAPI.URL, TLSClientConfig: rest.TLSClientConfig{CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: projectAPI.Certificate().Raw})}}
			service, issuer := gateFixture(t, binding, test.name)
			if test.name == "resolver outage" {
				service.Root = gateProjectReader{service.Root, &outage}
			}
			path := test.path
			if path == "" {
				path = gateBindingPath + "/connection-credentials"
			}
			req := httptest.NewRequest(http.MethodPost, gateProjectPath+path, nil)
			req.Header.Set("Authorization", "Bearer "+test.token)
			response := httptest.NewRecorder()
			handler := credentialHandler(service, issuer, callerConfig)
			handler.ServeHTTP(response, req)
			if response.Code != test.want || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response status=%d cache=%q", response.Code, response.Header().Get("Cache-Control"))
			}
			var grants connect.ConnectGrantList
			if err := service.Reconciler.Project.List(t.Context(), &grants); err != nil {
				t.Fatal(err)
			}
			if int(upstreamReads.Load()) != test.reads || int(reviews.Load()) != test.reviews {
				t.Fatalf("binding GETs=%d reviews=%d", upstreamReads.Load(), reviews.Load())
			}
			if test.want != 200 {
				if issuer.calls != 0 || len(grants.Items) != 0 || response.Body.String() != http.StatusText(test.want)+"\n" {
					t.Fatalf("denial: issuer calls=%d grants=%d", issuer.calls, len(grants.Items))
				}
				if !outage.Swap(false) {
					return
				}
				response = httptest.NewRecorder()
				handler.ServeHTTP(response, req.Clone(t.Context()))
				if response.Code != 200 {
					t.Fatalf("after recovery: status=%d", response.Code)
				}
				if err := service.Reconciler.Project.List(t.Context(), &grants); err != nil {
					t.Fatal(err)
				}
			}
			var descriptor credentials.Descriptor
			if err := json.Unmarshal(response.Body.Bytes(), &descriptor); err != nil {
				t.Fatal(err)
			}
			if issuer.calls != 1 || len(grants.Items) != 1 || grants.Items[0].Spec.BindingUID != string(binding.UID) || grants.Items[0].Spec.NetworkUID != "blue-uid" || descriptor.Transport.Credential != "fixture-issued" || descriptor.Transport.VPCSelector != "vpcs/blue" {
				t.Fatal("missing or mis-scoped issuance")
			}
		})
	}
}

func gateFixture(t *testing.T, upstream *connect.ConnectNetworkBinding, scenario string) (*endpoints.Service, *gateIssuer) {
	t.Helper()
	binding := upstream.DeepCopy()
	binding.Status.SelectedPlacementRef = "shared-dfw"
	ready := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready"}
	verified := metav1.Now()
	expires := metav1.NewTime(time.Now().Add(time.Hour))
	endpoint := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Name: "endpoint", Namespace: "service", UID: "endpoint-uid"}, Spec: connect.ConnectEndpointSpec{CustomerProjectUID: "project-uid", GatewayUID: "gateway-uid", GatewayNamespace: "default", GatewayName: "shared", Metro: "dfw", Lifecycle: "Active", Hostname: "gateway.example.test", Assignment: connect.EndpointAssignment{Cell: "cell"}}, Status: connect.ConnectEndpointStatus{Conditions: []metav1.Condition{ready}, Revision: 1, CertificateRevision: "cert", VerifiedAt: &verified, NotAfter: &expires}}
	if scenario == "withdrawn" {
		endpoint.Status.Conditions[0].Status = metav1.ConditionFalse
	}
	if scenario == "missing evidence" {
		endpoint.Status.VerifiedAt = nil
	}
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: "shared", Namespace: "default", UID: "gateway-uid"}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1"}}
	placement := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: "shared-dfw", Namespace: "default"}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: "shared"}, Status: connect.ConnectGatewayPlacementStatus{Metro: "dfw"}}
	if scenario != "unowned placement" {
		placement.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}
	}
	connector := &connect.Connector{ObjectMeta: metav1.ObjectMeta{Name: "laptop", Namespace: "default", Labels: map[string]string{"policy.connect.datum.net/team": "one"}}, Status: connect.ConnectorStatus{Conditions: []metav1.Condition{ready}}}
	policyNetwork := "blue"
	if scenario == "wrong network" {
		policyNetwork = "red"
	}
	policy := &connect.ConnectConnectionPolicy{ObjectMeta: metav1.ObjectMeta{Name: "allow", Namespace: "default", Generation: 1}, Spec: connect.ConnectConnectionPolicySpec{GatewayRef: &connect.LocalObjectReference{Name: "shared"}, NetworkRefs: []connect.LocalObjectReference{{Name: policyNetwork}}, ConnectorSelector: metav1.LabelSelector{MatchLabels: connector.Labels}, Access: connect.ConnectPolicyAccess{Permission: "Network"}}}
	network := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "networking.datumapis.com/v1alpha", "kind": "Network", "metadata": map[string]any{"name": "blue", "namespace": "default", "uid": "blue-uid"}, "status": map[string]any{"ipam": map[string]any{"ipv6Prefix": "fd00::/48"}}}}
	project := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "resourcemanager.miloapis.com/v1alpha1", "kind": "Project", "metadata": map[string]any{"name": "customer", "uid": "project-uid"}}}
	vpc := &cloud.VPC{ObjectMeta: metav1.ObjectMeta{Name: "blue", Namespace: "vpcs", UID: "vpc-uid"}}
	customer := fake.NewClientBuilder().WithScheme(scheme).WithObjects(binding, gateway, placement, policy, connector, network).Build()
	durable := fake.NewClientBuilder().WithScheme(scheme).WithObjects(endpoint).WithStatusSubresource(&connect.ConnectGrant{}).Build()
	service := &endpoints.Service{Namespace: "service", Customer: func(context.Context, string) (client.Client, error) { return customer, nil }, Root: fake.NewClientBuilder().WithScheme(scheme).WithObjects(project).Build(), Reconciler: &endpoints.Reconciler{Project: durable}, Reachability: []endpoints.Reachability{{NetworkUID: "blue-uid", Cell: "cell", VPC: connect.EndpointVPCReference{Namespace: vpc.Namespace, Name: vpc.Name, UID: string(vpc.UID)}}}}
	return service, &gateIssuer{Issuer: &credentials.ManagedIssuer{Project: durable, Namespace: "service", RuntimeNamespace: "runtime", Now: time.Now, Authorities: map[string]credentials.GrantAPI{"cell": gateAuthority{}}, Cells: map[string]client.Reader{"cell": fake.NewClientBuilder().WithScheme(scheme).WithObjects(vpc).Build()}}}
}
