package controller

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/workloadidentity"
)

// On a real API server, the renderer as it is set up reports on a rule that
// changed at once, though it reports on a project's stray rules once a round.
func TestTheRendererReportsAnEditedRuleAtOnce(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI requires envtest assets")
		}
		t.Skip("set KUBEBUILDER_ASSETS")
	}
	rules := looseCRD(workloadidentity.NetworkRuleGVK)
	rules.Spec.Versions[0].Subresources = &apiextensionsv1.CustomResourceSubresources{Status: &apiextensionsv1.CustomResourceSubresourceStatus{}}
	server := &envtest.Environment{CRDs: []*apiextensionsv1.CustomResourceDefinition{rules, looseCRD(networkGVK), looseCRD(ipClaimGVK),
		looseCRD(workloadIdentityIssuerGVK), looseCRD(workloadidentity.NetworkWorkloadIdentityGVK)},
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "base", "crd", "bases", "connect.datumapis.com_connectgateways.yaml")},
		ErrorIfCRDPathMissing: true}
	cfg, err := server.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Stop(); err != nil {
			t.Error(err)
		}
	})
	scheme := runtime.NewScheme()
	if err := connectv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	project, err := cluster.New(cfg, func(o *cluster.Options) { o.Scheme = scheme })
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := mcmanager.New(cfg, oneProject{"project-a", project}, ctrl.Options{Scheme: scheme,
		Metrics: metricsserver.Options{BindAddress: "0"}, Controller: config.Controller{SkipNameValidation: ptr(true)}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	names, err := NewHubNames(cfg, "masque-system")
	if err != nil {
		t.Fatal(err)
	}
	renderer := &WorkloadIdentityRenderer{Root: c, Hub: c, HubNames: names, Now: time.Now,
		Writer: &workloadidentity.Writer{Hub: c, Namespace: "masque-system", Now: time.Now}}
	if err := renderer.SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"},
		Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract, NetworkRef: "net",
			Placement: &connectv1alpha1.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{"example.com/region": "a"}}, Availability: connectv1alpha1.ConnectGatewayAvailability{MinReady: 1}}}}
	rule := acceptedNetworkRule(t)
	rule.SetUID("")
	rule.SetGeneration(0)
	for _, object := range []client.Object{gateway, rule} {
		if err := c.Create(ctx, object); err != nil {
			t.Fatal(err)
		}
	}
	go func() { _ = project.Start(ctx) }()
	go func() { _ = mgr.Start(ctx) }()
	if err := mgr.Engage(ctx, "project-a", project); err != nil {
		t.Fatal(err)
	}
	reported := func(within time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(within); ; time.Sleep(50 * time.Millisecond) {
			if err := c.Get(ctx, client.ObjectKeyFromObject(rule), rule); err != nil {
				t.Fatal(err)
			}
			conditions, _, _ := unstructured.NestedSlice(rule.Object, "status", "conditions")
			if len(conditions) == 1 && conditions[0].(map[string]any)["observedGeneration"] == rule.GetGeneration() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("generation %d not reported on within %s: %v", rule.GetGeneration(), within, conditions)
			}
		}
	}
	reported(20 * time.Second)
	mustSet(t, rule, []any{map[string]any{"path": "/sub", "operator": "In", "values": []any{"app-2"}}}, "spec", "claims")
	if err := c.Update(ctx, rule); err != nil {
		t.Fatal(err)
	}
	reported(WorkloadIdentityResync / 3)

	// The writer asks the watch, which gets ready, and the sweep can wake gateways.
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, ready := renderer.Writer.Names(ctx, workloadidentity.NetworkRef{}); ready {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the watch of the hub's objects never got ready")
		}
	}
	renderer.queueMu.Lock()
	defer renderer.queueMu.Unlock()
	if renderer.queue == nil {
		t.Fatal("the sweep has no queue to wake gateways through")
	}
}
