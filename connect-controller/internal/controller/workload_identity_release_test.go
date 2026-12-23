package controller

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"

	"go.datum.net/connect-controller/internal/workloadidentity"
)

// oneProject is a provider that has engaged one project.
type oneProject struct {
	name    multicluster.ClusterName
	project cluster.Cluster
}

func (p oneProject) Get(_ context.Context, name multicluster.ClusterName) (cluster.Cluster, error) {
	if name != p.name {
		return nil, multicluster.ErrClusterNotFound
	}
	return p.project, nil
}

func (oneProject) IndexField(context.Context, client.Object, string, client.IndexerFunc) error {
	return nil
}

// looseCRD serves gvk with any content.
func looseCRD(gvk schema.GroupVersionKind) *apiextensionsv1.CustomResourceDefinition {
	singular := strings.ToLower(gvk.Kind)
	plural := strings.TrimSuffix(singular, "y") + "s"
	if strings.HasSuffix(singular, "y") {
		plural = strings.TrimSuffix(singular, "y") + "ies"
	}
	return &apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{Name: plural + "." + gvk.Group},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{Group: gvk.Group, Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: gvk.Kind, ListKind: gvk.Kind + "List", Plural: plural, Singular: singular},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: gvk.Version, Served: true, Storage: true,
				Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{Type: "object",
					XPreserveUnknownFields: ptr(true)}}}}}}
}

// On a real API server, deleting a network whose claims nothing was delivered on
// wakes the controller that gives them back. The network has no gateway.
func TestDeletedNetworksAreFollowed(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI requires envtest assets")
		}
		t.Skip("set KUBEBUILDER_ASSETS")
	}
	server := &envtest.Environment{CRDs: []*apiextensionsv1.CustomResourceDefinition{looseCRD(networkGVK), looseCRD(ipClaimGVK),
		looseCRD(workloadidentity.NetworkWorkloadIdentityGVK)}}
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
	if err := corev1.AddToScheme(scheme); err != nil {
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
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	c := project.GetClient()
	var later atomic.Int64
	now := func() time.Time { return time.Now().Add(time.Duration(later.Load())) }
	renderer := &WorkloadIdentityRenderer{mgr: mgr, Hub: c, Now: now,
		Writer: &workloadidentity.Writer{Hub: c, Namespace: "masque-system", Now: now}}
	if err := (deletedNetworks{renderer}).setup(mgr); err != nil {
		t.Fatal(err)
	}
	go func() { _ = project.Start(ctx) }()
	go func() { _ = mgr.Start(ctx) }()
	if err := mgr.Engage(ctx, "project-a", project); err != nil {
		t.Fatal(err)
	}

	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(networkGVK)
	network.SetNamespace("default")
	network.SetName("net")
	network.SetFinalizers([]string{"example.com/range"})
	if err := c.Create(ctx, network); err != nil {
		t.Fatal(err)
	}
	if _, why, err := workloadAddresses(ctx, c, workloadNetwork{Namespace: "default", Name: "net", UID: network.GetUID(),
		Prefix: netip.MustParsePrefix("2001:db8:1::/48")}, wiMetro); why == "" || err != nil {
		t.Fatalf("claims bound with no IPAM service: %q, %v", why, err)
	}
	claims := func() int {
		var list unstructured.UnstructuredList
		list.SetGroupVersionKind(ipClaimGVK.GroupVersion().WithKind("IPClaimList"))
		if err := c.List(ctx, &list); err != nil {
			t.Fatal(err)
		}
		return len(list.Items)
	}
	eventually := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); !done(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: not within 15 seconds; %d claims", what, claims())
			}
		}
	}
	if err := c.Delete(ctx, network); err != nil {
		t.Fatal(err)
	}
	eventually("the deletion followed", func() bool {
		renderer.straysMu.Lock()
		defer renderer.straysMu.Unlock()
		return len(renderer.strays["project-a/"+string(network.GetUID())]) == 2
	})
	if n := claims(); n != 2 {
		t.Fatalf("%d claims before the wait is over", n)
	}
	later.Store(int64(workloadidentity.ReleaseAfter))
	// Wakes the controller now, and not at its next look.
	if err := c.Get(ctx, client.ObjectKeyFromObject(network), network); err != nil {
		t.Fatal(err)
	}
	network.SetAnnotations(map[string]string{"example.com/touched": "true"})
	if err := c.Update(ctx, network); err != nil {
		t.Fatal(err)
	}
	eventually("the claims given back", func() bool { return claims() == 0 })
}
