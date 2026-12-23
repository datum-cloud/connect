package controller

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"go.datum.net/connect-controller/internal/workloadidentity"
)

// On a real API server, the watch finds each network's objects, a writer reads
// them by name, and a hub that doesn't serve the kind neither keeps a manager
// from starting nor holds up a check.
func TestHubNames(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI requires envtest assets")
		}
		t.Skip("set KUBEBUILDER_ASSETS")
	}
	server := &envtest.Environment{}
	cfg, err := server.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Stop(); err != nil {
			t.Error(err)
		}
	})
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	hub, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	names, err := NewHubNames(cfg, "masque-system")
	if err != nil {
		t.Fatal(err)
	}
	network := workloadidentity.NetworkRef{Project: "project-a", Namespace: "default", Name: "net"}
	mgr, err := manager.New(cfg, manager.Options{Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := names.addTo(mgr); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	if err := mgr.Add(manager.RunnableFunc(func(context.Context) error { close(started); return nil })); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		if err := mgr.Start(ctx); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() { stop(); <-stopped })
	select {
	case <-started:
	case <-time.After(20 * time.Second):
		t.Fatal("the manager waits for a watch the hub can't serve")
	}
	asked := time.Now()
	if _, ready := names.Names(ctx, network); ready || time.Since(asked) > hubNamesTimeout+time.Second {
		t.Fatalf("a kind the hub doesn't serve: ready %t, after %s", ready, time.Since(asked))
	}

	if _, err := envtest.InstallCRDs(cfg, envtest.CRDInstallOptions{CRDs: []*apiextensionsv1.CustomResourceDefinition{
		looseCRD(workloadidentity.NetworkWorkloadIdentityGVK)}}); err != nil {
		t.Fatal(err)
	}
	if err := hub.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "masque-system"}}); err != nil {
		t.Fatal(err)
	}
	object := func(name, delivers string) {
		u := unstructuredOf(workloadidentity.NetworkWorkloadIdentityGVK)
		u.SetNamespace("masque-system")
		u.SetName(name)
		u.SetAnnotations(map[string]string{workloadidentity.AnnotationNetwork: delivers})
		mustSet(t, u, `{"issuers":[{"issuer":"https://idp.example.com","requiredClaims":{"sub":"app"}}],`+
			`"rules":[{"name":"rule","subject":{"issuer":"https://idp.example.com"}}]}`, "spec", "configuration")
		if err := hub.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	object("a", "project-a/default/net/location-a")
	object("b", "project-a/default/net/location-b")
	object("c", "project-a/default/other/location-a")
	object("d", "project-b/default/net/location-a")
	var found []string
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if found, _ = names.Names(ctx, network); len(found) == 2 {
			break
		}
	}
	if slices.Sort(found); !slices.Equal(found, []string{"a", "b"}) {
		t.Fatalf("the watch found %v", found)
	}
	writer := &workloadidentity.Writer{Hub: hub, Namespace: "masque-system", Now: time.Now, Names: names.Names}
	delivered, err := writer.Delivered(ctx, network.Project, network.Namespace, network.Name)
	if err != nil || delivered["rule"]["sub"] != "app" {
		t.Fatalf("read by name: %v, %v", delivered, err)
	}
}
