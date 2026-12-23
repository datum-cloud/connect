package endpoints

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	connect "go.datum.net/connect-controller/api/v1alpha1"
)

// The gateway reconcile wakes an endpoint as soon as it has written a
// placement, before the endpoint controller's cache holds that write. That is
// safe only while an endpoint reconcile never reads a placement, and a later
// reconcile that changes nothing no longer wakes the endpoints again. Sync,
// which runs inside the gateway reconcile, is the one reader. A second reader
// would need the wake to wait for the cache, as it does for an object's own
// writes (see kickObserved in the controller package).
func TestOnlySyncReadsPlacements(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || (fn.Recv != nil && fn.Name.Name == "Sync") {
				continue
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				selector, ok := node.(*ast.SelectorExpr)
				if ok && (selector.Sel.Name == "ConnectGatewayPlacementList" || selector.Sel.Name == "ConnectGatewayPlacement") {
					t.Errorf("%s: %s reads a placement; only Sync may, because placement writes wake endpoints before the cache holds them", fset.Position(selector.Pos()), fn.Name.Name)
				}
				return true
			})
		}
	}
}

// statusWrites counts the status updates made through a client.
type statusWrites struct {
	client.Client
	count atomic.Int64
}

func (c *statusWrites) Status() client.SubResourceWriter {
	return countedStatus{SubResourceWriter: c.Client.Status(), count: &c.count}
}

type countedStatus struct {
	client.SubResourceWriter
	count *atomic.Int64
}

func (s countedStatus) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	s.count.Add(1)
	return s.SubResourceWriter.Update(ctx, obj, opts...)
}

// A Sync that finds each placement's status as it computed it writes nothing,
// so the gateway reconcile around it reports no change and wakes no endpoint.
// A placement whose status differs is written once.
func TestSyncSkipsPlacementStatusItAlreadyHas(t *testing.T) {
	ctx := context.Background()
	endpoint := endpointFixture()
	project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", endpoint.Spec.CustomerProject)
	project.SetUID("customer-uid")
	network := object(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"}, "default", "network")
	network.SetUID("network-uid")
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gateway", UID: "gateway-uid"}, Spec: connect.ConnectGatewaySpec{NetworkRef: "network"}}
	placement := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}, Namespace: "default", Name: "placement", Labels: map[string]string{"connect.datum.net/gateway": "gateway"}}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: "gateway", LocationRef: "location-a"}}
	customer := &statusWrites{Client: resourceClient(t, gateway, network, placement)}
	service := &Service{Root: resourceClient(t, project), Namespace: "service", Domain: "connect.example.test", Provision: true, Reconciler: &Reconciler{Project: resourceClient(t), Now: time.Now}, Customer: func(context.Context, string) (client.Client, error) { return customer, nil }, Capacity: []Capacity{{Metro: "location-a", Assignment: endpoint.Spec.Assignment}}}
	locations := map[string]string{"location-a": "location-a"}

	sync := func() int64 {
		t.Helper()
		before := customer.count.Load()
		if err := service.Sync(ctx, customer, "customer", gateway, locations); err != nil {
			t.Fatal(err)
		}
		return customer.count.Load() - before
	}
	if got := sync(); got != 1 {
		t.Fatalf("the first Sync wrote %d placement statuses, want 1", got)
	}
	for range 3 {
		if got := sync(); got != 0 {
			t.Fatalf("a Sync that changed nothing wrote %d placement statuses, want 0", got)
		}
	}

	stale := &connect.ConnectGatewayPlacement{}
	if err := customer.Get(ctx, client.ObjectKeyFromObject(placement), stale); err != nil {
		t.Fatal(err)
	}
	stale.Status.Hostname = "stale.example.test"
	if err := customer.Client.Status().Update(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if got := sync(); got != 1 {
		t.Fatalf("a Sync that found a stale status wrote %d placement statuses, want 1", got)
	}
}
