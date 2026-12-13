package controller

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"
)

// endpointCache is a service project cache that holds endpoints and never
// reports a change.
type endpointCache struct {
	cache.Cache
	endpoints []connectv1alpha1.ConnectEndpoint
}

type quietInformer struct{ cache.Informer }

type registered struct {
	toolscache.ResourceEventHandlerRegistration
}

func (registered) HasSynced() bool { return true }

func (quietInformer) AddEventHandlerWithOptions(toolscache.ResourceEventHandler, toolscache.HandlerOptions) (toolscache.ResourceEventHandlerRegistration, error) {
	return registered{}, nil
}

func (c *endpointCache) GetInformer(context.Context, client.Object, ...cache.InformerGetOption) (cache.Informer, error) {
	return quietInformer{}, nil
}

func (c *endpointCache) WaitForCacheSync(context.Context) bool { return true }

func (c *endpointCache) List(_ context.Context, list client.ObjectList, opts ...client.ListOption) error {
	endpoints, ok := list.(*connectv1alpha1.ConnectEndpointList)
	if !ok {
		return nil
	}
	options := (&client.ListOptions{}).ApplyOptions(opts)
	for _, endpoint := range c.endpoints {
		if options.FieldSelector != nil {
			// A gateway lookup, by project, namespace and name.
			if want, exact := options.FieldSelector.RequiresExactMatch("connect.datum.net/gateway-key"); exact && want != endpoint.Spec.CustomerProject+"/"+endpoint.Spec.GatewayNamespace+"/"+endpoint.Spec.GatewayName {
				continue
			}
		}
		endpoints.Items = append(endpoints.Items, endpoint)
	}
	return nil
}

type customerCluster struct {
	cluster.Cluster
	client client.Client
}

func (c customerCluster) GetClient() client.Client { return c.client }

type customerManager struct {
	mcmanager.Manager
	cluster cluster.Cluster
}

func (m customerManager) GetCluster(context.Context, multicluster.ClusterName) (cluster.Cluster, error) {
	return m.cluster, nil
}

// A gateway that is gone, or whose reconcile fails before it reaches Sync,
// still wakes its endpoints, so revoking them never waits for the resync.
func TestGatewayReconcileWakesItsEndpoints(t *testing.T) {
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: "managed-network-v1"}}
	member := func(name, gateway string) connectv1alpha1.ConnectEndpoint {
		return connectv1alpha1.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: name}, Spec: connectv1alpha1.ConnectEndpointSpec{CustomerProject: "customer", GatewayNamespace: "default", GatewayName: gateway}}
	}
	for name, test := range map[string]struct {
		customer client.Client
		wantErr  bool
	}{
		"gateway deleted": {customer: testClient(t).Build()},
		"reconcile fails before Sync": {customer: testClient(t, gateway.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("locations unavailable")
		}}).Build(), wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			svc := &endpoints.Service{Namespace: "service", ResyncPeriod: time.Hour}
			project := &endpointCache{endpoints: []connectv1alpha1.ConnectEndpoint{member("ce-mine", "gw"), member("ce-other", "other")}}
			sources, err := svc.Watches(endpoints.Sources{Project: project})
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			woken := map[string]int{}
			skip := true
			c, err := controller.NewUnmanaged(t.Name(), controller.Options{SkipNameValidation: &skip, Reconciler: reconcile.Func(func(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
				mu.Lock()
				woken[req.Name]++
				mu.Unlock()
				return reconcile.Result{}, nil
			})})
			if err != nil {
				t.Fatal(err)
			}
			for _, source := range sources {
				if err := c.Watch(source); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = c.Start(ctx) }()
			// The first resync wakes both; start counting after it.
			deadline := time.Now().Add(5 * time.Second)
			for {
				mu.Lock()
				settled := woken["ce-mine"] > 0 && woken["ce-other"] > 0
				mu.Unlock()
				if settled {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the controller never started")
				}
				time.Sleep(10 * time.Millisecond)
			}
			mu.Lock()
			before := woken["ce-mine"]
			mu.Unlock()

			r := &ConnectReconciler{Endpoints: svc, kind: "connectgateway", mgr: customerManager{cluster: customerCluster{client: test.customer}}}
			_, err = r.Reconcile(context.Background(), mcreconcile.Request{ClusterName: multicluster.ClusterName("customer"), Request: reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "default", Name: "gw"}}})
			if (err != nil) != test.wantErr {
				t.Fatalf("reconcile error %v, want error %v", err, test.wantErr)
			}
			deadline = time.Now().Add(5 * time.Second)
			for {
				mu.Lock()
				got, other := woken["ce-mine"], woken["ce-other"]
				mu.Unlock()
				if got > before {
					if other != 1 {
						t.Fatalf("an endpoint of another gateway was woken %d times", other)
					}
					return
				}
				if time.Now().After(deadline) {
					t.Fatal("the gateway's endpoint was not woken")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}
