package controller

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr/funcr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

func reconcileKind(r *ConnectReconciler, name string) error {
	_, err := r.Reconcile(context.Background(), mcreconcile.Request{ClusterName: multicluster.ClusterName("customer"), Request: reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "default", Name: name}}})
	return err
}

// Policies select gateways by label, and the networks a gateway's endpoints
// advertise follow the policies that select it. A label edit bumps no
// generation and a reconcile that finds nothing else to change writes
// nothing, so the edit itself has to wake the endpoints.
func TestGatewayLabelEditWakesItsEndpoints(t *testing.T) {
	// An invalid managed spec keeps the reconcile to its own status.
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid", Generation: 1}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract}}
	customer := testClient(t, gateway.DeepCopy()).Build()
	svc := &endpoints.Service{Namespace: "service", Demand: &endpoints.KubernetesDriver{}}
	watch := startKickWatch(t, svc, demandMember("ce-mine", "gw"), demandMember("ce-other", "other"))
	r := &ConnectReconciler{Endpoints: svc, kind: "connectgateway", mgr: customerManager{cluster: customerCluster{client: customer}}}

	// The first reconcile wakes them and writes the status; the one that
	// reads the write back wakes them once more.
	for want := 2; want <= 3; want++ {
		if err := reconcileKind(r, "gw"); err != nil {
			t.Fatal(err)
		}
		watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == want })
	}
	for range 5 {
		if err := reconcileKind(r, "gw"); err != nil {
			t.Fatal(err)
		}
	}

	live := &connectv1alpha1.ConnectGateway{}
	if err := customer.Get(context.Background(), client.ObjectKeyFromObject(gateway), live); err != nil {
		t.Fatal(err)
	}
	live.Labels = map[string]string{policyLabelPrefix + "team": "blue"}
	if err := customer.Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	startSpec := kickCount("gateway", kickSpec)
	if err := reconcileKind(r, "gw"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("gateway", kickSpec) - startSpec; got != 1 {
		t.Fatalf("a label edit kicked %v times, want 1", got)
	}
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == 4 })

	// The same labels again wake nothing.
	before := kickCount("gateway", kickSpec)
	for range 3 {
		if err := reconcileKind(r, "gw"); err != nil {
			t.Fatal(err)
		}
	}
	if got := kickCount("gateway", kickSpec) - before; got != 0 {
		t.Fatalf("unchanged labels kicked %v times", got)
	}
	if got := watch.count("ce-other"); got != 1 {
		t.Fatalf("an endpoint of another gateway ran %d times, want only its startup pass", got)
	}
}

// An edit to a policy, or its deletion, changes which networks the endpoints
// of the gateways it selects advertise. The reconcile it starts writes only
// the policy's own status, so the edit wakes the namespace's gateways.
func TestPolicyEditWakesTheNamespacesEndpoints(t *testing.T) {
	policy := &connectv1alpha1.ConnectConnectionPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "policy", UID: "policy-uid", Generation: 1}}
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}}
	other := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "elsewhere", Name: "far", UID: "far-uid"}}
	customer := testClient(t, policy.DeepCopy(), gateway.DeepCopy(), other.DeepCopy()).WithStatusSubresource(&connectv1alpha1.ConnectConnectionPolicy{}).Build()
	svc := &endpoints.Service{Namespace: "service", Demand: &endpoints.KubernetesDriver{}}
	far := demandMember("ce-far", "far")
	far.Spec.GatewayNamespace = "elsewhere"
	watch := startKickWatch(t, svc, demandMember("ce-mine", "gw"), far)
	r := &ConnectReconciler{Endpoints: svc, kind: "connectconnectionpolicy", mgr: customerManager{cluster: customerCluster{client: customer}}}

	startSpec := kickCount("policy", kickSpec)
	if err := reconcileKind(r, "policy"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("policy", kickSpec) - startSpec; got != 1 {
		t.Fatalf("a policy this process had not seen kicked %v times, want 1", got)
	}
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == 2 })

	// Reconciling it again finds the same spec and wakes nothing.
	before := kickCount("policy", kickSpec)
	for range 3 {
		if err := reconcileKind(r, "policy"); err != nil {
			t.Fatal(err)
		}
	}
	if got := kickCount("policy", kickSpec) - before; got != 0 {
		t.Fatalf("an unchanged policy kicked %v times", got)
	}

	live := &connectv1alpha1.ConnectConnectionPolicy{}
	if err := customer.Get(context.Background(), client.ObjectKeyFromObject(policy), live); err != nil {
		t.Fatal(err)
	}
	live.Generation = 2
	if err := customer.Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	if err := reconcileKind(r, "policy"); err != nil {
		t.Fatal(err)
	}
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == 3 })

	if err := customer.Delete(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	startGone := kickCount("policy", kickGone)
	if err := reconcileKind(r, "policy"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("policy", kickGone) - startGone; got != 1 {
		t.Fatalf("a deleted policy kicked %v times, want 1", got)
	}
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == 4 })
	if got := watch.count("ce-far"); got != 1 {
		t.Fatalf("an endpoint in another namespace ran %d times, want only its startup pass", got)
	}
}

// Without demand mode the endpoints read no Connector, so a Connector that is
// gone or failing wakes nothing and is not counted as a kick.
func TestConnectorKickCountsOnlyWhenItWakesSomething(t *testing.T) {
	customer := testClient(t).Build()
	r := &ConnectReconciler{kind: "connector", mgr: customerManager{cluster: customerCluster{client: customer}}}
	start := kickCount("connector", kickGone)
	if err := reconcileKind(r, "laptop"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("connector", kickGone) - start; got != 0 {
		t.Fatalf("a gone Connector without demand mode counted %v kicks, want 0", got)
	}

	svc := &endpoints.Service{Namespace: "service", Demand: &endpoints.KubernetesDriver{}}
	r.Endpoints = svc
	if err := reconcileKind(r, "laptop"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("connector", kickGone) - start; got != 1 {
		t.Fatalf("a gone Connector with demand mode counted %v kicks, want 1", got)
	}
}

// Without demand mode the endpoints read no ConnectGateway, so a gateway that
// is gone wakes nothing and is not counted as a kick.
func TestGatewayKickCountsOnlyWhenItWakesSomething(t *testing.T) {
	customer := testClient(t).Build()
	r := &ConnectReconciler{kind: "connectgateway", mgr: customerManager{cluster: customerCluster{client: customer}}}
	r.Endpoints = &endpoints.Service{Namespace: "service"}
	start := kickCount("gateway", kickGone)
	if err := reconcileKind(r, "gw"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("gateway", kickGone) - start; got != 0 {
		t.Fatalf("a gone gateway without demand mode counted %v kicks, want 0", got)
	}

	r.Endpoints = &endpoints.Service{Namespace: "service", Demand: &endpoints.KubernetesDriver{}}
	if err := reconcileKind(r, "gw"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("gateway", kickGone) - start; got != 1 {
		t.Fatalf("a gone gateway with demand mode counted %v kicks, want 1", got)
	}
}

// statusWrites counts the status updates made through a client.
func countStatusWrites(t *testing.T, objs ...client.Object) (client.Client, *atomic.Int64) {
	t.Helper()
	var count atomic.Int64
	runtimeObjs := make([]client.Object, 0, len(objs))
	runtimeObjs = append(runtimeObjs, objs...)
	builder := testClient(t)
	for _, obj := range runtimeObjs {
		builder = builder.WithObjects(obj)
	}
	return builder.WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, subResource string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
		count.Add(1)
		return c.SubResource(subResource).Update(ctx, obj, opts...)
	}}).Build(), &count
}

// A gateway status that is already what the reconcile computed is not
// written, so a reconcile that changes nothing reports no change and kicks
// no one. A status that differs is written once.
func TestGatewayStatusIsWrittenOnlyWhenItChanges(t *testing.T) {
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid", Generation: 1}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract}}
	customer, writes := countStatusWrites(t, gateway)
	update := func(matched int32) int64 {
		t.Helper()
		before := writes.Load()
		live := &connectv1alpha1.ConnectGateway{}
		if err := customer.Get(context.Background(), client.ObjectKeyFromObject(gateway), live); err != nil {
			t.Fatal(err)
		}
		if err := updateManagedGatewayStatus(context.Background(), customer, live, matched, 0, matched, 0, true, "selector resolved", nil); err != nil {
			t.Fatal(err)
		}
		return writes.Load() - before
	}
	if got := update(1); got != 1 {
		t.Fatalf("the first status wrote %d times, want 1", got)
	}
	for range 3 {
		if got := update(1); got != 0 {
			t.Fatalf("an unchanged status wrote %d times, want 0", got)
		}
	}
	if got := update(2); got != 1 {
		t.Fatalf("a changed status wrote %d times, want 1", got)
	}
}

// A binding status that is already what the reconcile computed is not
// written. A binding that no Network can serve gets one write for its
// condition, and none for the repeats.
func TestBindingStatusIsWrittenOnlyWhenItChanges(t *testing.T) {
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract}}
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "binding", UID: "binding-uid", Generation: 1}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: "gw", ConnectorRef: "laptop"}}
	customer, writes := countStatusWrites(t, gateway, binding)
	reconcileOnce := func() int64 {
		t.Helper()
		before := writes.Load()
		live := &connectv1alpha1.ConnectNetworkBinding{}
		if err := customer.Get(context.Background(), client.ObjectKeyFromObject(binding), live); err != nil {
			t.Fatal(err)
		}
		if err := reconcileManagedNetworkBinding(context.Background(), customer, live, gateway); err != nil {
			t.Fatal(err)
		}
		return writes.Load() - before
	}
	if got := reconcileOnce(); got != 1 {
		t.Fatalf("the first reconcile wrote %d statuses, want 1", got)
	}
	for range 3 {
		if got := reconcileOnce(); got != 0 {
			t.Fatalf("a repeat wrote %d statuses, want 0", got)
		}
	}
}

// An event whose objects cannot be listed wakes nothing and is not retried,
// so the failure is logged.
func TestMappingHelpersLogListErrors(t *testing.T) {
	failing := testClient(t).WithInterceptorFuncs(interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
		return errors.New("cache unavailable")
	}}).Build()
	obj := &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "laptop"}}
	networkContext := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"network": map[string]any{"name": "net"}}}}
	networkContext.SetNamespace("default")
	claim := &unstructured.Unstructured{}
	claim.SetNamespace("default")
	claim.SetOwnerReferences([]metav1.OwnerReference{{Kind: "ConnectGateway", Name: "gw", UID: "u", Controller: ptr(true)}})
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "binding"}}
	svc := &endpoints.Service{Namespace: "service", Demand: &endpoints.KubernetesDriver{}}
	r := &ConnectReconciler{Endpoints: svc}
	clusters := func(_ context.Context, _ multicluster.ClusterName) (client.Reader, error) { return failing, nil }
	settings := ConsumerPlacement{Project: "project", SourceNamespace: "default", Gateway: "gw", Location: "dfw"}
	hubChild := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Namespace: projectionNamespace, Name: "cp-child", Labels: map[string]string{projectionUID: "source-uid"}}}
	mapHubChild := func(ctx context.Context, readers clusterReader) {
		queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[mcreconcile.Request]())
		defer queue.ShutDown()
		settings.hubChildHandler(readers).Create(ctx, event.TypedCreateEvent[client.Object]{Object: hubChild}, queue)
	}
	for name, call := range map[string]func(context.Context){
		"hubChildHandler list": func(ctx context.Context) { mapHubChild(ctx, clusters) },
		"hubChildHandler cluster": func(ctx context.Context) {
			mapHubChild(ctx, func(context.Context, multicluster.ClusterName) (client.Reader, error) {
				return nil, errors.New("cache unavailable")
			})
		},
		"connectorsOfClass":      func(ctx context.Context) { connectorsOfClass(ctx, failing, &connectv1alpha1.ConnectorClass{}) },
		"connectorsSharingKey":   func(ctx context.Context) { connectorsSharingKey(ctx, failing, obj) },
		"connectorBindings":      func(ctx context.Context) { connectorBindings(ctx, failing, obj) },
		"gatewayBindings":        func(ctx context.Context) { gatewayBindings(ctx, failing, obj) },
		"gatewayPolicies":        func(ctx context.Context) { gatewayPolicies(ctx, failing, obj) },
		"locationGateways":       func(ctx context.Context) { locationGateways(ctx, failing, obj) },
		"policyBindings":         func(ctx context.Context) { policyBindings(ctx, failing, obj) },
		"networkBindings":        func(ctx context.Context) { networkBindings(ctx, failing, obj) },
		"networkContextBindings": func(ctx context.Context) { networkContextBindings(ctx, failing, networkContext) },
		"ipClaimBindings":        func(ctx context.Context) { ipClaimBindings(ctx, failing, claim) },
		"placementBindings": func(ctx context.Context) {
			placementBindings(ctx, failing, &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Namespace: "default"}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw"}})
		},
		"connectorAdvertisements": func(ctx context.Context) { connectorAdvertisements(ctx, failing, obj) },
		"siblingAdvertisements":   func(ctx context.Context) { siblingAdvertisements(ctx, failing, obj) },
		"bindingAdvertisements":   func(ctx context.Context) { bindingAdvertisements(ctx, failing, binding) },
		"bindingRequests": func(ctx context.Context) {
			bindingRequests(ctx, clusters, "customer", "default", func(*connectv1alpha1.ConnectNetworkBinding) bool { return true })
		},
		"kickNamespaceGateways": func(ctx context.Context) { r.kickNamespaceGateways(ctx, failing, "customer", "default") },
		"kickConnectorGateways": func(ctx context.Context) {
			r.kickConnectorGateways(ctx, failing, "customer", client.ObjectKeyFromObject(obj), kickSpec)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var logged strings.Builder
			ctx := log.IntoContext(context.Background(), funcr.New(func(prefix, args string) { logged.WriteString(prefix + args) }, funcr.Options{}))
			call(ctx)
			if !strings.Contains(logged.String(), "cache unavailable") {
				t.Fatalf("the list failure was not logged: %q", logged.String())
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// Policies select gateways by labels under the policy prefix, so an edit to
// any other label wakes nothing, and an edit to a policy label does.
func TestOnlyPolicyLabelEditsKickAGateway(t *testing.T) {
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid", Generation: 1}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract}}
	customer := testClient(t, gateway.DeepCopy()).Build()
	svc := &endpoints.Service{Namespace: "service", Demand: &endpoints.KubernetesDriver{}}
	r := &ConnectReconciler{Endpoints: svc, kind: "connectgateway", mgr: customerManager{cluster: customerCluster{client: customer}}}
	// The first reconciles wake them and write the status; settle past both.
	for range 3 {
		if err := reconcileKind(r, "gw"); err != nil {
			t.Fatal(err)
		}
	}
	edit := func(labels map[string]string) float64 {
		t.Helper()
		live := &connectv1alpha1.ConnectGateway{}
		if err := customer.Get(context.Background(), client.ObjectKeyFromObject(gateway), live); err != nil {
			t.Fatal(err)
		}
		live.Labels = labels
		if err := customer.Update(context.Background(), live); err != nil {
			t.Fatal(err)
		}
		before := kickCount("gateway", kickSpec)
		if err := reconcileKind(r, "gw"); err != nil {
			t.Fatal(err)
		}
		return kickCount("gateway", kickSpec) - before
	}
	if got := edit(map[string]string{"team": "blue", "app.kubernetes.io/name": "x"}); got != 0 {
		t.Fatalf("an unrelated label edit kicked %v times, want 0", got)
	}
	if got := edit(map[string]string{"team": "red", policyLabelPrefix + "tier": "gold"}); got != 1 {
		t.Fatalf("a policy label edit kicked %v times, want 1", got)
	}
	if got := edit(map[string]string{"team": "green", policyLabelPrefix + "tier": "gold"}); got != 0 {
		t.Fatalf("an unrelated edit beside a policy label kicked %v times, want 0", got)
	}
}
