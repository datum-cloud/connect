package controller

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

// kickWatch runs the endpoint controller's sources against a cache that never
// changes and counts the reconciles each endpoint gets, so a test sees the
// wakes a project reconcile sends the way the endpoint controller does.
type kickWatch struct {
	mu    sync.Mutex
	woken map[string]int
}

func startKickWatch(t *testing.T, svc *endpoints.Service, members ...connectv1alpha1.ConnectEndpoint) *kickWatch {
	t.Helper()
	sources, err := svc.Watches(endpoints.Sources{Project: &endpointCache{endpoints: members}})
	if err != nil {
		t.Fatal(err)
	}
	watch := &kickWatch{woken: map[string]int{}}
	skip := true
	c, err := controller.NewUnmanaged(t.Name(), controller.Options{SkipNameValidation: &skip, Reconciler: reconcile.Func(func(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
		watch.mu.Lock()
		defer watch.mu.Unlock()
		watch.woken[req.Name]++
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
	t.Cleanup(cancel)
	go func() { _ = c.Start(ctx) }()
	// The startup pass enqueues every endpoint once; count from after it.
	watch.waitFor(t, func() bool {
		for _, member := range members {
			if watch.woken[member.Name] == 0 {
				return false
			}
		}
		return true
	})
	return watch
}

func (w *kickWatch) count(name string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.woken[name]
}

func (w *kickWatch) waitFor(t *testing.T, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		w.mu.Lock()
		ok := done()
		w.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the endpoint controller")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func kickCount(kind, reason string) float64 {
	var metric dto.Metric
	if err := projectKicks.WithLabelValues(kind, reason).Write(&metric); err != nil {
		panic(err)
	}
	return metric.GetCounter().GetValue()
}

func demandMember(name, gateway string) connectv1alpha1.ConnectEndpoint {
	return connectv1alpha1.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: name}, Spec: connectv1alpha1.ConnectEndpointSpec{CustomerProject: "customer", GatewayNamespace: "default", GatewayName: gateway}}
}

func reconcileBinding(r *ConnectReconciler, name string) error {
	_, err := r.Reconcile(context.Background(), mcreconcile.Request{ClusterName: multicluster.ClusterName("customer"), Request: reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "default", Name: name}}})
	return err
}

// A binding reconcile that finds the binding as it was does not wake the
// gateway's endpoints, so the endpoint controller is not run for nothing. A
// revocation still wakes them: a binding that is gone, deleting, edited,
// failing or rewritten reaches the endpoint without waiting on anything else.
func TestBindingReconcileKicksOnlyWhenSomethingChanged(t *testing.T) {
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "binding", UID: "binding-uid", Generation: 1}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: "gw", ConnectorRef: "connector"}}
	var failList bool
	customer := testClient(t, binding.DeepCopy()).WithInterceptorFuncs(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if failList {
			if _, ok := obj.(*connectv1alpha1.ConnectGateway); ok {
				return errors.New("gateways unavailable")
			}
		}
		return c.Get(ctx, key, obj, opts...)
	}}).Build()
	svc := &endpoints.Service{Namespace: "service", Demand: &endpoints.KubernetesDriver{}}
	watch := startKickWatch(t, svc, demandMember("ce-mine", "gw"), demandMember("ce-other", "other"))
	r := &ConnectReconciler{Endpoints: svc, kind: "connectnetworkbinding", mgr: customerManager{cluster: customerCluster{client: customer}}}

	// The first reconcile has not seen the binding before: it wakes the
	// endpoints. It writes the binding's status, which the endpoints' cache
	// does not have yet, so the reconcile that write starts wakes them once
	// more, when it reads the write back.
	startSpec, startObserved := kickCount("binding", kickSpec), kickCount("binding", kickObserved)
	if err := reconcileBinding(r, "binding"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("binding", kickSpec) - startSpec; got != 1 {
		t.Fatalf("first reconcile kicked %v times for a new binding, want 1", got)
	}
	// The workqueue merges kicks that arrive before the endpoint is taken, so
	// each kick is waited for before the next one is sent.
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == 2 })
	if err := reconcileBinding(r, "binding"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("binding", kickObserved) - startObserved; got != 1 {
		t.Fatalf("the reconcile that read the write back kicked %v times, want 1", got)
	}
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == 3 })

	// Reconciling the same binding again, as a resync or a watch on a related
	// object does, finds nothing to change and wakes nothing.
	total := func() float64 {
		var sum float64
		for _, reason := range []string{kickGone, kickDeleting, kickFailed, kickWrote, kickObserved, kickSpec} {
			sum += kickCount("binding", reason)
		}
		return sum
	}
	before := total()
	for range 20 {
		if err := reconcileBinding(r, "binding"); err != nil {
			t.Fatal(err)
		}
	}
	if got := total() - before; got != 0 {
		t.Fatalf("20 no-op reconciles kicked %v times, want 0", got)
	}

	// A failing reconcile wakes them whatever it managed to do.
	failList = true
	startFailed := kickCount("binding", kickFailed)
	if err := reconcileBinding(r, "binding"); err == nil {
		t.Fatal("reconcile did not fail")
	}
	failList = false
	if got := kickCount("binding", kickFailed) - startFailed; got != 1 {
		t.Fatalf("a failing reconcile kicked %v times, want 1", got)
	}
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == 4 })

	// A binding that is deleting is woken for on every reconcile.
	deleting := &connectv1alpha1.ConnectNetworkBinding{}
	if err := customer.Get(context.Background(), client.ObjectKeyFromObject(binding), deleting); err != nil {
		t.Fatal(err)
	}
	deleting.Finalizers = []string{"test/hold"}
	if err := customer.Update(context.Background(), deleting); err != nil {
		t.Fatal(err)
	}
	if err := customer.Delete(context.Background(), deleting); err != nil {
		t.Fatal(err)
	}
	startDeleting := kickCount("binding", kickDeleting)
	if err := reconcileBinding(r, "binding"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("binding", kickDeleting) - startDeleting; got != 1 {
		t.Fatalf("a deleting binding kicked %v times, want 1", got)
	}
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] == 5 })

	// The revoked binding's key reaches the endpoint: the gateway's
	// endpoint ran again for each of those kicks, and another gateway's did
	// not.
	if err := customer.Get(context.Background(), client.ObjectKeyFromObject(binding), deleting); err == nil {
		deleting.Finalizers = nil
		if err := customer.Update(context.Background(), deleting); err != nil {
			t.Fatal(err)
		}
	}
	startGone := kickCount("binding", kickGone)
	if err := reconcileBinding(r, "binding"); err != nil {
		t.Fatal(err)
	}
	if got := kickCount("binding", kickGone) - startGone; got != 0 && got != 1 {
		t.Fatalf("gone binding kicked %v times", got)
	}
	// The kicks are one per cause, in order: new, observed, failed, deleting.
	// Wait for the controller to take them all, then confirm no more came.
	watch.waitFor(t, func() bool { return watch.woken["ce-mine"] >= 5 })
	time.Sleep(100 * time.Millisecond)
	if got := watch.count("ce-other"); got != 1 {
		t.Fatalf("an endpoint of another gateway ran %d times, want only its startup pass", got)
	}
}

// A reconcile an edit started wakes the endpoints even when it writes nothing,
// and one that repeats the last does not.
func TestKickReasonFollowsTheSpec(t *testing.T) {
	r := &ConnectReconciler{}
	object := func(uid string, generation int64) client.Object {
		return &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{UID: types.UID(uid), Generation: generation}}
	}
	tracker := trackWrites(testClient(t).Build())
	for _, step := range []struct {
		name   string
		obj    client.Object
		err    error
		want   string
		wantOK bool
	}{
		{"first reconcile after start", object("a", 1), nil, kickSpec, true},
		{"repeat", object("a", 1), nil, "", false},
		{"edited", object("a", 2), nil, kickSpec, true},
		{"repeat after edit", object("a", 2), nil, "", false},
		{"recreated under the same name", object("b", 1), nil, kickSpec, true},
		{"failed", object("b", 1), errors.New("boom"), kickFailed, true},
	} {
		got, ok := r.kickReason("key", step.obj, tracker, step.err, "")
		if got != step.want || ok != step.wantOK {
			t.Fatalf("%s: kick reason %q (%v), want %q (%v)", step.name, got, ok, step.want, step.wantOK)
		}
	}
	// A write counts, and so does deletion.
	if err := tracker.Create(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "x"}}); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.kickReason("key", object("b", 1), tracker, nil, ""); !ok || got != kickWrote {
		t.Fatalf("a reconcile that wrote kicked %q (%v), want %q", got, ok, kickWrote)
	}
	deleting := object("b", 1)
	now := metav1.Now()
	deleting.SetDeletionTimestamp(&now)
	if got, ok := r.kickReason("key", deleting, trackWrites(testClient(t).Build()), nil, ""); !ok || got != kickDeleting {
		t.Fatalf("a deleting object kicked %q (%v), want %q", got, ok, kickDeleting)
	}
}

// A reconcile that writes the object it reconciles does not wake the
// endpoints at once: their cache does not have the write, and the reconcile
// the write starts finds nothing to change. They are woken when a reconcile
// reads the write back, which is when the cache has it.
func TestKickWaitsForTheCacheToHoldTheObjectsOwnWrite(t *testing.T) {
	connector := &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "laptop", UID: "connector-uid", Generation: 1, ResourceVersion: "1"}}
	tracker := trackWrites(testClient(t, connector.DeepCopy()).Build())
	obj := connector.DeepCopy()
	tracker.reconciling(obj)
	r := &ConnectReconciler{}
	if _, ok := r.kickReason("laptop", obj, trackWrites(testClient(t).Build()), nil, "1"); !ok {
		t.Fatal("the first reconcile of a Connector did not kick")
	}

	// The reconcile writes the Connector's status.
	if err := tracker.Get(context.Background(), client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
	read := obj.ResourceVersion
	obj.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", LastTransitionTime: metav1.Now()}}
	if err := tracker.Status().Update(context.Background(), obj); err != nil {
		t.Fatal(err)
	}
	if reason, ok := r.kickReason("laptop", obj, tracker, nil, read); ok {
		t.Fatalf("the writing reconcile kicked %q before the cache held its write", reason)
	}

	// The reconcile the write started reads the new resourceVersion, writes
	// nothing, and wakes the endpoints.
	idle := trackWrites(testClient(t).Build())
	if reason, ok := r.kickReason("laptop", obj, idle, nil, obj.ResourceVersion); !ok || reason != kickObserved {
		t.Fatalf("the reconcile that read the write back kicked %q (%v), want %q", reason, ok, kickObserved)
	}
	if reason, ok := r.kickReason("laptop", obj, idle, nil, obj.ResourceVersion); ok {
		t.Fatalf("a repeat kicked %q", reason)
	}

	// A write to anything else is seen through that object's own watch, so
	// it wakes them at once.
	other := trackWrites(testClient(t).Build())
	other.reconciling(obj)
	if err := other.Create(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "x"}}); err != nil {
		t.Fatal(err)
	}
	if reason, ok := r.kickReason("laptop", obj, other, nil, obj.ResourceVersion); !ok || reason != kickWrote {
		t.Fatalf("a write elsewhere kicked %q (%v), want %q", reason, ok, kickWrote)
	}
}
