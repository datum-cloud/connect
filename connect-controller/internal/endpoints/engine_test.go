package endpoints

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	dto "github.com/prometheus/client_model/go"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// fakeCache gives each watched kind a fake informer the test can fire events
// on, and lists no endpoints.
type fakeCache struct {
	cache.Cache
	mu        sync.Mutex
	informers map[schema.GroupVersionKind]*fakeInformer
}

// fakeInformer delivers the events a test fires to the handlers the
// controller registers, once it has registered them.
type fakeInformer struct {
	cache.Informer
	mu       sync.Mutex
	handlers []toolscache.ResourceEventHandler
}

type registered struct {
	toolscache.ResourceEventHandlerRegistration
}

func (registered) HasSynced() bool { return true }

func (f *fakeInformer) AddEventHandlerWithOptions(handler toolscache.ResourceEventHandler, _ toolscache.HandlerOptions) (toolscache.ResourceEventHandlerRegistration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handlers = append(f.handlers, handler)
	return registered{}, nil
}

// fire waits for the controller to watch, then sends the event.
func (f *fakeInformer) fire(t *testing.T, send func(toolscache.ResourceEventHandler)) {
	t.Helper()
	var handlers []toolscache.ResourceEventHandler
	eventually(t, "the controller to watch", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		handlers = slices.Clone(f.handlers)
		return len(handlers) > 0
	})
	for _, handler := range handlers {
		send(handler)
	}
}

func (f *fakeInformer) Add(t *testing.T, obj client.Object) {
	f.fire(t, func(h toolscache.ResourceEventHandler) { h.OnAdd(obj, false) })
}

func (f *fakeInformer) Update(t *testing.T, obj client.Object) {
	f.fire(t, func(h toolscache.ResourceEventHandler) { h.OnUpdate(obj, obj) })
}

func (c *fakeCache) kind(obj client.Object) schema.GroupVersionKind {
	if _, typed := obj.(*bindingapi.ResourceBinding); typed {
		return schema.GroupVersionKind{Group: "work.karmada.io", Version: "v1alpha2", Kind: "ResourceBinding"}
	}
	return obj.GetObjectKind().GroupVersionKind()
}

func (c *fakeCache) GetInformer(_ context.Context, obj client.Object, _ ...cache.InformerGetOption) (cache.Informer, error) {
	return c.informer(c.kind(obj)), nil
}

func (c *fakeCache) informer(gvk schema.GroupVersionKind) *fakeInformer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.informers == nil {
		c.informers = map[schema.GroupVersionKind]*fakeInformer{}
	}
	if c.informers[gvk] == nil {
		c.informers[gvk] = &fakeInformer{}
	}
	return c.informers[gvk]
}

func (c *fakeCache) WaitForCacheSync(context.Context) bool { return true }

func (c *fakeCache) List(context.Context, client.ObjectList, ...client.ListOption) error { return nil }

// metadata is the object a metadata-only watch delivers.
func metadata(gvk schema.GroupVersionKind, namespace, name string) *metav1.PartialObjectMetadata {
	obj := metadataOf(gvk)
	obj.Namespace, obj.Name = namespace, name
	return obj
}

// startController runs the service's watches with the given reconciler and
// returns the fake caches.
func startController(t *testing.T, svc *Service, workers int, reconciler reconcile.Reconciler) (project, hub *fakeCache) {
	t.Helper()
	project, hub = &fakeCache{}, &fakeCache{}
	sources, err := svc.watches(Sources{Project: project, Hub: hub})
	if err != nil {
		t.Fatal(err)
	}
	skip := true
	c, err := controller.NewUnmanaged(t.Name(), controller.Options{Reconciler: reconciler, MaxConcurrentReconciles: workers, SkipNameValidation: &skip})
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range sources {
		if err := c.Watch(source); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = c.Start(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return project, hub
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEndpointOf(t *testing.T) {
	name := Name("project-uid", "gateway-uid", "a")
	for object, want := range map[string]string{
		name:                    name,
		name + "-0123abcd":      name,
		name + "-route-aaaa":    name,
		name + "x":              "",
		"ce-short":              "",
		"other-" + name[3:]:     "",
		name[:len(name)-1]:      "",
		"":                      "",
		"unrelated-object-name": "",
	} {
		got, ok := endpointOf(object)
		if got != want || ok != (want != "") {
			t.Errorf("endpointOf(%q) = %q, %v; want %q", object, got, ok, want)
		}
	}
}

// Every object the sync reads or waits on maps back to its endpoint: the
// hub request, policy and authorized keys by name, a ResourceBinding by the
// object it binds, a presence NetworkBinding by the placement that owns it, and
// the service project's certificate request and DNS records by name.
func TestWatchesMapToEndpoint(t *testing.T) {
	name := Name("project-uid", "gateway-uid", "a")
	svc := &Service{Namespace: "service"}
	want := []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: "service", Name: name}}}
	same := func(label string, got []reconcile.Request) {
		t.Helper()
		if len(got) != 1 || got[0] != want[0] {
			t.Errorf("%s mapped to %v, want %v", label, got, want)
		}
	}
	ctx := context.Background()
	same("request", svc.byName(ctx, metadata(demandGVK, "runtime", name)))
	same("policy", svc.byName(ctx, metadata(policyGVK, "runtime", name)))
	same("authorized key", svc.byName(ctx, metadata(authorizedKeyGVK, "runtime", name+"-0123")))
	same("certificate", svc.byName(ctx, metadata(certificateGVK, "service", name)))
	same("DNS record", svc.byName(ctx, metadata(recordGVK, "service", name+"-route-a")))
	binding := &bindingapi.ResourceBinding{}
	binding.Spec.Resource.Name = name + "-0123abcd"
	same("secret binding", svc.byResource(ctx, binding))
	presence := metadata(bindingGVK, "mapped", "claim")
	presence.OwnerReferences = []metav1.OwnerReference{{Kind: placementGVK.Kind, Name: name, Controller: new(true)}}
	same("presence binding", svc.byPlacementOwner(ctx, presence))
	if got := svc.byPlacementOwner(ctx, metadata(bindingGVK, "mapped", "claim")); got != nil {
		t.Errorf("unowned binding mapped to %v", got)
	}
	if got := svc.byName(ctx, metadata(demandGVK, "runtime", "someone-else")); got != nil {
		t.Errorf("foreign object mapped to %v", got)
	}
}

// A change to an object an endpoint waits on reconciles that endpoint at once,
// with the resync an hour away.
func TestControllerReconcilesEndpointOnWatchedChange(t *testing.T) {
	ctx := context.Background()
	customerProject := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", "customer")
	customerProject.SetUID("customer-uid")
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "a"}}}}}
	location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "a")
	location.Object["spec"] = map[string]interface{}{"topology": map[string]interface{}{"region": "a"}}
	customer := resourceClient(t, gateway, location)
	store := resourceClient(t)
	driver := &KubernetesDriver{Project: store, Karmada: resourceClient(t), Certificates: resourceClient(t), CertificateNamespace: "certificates", RuntimeNamespace: "runtime"}
	svc := &Service{Demand: driver, ResyncPeriod: time.Hour, Reconciler: &Reconciler{Project: store, Now: time.Now}, Root: resourceClient(t, customerProject), Customer: func(context.Context, string) (client.Client, error) { return customer, nil }, Namespace: "service", Domain: "example.test", Provision: true}
	if err := svc.Sync(ctx, customer, "customer", gateway, map[string]string{"a": "a"}); err != nil {
		t.Fatal(err)
	}
	name := Name("customer-uid", "gw-uid", "a")
	var reconciled atomic.Int32
	project, hub := startController(t, svc, 2, reconcile.Func(func(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
		reconciled.Add(1)
		return svc.Reconcile(ctx, req)
	}))
	certificateRequested := func() bool {
		endpoint := &connect.ConnectEndpoint{}
		return store.Get(ctx, client.ObjectKey{Namespace: "service", Name: name}, endpoint) == nil && endpoint.Status.CertificateRef.Name != ""
	}
	time.Sleep(200 * time.Millisecond)
	if reconciled.Load() != 0 {
		t.Fatalf("reconciled %d times with nothing changed", reconciled.Load())
	}
	// Each kind of watched object, in turn, runs the endpoint's reconcile.
	for label, fire := range map[string]func(){
		"certificate request": func() { project.informer(certificateGVK).Add(t, metadata(certificateGVK, "service", name)) },
		"DNS record":          func() { project.informer(recordGVK).Add(t, metadata(recordGVK, "service", name+"-route-a")) },
		"hub request":         func() { hub.informer(demandGVK).Add(t, metadata(demandGVK, "runtime", name)) },
		"hub policy":          func() { hub.informer(policyGVK).Add(t, metadata(policyGVK, "runtime", name)) },
		"authorized key":      func() { hub.informer(authorizedKeyGVK).Add(t, metadata(authorizedKeyGVK, "runtime", name+"-0123")) },
		"resource binding": func() {
			binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "runtime", Name: "binding"}}
			binding.Spec.Resource.Name = name
			hub.informer(schema.GroupVersionKind{Group: "work.karmada.io", Version: "v1alpha2", Kind: "ResourceBinding"}).Update(t, binding)
		},
		"presence binding": func() {
			presence := metadata(bindingGVK, "mapped", "claim")
			presence.OwnerReferences = []metav1.OwnerReference{{Kind: placementGVK.Kind, Name: name, Controller: new(true)}}
			hub.informer(bindingGVK).Add(t, presence)
		},
	} {
		before := reconciled.Load()
		fire()
		eventually(t, label+" to reconcile the endpoint", func() bool { return reconciled.Load() > before })
	}
	eventually(t, "the endpoint to request its certificate", certificateRequested)
}

// Different endpoints reconcile at the same time, and one endpoint never runs
// on two workers.
func TestControllerReconcilesEndpointsInParallel(t *testing.T) {
	svc := &Service{Namespace: "service", ResyncPeriod: time.Hour}
	first, second := Name("p", "g1", "a"), Name("p", "g2", "a")
	var mu sync.Mutex
	running := map[string]int{}
	var overlap atomic.Bool
	both := make(chan struct{})
	var entered atomic.Int32
	project, _ := startController(t, svc, 4, reconcile.Func(func(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
		mu.Lock()
		running[req.Name]++
		if running[req.Name] > 1 {
			overlap.Store(true)
		}
		mu.Unlock()
		defer func() { mu.Lock(); running[req.Name]--; mu.Unlock() }()
		if entered.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-time.After(5 * time.Second):
			t.Error("the second endpoint did not start while the first was running")
		}
		return reconcile.Result{}, nil
	}))
	informer := project.informer(connect.GroupVersion.WithKind("ConnectEndpoint"))
	informer.Add(t, metadata(connect.GroupVersion.WithKind("ConnectEndpoint"), "service", first))
	informer.Add(t, metadata(connect.GroupVersion.WithKind("ConnectEndpoint"), "service", second))
	informer.Update(t, metadata(connect.GroupVersion.WithKind("ConnectEndpoint"), "service", first))
	select {
	case <-both:
	case <-time.After(5 * time.Second):
		t.Fatal("endpoints did not reconcile in parallel")
	}
	time.Sleep(100 * time.Millisecond)
	if overlap.Load() {
		t.Fatal("one endpoint ran on two workers")
	}
}

// A reconcile that fails runs again after a backoff that doubles, and a wait
// with a known end runs at its deadline, whichever is earlier.
func TestReconcileRequeuesAtEarliestDeadline(t *testing.T) {
	svc := &Service{}
	ctx, wake := withWakeup(context.Background())
	requeueIn(ctx, 40*time.Second)
	requeueIn(ctx, 7*time.Second)
	requeueIn(ctx, time.Minute)
	if got := wake.earliest(); got != 7*time.Second {
		t.Fatalf("earliest wait = %v, want 7s", got)
	}
	requeueIn(ctx, -time.Second)
	if got := wake.earliest(); got != minRequeue {
		t.Fatalf("an overdue wait should run as soon as allowed, got %v", got)
	}
	requeueIn(context.Background(), time.Millisecond) // outside a reconcile: ignored
	for want, attempt := range map[time.Duration]int{time.Second: 0, 2 * time.Second: 1, 4 * time.Second: 2, failureBackoffMax: 12} {
		var delay time.Duration
		svc.failures = syncFailures{}
		for range attempt + 1 {
			delay = svc.failures.fail("endpoint")
		}
		if delay != want {
			t.Errorf("failure %d backs off %v, want %v", attempt+1, delay, want)
		}
	}
}

// The first reconcile of a failing endpoint is retried by the controller after
// its backoff, not at the next resync.
func TestControllerRetriesFailedEndpointAfterBackoff(t *testing.T) {
	ctx := context.Background()
	customerProject := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", "customer")
	customerProject.SetUID("customer-uid")
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "a"}}}}}
	location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "a")
	location.Object["spec"] = map[string]interface{}{"topology": map[string]interface{}{"region": "a"}}
	customer := resourceClient(t, gateway, location)
	store := resourceClient(t)
	var calls atomic.Int32
	svc := &Service{Demand: &KubernetesDriver{Project: store, Karmada: resourceClient(t), RuntimeNamespace: "runtime"}, ResyncPeriod: time.Hour, Reconciler: &Reconciler{Project: store, Now: time.Now}, Root: resourceClient(t, customerProject), Namespace: "service", Domain: "example.test", Provision: true,
		Customer: func(context.Context, string) (client.Client, error) {
			if calls.Add(1) <= 2 {
				return nil, errors.New("project unavailable")
			}
			return customer, nil
		}}
	// Sync needs the customer client the test hands it, not the failing one.
	if err := svc.Sync(ctx, customer, "customer", gateway, map[string]string{"a": "a"}); err != nil {
		t.Fatal(err)
	}
	name := Name("customer-uid", "gw-uid", "a")
	var times []time.Time
	var mu sync.Mutex
	project, _ := startController(t, svc, 1, reconcile.Func(func(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		return svc.Reconcile(ctx, req)
	}))
	project.informer(connect.GroupVersion.WithKind("ConnectEndpoint")).Add(t, metadata(connect.GroupVersion.WithKind("ConnectEndpoint"), "service", name))
	eventually(t, "two retries", func() bool { mu.Lock(); defer mu.Unlock(); return len(times) >= 3 })
	mu.Lock()
	defer mu.Unlock()
	if first, second := times[1].Sub(times[0]), times[2].Sub(times[1]); first < failureBackoffBase || first > failureBackoffBase+time.Second || second < 2*failureBackoffBase || second > 2*failureBackoffBase+time.Second {
		t.Fatalf("retries came after %v and %v, want about %v and %v", first, second, failureBackoffBase, 2*failureBackoffBase)
	}
}

// The unscheduled gauge is the size of the set the workers fill, so it is right
// whatever order concurrent reconciles finish in.
func TestUnscheduledGaugeUnderConcurrency(t *testing.T) {
	gauge := func() float64 {
		var metric dto.Metric
		if err := requestsUnscheduled.Write(&metric); err != nil {
			t.Fatal(err)
		}
		return metric.GetGauge().GetValue()
	}
	t.Cleanup(func() { requestsUnscheduled.Set(0) })
	var set unscheduledSet
	var wg sync.WaitGroup
	for worker := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range 50 {
				name := fmt.Sprintf("endpoint-%d", worker*100+round%10)
				set.set(name, round%2 == 0)
				set.set(fmt.Sprintf("kept-%d-%d", worker, round%5), true)
			}
		}()
	}
	wg.Wait()
	set.mu.Lock()
	want := float64(len(set.members))
	set.mu.Unlock()
	if got := gauge(); got != want {
		t.Fatalf("gauge = %v, set holds %v", got, want)
	}
	set.retain(map[string]bool{})
	if got := gauge(); got != 0 {
		t.Fatalf("gauge after every endpoint is gone = %v, want 0", got)
	}
}

// A sync asks to run again when its next timed step is due: the reachability
// recheck, a retry backoff, or the end of a key's wait.
func TestTimedWaitsRequeueAtTheirDeadline(t *testing.T) {
	now := time.Now()
	endpoint := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{UID: "uid", Name: "ce"}}
	key := demandProbeKey{hostname: "gateway.example.test", revision: 1}
	earliest := func(t *testing.T, wait func(context.Context)) time.Duration {
		t.Helper()
		ctx, wake := withWakeup(context.Background())
		wait(ctx)
		return wake.earliest()
	}
	svc := &Service{}
	svc.probes.next(endpoint.UID, key, time.Time{}, now)
	if got := earliest(t, func(ctx context.Context) { svc.requeueForProbe(ctx, endpoint, now) }); got != 2*time.Second {
		t.Fatalf("running check wakes after %v, want the 2s fallback", got)
	}
	svc.probes.record(endpoint.UID, key, now, nil)
	if got := earliest(t, func(ctx context.Context) { svc.requeueForProbe(ctx, endpoint, now.Add(10*time.Second)) }); got != demandReachableFor-10*time.Second {
		t.Fatalf("passed check rechecks after %v, want %v", got, demandReachableFor-10*time.Second)
	}
	svc.probes.next(endpoint.UID, key, time.Time{}, now.Add(time.Minute))
	svc.probes.record(endpoint.UID, key, now.Add(time.Minute), errors.New("unreachable"))
	if got := earliest(t, func(ctx context.Context) { svc.requeueForProbe(ctx, endpoint, now.Add(time.Minute+4*time.Second)) }); got != demandUnreachableRetry-4*time.Second {
		t.Fatalf("failed check retries after %v, want %v", got, demandUnreachableRetry-4*time.Second)
	}

	var retries retryBackoff
	retries.due("request", now)
	if got := retries.until("request", now.Add(time.Second)); got != retryBase-time.Second {
		t.Fatalf("backoff ends in %v, want %v", got, retryBase-time.Second)
	}
	if got := retries.until("request", now.Add(time.Minute)); got != 0 {
		t.Fatalf("elapsed backoff reports %v", got)
	}
	var keys keyRetries
	keys.fail("key", now)
	if got := keys.until("key", now.Add(2*time.Second)); got != keyRetryBase-2*time.Second {
		t.Fatalf("key waits %v, want %v", got, keyRetryBase-2*time.Second)
	}
}
