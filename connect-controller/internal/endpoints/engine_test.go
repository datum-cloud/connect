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
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// fakeCache gives each watched kind a fake informer the test can fire events
// on, and lists no endpoints.
type fakeCache struct {
	cache.Cache
	mu        sync.Mutex
	informers map[schema.GroupVersionKind]*fakeInformer
	// watched records the Go type each kind was watched as.
	watched   map[schema.GroupVersionKind]string
	endpoints []*connect.ConnectEndpoint
	// onList runs while an endpoint list is being served.
	onList func()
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
	f.UpdateFrom(t, obj, obj)
}

func (f *fakeInformer) UpdateFrom(t *testing.T, old, updated client.Object) {
	f.fire(t, func(h toolscache.ResourceEventHandler) { h.OnUpdate(old, updated) })
}

func (c *fakeCache) kind(obj client.Object) schema.GroupVersionKind {
	switch obj.(type) {
	case *bindingapi.ResourceBinding:
		return schema.GroupVersionKind{Group: "work.karmada.io", Version: "v1alpha2", Kind: "ResourceBinding"}
	case *connect.ConnectEndpoint:
		return endpointGVK
	}
	return obj.GetObjectKind().GroupVersionKind()
}

func (c *fakeCache) GetInformer(_ context.Context, obj client.Object, _ ...cache.InformerGetOption) (cache.Informer, error) {
	c.mu.Lock()
	if c.watched == nil {
		c.watched = map[schema.GroupVersionKind]string{}
	}
	c.watched[c.kind(obj)] = fmt.Sprintf("%T", obj)
	c.mu.Unlock()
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

// List serves the endpoints the test put in the cache, narrowed by the field
// index a kick looks them up by.
func (c *fakeCache) List(_ context.Context, list client.ObjectList, opts ...client.ListOption) error {
	endpoints, ok := list.(*connect.ConnectEndpointList)
	if !ok {
		return nil
	}
	options := (&client.ListOptions{}).ApplyOptions(opts)
	if c.onList != nil {
		c.onList()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, endpoint := range c.endpoints {
		if options.FieldSelector != nil {
			matches := false
			for field, value := range map[string]string{
				indexGatewayUID: endpoint.Spec.GatewayUID,
				indexGatewayKey: gatewayKey(endpoint.Spec.CustomerProject, endpoint.Spec.GatewayNamespace, endpoint.Spec.GatewayName),
				indexProject:    endpoint.Spec.CustomerProject,
			} {
				if want, exact := options.FieldSelector.RequiresExactMatch(field); exact && want == value {
					matches = true
				}
			}
			if !matches {
				continue
			}
		}
		endpoints.Items = append(endpoints.Items, *endpoint.DeepCopy())
	}
	return nil
}

// fakeCluster is a hub whose only used part is its cache.
type fakeCluster struct {
	cluster.Cluster
	cache cache.Cache
}

func (c fakeCluster) GetCache() cache.Cache { return c.cache }

// fakes are the caches a started controller watches.
type fakes struct{ project, hub, roots *fakeCache }

var endpointGVK = connect.GroupVersion.WithKind("ConnectEndpoint")

func endpointObject(name string) *connect.ConnectEndpoint {
	return &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: name}}
}

// metadata is the object a metadata-only watch delivers.
func metadata(gvk schema.GroupVersionKind, namespace, name string) *metav1.PartialObjectMetadata {
	obj := metadataOf(gvk)
	obj.Namespace, obj.Name = namespace, name
	return obj
}

// startController runs the service's watches with the given reconciler and
// returns the fake caches.
func startController(t *testing.T, svc *Service, workers int, reconciler reconcile.Reconciler) fakes {
	t.Helper()
	return startControllerWith(t, svc, nil, reconciler, workers)
}

func startControllerWith(t *testing.T, svc *Service, setup func(*fakes), reconciler reconcile.Reconciler, workers ...int) fakes {
	t.Helper()
	caches := fakes{project: &fakeCache{}, hub: &fakeCache{}, roots: &fakeCache{}}
	if setup != nil {
		setup(&caches)
	}
	concurrent := 1
	if len(workers) > 0 {
		concurrent = workers[0]
	}
	sources, err := svc.Watches(Sources{Project: caches.project, Hub: fakeCluster{cache: caches.hub}, Presence: caches.hub, Projects: caches.roots})
	if err != nil {
		t.Fatal(err)
	}
	skip := true
	c, err := controller.NewUnmanaged(t.Name(), controller.Options{Reconciler: reconciler, MaxConcurrentReconciles: concurrent, SkipNameValidation: &skip})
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
	return caches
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
	same("request", svc.byFullName(ctx, object(demandGVK, "runtime", name)))
	same("policy", svc.byFullName(ctx, object(policyGVK, "runtime", name)))
	same("authorized key", svc.byFullName(ctx, object(authorizedKeyGVK, "runtime", name+"-0123")))
	same("certificate", svc.byFullName(ctx, object(certificateGVK, "service", name)))
	same("DNS record", svc.byFullName(ctx, object(recordGVK, "service", name+"-route-a")))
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
	svc := &Service{Demand: driver, Reconciler: &Reconciler{Project: store, Now: time.Now}, Root: resourceClient(t, customerProject), Customer: func(context.Context, string) (client.Client, error) { return customer, nil }, Namespace: "service", Domain: "example.test", Provision: true}
	if err := svc.Sync(ctx, customer, "customer", gateway, map[string]string{"a": "a"}); err != nil {
		t.Fatal(err)
	}
	name := Name("customer-uid", "gw-uid", "a")
	var reconciled atomic.Int32
	caches := startController(t, svc, 2, reconcile.Func(func(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
		reconciled.Add(1)
		return svc.Reconcile(ctx, req)
	}))
	waitsForCapacity := func() bool {
		endpoint := &connect.ConnectEndpoint{}
		return store.Get(ctx, client.ObjectKey{Namespace: "service", Name: name}, endpoint) == nil && readyReason(endpoint) == ReasonCapacityPending
	}
	time.Sleep(200 * time.Millisecond)
	if reconciled.Load() != 0 {
		t.Fatalf("reconciled %d times with nothing changed", reconciled.Load())
	}
	// Each kind of watched object, in turn, runs the endpoint's reconcile.
	for label, fire := range map[string]func(){
		"certificate request": func() { caches.project.informer(certificateGVK).Add(t, object(certificateGVK, "service", name)) },
		"DNS record":          func() { caches.project.informer(recordGVK).Add(t, object(recordGVK, "service", name+"-route-a")) },
		"hub request":         func() { caches.hub.informer(demandGVK).Add(t, object(demandGVK, "runtime", name)) },
		"hub policy":          func() { caches.hub.informer(policyGVK).Add(t, object(policyGVK, "runtime", name)) },
		"authorized key": func() {
			caches.hub.informer(authorizedKeyGVK).Add(t, object(authorizedKeyGVK, "runtime", name+"-0123"))
		},
		"resource binding": func() {
			binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "runtime", Name: "binding"}}
			binding.Spec.Resource.Name = name
			caches.hub.informer(schema.GroupVersionKind{Group: "work.karmada.io", Version: "v1alpha2", Kind: "ResourceBinding"}).Update(t, binding)
		},
		"presence binding": func() {
			presence := metadata(bindingGVK, "mapped", "claim")
			presence.OwnerReferences = []metav1.OwnerReference{{Kind: placementGVK.Kind, Name: name, Controller: new(true)}}
			caches.hub.informer(bindingGVK).Add(t, presence)
		},
	} {
		before := reconciled.Load()
		fire()
		eventually(t, label+" to reconcile the endpoint", func() bool { return reconciled.Load() > before })
	}
	eventually(t, "the endpoint to wait for its Location's report", waitsForCapacity)
}

// Different endpoints reconcile at the same time, and one endpoint never runs
// on two workers.
func TestControllerReconcilesEndpointsInParallel(t *testing.T) {
	svc := &Service{Namespace: "service"}
	first, second := Name("p", "g1", "a"), Name("p", "g2", "a")
	var mu sync.Mutex
	running := map[string]int{}
	var overlap atomic.Bool
	both := make(chan struct{})
	var entered atomic.Int32
	caches := startController(t, svc, 4, reconcile.Func(func(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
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
	informer := caches.project.informer(endpointGVK)
	informer.Add(t, endpointObject(first))
	informer.Add(t, endpointObject(second))
	renewed := endpointObject(first)
	renewed.Generation = 2
	informer.UpdateFrom(t, endpointObject(first), renewed)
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
	requeueIn(ctx, -time.Second) // already due: the step acts, nothing to wait for
	requeueIn(ctx, 0)
	if got := wake.earliest(); got != 7*time.Second {
		t.Fatalf("a due wait changed the deadline to %v", got)
	}
	requeueIn(ctx, time.Millisecond)
	if got := wake.earliest(); got != minRequeue {
		t.Fatalf("a near wait should run as soon as allowed, got %v", got)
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
	svc := &Service{Demand: &KubernetesDriver{Project: store, Karmada: resourceClient(t), RuntimeNamespace: "runtime"}, Reconciler: &Reconciler{Project: store, Now: time.Now}, Root: resourceClient(t, customerProject), Namespace: "service", Domain: "example.test", Provision: true,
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
	caches := startController(t, svc, 1, reconcile.Func(func(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		return svc.Reconcile(ctx, req)
	}))
	caches.project.informer(endpointGVK).Add(t, endpointObject(name))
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
	set.retain(map[string]bool{}, time.Now().Add(time.Second))
	if got := gauge(); got != 0 {
		t.Fatalf("gauge after every endpoint is gone = %v, want 0", got)
	}
}

// A sync asks to run again when its next timed step is due: a retry backoff or
// the end of a key's wait.
func TestTimedWaitsRequeueAtTheirDeadline(t *testing.T) {
	now := time.Now()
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

// receiveKick returns the endpoint a kick woke, or "" if none came.
func receiveKick(svc *Service, wait time.Duration) string {
	select {
	case kick := <-svc.kicks:
		return kick.Object.GetName()
	case <-time.After(wait):
		return ""
	}
}

// Two endpoints of one gateway share its address claims, so their key syncs
// never overlap; endpoints of different gateways still run together. Nothing is
// left in the lock table afterwards.
func TestGatewayLockSerializesKeySync(t *testing.T) {
	var mu sync.Mutex
	running, overlapSameGateway, overlapAny := map[string]int{}, false, false
	svc := &Service{Reconciler: &Reconciler{}, Demand: &KubernetesDriver{}, Customer: func(context.Context, string) (client.Client, error) { return nil, nil }}
	svc.AuthorizedKeys = func(_ context.Context, _ client.Client, endpoint *connect.ConnectEndpoint) (DesiredKeys, error) {
		mu.Lock()
		running[endpoint.Spec.GatewayName]++
		total := 0
		for _, n := range running {
			total += n
		}
		overlapSameGateway = overlapSameGateway || running[endpoint.Spec.GatewayName] > 1
		overlapAny = overlapAny || total > 1
		mu.Unlock()
		time.Sleep(100 * time.Millisecond)
		mu.Lock()
		running[endpoint.Spec.GatewayName]--
		mu.Unlock()
		return DesiredKeys{}, nil
	}
	endpoint := func(name, gateway string) *connect.ConnectEndpoint {
		return &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: connect.ConnectEndpointSpec{CustomerProject: "customer", GatewayNamespace: "default", GatewayName: gateway}}
	}
	var wg sync.WaitGroup
	for _, e := range []*connect.ConnectEndpoint{endpoint("a", "one"), endpoint("b", "one"), endpoint("c", "two")} {
		wg.Add(1)
		go func() { defer wg.Done(); _ = svc.syncAuthorizedKeys(context.Background(), e) }()
	}
	wg.Wait()
	if overlapSameGateway {
		t.Fatal("two endpoints of one gateway synced their keys at once")
	}
	if !overlapAny {
		t.Fatal("endpoints of different gateways were serialized")
	}
	if len(svc.gatewayLocks.entries) != 0 {
		t.Fatalf("lock table keeps %d entries", len(svc.gatewayLocks.entries))
	}
}

// The things that wake an endpoint from outside its watches: a key a binding
// finds pending, and a gateway change.
func TestKicksWakeEndpoints(t *testing.T) {
	ctx := context.Background()
	t.Run("pending authorized key", func(t *testing.T) {
		svc := &Service{Namespace: "service", kicks: make(chan event.GenericEvent, 4), Demand: &KubernetesDriver{Karmada: resourceClient(t), RuntimeNamespace: "runtime"}, Reconciler: &Reconciler{}}
		endpoint := endpointFixture()
		state, err := svc.AuthorizedKeyState(ctx, endpoint, AuthorizedKey{PublicKey: "key", VPC: VPCRef{Namespace: "ns", Name: "vpc"}})
		if err != nil || state.Reason != ReasonAuthorizationPending {
			t.Fatalf("key state %+v %v", state, err)
		}
		if got := receiveKick(svc, 5*time.Second); got != endpoint.Name {
			t.Fatalf("pending key woke %q, want %q", got, endpoint.Name)
		}
		// Looking again at a key that is still pending asks for nothing more.
		for range 3 {
			if _, err := svc.AuthorizedKeyState(ctx, endpoint, AuthorizedKey{PublicKey: "key", VPC: VPCRef{Namespace: "ns", Name: "vpc"}}); err != nil {
				t.Fatal(err)
			}
		}
		if got := receiveKick(svc, 100*time.Millisecond); got != "" {
			t.Fatalf("a key that was already pending woke %q again", got)
		}
	})
	t.Run("gateway sync", func(t *testing.T) {
		project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", "customer")
		project.SetUID("customer-uid")
		gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gw-uid"}, Spec: connect.ConnectGatewaySpec{ContractVersion: "managed-network-v1", Placement: &connect.ConnectGatewayPlacementPolicy{LocationSelector: metav1.LabelSelector{MatchLabels: map[string]string{"region": "a"}}}}}
		location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", "a")
		location.Object["spec"] = map[string]interface{}{"topology": map[string]interface{}{"region": "a"}}
		placement := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-a", Labels: map[string]string{"connect.datum.net/gateway": "gw"}, OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: "a"}}
		customer := resourceClient(t, gateway, location, placement)
		store := resourceClient(t)
		svc := &Service{Namespace: "service", Domain: "example.test", Provision: true, kicks: make(chan event.GenericEvent, 4), Demand: &KubernetesDriver{Project: store, Karmada: resourceClient(t), RuntimeNamespace: "runtime"}, Reconciler: &Reconciler{Project: store, Now: time.Now}, Root: resourceClient(t, project)}
		mine := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: Name("customer-uid", "gw-uid", "a")}, Spec: connect.ConnectEndpointSpec{GatewayUID: "gw-uid", CustomerProject: "customer"}}
		other := &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: Name("customer-uid", "other", "a")}, Spec: connect.ConnectEndpointSpec{GatewayUID: "other", CustomerProject: "customer"}}
		svc.sources = Sources{Project: &fakeCache{endpoints: []*connect.ConnectEndpoint{mine, other}}}
		if err := svc.Sync(ctx, customer, "customer", gateway, map[string]string{"a": "a"}); err != nil {
			t.Fatal(err)
		}
		// Sync leaves the wake to the gateway's reconcile, which knows
		// whether anything changed; see ConnectReconciler.kickReason.
		if got := receiveKick(svc, 100*time.Millisecond); got != "" {
			t.Fatalf("Sync woke %q itself", got)
		}
		// The first Sync wrote the placement's status. A second finds it as it
		// is and writes nothing, so the gateway's reconcile reports no change.
		written := &connect.ConnectGatewayPlacement{}
		if err := customer.Get(ctx, client.ObjectKeyFromObject(placement), written); err != nil || written.Status.Metro != "a" {
			t.Fatalf("placement after Sync: %+v %v", written.Status, err)
		}
		if err := svc.Sync(ctx, customer, "customer", gateway, map[string]string{"a": "a"}); err != nil {
			t.Fatal(err)
		}
		again := &connect.ConnectGatewayPlacement{}
		if err := customer.Get(ctx, client.ObjectKeyFromObject(placement), again); err != nil {
			t.Fatal(err)
		}
		if again.ResourceVersion != written.ResourceVersion {
			t.Fatalf("a Sync that changed nothing wrote the placement: resourceVersion %s to %s", written.ResourceVersion, again.ResourceVersion)
		}
	})
	t.Run("gateway and project lookups", func(t *testing.T) {
		svc := &Service{Namespace: "service", kicks: make(chan event.GenericEvent, 8)}
		member := func(name, project, gateway string) *connect.ConnectEndpoint {
			return &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: name}, Spec: connect.ConnectEndpointSpec{CustomerProject: project, GatewayNamespace: "default", GatewayName: gateway, GatewayUID: gateway + "-uid"}}
		}
		svc.sources = Sources{Project: &fakeCache{endpoints: []*connect.ConnectEndpoint{member("one-a", "p1", "gw1"), member("one-b", "p1", "gw1"), member("two", "p1", "gw2"), member("elsewhere", "p2", "gw1")}}}
		svc.KickGateway(ctx, "p1", "default", "gw1")
		var woken []string
		for name := receiveKick(svc, 100*time.Millisecond); name != ""; name = receiveKick(svc, 100*time.Millisecond) {
			woken = append(woken, name)
		}
		slices.Sort(woken)
		if !slices.Equal(woken, []string{"one-a", "one-b"}) {
			t.Fatalf("gateway kick woke %v", woken)
		}
		svc.KickProject(ctx, "p1")
		woken = nil
		for name := receiveKick(svc, 100*time.Millisecond); name != ""; name = receiveKick(svc, 100*time.Millisecond) {
			woken = append(woken, name)
		}
		slices.Sort(woken)
		if !slices.Equal(woken, []string{"one-a", "one-b", "two"}) {
			t.Fatalf("project kick woke %v", woken)
		}
	})
}

// The start-up enqueue puts every endpoint in the cache on the queue and
// forgets the unscheduled state of one that is gone, but not of one that
// appeared after the list.
func TestStartupEnqueuesEveryEndpoint(t *testing.T) {
	cached := &fakeCache{endpoints: []*connect.ConnectEndpoint{endpointObject("one"), endpointObject("two")}}
	svc := &Service{Namespace: "service"}
	svc.unscheduled.set("gone", true)
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
	defer queue.ShutDown()
	// An endpoint that turns up unscheduled while the list is being made is
	// newer than the list.
	cached.onList = func() { svc.unscheduled.set("newer", true) }
	svc.enqueueAll(context.Background(), cached, queue)
	if queue.Len() != 2 {
		t.Fatalf("start-up queued %d endpoints, want 2", queue.Len())
	}
	svc.unscheduled.mu.Lock()
	defer svc.unscheduled.mu.Unlock()
	if _, kept := svc.unscheduled.members["gone"]; kept {
		t.Fatal("start-up kept an endpoint that no longer exists")
	}
	if _, kept := svc.unscheduled.members["newer"]; !kept {
		t.Fatal("start-up dropped an endpoint recorded after its list")
	}
}

// Nothing enqueues endpoints on a timer: the one source that lists them runs
// once, and an idle controller never reconciles.
func TestNoPeriodicSourceIsRegistered(t *testing.T) {
	var lists atomic.Int32
	svc := &Service{Namespace: "service"}
	var reconciled atomic.Int32
	startControllerWith(t, svc, func(c *fakes) {
		c.project.endpoints = []*connect.ConnectEndpoint{endpointObject("ce-one"), endpointObject("ce-two")}
		c.project.onList = func() { lists.Add(1) }
	}, reconcile.Func(func(context.Context, reconcile.Request) (reconcile.Result, error) {
		reconciled.Add(1)
		return reconcile.Result{}, nil
	}))
	eventually(t, "the start-up enqueue", func() bool { return reconciled.Load() == 2 })
	time.Sleep(300 * time.Millisecond)
	if lists.Load() != 1 || reconciled.Load() != 2 {
		t.Fatalf("listed %d times and reconciled %d, want one list and 2 reconciles at start-up only", lists.Load(), reconciled.Load())
	}
	sources, err := (&Service{Namespace: "service"}).Watches(Sources{Project: &fakeCache{}, Hub: fakeCluster{cache: &fakeCache{}}, Presence: &fakeCache{}, Projects: &fakeCache{}})
	if err != nil {
		t.Fatal(err)
	}
	var funcs int
	for _, s := range sources {
		if _, ok := s.(source.Func); ok {
			funcs++
		}
	}
	if funcs != 1 {
		t.Fatalf("%d function sources, want only the start-up enqueue", funcs)
	}
}

// An update that changes only status, or only what the API server maintains,
// does not wake the endpoint: the reconcile writes that status itself. A
// spec, label, annotation, finalizer or deletion change does.
func TestEndpointStatusOnlyUpdateDoesNotWake(t *testing.T) {
	svc := &Service{Namespace: "service"}
	name := Name("p", "g", "a")
	var reconciled atomic.Int32
	caches := startController(t, svc, 1, reconcile.Func(func(context.Context, reconcile.Request) (reconcile.Result, error) {
		reconciled.Add(1)
		return reconcile.Result{}, nil
	}))
	informer := caches.project.informer(endpointGVK)
	base := endpointObject(name)
	base.Generation, base.ResourceVersion = 1, "1"
	base.Labels, base.Annotations = map[string]string{"a": "1"}, map[string]string{"b": "1"}
	status := base.DeepCopy()
	status.ResourceVersion = "2"
	status.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "controller"}}
	status.Status.Revision = 7
	status.Status.VerifiedAt = &metav1.Time{Time: time.Now()}
	informer.UpdateFrom(t, base, status)
	time.Sleep(200 * time.Millisecond)
	if reconciled.Load() != 0 {
		t.Fatalf("a status-only update reconciled the endpoint %d times", reconciled.Load())
	}
	deleting := base.DeepCopy()
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	for label, changed := range map[string]*connect.ConnectEndpoint{
		"generation": func() *connect.ConnectEndpoint { e := base.DeepCopy(); e.Generation = 2; return e }(),
		"label":      func() *connect.ConnectEndpoint { e := base.DeepCopy(); e.Labels["a"] = "2"; return e }(),
		"annotation": func() *connect.ConnectEndpoint { e := base.DeepCopy(); e.Annotations["c"] = "1"; return e }(),
		"finalizer":  func() *connect.ConnectEndpoint { e := base.DeepCopy(); e.Finalizers = []string{"f"}; return e }(),
		"deletion":   deleting,
	} {
		before := reconciled.Load()
		informer.UpdateFrom(t, base, changed)
		eventually(t, label+" change to wake the endpoint", func() bool { return reconciled.Load() > before })
	}
}

// Only a deleted Project, or one that starts deleting, wakes its endpoints.
func TestProjectDeletionWakesItsEndpoints(t *testing.T) {
	svc := &Service{Namespace: "service"}
	member := func(name, project string) *connect.ConnectEndpoint {
		return &connect.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: name}, Spec: connect.ConnectEndpointSpec{CustomerProject: project}}
	}
	var reconciled sync.Map
	caches := startControllerWith(t, svc, func(c *fakes) {
		c.project.endpoints = []*connect.ConnectEndpoint{member("ce-one", "going"), member("ce-two", "staying")}
	}, reconcile.Func(func(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
		reconciled.Store(req.Name, true)
		return reconcile.Result{}, nil
	}))
	waited := func(name string) bool { _, ok := reconciled.Load(name); return ok }
	// The resync's first pass queues both; let it settle, then forget it.
	eventually(t, "the first resync", func() bool { return waited("ce-one") && waited("ce-two") })
	reconciled.Clear()
	roots := caches.roots.informer(projectGVK)
	live := metadata(projectGVK, "", "going")
	roots.Update(t, live)
	time.Sleep(200 * time.Millisecond)
	if waited("ce-one") {
		t.Fatal("an ordinary Project update woke its endpoints")
	}
	deleting := live.DeepCopy()
	now := metav1.Now()
	deleting.DeletionTimestamp = &now
	roots.fire(t, func(h toolscache.ResourceEventHandler) { h.OnUpdate(live, deleting) })
	eventually(t, "the deleting Project's endpoint", func() bool { return waited("ce-one") })
	if waited("ce-two") {
		t.Fatal("another project's endpoint was woken")
	}
}

// A wait on something outside the controller rechecks soon and is not a
// failure; any other error is counted and backs off.
func TestStepSeparatesWaitsFromFailures(t *testing.T) {
	counted := func() float64 {
		var metric dto.Metric
		if err := endpointSyncFailures.WithLabelValues("test").Write(&metric); err != nil {
			t.Fatal(err)
		}
		return metric.GetCounter().GetValue()
	}
	svc := &Service{}
	for name, test := range map[string]struct {
		err    error
		failed bool
		wait   bool
		quota  bool
	}{
		"quota wait":           {err: WaitingQuota("the quota refused the range"), quota: true},
		"quota in a wrap":      {err: fmt.Errorf("sync: %w", WaitingQuota("refused")), quota: true},
		"quota among waits":    {err: errors.Join(waiting("one"), WaitingQuota("two")), quota: true},
		"failure with a quota": {err: errors.Join(WaitingQuota("one"), errors.New("hub refused")), failed: true},
		"nothing":              {},
		"watched wait":         {err: waiting("owned bindings to terminate")},
		"wait inside a wrap":   {err: fmt.Errorf("sync: %w", waiting("owned bindings"))},
		"several waits":        {err: errors.Join(waiting("one"), waiting("two"))},
		"unwatched wait":       {err: waitingUnwatched("hub placement to terminate"), wait: true},
		"unwatched in a wrap":  {err: fmt.Errorf("sync: %w", waitingUnwatched("certificate removal")), wait: true},
		"mixed waits":          {err: errors.Join(waiting("one"), waitingUnwatched("two")), wait: true},
		"real failure":         {err: errors.New("hub refused"), failed: true},
		"failure among waits":  {err: errors.Join(waiting("one"), errors.New("hub refused")), failed: true},
		"failure in a wrapper": {err: fmt.Errorf("sync: %w", errors.New("hub refused")), failed: true},
	} {
		t.Run(name, func(t *testing.T) {
			before := counted()
			ctx, wake := withWakeup(context.Background())
			failed := false
			svc.step(ctx, &failed, "test", test.err, "step")
			if failed != test.failed || wake.waitsUnwatched() != test.wait || wake.waitsQuota() != test.quota || wake.earliest() != 0 {
				t.Fatalf("failed %v, unwatched wait %v, quota wait %v, timer %v; want %v, %v, %v and no timer", failed, wake.waitsUnwatched(), wake.waitsQuota(), wake.earliest(), test.failed, test.wait, test.quota)
			}
			if got := counted() - before; (got == 1) != test.failed || got > 1 {
				t.Fatalf("counted %v failures", got)
			}
		})
	}
}

// Two endpoints of a gateway race to create its mapped namespace; the one that
// loses reads the winner's and carries on.
func TestMappedNamespaceCreatedByAnotherEndpoint(t *testing.T) {
	ctx := context.Background()
	project := resourceClient(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default", UID: "tenant-ns"}})
	raw := resourceClient(t)
	hub := interceptor.NewClient(raw.(client.WithWatch), interceptor.Funcs{Create: func(ctx context.Context, target client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if err := target.Create(ctx, obj, opts...); err != nil {
			return err
		}
		return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "namespaces"}, obj.GetName())
	}})
	svc := &Service{Demand: &KubernetesDriver{Karmada: hub, RuntimeNamespace: "runtime"}}
	endpoint := &connect.ConnectEndpoint{Spec: connect.ConnectEndpointSpec{CustomerProject: "tenant", GatewayNamespace: "default"}}
	namespace, err := svc.mappedNamespace(ctx, project, endpoint)
	if err != nil || namespace != "ns-tenant-ns" {
		t.Fatalf("mapped namespace %q: %v", namespace, err)
	}
}

// A key is deleted only when the API server agrees that no cell can still
// accept it. A cache that has not yet seen the key's binding reads as "never
// propagated".
func TestKeyRevocationNeedsLiveBindings(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := bindingapi.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	key := object(authorizedKeyGVK, "runtime", "ce-key")
	key.SetUID("key-uid")
	key.Object["spec"] = map[string]interface{}{"enabled": true}
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "runtime", Name: "ce-key-binding"}}
	binding.Spec.Resource = bindingapi.ObjectReference{APIVersion: authorizedKeyGVK.GroupVersion().String(), Kind: authorizedKeyGVK.Kind, Namespace: "runtime", Name: "ce-key", UID: "key-uid"}
	stale := fake.NewClientBuilder().WithScheme(scheme).Build()
	live := fake.NewClientBuilder().WithScheme(scheme).WithObjects(binding).Build()
	driver := &KubernetesDriver{Karmada: stale, KarmadaReader: live, RuntimeNamespace: "runtime"}
	if driver.keyRevoked(ctx, nil, key) {
		t.Fatal("deleted an enabled key because the cache had no binding for it")
	}
	driver.KarmadaReader = stale
	if !driver.keyRevoked(ctx, nil, key) {
		t.Fatal("kept a key no binding names")
	}
}

// The controller must not wait for its sources to sync: the manager exits when
// one cannot, such as one whose RBAC is missing or whose CRD is absent, and a
// demand-mode problem must not take every other controller down with it.
func TestSourcesDoNotBlockTheManager(t *testing.T) {
	svc := &Service{Namespace: "service"}
	sources, err := svc.Watches(Sources{Project: &fakeCache{}, Hub: fakeCluster{cache: &fakeCache{}}, Presence: &fakeCache{}, Projects: &fakeCache{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) < 8 {
		t.Fatalf("only %d sources", len(sources))
	}
	for _, s := range sources {
		if _, syncing := s.(source.TypedSyncingSource[reconcile.Request]); syncing {
			t.Errorf("%T makes the manager wait for it to sync", s)
		}
	}
}

// A wait on something no watch covers is rechecked after 2s, then 4s, doubling
// to a five minute cap, until a reconcile no longer waits.
func TestUnwatchedWaitsBackOff(t *testing.T) {
	var waits unwatchedWaits
	var got []time.Duration
	for range 12 {
		got = append(got, waits.next("endpoint", waitRecheck))
	}
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second, 64 * time.Second, 128 * time.Second, 256 * time.Second, waitRecheckMax, waitRecheckMax, waitRecheckMax, waitRecheckMax}
	if !slices.Equal(got, want) {
		t.Fatalf("rechecks %v, want %v", got, want)
	}
	waits.reset("endpoint")
	if got := waits.next("endpoint", waitRecheck); got != waitRecheck {
		t.Fatalf("first recheck after a reset = %v, want %v", got, waitRecheck)
	}
}

// An endpoint the project's quota refuses is rechecked after a minute, then
// two, doubling to the five minute cap, and starts again once a reconcile no
// longer waits for quota.
func TestQuotaWaitsBackOffInMinutes(t *testing.T) {
	var waits unwatchedWaits
	var got []time.Duration
	for range 5 {
		got = append(got, waits.next("endpoint", quotaRecheck))
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, waitRecheckMax, waitRecheckMax}
	if !slices.Equal(got, want) {
		t.Fatalf("rechecks %v, want %v", got, want)
	}
	waits.reset("endpoint")
	if got := waits.next("endpoint", quotaRecheck); got != quotaRecheck {
		t.Fatalf("first recheck after a reset = %v, want %v", got, quotaRecheck)
	}
}

// The reconcile reads certificate and DNS record requests from the project
// cache, so those kinds must be watched as the type the reads use: a separate
// metadata informer can lag the one that serves the read, and an event could
// then be followed by a read of an older copy with no later wake.
func TestProjectKindsAreWatchedAsTheTypeTheyAreReadAs(t *testing.T) {
	svc := &Service{Namespace: "service"}
	project := &fakeCache{}
	sources, err := svc.Watches(Sources{Project: project})
	if err != nil {
		t.Fatal(err)
	}
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
	defer queue.ShutDown()
	for _, s := range sources {
		_ = s.Start(context.Background(), queue)
	}
	eventually(t, "the sources to start", func() bool {
		project.mu.Lock()
		defer project.mu.Unlock()
		return len(project.watched) >= 3
	})
	project.mu.Lock()
	defer project.mu.Unlock()
	for _, gvk := range []schema.GroupVersionKind{certificateGVK, recordGVK} {
		if got := project.watched[gvk]; got != "*unstructured.Unstructured" {
			t.Errorf("%s watched as %s, want the unstructured type the reads use", gvk.Kind, got)
		}
	}
}

// A wake that finds the channel full is not dropped: it waits, once per name,
// and reaches the channel as it empties. The drain ends with its context.
func TestKickOverflowIsKeptAndCoalesced(t *testing.T) {
	svc := &Service{Namespace: "service", kicks: make(chan event.GenericEvent, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); svc.drainKicks(ctx) }()
	for _, name := range []string{"one", "two", "three", "two", "three", "one", "four"} {
		svc.kick(name)
	}
	got := map[string]int{}
	for name := receiveKick(svc, time.Second); name != ""; name = receiveKick(svc, 200*time.Millisecond) {
		got[name]++
	}
	for _, name := range []string{"one", "two", "three", "four"} {
		if got[name] == 0 {
			t.Errorf("wake for %q was dropped: %v", name, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("woke %v, want exactly the four endpoints kicked", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the drain outlived its context")
	}
}

// Every object an endpoint reconcile reads or waits on wakes it. A source
// that is not registered leaves a wait with nothing to end it.
func TestWatchesRegisterEverySource(t *testing.T) {
	svc := &Service{Namespace: "service"}
	if _, err := svc.Watches(Sources{Project: &fakeCache{}, Hub: fakeCluster{cache: &fakeCache{}}, Presence: &fakeCache{}, Placements: &fakeCache{}, Projects: &fakeCache{}}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"endpoints", "TLSCertificate by full name", "DNSRecordSet by full name",
		"GatewayProvisioningRequest by full name", "PropagationPolicy by full name", "MASQUEAuthorizedKey by full name", "resource bindings",
		"presence bindings", "ConnectGatewayPlacement by name", "projects", "kicks", "start",
	}
	got := slices.Clone(svc.registered)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("registered sources:\n got %q\nwant %q", got, want)
	}
}
