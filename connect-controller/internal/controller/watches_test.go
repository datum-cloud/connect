package controller

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllertest"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

// fixedManager serves the project clusters a test names. Like the Milo
// provider, it reports any other project with a plain error.
type fixedManager struct {
	mcmanager.Manager
	clients map[multicluster.ClusterName]client.Client
}

func (manager fixedManager) GetCluster(_ context.Context, name multicluster.ClusterName) (cluster.Cluster, error) {
	c, ok := manager.clients[name]
	if !ok {
		return nil, errors.New("cluster " + string(name) + " not found")
	}
	return fixedCluster{client: c}, nil
}

type fixedCluster struct {
	cluster.Cluster
	client client.Client
	cache  cache.Cache
}

func (c fixedCluster) GetClient() client.Client { return c.client }
func (c fixedCluster) GetCache() cache.Cache    { return c.cache }

// fakeCache emits the events a test feeds its informers and reads what a real
// cache would hold from a client.
type fakeCache struct {
	*informertest.FakeInformers
	reader client.Reader
}

func (c fakeCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return c.reader.List(ctx, list, opts...)
}

func (c fakeCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return c.reader.Get(ctx, key, obj, opts...)
}

var _ cache.Cache = fakeCache{}

func watchScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{connectv1alpha1.AddToScheme, bindingapi.AddToScheme, policyapi.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

// startSource starts a source on a fresh queue and waits until its handler is
// registered, so the events a test then feeds are not missed.
func startSource(t *testing.T, src source.TypedSource[mcreconcile.Request]) workqueue.TypedRateLimitingInterface[mcreconcile.Request] {
	t.Helper()
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[mcreconcile.Request]())
	t.Cleanup(queue.ShutDown)
	if err := src.Start(t.Context(), queue); err != nil {
		t.Fatal(err)
	}
	inner := src
	if lenient, ok := src.(lenientSource); ok {
		inner = lenient.TypedSource
	}
	if err := inner.(source.TypedSyncingSource[mcreconcile.Request]).WaitForSync(t.Context()); err != nil {
		t.Fatal(err)
	}
	return queue
}

// queued returns what the source has enqueued, as a set.
func queued(queue workqueue.TypedRateLimitingInterface[mcreconcile.Request]) map[mcreconcile.Request]bool {
	requests := map[mcreconcile.Request]bool{}
	for queue.Len() > 0 {
		request, _ := queue.Get()
		queue.Done(request)
		requests[request] = true
	}
	return requests
}

func requestFor(project, namespace, name string) mcreconcile.Request {
	return mcreconcile.Request{ClusterName: multicluster.ClusterName(project), Request: reconcile.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}}}
}

// externalFixture holds fake caches in the place of the endpoint controller's.
type externalFixture struct {
	watches  *ExternalWatches
	hub      *informertest.FakeInformers
	endpoint *informertest.FakeInformers
}

func newExternalFixture(t *testing.T, store client.Reader) externalFixture {
	t.Helper()
	scheme := watchScheme(t)
	fixture := externalFixture{hub: &informertest.FakeInformers{Scheme: scheme}, endpoint: &informertest.FakeInformers{Scheme: scheme}}
	fixture.watches = &ExternalWatches{ServiceProject: fakeCache{FakeInformers: fixture.endpoint, reader: store}, Namespace: "service", Hub: fakeCache{FakeInformers: fixture.hub}}
	return fixture
}

func (fixture externalFixture) endpointInformer(t *testing.T) *controllertest.FakeInformer {
	t.Helper()
	informer, err := fixture.endpoint.FakeInformerForKind(t.Context(), connectv1alpha1.GroupVersion.WithKind("ConnectEndpoint"))
	if err != nil {
		t.Fatal(err)
	}
	return informer
}

func (fixture externalFixture) hubInformer(t *testing.T) *controllertest.FakeInformer {
	t.Helper()
	informer, err := fixture.hub.FakeInformerForKind(t.Context(), bindingapi.SchemeGroupVersion.WithKind("ResourceBinding"))
	if err != nil {
		t.Fatal(err)
	}
	return informer
}

func projectsOf(manager fixedManager) clusterReader { return managerClusters(manager) }

// A change to a managed endpoint in the service project reaches the owning
// gateway at once: the gateway copies the endpoint's status to its placement
// and summarizes it, and no longer polls for it.
func TestEndpointStatusChangeUpdatesPlacementAndGateway(t *testing.T) {
	world := newDemandWorld(t)
	manager := fixedManager{clients: map[multicluster.ClusterName]client.Client{"customer": world.customer}}
	fixture := newExternalFixture(t, world.store)
	queue := startSource(t, fixture.watches.endpointGatewaySource(projectsOf(manager)))
	reconciler := &ConnectReconciler{mgr: manager, kind: "connectgateway", Endpoints: world.service}
	request := requestFor("customer", "default", "gw")
	reconcileGateway := func() reconcile.Result {
		t.Helper()
		result, err := reconciler.Reconcile(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	endpointInformer := fixture.endpointInformer(t)

	// The first reconcile reserves the endpoint; the placement waits for it.
	if result := reconcileGateway(); result.RequeueAfter != projectResync {
		t.Fatalf("requeue after %s, want the %s resync and no 5s poll", result.RequeueAfter, projectResync)
	}
	placementReady := func() (bool, bool) {
		t.Helper()
		placement := &connectv1alpha1.ConnectGatewayPlacement{}
		gateway := &connectv1alpha1.ConnectGateway{}
		if err := world.customer.Get(t.Context(), client.ObjectKeyFromObject(world.placement), placement); err != nil {
			t.Fatal(err)
		}
		if err := world.customer.Get(t.Context(), client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
			t.Fatal(err)
		}
		return meta.IsStatusConditionTrue(placement.Status.Conditions, "Ready"), meta.IsStatusConditionTrue(gateway.Status.Conditions, "Ready")
	}
	if placement, gateway := placementReady(); placement || gateway {
		t.Fatal("placement or gateway ready before the endpoint serves")
	}

	// The endpoint layer brings the endpoint to Serving on its own.
	world.sweep(2)
	world.hostname = world.endpoint().Spec.Hostname
	world.sweep(2)
	world.issue()
	world.sweep(2)
	before := world.endpoint()
	world.observe("Serving", "", nil)
	world.sweep(1)
	after := world.endpoint()
	if !endpoints.ServingReady(after, world.clock, 5*time.Minute) {
		t.Fatalf("endpoint is not serving: %+v", after.Status.Conditions)
	}
	if placement, gateway := placementReady(); placement || gateway {
		t.Fatal("the gateway changed without a trigger")
	}

	// A write that moves only a verification timestamp does not wake it.
	touched := after.DeepCopy()
	moved := metav1.NewTime(world.clock.Add(time.Hour))
	touched.Status.VerifiedAt = &moved
	for index := range touched.Status.Conditions {
		touched.Status.Conditions[index].LastTransitionTime = moved
	}
	endpointInformer.Update(after, touched)
	if got := queued(queue); len(got) != 0 {
		t.Fatalf("a timestamp-only write enqueued %v", got)
	}

	endpointInformer.Update(before, after)
	got := queued(queue)
	if len(got) != 1 || !got[request] {
		t.Fatalf("endpoint change enqueued %v, want only %v", got, request)
	}
	if result := reconcileGateway(); result.RequeueAfter != projectResync {
		t.Fatalf("requeue after %s, want the %s resync", result.RequeueAfter, projectResync)
	}
	if placement, gateway := placementReady(); !placement || !gateway {
		t.Fatalf("placement ready=%v gateway ready=%v after the endpoint change, want both", placement, gateway)
	}
}

// Only what readiness and key delivery use wakes a gateway or binding.
func TestEndpointChangedFiltersWhatReadinessIgnores(t *testing.T) {
	now := metav1.Now()
	later := metav1.NewTime(now.Add(time.Hour))
	base := &connectv1alpha1.ConnectEndpoint{Spec: connectv1alpha1.ConnectEndpointSpec{Hostname: "a.example.test", Lifecycle: "Active"}, Status: connectv1alpha1.ConnectEndpointStatus{
		Revision: 1, CertificateRevision: "one", NotAfter: &now, VerifiedAt: &now,
		Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Serving", LastTransitionTime: now}},
	}}
	for name, test := range map[string]struct {
		change func(*connectv1alpha1.ConnectEndpoint)
		want   bool
	}{
		"verification time":    {func(e *connectv1alpha1.ConnectEndpoint) { e.Status.VerifiedAt = &later }, false},
		"transition time":      {func(e *connectv1alpha1.ConnectEndpoint) { e.Status.Conditions[0].LastTransitionTime = later }, false},
		"resource version":     {func(e *connectv1alpha1.ConnectEndpoint) { e.ResourceVersion = "2" }, false},
		"condition status":     {func(e *connectv1alpha1.ConnectEndpoint) { e.Status.Conditions[0].Status = metav1.ConditionFalse }, true},
		"condition reason":     {func(e *connectv1alpha1.ConnectEndpoint) { e.Status.Conditions[0].Reason = "Draining" }, true},
		"assignment":           {func(e *connectv1alpha1.ConnectEndpoint) { e.Spec.Assignment.Cell = "cell-b" }, true},
		"hostname":             {func(e *connectv1alpha1.ConnectEndpoint) { e.Spec.Hostname = "b.example.test" }, true},
		"lifecycle":            {func(e *connectv1alpha1.ConnectEndpoint) { e.Spec.Lifecycle = "Deleting" }, true},
		"revision":             {func(e *connectv1alpha1.ConnectEndpoint) { e.Status.Revision = 2 }, true},
		"certificate revision": {func(e *connectv1alpha1.ConnectEndpoint) { e.Status.CertificateRevision = "two" }, true},
		"expiry":               {func(e *connectv1alpha1.ConnectEndpoint) { e.Status.NotAfter = &later }, true},
		"previous serving": {func(e *connectv1alpha1.ConnectEndpoint) {
			e.Status.PreviousServing = &connectv1alpha1.ServingCertificate{Revision: 1}
		}, true},
		"delivery receipts": {func(e *connectv1alpha1.ConnectEndpoint) {
			e.Status.DeliveryReceipts = []connectv1alpha1.EndpointDeliveryReceipt{{State: "Created"}}
		}, true},
		"deletion": {func(e *connectv1alpha1.ConnectEndpoint) { e.DeletionTimestamp = &later }, true},
	} {
		t.Run(name, func(t *testing.T) {
			changed := base.DeepCopy()
			test.change(changed)
			if got := endpointChanged.Update(event.TypedUpdateEvent[*connectv1alpha1.ConnectEndpoint]{ObjectOld: base, ObjectNew: changed}); got != test.want {
				t.Fatalf("update passes=%v, want %v", got, test.want)
			}
		})
	}
}

// A project this process does not engage is reported by the Milo provider with
// a plain error. Its events must not enqueue requests that retry forever.
func TestExternalSourcesSkipProjectsThatAreNotEngaged(t *testing.T) {
	world := newDemandWorld(t)
	if err := world.service.Sync(t.Context(), world.customer, "customer", world.gateway, map[string]string{"dfw": "dfw"}); err != nil {
		t.Fatal(err)
	}
	fixture := newExternalFixture(t, world.store)
	stranger := fixedManager{clients: map[multicluster.ClusterName]client.Client{}}
	endpointQueue := startSource(t, fixture.watches.endpointGatewaySource(projectsOf(stranger)))
	bindingQueue := startSource(t, fixture.watches.endpointBindingSource(projectsOf(stranger)))
	requestQueue := startSource(t, fixture.watches.hubRequestGatewaySource(projectsOf(stranger)))
	keyQueue := startSource(t, fixture.watches.hubKeyBindingSource(projectsOf(stranger)))
	fixture.endpointInformer(t).Add(world.endpoint())
	hub := fixture.hubInformer(t)
	hub.Add(hubResourceBinding("1", hubRequestKind, world.name))
	hub.Add(hubResourceBinding("1", hubKeyKind, world.name+"-0123"))
	for name, queue := range map[string]workqueue.TypedRateLimitingInterface[mcreconcile.Request]{"endpoint": endpointQueue, "binding": bindingQueue, "request": requestQueue, "key": keyQueue} {
		if got := queued(queue); len(got) != 0 {
			t.Fatalf("%s source enqueued %v for a project that is not engaged", name, got)
		}
	}
}

func hubResourceBinding(version string, kind schema.GroupVersionKind, name string) *bindingapi.ResourceBinding {
	item := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: name + "-binding", ResourceVersion: version}}
	item.Spec.Resource = bindingapi.ObjectReference{APIVersion: kind.GroupVersion().String(), Kind: kind.Kind, Namespace: endpoints.CellNamespace, Name: name}
	return item
}

// The scheduling of a gateway's hub request is read from its ResourceBinding,
// so a change there wakes the gateway that owns the endpoint. The endpoint is
// found from the fixed shape of the object's name, with one read.
func TestHubRequestSchedulingEnqueuesGateway(t *testing.T) {
	world := newDemandWorld(t)
	if err := world.service.Sync(t.Context(), world.customer, "customer", world.gateway, map[string]string{"dfw": "dfw"}); err != nil {
		t.Fatal(err)
	}
	manager := fixedManager{clients: map[multicluster.ClusterName]client.Client{"customer": world.customer}}
	fixture := newExternalFixture(t, world.store)
	queue := startSource(t, fixture.watches.hubRequestGatewaySource(projectsOf(manager)))
	informer := fixture.hubInformer(t)
	informer.Add(hubResourceBinding("1", hubKeyKind, world.name+"-0123"))
	informer.Add(hubResourceBinding("1", hubRequestKind, "other-endpoint"))
	// A name that extends the endpoint's without a "-" is another object, and
	// a request carries the endpoint's name exactly.
	informer.Add(hubResourceBinding("1", hubRequestKind, world.name+"0"))
	informer.Add(hubResourceBinding("1", hubRequestKind, world.name+"-extra"))
	if got := queued(queue); len(got) != 0 {
		t.Fatalf("a key, an unknown endpoint or a near name enqueued %v", got)
	}
	changed := hubResourceBinding("2", hubRequestKind, world.name)
	changed.Generation = 2
	informer.Update(hubResourceBinding("1", hubRequestKind, world.name), changed)
	if got, want := queued(queue), requestFor("customer", "default", "gw"); len(got) != 1 || !got[want] {
		t.Fatalf("request scheduling enqueued %v, want %v", got, want)
	}
}

// Karmada rewrites a ResourceBinding for reasons no reconciler reads; only a
// new generation, target clusters, scheduling outcome, reflected status or
// deletion passes.
func TestHubBindingChangedFilter(t *testing.T) {
	now := metav1.Now()
	later := metav1.NewTime(now.Add(time.Hour))
	base := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Generation: 1}}
	base.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionTrue, LastTransitionTime: now}}
	base.Status.AggregatedStatus = []bindingapi.AggregatedStatusItem{{ClusterName: "cell-a", Applied: true, Status: &runtime.RawExtension{Raw: []byte(`{"phase":"one"}`)}}}
	for name, test := range map[string]struct {
		change func(*bindingapi.ResourceBinding)
		want   bool
	}{
		"resource version":     {func(b *bindingapi.ResourceBinding) { b.ResourceVersion = "9" }, false},
		"labels":               {func(b *bindingapi.ResourceBinding) { b.Labels = map[string]string{"a": "b"} }, false},
		"transition time":      {func(b *bindingapi.ResourceBinding) { b.Status.Conditions[0].LastTransitionTime = later }, false},
		"generation":           {func(b *bindingapi.ResourceBinding) { b.Generation = 2 }, true},
		"clusters":             {func(b *bindingapi.ResourceBinding) { b.Spec.Clusters = []bindingapi.TargetCluster{{Name: "cell-b"}} }, true},
		"scheduling":           {func(b *bindingapi.ResourceBinding) { b.Status.Conditions[0].Status = metav1.ConditionFalse }, true},
		"scheduler generation": {func(b *bindingapi.ResourceBinding) { b.Status.SchedulerObservedGeneration = 2 }, true},
		"aggregated status": {func(b *bindingapi.ResourceBinding) {
			b.Status.AggregatedStatus[0].Status = &runtime.RawExtension{Raw: []byte(`{"phase":"two"}`)}
		}, true},
		"deletion": {func(b *bindingapi.ResourceBinding) { b.DeletionTimestamp = &later }, true},
	} {
		t.Run(name, func(t *testing.T) {
			changed := base.DeepCopy()
			test.change(changed)
			if got := hubBindingChanged.Update(event.TypedUpdateEvent[*bindingapi.ResourceBinding]{ObjectOld: base, ObjectNew: changed}); got != test.want {
				t.Fatalf("update passes=%v, want %v", got, test.want)
			}
		})
	}
}

// A change in the cell's reflected key status reaches the binding of the
// Connector whose key it describes, so the binding no longer polls for it.
func TestKeyStatusChangeUpdatesBinding(t *testing.T) {
	world := newKeyWorld(t)
	world.bind("laptop-default", "laptop")
	world.bind("phone-default", "phone")
	world.sweep(1)
	manager := fixedManager{clients: map[multicluster.ClusterName]client.Client{"customer": world.customer}}
	fixture := newExternalFixture(t, world.store)
	queue := startSource(t, fixture.watches.hubKeyBindingSource(projectsOf(manager)))
	informer := fixture.hubInformer(t)
	reconciler := &ConnectReconciler{mgr: manager, kind: "connectnetworkbinding", Endpoints: world.service}
	reconcileBinding := func(name string) reconcile.Result {
		t.Helper()
		result, err := reconciler.Reconcile(t.Context(), requestFor("customer", "default", name))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	key := world.keyNamed(laptopKey)
	world.placeKey(key, "cell-a", nil)
	if result := reconcileBinding("laptop-default"); result.RequeueAfter != notReadyRequeue {
		t.Fatalf("requeue after %s, want %s for a binding that is not Ready", result.RequeueAfter, notReadyRequeue)
	}
	if condition := readyCondition(world.getBinding("laptop-default")); condition == nil || condition.Status == metav1.ConditionTrue {
		t.Fatalf("binding Ready before the cell reports the key: %+v", condition)
	}

	// The cell reports the key Ready on its aggregated status.
	world.placeKey(key, "cell-a", galacticStatus(true, "Authorized", 4))
	reflected := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: key.GetName() + "-masqueauthorizedkey"}}
	if err := world.hubGet(reflected); err != nil {
		t.Fatal(err)
	}
	if condition := readyCondition(world.getBinding("laptop-default")); condition != nil && condition.Status == metav1.ConditionTrue {
		t.Fatal("binding changed without a trigger")
	}

	// A write of the same status wakes nothing.
	same := reflected.DeepCopy()
	same.ResourceVersion = "other"
	informer.Update(same, reflected)
	if got := queued(queue); len(got) != 0 {
		t.Fatalf("an unchanged binding enqueued %v", got)
	}
	stale := reflected.DeepCopy()
	stale.ResourceVersion = "stale"
	stale.Status.AggregatedStatus = nil
	informer.Update(stale, reflected)
	got := queued(queue)
	if want := requestFor("customer", "default", "laptop-default"); !got[want] || !got[requestFor("customer", "default", "phone-default")] || len(got) != 2 {
		t.Fatalf("key status change enqueued %v, want the bindings of the gateway", got)
	}
	result := reconcileBinding("laptop-default")
	if condition := readyCondition(world.getBinding("laptop-default")); condition == nil || condition.Status != metav1.ConditionTrue || condition.Reason != "Authorized" {
		t.Fatalf("binding after the key status change: %+v", condition)
	}
	if result.RequeueAfter != demandBindingResync {
		t.Fatalf("a Ready binding requeues after %s, want %s", result.RequeueAfter, demandBindingResync)
	}
}

func (world *keyWorld) getBinding(name string) *connectv1alpha1.ConnectNetworkBinding {
	world.t.Helper()
	binding := &connectv1alpha1.ConnectNetworkBinding{}
	if err := world.customer.Get(world.ctx, client.ObjectKey{Namespace: "default", Name: name}, binding); err != nil {
		world.t.Fatal(err)
	}
	return binding
}

// A change to a hub child the consumer placement projected reaches its source
// placement, found by the UID in the child's label.
func TestHubChildChangeEnqueuesSourcePlacement(t *testing.T) {
	const projectName = "example-project"
	settings := ConsumerPlacement{Enabled: true, Project: projectName, SourceNamespace: "default", Gateway: "example-gateway", Location: "example-location", Member: "example-member", Domain: "example.test"}
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: settings.Gateway, UID: "gateway-uid"}}
	source := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: placementName(settings.Gateway, settings.Location), UID: "source-uid"}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: gateway.Name, LocationRef: settings.Location}}
	scheme := watchScheme(t)
	project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gateway, source).Build()
	manager := fixedManager{clients: map[multicluster.ClusterName]client.Client{projectName: project}}
	hub := &informertest.FakeInformers{Scheme: scheme}
	children := settings.children(projectName, source)
	placementChild := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Namespace: projectionNamespace, Name: children[0].GetName(), Labels: map[string]string{projectionUID: "source-uid"}, ResourceVersion: "1"}}
	policyChild := &policyapi.PropagationPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: projectionNamespace, Name: children[1].GetName(), Labels: map[string]string{projectionUID: "source-uid"}, ResourceVersion: "1"}}
	for _, check := range []struct {
		name  string
		kind  schema.GroupVersionKind
		child client.Object
	}{
		{"placement", connectv1alpha1.GroupVersion.WithKind("ConnectGatewayPlacement"), placementChild},
		{"policy", policyapi.SchemeGroupVersion.WithKind("PropagationPolicy"), policyChild},
	} {
		t.Run(check.name, func(t *testing.T) {
			queue := startSource(t, settings.hubChildSource(hub, check.child.DeepCopyObject().(client.Object), managerClusters(manager)))
			informer, err := hub.FakeInformerForKind(t.Context(), check.kind)
			if err != nil {
				t.Fatal(err)
			}
			changed := check.child.DeepCopyObject().(client.Object)
			changed.SetResourceVersion("2")
			informer.Update(check.child, changed)
			if got, want := queued(queue), requestFor(projectName, "default", source.Name); len(got) != 1 || !got[want] {
				t.Fatalf("hub %s change enqueued %v, want %v", check.name, got, want)
			}

			// A child of another source, or a resync, wakes nothing.
			stranger := changed.DeepCopyObject().(client.Object)
			stranger.SetName("other-child")
			stranger.SetLabels(map[string]string{projectionUID: "other-source"})
			informer.Add(stranger)
			informer.Update(changed, changed.DeepCopyObject().(client.Object))
			if got := queued(queue); len(got) != 0 {
				t.Fatalf("hub %s of another source or a resync enqueued %v", check.name, got)
			}
		})
	}
}

// A source that cannot start, or whose cache never syncs, must not stop its
// controller or the manager: it hides the sync wait and swallows a start
// error.
func TestExternalSourcesAreLenient(t *testing.T) {
	world := newDemandWorld(t)
	manager := fixedManager{clients: map[multicluster.ClusterName]client.Client{}}
	fixture := newExternalFixture(t, world.store)
	settings := ConsumerPlacement{Project: "example-project"}
	for name, src := range map[string]source.TypedSource[mcreconcile.Request]{
		"endpoint to gateway": fixture.watches.endpointGatewaySource(projectsOf(manager)),
		"endpoint to binding": fixture.watches.endpointBindingSource(projectsOf(manager)),
		"hub request":         fixture.watches.hubRequestGatewaySource(projectsOf(manager)),
		"hub key":             fixture.watches.hubKeyBindingSource(projectsOf(manager)),
		"hub child":           settings.hubChildSource(fixture.hub, &connectv1alpha1.ConnectGatewayPlacement{}, projectsOf(manager)),
	} {
		if _, syncing := src.(source.TypedSyncingSource[mcreconcile.Request]); syncing {
			t.Errorf("%s waits for its cache to sync, so a missing permission would stop the controller", name)
		}
	}
	for _, input := range append(gatewayInputWatches(), bindingInputWatches(true)...) {
		src, engage, err := input.multicluster().ForCluster("customer", fixedCluster{client: world.customer, cache: &informertest.FakeInformers{Scheme: watchScheme(t)}})
		if err != nil || !engage {
			t.Fatalf("%s: engage=%v err=%v", input.name, engage, err)
		}
		if _, syncing := src.(source.TypedSyncingSource[mcreconcile.Request]); syncing {
			t.Errorf("%s waits for its cache to sync in each project", input.name)
		}
	}
	failing := lenientSource{failingSource{}}
	if err := failing.Start(t.Context(), nil); err != nil {
		t.Fatalf("a source that fails to start stopped its controller: %v", err)
	}
}

type failingSource struct{}

func (failingSource) Start(context.Context, workqueue.TypedRateLimitingInterface[mcreconcile.Request]) error {
	return errors.New("no kind match")
}

// inputEvents runs the real wiring of a project-cluster watch: the source as
// the controller engages it in a project, with its predicates and handler, on
// a fake cache. It returns the bindings or gateways the events enqueue.
type inputEvents struct {
	t        *testing.T
	input    inputWatch
	informer *controllertest.FakeInformer
	queue    workqueue.TypedRateLimitingInterface[mcreconcile.Request]
}

func watchInput(t *testing.T, input inputWatch, project client.Client) inputEvents {
	t.Helper()
	informers := &informertest.FakeInformers{Scheme: watchScheme(t)}
	src, engage, err := input.multicluster().ForCluster("customer", fixedCluster{client: project, cache: informers})
	if err != nil || !engage {
		t.Fatalf("%s: engage=%v err=%v", input.name, engage, err)
	}
	queue := startSource(t, src)
	informer, err := informers.FakeInformerFor(t.Context(), input.obj.DeepCopyObject().(client.Object))
	if err != nil {
		t.Fatal(err)
	}
	return inputEvents{t: t, input: input, informer: informer, queue: queue}
}

func (events inputEvents) names() map[string]bool {
	names := map[string]bool{}
	for request := range queued(events.queue) {
		if request.ClusterName != "customer" {
			events.t.Fatalf("%s enqueued %v for another cluster", events.input.name, request)
		}
		names[request.Name] = true
	}
	return names
}

func inputNamed(t *testing.T, demand bool, name string) inputWatch {
	t.Helper()
	for _, input := range append(gatewayInputWatches(), bindingInputWatches(demand)...) {
		if input.name == name {
			return input
		}
	}
	t.Fatalf("no input watch %q (demand=%v)", name, demand)
	return inputWatch{}
}

func sameNames(t *testing.T, context string, got map[string]bool, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s enqueued %v, want %v", context, got, want)
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("%s enqueued %v, want %v", context, got, want)
		}
	}
}

// bindingFixture is a project with three gateways on three Networks and the
// bindings of their Connectors.
func bindingFixture(t *testing.T) client.Client {
	t.Helper()
	gateway := func(name, network string) *connectv1alpha1.ConnectGateway {
		return &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract, NetworkRef: network}}
	}
	binding := func(name, gateway, connector, network string) *connectv1alpha1.ConnectNetworkBinding {
		return &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: gateway, ConnectorRef: connector, NetworkRef: network}}
	}
	legacy := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-legacy"}}
	return fake.NewClientBuilder().WithScheme(watchScheme(t)).WithObjects(
		gateway("gw-one", "net-one"), gateway("gw-two", "net-two"), gateway("gw-three", ""), legacy,
		binding("a", "gw-one", "laptop", ""), binding("b", "gw-two", "laptop", ""), binding("c", "gw-one", "phone", ""),
		binding("d", "gw-two", "phone", "net-two"), binding("e", "gw-three", "lonely", "net-three"),
	).Build()
}

// Each project object a binding is resolved from wakes the bindings that read
// it, and only those.
func TestBindingInputWatchesWakeTheBindingsThatReadThem(t *testing.T) {
	project := bindingFixture(t)
	placement := &connectv1alpha1.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-one-dfw"}, Spec: connectv1alpha1.ConnectGatewayPlacementSpec{GatewayRef: "gw-one"}}
	gateway := &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-two"}}
	connector := func(name string) *connectv1alpha1.Connector {
		return &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}}
	}
	network := func(name string) *unstructured.Unstructured {
		obj := networkObject()
		obj.SetNamespace("default")
		obj.SetName(name)
		return obj
	}
	for _, test := range []struct {
		input string
		obj   client.Object
		want  []string
	}{
		{"placement", placement, []string{"a", "c"}},
		{"gateway", gateway, []string{"b", "d"}},
		// A Connector's DNS-owner choice depends on its siblings: laptop's
		// bindings are on gw-one and gw-two, and their other Connectors' too.
		{"connector", connector("laptop"), []string{"a", "b", "c", "d"}},
		{"connector", connector("lonely"), []string{"e"}},
		{"connector", connector("unbound"), nil},
		{"policy", &connectv1alpha1.ConnectConnectionPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "allow"}}, []string{"a", "b", "c", "d", "e"}},
		// A new binding learns its Network's prefix from the Network.
		{"network", network("net-one"), []string{"a", "c"}},
		{"network", network("net-two"), []string{"b", "d"}},
		{"network", network("net-three"), []string{"e"}},
		{"network", network("net-unused"), nil},
	} {
		t.Run(test.input+"/"+test.obj.GetName(), func(t *testing.T) {
			events := watchInput(t, inputNamed(t, true, test.input), project)
			events.informer.Add(test.obj)
			sameNames(t, test.input+" "+test.obj.GetName(), events.names(), test.want...)
		})
	}
}

func contextObject(network string, dns any) *unstructured.Unstructured {
	obj := networkContextObject()
	obj.SetNamespace("default")
	obj.SetName("net-two-dfw")
	obj.Object["spec"] = map[string]any{"network": map[string]any{"name": network}, "dns": dns}
	return obj
}

// A NetworkContext wakes the bindings of its Network only when what a
// resolver is derived from changes: the Network it names and its DNS.
func TestNetworkContextWatchFollowsResolverInputs(t *testing.T) {
	project := bindingFixture(t)
	events := watchInput(t, inputNamed(t, true, "networkcontext"), project)
	base := contextObject("net-two", map[string]any{"resolver": "one"})
	events.informer.Add(base)
	sameNames(t, "a new context", events.names(), "b", "d")

	status := base.DeepCopy()
	status.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready"}}}
	status.SetResourceVersion("2")
	events.informer.Update(base, status)
	sameNames(t, "a status-only change", events.names())

	dns := contextObject("net-two", map[string]any{"resolver": "two"})
	events.informer.Update(base, dns)
	sameNames(t, "a DNS change", events.names(), "b", "d")

	moved := contextObject("net-one", map[string]any{"resolver": "one"})
	events.informer.Update(base, moved)
	// Both the Network it left and the one it joined follow.
	sameNames(t, "a change of Network", events.names(), "a", "b", "c", "d")
}

func claimObject(owner string, managed bool) *unstructured.Unstructured {
	claim := ipClaimObject()
	claim.SetNamespace("default")
	claim.SetName("connect-client-0123")
	if managed {
		claim.SetLabels(map[string]string{demandAddressGatewayLabel: "gateway-uid"})
	}
	claim.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(&connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: owner, UID: "gateway-uid"}}, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))})
	claim.Object["spec"] = map[string]any{"className": demandAddressClass}
	return claim
}

// An IPClaim wakes only the bindings of the gateway that owns it, and only
// when it is one Connect made and its spec or status changed.
func TestIPClaimWatchFollowsConnectClaims(t *testing.T) {
	project := bindingFixture(t)
	events := watchInput(t, inputNamed(t, true, "ipclaim"), project)
	events.informer.Add(claimObject("gw-one", false))
	sameNames(t, "another writer's claim", events.names())
	managed := claimObject("gw-one", true)
	events.informer.Add(managed)
	sameNames(t, "a claim of gw-one", events.names(), "a", "c")

	renamed := managed.DeepCopy()
	renamed.SetResourceVersion("2")
	renamed.SetAnnotations(map[string]string{"example.test/note": "x"})
	events.informer.Update(managed, renamed)
	sameNames(t, "a metadata-only change", events.names())

	bound := managed.DeepCopy()
	bound.Object["status"] = map[string]any{"phase": "Bound"}
	events.informer.Update(managed, bound)
	sameNames(t, "the claim binding", events.names(), "a", "c")
	events.informer.Delete(bound)
	sameNames(t, "the claim going", events.names(), "a", "c")

	// The IPClaim and NetworkContext watches belong to demand mode.
	for _, input := range bindingInputWatches(false) {
		if input.name == "ipclaim" || input.name == "networkcontext" {
			t.Fatalf("%s is watched without demand mode", input.name)
		}
	}
}

func locationObjectNamed(name string, labels map[string]string, ready string) *unstructured.Unstructured {
	location := locationObject()
	location.SetName(name)
	location.SetLabels(labels)
	location.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": ready}}}
	return location
}

// A Location wakes every managed gateway of the project, on its creation,
// removal, and the changes a gateway's selector follows.
func TestLocationWatchWakesManagedGateways(t *testing.T) {
	project := bindingFixture(t)
	events := watchInput(t, inputNamed(t, true, "location"), project)
	base := locationObjectNamed("dfw", map[string]string{"region": "dfw"}, "False")
	events.informer.Add(base)
	sameNames(t, "a new Location", events.names(), "gw-one", "gw-two", "gw-three")
	events.informer.Delete(base)
	sameNames(t, "a removed Location", events.names(), "gw-one", "gw-two", "gw-three")

	touched := base.DeepCopy()
	touched.SetResourceVersion("2")
	touched.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "example"}})
	events.informer.Update(base, touched)
	sameNames(t, "a metadata-only change", events.names())
	ready := locationObjectNamed("dfw", map[string]string{"region": "dfw"}, "True")
	events.informer.Update(base, ready)
	sameNames(t, "a Location becoming Ready", events.names(), "gw-one", "gw-two", "gw-three")
	relabeled := locationObjectNamed("dfw", map[string]string{"region": "ord"}, "False")
	events.informer.Update(base, relabeled)
	sameNames(t, "a relabeled Location", events.names(), "gw-one", "gw-two", "gw-three")
}

// TestRequeueIntervals pins the intervals the watches lean on, so a change to
// one is a deliberate change to how long a missed event can go unnoticed.
func TestRequeueIntervals(t *testing.T) {
	for name, test := range map[string]struct{ got, want time.Duration }{
		"project resync":        {projectResync, 5 * time.Minute},
		"demand binding resync": {demandBindingResync, 2 * time.Minute},
		"not Ready requeue":     {notReadyRequeue, 15 * time.Second},
		"legacy gateway":        {legacyGatewayRequeue, 5 * time.Second},
	} {
		if test.got != test.want {
			t.Errorf("%s is %s, want %s", name, test.got, test.want)
		}
	}
}

func TestBindingRequeue(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	binding := func(status metav1.ConditionStatus, reason string, transitioned time.Time) *connectv1alpha1.ConnectNetworkBinding {
		item := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(now.Add(-time.Hour))}}
		if reason != "" {
			item.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: status, Reason: reason, LastTransitionTime: metav1.NewTime(transitioned)}}
		}
		return item
	}
	for name, test := range map[string]struct {
		binding *connectv1alpha1.ConnectNetworkBinding
		demand  bool
		want    time.Duration
	}{
		"new binding":                 {binding(metav1.ConditionFalse, "", now), false, notReadyRequeue},
		"not Ready":                   {binding(metav1.ConditionFalse, "NetworkNotReady", now), false, notReadyRequeue},
		"Ready":                       {binding(metav1.ConditionTrue, "Resolved", now), false, projectResync},
		"demand not Ready":            {binding(metav1.ConditionFalse, "AddressPending", now), true, notReadyRequeue},
		"demand Ready":                {binding(metav1.ConditionTrue, "Authorized", now), true, demandBindingResync},
		"key pending, deadline far":   {binding(metav1.ConditionFalse, endpoints.ReasonAuthorizationPending, now.Add(-time.Minute)), true, notReadyRequeue},
		"key pending, deadline soon":  {binding(metav1.ConditionFalse, endpoints.ReasonAuthorizationPending, now.Add(-endpoints.KeyPendingDeadline+4*time.Second)), true, 5 * time.Second},
		"key pending, deadline past":  {binding(metav1.ConditionFalse, endpoints.ReasonAuthorizationPending, now.Add(-endpoints.KeyPendingDeadline-time.Second)), true, notReadyRequeue},
		"stalled":                     {binding(metav1.ConditionFalse, endpoints.ReasonAuthorizationStalled, now.Add(-endpoints.KeyPendingDeadline)), true, notReadyRequeue},
		"pending but not demand mode": {binding(metav1.ConditionFalse, endpoints.ReasonAuthorizationPending, now.Add(-endpoints.KeyPendingDeadline+4*time.Second)), false, notReadyRequeue},
	} {
		t.Run(name, func(t *testing.T) {
			if got := bindingRequeue(test.binding, now, test.demand); got != test.want {
				t.Fatalf("requeue after %s, want %s", got, test.want)
			}
		})
	}

	// A binding waiting for the Location it prefers looks again as its grace
	// ends, and not before it needs to.
	waiting := binding(metav1.ConditionFalse, "NoReadyPlacement", now)
	waiting.Spec.PreferredLocation = "example-location"
	waiting.CreationTimestamp = metav1.NewTime(now.Add(-demandPreferredGrace + 3*time.Second))
	if got, want := bindingRequeue(waiting, now, true), 4*time.Second; got != want {
		t.Fatalf("waiting binding requeues after %s, want the end of its grace, %s", got, want)
	}
	waiting.CreationTimestamp = metav1.NewTime(now.Add(-demandPreferredGrace + time.Minute))
	if got := bindingRequeue(waiting, now, true); got != notReadyRequeue {
		t.Fatalf("binding early in its grace requeues after %s, want %s", got, notReadyRequeue)
	}
}

// wakeLog counts the reconciles of the endpoint controller by endpoint name.
type wakeLog struct {
	mu    sync.Mutex
	count map[string]int
}

func (w *wakeLog) snapshot() map[string]int {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[string]int{}
	for name, n := range w.count {
		out[name] = n
	}
	return out
}

// observeEndpointWakes runs the endpoint controller's real wakeups against
// two endpoints, one on each of two gateways, and returns a count of their
// reconciles once the first resync has settled.
func observeEndpointWakes(t *testing.T, svc *endpoints.Service) *wakeLog {
	t.Helper()
	member := func(name, gateway string) connectv1alpha1.ConnectEndpoint {
		return connectv1alpha1.ConnectEndpoint{ObjectMeta: metav1.ObjectMeta{Namespace: "service", Name: name}, Spec: connectv1alpha1.ConnectEndpointSpec{CustomerProject: "customer", GatewayNamespace: "default", GatewayName: gateway}}
	}
	project := &endpointCache{endpoints: []connectv1alpha1.ConnectEndpoint{member("ce-mine", "gw"), member("ce-other", "other")}}
	sources, err := svc.Watches(endpoints.Sources{Project: project})
	if err != nil {
		t.Fatal(err)
	}
	log := &wakeLog{count: map[string]int{}}
	skip := true
	c, err := controller.NewUnmanaged(t.Name(), controller.Options{SkipNameValidation: &skip, Reconciler: reconcile.Func(func(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
		log.mu.Lock()
		log.count[req.Name]++
		log.mu.Unlock()
		return reconcile.Result{}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range sources {
		if err := c.Watch(src); err != nil {
			t.Fatal(err)
		}
	}
	go func() { _ = c.Start(t.Context()) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if counts := log.snapshot(); counts["ce-mine"] > 0 && counts["ce-other"] > 0 {
			return log
		}
		if time.Now().After(deadline) {
			t.Fatal("the endpoint controller never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (w *wakeLog) expectWoken(t *testing.T, context string, before map[string]int, endpoint string, others ...bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if now := w.snapshot(); now[endpoint] > before[endpoint] {
			if other := map[string]string{"ce-mine": "ce-other", "ce-other": "ce-mine"}[endpoint]; len(others) == 0 && now[other] != before[other] {
				t.Fatalf("%s: the endpoint of another gateway was woken too", context)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s: the endpoint %s was not woken", context, endpoint)
}

// Revoking a key must not wait for the endpoint resync: removing a binding,
// and deleting or changing a Connector, wake the endpoints of the gateways
// they affect at once.
func TestBindingAndConnectorChangesWakeTheirGatewaysEndpoints(t *testing.T) {
	svc := &endpoints.Service{Namespace: "service", ResyncPeriod: time.Hour, Demand: &endpoints.KubernetesDriver{}}
	wakes := observeEndpointWakes(t, svc)
	gateway := func(name string) *connectv1alpha1.ConnectGateway {
		return &connectv1alpha1.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name}, Spec: connectv1alpha1.ConnectGatewaySpec{ContractVersion: managedGatewayContract}}
	}
	binding := &connectv1alpha1.ConnectNetworkBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "laptop-gw"}, Spec: connectv1alpha1.ConnectNetworkBindingSpec{GatewayRef: "gw", ConnectorRef: "laptop"}}
	reconcileOf := func(kind string, c client.Client, name string) {
		t.Helper()
		r := &ConnectReconciler{Endpoints: svc, kind: kind, classClient: testClient(t).Build(), mgr: customerManager{cluster: customerCluster{client: c}}}
		// The outcome of the reconcile itself is not the subject.
		_, _ = r.Reconcile(t.Context(), mcreconcile.Request{ClusterName: "customer", Request: reconcile.Request{NamespacedName: client.ObjectKey{Namespace: "default", Name: name}}})
	}

	before := wakes.snapshot()
	reconcileOf("connectnetworkbinding", testClient(t, gateway("gw"), gateway("other")).Build(), "laptop-gw")
	// A removed binding's gateway is no longer known, so every gateway of
	// the namespace is woken.
	wakes.expectWoken(t, "a removed binding wakes its namespace's gateways", before, "ce-mine", true)
	wakes.expectWoken(t, "a removed binding wakes its namespace's gateways", before, "ce-other", true)

	before = wakes.snapshot()
	reconcileOf("connectnetworkbinding", testClient(t, gateway("gw"), gateway("other"), binding).Build(), "laptop-gw")
	wakes.expectWoken(t, "a binding wakes its gateway", before, "ce-mine")

	before = wakes.snapshot()
	reconcileOf("connector", testClient(t, gateway("gw"), gateway("other"), binding).Build(), "laptop")
	wakes.expectWoken(t, "a deleted Connector wakes the gateways of its bindings", before, "ce-mine")

	connector := &connectv1alpha1.Connector{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "laptop"}, Spec: connectv1alpha1.ConnectorSpec{ClassRef: "masque"}}
	before = wakes.snapshot()
	reconcileOf("connector", testClient(t, gateway("gw"), gateway("other"), binding, connector).Build(), "laptop")
	wakes.expectWoken(t, "a Connector that is not Ready wakes the gateways of its bindings", before, "ce-mine")
}
