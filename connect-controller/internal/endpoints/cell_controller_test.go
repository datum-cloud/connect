package endpoints

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// clientInformers is a cache that serves informers backed by a client's list
// and watch, the way a cache does for a cluster. Only GetInformer is real.
type clientInformers struct {
	cache.Cache
	t        *testing.T
	client   client.WithWatch
	mu       sync.Mutex
	informed []toolscache.SharedIndexInformer
	names    []string
}

// kinds lists the kinds informers were started for.
func (s *clientInformers) kinds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.names...)
}

// WaitForCacheSync waits for every informer handed out so far.
func (s *clientInformers) WaitForCacheSync(ctx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, informer := range s.informed {
		if !toolscache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
			return false
		}
	}
	return true
}

func (s *clientInformers) GetInformer(ctx context.Context, obj client.Object, _ ...cache.InformerGetOption) (cache.Informer, error) {
	// Not apiutil.GVKForObject: the fake client registers kinds on the scheme
	// as it serves them, which races with a scheme lookup.
	gvk := obj.GetObjectKind().GroupVersionKind()
	if _, typed := obj.(*corev1.Secret); typed {
		gvk = corev1.SchemeGroupVersion.WithKind("Secret")
	}
	newList := func() client.ObjectList {
		if _, typed := obj.(*unstructured.Unstructured); typed {
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
			return list
		}
		return &corev1.SecretList{} // the only typed kind the controller watches
	}
	informer := toolscache.NewSharedIndexInformer(listWatch{&toolscache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, _ metav1.ListOptions) (runtime.Object, error) {
			list := newList()
			return list, s.client.List(ctx, list, client.InNamespace(CellNamespace))
		},
		WatchFuncWithContext: func(ctx context.Context, _ metav1.ListOptions) (watch.Interface, error) {
			return s.client.Watch(ctx, newList(), client.InNamespace(CellNamespace))
		},
	}}, obj, 0, toolscache.Indexers{})
	s.mu.Lock()
	s.names = append(s.names, gvk.Kind)
	s.informed = append(s.informed, informer)
	s.mu.Unlock()
	go informer.RunWithContext(s.t.Context())
	return informer, nil
}

// listWatch tells the reflector the fake client cannot stream an initial list.
type listWatch struct{ *toolscache.ListWatch }

func (listWatch) IsWatchListSemanticsUnSupported() bool { return true }

// roundCounter counts the rounds a controller runs and notes any overlap.
type roundCounter struct {
	reconcile.Reconciler
	runs, active, overlapped atomic.Int32
	hold                     time.Duration
	ran                      chan struct{}
}

func (c *roundCounter) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	if c.active.Add(1) > 1 {
		c.overlapped.Add(1)
	}
	defer c.active.Add(-1)
	time.Sleep(c.hold)
	result, err := c.Reconciler.Reconcile(ctx, request)
	c.runs.Add(1)
	c.ran <- struct{}{}
	return result, err
}

func (c *roundCounter) waitRound(t *testing.T, within time.Duration) {
	t.Helper()
	select {
	case <-c.ran:
	case <-time.After(within):
		t.Fatalf("no round within %s after %d runs", within, c.runs.Load())
	}
}

func (c *roundCounter) settle() {
	time.Sleep(300 * time.Millisecond)
	for len(c.ran) > 0 {
		<-c.ran
	}
}

// startCellController runs the agent's controller, wired the way
// SetupWithManager wires it, on informers over cell, and waits until its
// startup round and the informers' first announcements have passed.
func startCellController(t *testing.T, cell client.Client, reader client.Reader, config Capacity, informers *clientInformers, debounce, hold time.Duration) *roundCounter {
	t.Helper()
	reconciler := &CellReconciler{Client: cell, Reader: reader, Config: config}
	counter := &roundCounter{Reconciler: reconciler, hold: hold, ran: make(chan struct{}, 1000)}
	cellController, err := controller.NewUnmanaged("cell-agent", controller.Options{Reconciler: counter, MaxConcurrentReconciles: 1, SkipNameValidation: ptr.To(true)})
	if err != nil {
		t.Fatal(err)
	}
	if err := cellController.Watch(startup); err != nil {
		t.Fatal(err)
	}
	for _, watch := range cellWatches() {
		if err := cellController.Watch(source.Kind(informers, watch.object, cellHandler(debounce), watch.predicate())); err != nil {
			t.Fatal(err)
		}
	}
	var done sync.WaitGroup
	done.Add(1)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		defer done.Done()
		if err := cellController.Start(ctx); err != nil && ctx.Err() == nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		done.Wait()
	})
	counter.waitRound(t, 5*time.Second)
	counter.settle()
	return counter
}

func (f *agentFixture) startController(t *testing.T) *roundCounter {
	return startCellController(t, f.cell, f.cell, f.config, &clientInformers{t: t, client: f.cell.(client.WithWatch)}, 20*time.Millisecond, 0)
}

func (f *agentFixture) startControllerOn(t *testing.T, informers *clientInformers) *roundCounter {
	return startCellController(t, f.cell, f.cell, f.config, informers, 20*time.Millisecond, 0)
}

func (f *agentFixture) waitStatus(t *testing.T, name string, ready func(map[string]any) bool) {
	t.Helper()
	request := object(demandGVK, CellNamespace, name)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.get(request)
		status, _ := request.Object["status"].(map[string]any)
		if ready(status) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("request %s status never reached the expected state, last: %v", name, request.Object["status"])
}

func TestNewRequestStartsARoundWithoutWaitingForResync(t *testing.T) {
	f := newAgentFixture(t, false)
	f.startController(t)
	request := f.addServedRequest(7, "new.example.test")
	f.waitStatus(t, request.GetName(), func(status map[string]any) bool { return status["observedRequestUID"] == "member-request-7" })
}

// TestCertificateSecretArrivingLaterStartsARound: nothing but the Secret
// watch can find a Secret that lands after its request, since a round that
// finds it missing plans no retry.
func TestCertificateSecretArrivingLaterStartsARound(t *testing.T) {
	f := newAgentFixture(t, false)
	secret, digest := tlsFixture(t, "placed.example.test", f.now)
	request := object(demandGVK, CellNamespace, "ce-b123456789012345678901234567890123456789")
	request.SetUID("placed-request")
	request.SetGeneration(1)
	request.SetCreationTimestamp(metav1.NewTime(f.now.Add(-time.Minute)))
	request.Object["spec"] = map[string]any{"location": f.config.Metro, "hostname": "placed.example.test", "revision": int64(1), "certificateRef": map[string]any{"name": DemandSecretName(request.GetName(), digest), "revision": digest}}
	if err := f.cell.Create(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	f.startController(t)
	f.waitStatus(t, request.GetName(), func(status map[string]any) bool { return status["reason"] == ReasonCertificateMissing })

	secret.Name, secret.Namespace = DemandSecretName(request.GetName(), digest), CellNamespace
	secret.Annotations = map[string]string{certificateRevisionAnnotation: digest}
	if err := f.cell.Create(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	f.waitStatus(t, request.GetName(), func(status map[string]any) bool {
		reason, _ := status["reason"].(string)
		return reason != "" && reason != ReasonCertificateMissing
	})
}

func TestOtherSecretsDoNotStartARound(t *testing.T) {
	f := newAgentFixture(t, false)
	counter := f.startController(t)
	other := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: CellNamespace, Name: "unrelated"}}
	if err := f.cell.Create(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	select {
	case <-counter.ran:
		t.Fatal("a Secret that is no request's certificate started a round")
	case <-time.After(400 * time.Millisecond):
	}
}

func TestSecretInformerIsStartedForTheWatchedSecrets(t *testing.T) {
	f := newAgentFixture(t, false)
	informers := &clientInformers{t: t, client: f.cell.(client.WithWatch)}
	f.startControllerOn(t, informers)
	if !slices.Contains(informers.kinds(), "Secret") || len(informers.kinds()) != len(cellWatches()) {
		t.Fatalf("informers = %v", informers.kinds())
	}
}

func TestSecretEventsMapToTheRequestThatNamesThem(t *testing.T) {
	request := "ce-" + strings.Repeat("a", 40)
	revision := strings.Repeat("b", 64)
	for name, want := range map[string]string{
		DemandSecretName(request, revision):                       request,
		DemandSecretName("ce-"+strings.Repeat("0", 40), revision): "ce-" + strings.Repeat("0", 40),
		"unrelated":                             "",
		request:                                 "",
		request + "-" + strings.Repeat("b", 63): "",
		request + "-" + strings.Repeat("B", 64): "",
		"ce-short-" + revision:                  "",
		"x" + request + "-" + revision:          "",
	} {
		got, ok := secretRequest(name)
		if got != want || ok != (want != "") {
			t.Errorf("secretRequest(%q) = %q, %t; want %q", name, got, ok, want)
		}
	}

	var watch cellWatch
	for _, candidate := range cellWatches() {
		if candidate.name == "Secret" {
			watch = candidate
		}
	}
	predicate := watch.predicate()
	named := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: CellNamespace, Name: DemandSecretName(request, revision), Annotations: map[string]string{certificateRevisionAnnotation: revision}}, Data: map[string][]byte{"tls.crt": []byte("a")}}
	unrelated := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: CellNamespace, Name: "unrelated"}}
	if !predicate.Create(event.CreateEvent{Object: named}) || !predicate.Delete(event.DeleteEvent{Object: named}) {
		t.Fatal("a certificate Secret created or deleted did not count")
	}
	if predicate.Create(event.CreateEvent{Object: unrelated}) || predicate.Delete(event.DeleteEvent{Object: unrelated}) || predicate.Update(event.UpdateEvent{ObjectOld: unrelated, ObjectNew: unrelated}) {
		t.Fatal("an unrelated Secret counted")
	}
	touched := named.DeepCopy()
	touched.Labels = map[string]string{"x": "y"}
	touched.ResourceVersion = "2"
	if predicate.Update(event.UpdateEvent{ObjectOld: named, ObjectNew: touched}) {
		t.Fatal("an update that left the certificate alone counted")
	}
	changed := named.DeepCopy()
	changed.Data = map[string][]byte{"tls.crt": []byte("b")}
	if !predicate.Update(event.UpdateEvent{ObjectOld: named, ObjectNew: changed}) {
		t.Fatal("changed certificate data did not count")
	}
	deleting := named.DeepCopy()
	now := metav1.Now()
	deleting.DeletionTimestamp = &now
	if !predicate.Update(event.UpdateEvent{ObjectOld: named, ObjectNew: deleting}) {
		t.Fatal("a deleting Secret did not count")
	}
}

func TestSecretCacheHoldsOnlyDeliveredSecrets(t *testing.T) {
	options := CellCacheOptions()
	if len(options.DefaultNamespaces) != 1 {
		t.Fatalf("namespaces: %v", options.DefaultNamespaces)
	}
	if _, ok := options.DefaultNamespaces[CellNamespace]; !ok {
		t.Fatalf("namespaces: %v", options.DefaultNamespaces)
	}
	var selector labels.Selector
	for object, by := range options.ByObject {
		if _, secret := object.(*corev1.Secret); secret {
			config, ok := by.Namespaces[CellNamespace]
			if !ok || len(by.Namespaces) != 1 {
				t.Fatalf("Secret namespaces: %v", by.Namespaces)
			}
			selector = config.LabelSelector
		}
	}
	if selector == nil {
		t.Fatal("Secrets are cached without a label selector")
	}
	if !selector.Matches(labels.Set{DeliveredSecretLabel: "work-id"}) || selector.Matches(labels.Set{"app": "other"}) || selector.Matches(labels.Set{}) {
		t.Fatalf("selector %s", selector)
	}
}

func TestEdgeInstanceChangeStartsARound(t *testing.T) {
	f := newAgentFixture(t, false)
	counter := f.startController(t)
	instance := object(edgeInstanceGVK, CellNamespace, "ei-pod-new")
	instance.SetUID("instance-new")
	instance.Object["spec"] = map[string]any{"providerRef": map[string]any{"name": "shared"}, "podUID": "pod-new"}
	if err := f.cell.Create(t.Context(), instance); err != nil {
		t.Fatal(err)
	}
	counter.waitRound(t, 2*time.Second)
}

func TestBurstIsHeldForTheDebounceWindow(t *testing.T) {
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
	defer queue.ShutDown()
	events := cellHandler(100 * time.Millisecond)
	for range 20 {
		events.Create(t.Context(), event.CreateEvent{Object: f20()}, queue)
	}
	if queue.Len() != 0 {
		t.Fatal("a change started a round before the debounce window passed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for queue.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if queue.Len() != 1 {
		t.Fatalf("queue holds %d items after the window, want 1", queue.Len())
	}
}

func f20() client.Object { return object(demandGVK, CellNamespace, "ce-x") }

func TestBurstOfChangesRunsOneRound(t *testing.T) {
	f := newAgentFixture(t, false)
	counter := startCellController(t, f.cell, f.cell, f.config, &clientInformers{t: t, client: f.cell.(client.WithWatch)}, 150*time.Millisecond, 0)
	for index := range 20 {
		f.addServedRequest(100+index, "burst.example.test")
		time.Sleep(2 * time.Millisecond)
	}
	counter.waitRound(t, 3*time.Second)
	time.Sleep(500 * time.Millisecond)
	// The agent's own writes may announce one more round; twenty rounds, or
	// two at once, would mean the burst did not coalesce.
	if runs := counter.runs.Load(); runs > 3 || counter.overlapped.Load() != 0 {
		t.Fatalf("20 new requests ran %d rounds (%d overlapping) after the startup round", runs-1, counter.overlapped.Load())
	}
}

func TestChangeDuringARoundRunsAnotherAfterIt(t *testing.T) {
	f := newAgentFixture(t, false)
	counter := startCellController(t, f.cell, f.cell, f.config, &clientInformers{t: t, client: f.cell.(client.WithWatch)}, 10*time.Millisecond, 200*time.Millisecond)
	f.addServedRequest(200, "late.example.test")
	counter.waitRound(t, 3*time.Second)
	f.addServedRequest(201, "later.example.test") // arrives while or after the round
	counter.waitRound(t, 3*time.Second)
	if counter.overlapped.Load() != 0 {
		t.Fatal("two rounds ran at once")
	}
	f.waitStatus(t, f.addServedRequest(202, "last.example.test").GetName(), func(status map[string]any) bool { return status != nil })
}

func TestReconcileAsksToRunAgainOnlyAfterAFailure(t *testing.T) {
	f := newAgentFixture(t, false)
	f.deliver(1, f.request.Object["spec"].(map[string]any)["hostname"].(string))
	reconciler := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config}
	// A request that is not serving yet waits on watched objects: no timer.
	result, err := reconciler.Reconcile(t.Context(), cellKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter != 0 {
		t.Fatalf("RequeueAfter = %s, want none", result.RequeueAfter)
	}
	empty := newAgentFixture(t, false)
	if err := empty.cell.Delete(t.Context(), empty.request); err != nil {
		t.Fatal(err)
	}
	reconciler = &CellReconciler{Client: empty.cell, Reader: empty.cell, Config: empty.config}
	if result, _ = reconciler.Reconcile(t.Context(), cellKey); result.RequeueAfter != 0 {
		t.Fatalf("with nothing to wait for, RequeueAfter = %s, want none", result.RequeueAfter)
	}
	failing := interceptor.NewClient(f.cell.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errors.New("list failed")
		},
	})
	reconciler = &CellReconciler{Client: failing, Reader: failing, Config: f.config}
	if result, err = reconciler.Reconcile(t.Context(), cellKey); err != nil || result.RequeueAfter != errorRetry {
		t.Fatalf("after a failed round: RequeueAfter = %s (%v), want %s", result.RequeueAfter, err, errorRetry)
	}
}

func TestEndpointHeartbeatAloneDoesNotStartARound(t *testing.T) {
	f := newAgentFixture(t, true)
	counter := f.startController(t)
	endpoint := object(registrationGVK, CellNamespace, f.request.GetName())
	f.get(endpoint)
	instances, _, _ := unstructured.NestedSlice(endpoint.Object, "status", "instances")
	instances[0].(map[string]any)["lastHeartbeatTime"] = f.now.Add(2 * time.Second).Format(time.RFC3339)
	_ = unstructured.SetNestedSlice(endpoint.Object, instances, "status", "instances")
	if err := f.cell.Update(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	select {
	case <-counter.ran:
		t.Fatal("a heartbeat that only moved its timestamp started a round")
	case <-time.After(400 * time.Millisecond):
	}
	instances[0].(map[string]any)["appliedRevision"] = int64(9)
	_ = unstructured.SetNestedSlice(endpoint.Object, instances, "status", "instances")
	if err := f.cell.Update(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	counter.waitRound(t, 2*time.Second)
}

func TestStatusWritesAndSpecChangesOfRequests(t *testing.T) {
	request := object(demandGVK, CellNamespace, "ce-x")
	request.SetGeneration(1)
	status := request.DeepCopy()
	status.Object["status"] = map[string]any{"phase": "Serving"}
	if demandChanged(request, status) {
		t.Fatal("the agent's own status write counted as a change")
	}
	spec := request.DeepCopy()
	spec.SetGeneration(2)
	if !demandChanged(request, spec) {
		t.Fatal("a new revision did not count as a change")
	}
	deleting := request.DeepCopy()
	now := metav1.Now()
	deleting.SetDeletionTimestamp(&now)
	if !demandChanged(request, deleting) {
		t.Fatal("a deletion did not count as a change")
	}
}
