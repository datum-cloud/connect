package endpoints

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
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
// startup round and the informers' first announcements have passed. Its
// resync is far too long to matter.
func startCellController(t *testing.T, cell client.Client, reader client.Reader, config Capacity, informers *clientInformers, debounce, hold time.Duration) *roundCounter {
	t.Helper()
	reconciler := &CellReconciler{Client: cell, Reader: reader, Config: config, Resync: time.Hour}
	counter := &roundCounter{Reconciler: reconciler, hold: hold, ran: make(chan struct{}, 1000)}
	cellController, err := controller.NewUnmanaged("cell-agent", controller.Options{Reconciler: counter, MaxConcurrentReconciles: 1, SkipNameValidation: ptr.To(true)})
	if err != nil {
		t.Fatal(err)
	}
	if err := cellController.Watch(startup); err != nil {
		t.Fatal(err)
	}
	for _, watch := range cellWatches() {
		if err := cellController.Watch(source.Kind(informers, watch.object, cellHandler(debounce), predicate.Funcs{UpdateFunc: watch.update})); err != nil {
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

func TestCertificateSecretArrivingLaterIsServedWithinTheSecretRetry(t *testing.T) {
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

	// Nothing watches the Secret: only the retry can find it.
	secret.Name, secret.Namespace = DemandSecretName(request.GetName(), digest), CellNamespace
	secret.Annotations = map[string]string{certificateRevisionAnnotation: digest}
	placed := time.Now()
	if err := f.cell.Create(t.Context(), secret); err != nil {
		t.Fatal(err)
	}
	f.waitStatus(t, request.GetName(), func(status map[string]any) bool {
		reason, _ := status["reason"].(string)
		return reason != "" && reason != ReasonCertificateMissing
	})
	if waited := time.Since(placed); waited > secretRetry+time.Second {
		t.Fatalf("the Secret was found after %s, want about %s", waited, secretRetry)
	}
}

func TestNoSecretInformerIsStarted(t *testing.T) {
	for _, watch := range cellWatches() {
		if _, secret := watch.object.(*corev1.Secret); secret || watch.object.GetObjectKind().GroupVersionKind().Kind == "Secret" {
			t.Fatal("the controller watches Secrets")
		}
	}
	f := newAgentFixture(t, false)
	informers := &clientInformers{t: t, client: f.cell.(client.WithWatch)}
	f.startControllerOn(t, informers)
	for _, informer := range informers.kinds() {
		if informer == "Secret" {
			t.Fatal("a Secret informer was started")
		}
	}
	if len(informers.kinds()) != len(cellWatches()) {
		t.Fatalf("informers = %v", informers.kinds())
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

func TestReconcileAsksToRunAgainWithinResync(t *testing.T) {
	f := newAgentFixture(t, false)
	f.deliver(1, f.request.Object["spec"].(map[string]any)["hostname"].(string))
	reconciler := &CellReconciler{Client: f.cell, Reader: f.cell, Config: f.config, Resync: time.Hour}
	result, err := reconciler.Reconcile(t.Context(), cellKey)
	if err != nil {
		t.Fatal(err)
	}
	// The request is not serving yet: the round runs again by itself, well
	// before the resync.
	if result.RequeueAfter <= 0 || result.RequeueAfter > pendingRetry {
		t.Fatalf("RequeueAfter = %s, want within %s", result.RequeueAfter, pendingRetry)
	}
	empty := newAgentFixture(t, false)
	if err := empty.cell.Delete(t.Context(), empty.request); err != nil {
		t.Fatal(err)
	}
	reconciler = &CellReconciler{Client: empty.cell, Reader: empty.cell, Config: empty.config, Resync: time.Minute}
	if result, _ = reconciler.Reconcile(t.Context(), cellKey); result.RequeueAfter != time.Minute {
		t.Fatalf("with nothing to wait for, RequeueAfter = %s, want the resync", result.RequeueAfter)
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
