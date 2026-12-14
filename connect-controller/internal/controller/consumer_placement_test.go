package controller

import (
	"context"
	"errors"
	dto "github.com/prometheus/client_model/go"
	"reflect"
	"testing"
	"time"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestConsumerPlacementLifecycle(t *testing.T) {
	for _, mode := range []string{"selected", "changed-filter", "disabled", "disabled-with-filters"} {
		t.Run(mode, func(t *testing.T) { testPlacementLifecycle(t, mode) })
	}
}

func testPlacementLifecycle(t *testing.T, mode string) {
	ctx := t.Context()
	const projectName = "canary-project"
	settings := ConsumerPlacement{Enabled: true, Project: projectName, SourceNamespace: "default", Gateway: "edge-unattended-canary", Location: "us-central-1", Member: "central-only", Domain: "example.test"}
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: settings.SourceNamespace, Name: settings.Gateway, UID: "gateway-uid"}}
	source := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: placementName(gateway.Name, settings.Location), Namespace: gateway.Namespace, UID: "source-one", OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}, Annotations: map[string]string{projectionHostname: "untrusted.example", "unrelated": "preserve"}}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: gateway.Name, LocationRef: settings.Location}}
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gateway, source).Build()
	settings.Hub = fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, hub client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		obj.SetUID(types.UID(obj.GetName() + obj.GetObjectKind().GroupVersionKind().Kind))
		return hub.Create(ctx, obj, opts...)
	}, Update: func(ctx context.Context, hub client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		old := &unstructured.Unstructured{}
		old.SetGroupVersionKind(obj.GetObjectKind().GroupVersionKind())
		if err := hub.Get(ctx, client.ObjectKeyFromObject(obj), old); err != nil {
			return err
		}
		if obj.GetUID() == "" || obj.GetUID() != old.GetUID() || obj.GetResourceVersion() != old.GetResourceVersion() {
			t.Fatal("update not fenced")
		}
		return hub.Update(ctx, obj, opts...)
	}, Delete: func(ctx context.Context, hub client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
		options := (&client.DeleteOptions{}).ApplyOptions(opts)
		if options.Preconditions == nil || *options.Preconditions.UID != obj.GetUID() || *options.Preconditions.ResourceVersion != obj.GetResourceVersion() {
			t.Fatal("missing deletion fences")
		}
		return hub.Delete(ctx, obj, opts...)
	}}).Build()
	key := client.ObjectKeyFromObject(source)
	sync := func() {
		t.Helper()
		if _, err := settings.sync(ctx, project, projectName, key); err != nil {
			t.Fatal(err)
		}
	}
	sync()
	sync()
	children := settings.children(projectName, source)
	read := func(want *unstructured.Unstructured) *unstructured.Unstructured {
		t.Helper()
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(want.GroupVersionKind())
		if err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(want), obj); err != nil {
			t.Fatal(err)
		}
		return obj
	}
	placement, policy := read(children[0]), read(children[1])
	if placement.GetAnnotations()[projectionHostname] != placement.GetName()+".example.test" || len(placement.GetAnnotations()) != 1 || placement.GetNamespace() != "masque-system" {
		t.Fatal(placement)
	}
	selectors, _, _ := unstructured.NestedSlice(policy.Object, "spec", "resourceSelectors")
	target, _, _ := unstructured.NestedMap(policy.Object, "spec", "placement")
	if !reflect.DeepEqual(selectors, []any{map[string]any{"kind": "ConnectGatewayPlacement", "apiVersion": connect.GroupVersion.String(), "namespace": "masque-system", "name": placement.GetName()}}) || !reflect.DeepEqual(target, map[string]any{"clusterAffinity": map[string]any{"clusterNames": []any{"central-only"}}}) {
		t.Fatal(policy)
	}
	sync()
	if read(children[0]).GetResourceVersion() != placement.GetResourceVersion() || read(children[1]).GetResourceVersion() != policy.GetResourceVersion() {
		t.Fatal("idempotent sync rewrote children")
	}
	if err := unstructured.SetNestedField(policy.Object, false, "spec", "propagateDeps"); err != nil {
		t.Fatal(err)
	}
	if err := settings.Hub.Update(ctx, policy); err != nil {
		t.Fatal(err)
	}
	settings.Member = "new-member"
	settings.Domain = "new.invalid"
	sync()
	policy = read(children[1])
	members, _, _ := unstructured.NestedStringSlice(policy.Object, "spec", "placement", "clusterAffinity", "clusterNames")
	if !reflect.DeepEqual(members, []string{"new-member"}) || read(children[0]).GetAnnotations()[projectionHostname] != placement.GetName()+".new.invalid" {
		t.Fatal("failed to retarget")
	}
	if _, exists, _ := unstructured.NestedBool(policy.Object, "spec", "propagateDeps"); !exists {
		t.Fatal("dropped defaulted field")
	}
	sync()
	if read(children[1]).GetResourceVersion() != policy.GetResourceVersion() {
		t.Fatal("churn after defaulting")
	}
	original := settings
	if mode == "changed-filter" {
		settings.Project = "new-project"
	}
	if mode == "disabled" {
		settings = ConsumerPlacement{Hub: original.Hub}
	}
	if mode == "disabled-with-filters" {
		settings.Enabled = false
	}
	if mode != "selected" {
		sync()
		sync()
		sync()
		live := &connect.ConnectGatewayPlacement{}
		if err := project.Get(ctx, key, live); err != nil || live.DeletionTimestamp != nil || len(live.Finalizers) != 0 {
			t.Fatalf("live placement did not drain: %v, finalizers=%v", err, live.Finalizers)
		}
		for _, child := range children {
			if err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(child), child); !apierrors.IsNotFound(err) {
				t.Fatalf("hub child %s survived live drain: %v", child.GetKind(), err)
			}
		}
	}
	if err := project.Delete(ctx, source); err != nil {
		t.Fatal(err)
	}
	sync()
	sync()
	sync()
	if err := project.Get(ctx, key, &connect.ConnectGatewayPlacement{}); !apierrors.IsNotFound(err) {
		t.Fatalf("source not removed: %v", err)
	}
	for _, child := range children {
		if err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(child), child); !apierrors.IsNotFound(err) {
			t.Fatalf("old child not removed: %v", err)
		}
	}
	settings = original
	source.UID = "source-two"
	source.ResourceVersion = ""
	if err := project.Create(ctx, source); err != nil {
		t.Fatal(err)
	}
	sync()
	sync()
	newChildren := settings.children(projectName, source)
	if read(newChildren[0]).GetName() == placement.GetName() {
		t.Fatal("new source reused old identity")
	}
	foreign := read(newChildren[1])
	foreign.SetLabels(map[string]string{projectionUID: "another-source"})
	if err := settings.Hub.Update(ctx, foreign); err != nil {
		t.Fatal(err)
	}
	settings.Domain = "drift.invalid"
	beforeCollision := read(newChildren[0]).GetResourceVersion()
	if _, err := settings.sync(ctx, project, projectName, key); err == nil {
		t.Fatal("accepted foreign policy")
	}
	if read(newChildren[0]).GetResourceVersion() != beforeCollision {
		t.Fatal("repaired placement despite policy collision")
	}
	if err := project.Delete(ctx, source); err != nil {
		t.Fatal(err)
	}
	sync()
	if _, err := settings.sync(ctx, project, projectName, key); err == nil {
		t.Fatal("removed foreign policy")
	}
	if read(newChildren[1]).GetLabels()[projectionUID] != "another-source" {
		t.Fatal("foreign policy modified")
	}
}

func TestConsumerPlacementIsolation(t *testing.T) {
	settings := ConsumerPlacement{Enabled: true, Project: "project-a", SourceNamespace: "default", Gateway: "edge-unattended-canary", Location: "us-central-1"}
	selected := client.ObjectKey{Namespace: "default", Name: placementName(settings.Gateway, settings.Location)}
	if !settings.selected("project-a", selected) {
		t.Fatal("canary not selected")
	}
	for _, item := range []struct{ project, namespace, name string }{{"project-b", "default", selected.Name}, {"project-a", "other", selected.Name}, {"project-a", "default", "smoke-masque-central-us-central-1"}, {"project-a", "default", "edge-unattended-canary-us-east-1"}} {
		if settings.selected(item.project, client.ObjectKey{Namespace: item.namespace, Name: item.name}) {
			t.Fatal("selected sibling", item)
		}
	}
	source := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: selected.Name, Namespace: selected.Namespace, UID: "placement-id"}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: settings.Gateway, LocationRef: settings.Location}}
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Name: settings.Gateway, Namespace: settings.SourceNamespace, UID: "new-gateway"}}
	source.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}
	source.OwnerReferences[0].UID = "old-gateway"
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(source, gateway).Build()
	t.Run("valid owner in another project", func(t *testing.T) {
		valid := source.DeepCopy()
		valid.OwnerReferences[0].UID = gateway.UID
		other := fake.NewClientBuilder().WithScheme(scheme).WithObjects(valid, gateway).Build()
		settings := settings
		settings.Hub = fake.NewClientBuilder().Build()
		for range 2 {
			if _, err := settings.sync(t.Context(), other, "project-b", selected); err != nil {
				t.Fatal(err)
			}
		}
		if err := other.Get(t.Context(), selected, valid); err != nil || len(valid.Finalizers) != 0 {
			t.Fatalf("unexpected finalizer in project-b: %v, finalizers=%v", err, valid.Finalizers)
		}
		for _, child := range settings.children("project-b", valid) {
			if err := settings.Hub.Get(t.Context(), client.ObjectKeyFromObject(child), child); !apierrors.IsNotFound(err) {
				t.Fatalf("unexpected hub %s for project-b: %v", child.GetKind(), err)
			}
		}
	})
	if _, err := settings.sync(t.Context(), project, settings.Project, selected); err != nil {
		t.Fatal(err)
	}
	if err := project.Get(t.Context(), selected, source); err != nil || len(source.Finalizers) != 0 {
		t.Fatalf("touched stale gateway child: %v", err)
	}
}

// stoppedHubCache is a hub cache that is configured but whose watches never
// run, as when the cache was not started or the hub refuses the watch.
type stoppedHubCache struct {
	cache.Cache
	err    error
	synced bool
}

type stoppedInformer struct {
	cache.Informer
	synced bool
}

func (i stoppedInformer) HasSynced() bool { return i.synced }

func (c stoppedHubCache) GetInformer(context.Context, client.Object, ...cache.InformerGetOption) (cache.Informer, error) {
	if c.err != nil {
		return nil, c.err
	}
	return stoppedInformer{synced: c.synced}, nil
}

// A placement waiting for a hub child to finish terminating relies on the hub
// cache to announce its removal. It may rely on that only while the cache's
// watches run; otherwise it looks again after a short, fixed time instead of
// the controller's error backoff, which climbs to about 16 minutes, and
// reports why on the source placement.
func TestConsumerPlacementWaitFollowsTheRunningHubWatch(t *testing.T) {
	for _, test := range []struct {
		name    string
		cache   cache.Cache
		wantErr bool
		wantRun time.Duration
		running metav1.ConditionStatus
	}{
		{"no cache polls", nil, false, time.Second, ""},
		{"cache never started", stoppedHubCache{err: errors.New("the cache is not started")}, false, hubWatchRetry, metav1.ConditionFalse},
		{"cache not synced", stoppedHubCache{}, false, hubWatchRetry, metav1.ConditionFalse},
		{"cache synced", stoppedHubCache{synced: true}, false, 0, metav1.ConditionTrue},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			settings := ConsumerPlacement{Enabled: true, Project: "project", SourceNamespace: "default", Gateway: "gw", Location: "dfw", Member: "member", Domain: "example.test"}
			gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gateway-uid"}}
			source := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: placementName("gw", "dfw"), Namespace: "default", UID: "source-uid", OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: "dfw"}}
			scheme := runtime.NewScheme()
			if err := connect.AddToScheme(scheme); err != nil {
				t.Fatal(err)
			}
			project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gateway, source).WithStatusSubresource(source).Build()
			settings.Hub = fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, hub client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				obj.SetUID(types.UID(obj.GetName() + obj.GetObjectKind().GroupVersionKind().Kind))
				return hub.Create(ctx, obj, opts...)
			}}).Build()
			key := client.ObjectKeyFromObject(source)
			for range 2 {
				if _, err := settings.sync(ctx, project, "project", key); err != nil {
					t.Fatal(err)
				}
			}
			// Finalizers keep the children terminating once the placement is
			// disabled and asks the hub to delete them.
			for _, child := range settings.children("project", source) {
				if err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(child), child); err != nil {
					t.Fatal(err)
				}
				child.SetFinalizers([]string{"test/hold"})
				if err := settings.Hub.Update(ctx, child); err != nil {
					t.Fatal(err)
				}
			}
			settings.Enabled = false
			settings.HubCache = test.cache
			result, err := settings.sync(ctx, project, "project", key)
			if (err != nil) != test.wantErr || result.RequeueAfter != test.wantRun {
				t.Fatalf("wait: result %+v, error %v; want error %v, requeue %s", result, err, test.wantErr, test.wantRun)
			}
			live := &connect.ConnectGatewayPlacement{}
			if err := project.Get(ctx, key, live); err != nil {
				t.Fatal(err)
			}
			condition := meta.FindStatusCondition(live.Status.Conditions, hubWatchCondition)
			if test.running == "" {
				if condition != nil {
					t.Fatalf("a placement without a cache reported %+v", condition)
				}
				return
			}
			if condition == nil || condition.Status != test.running {
				t.Fatalf("%s condition %+v, want %s", hubWatchCondition, condition, test.running)
			}
		})
	}
}

// The HubWatchRunning condition does not outlive the wait that set it.
func TestConsumerPlacementClearsTheWatchConditionWhenTheWaitEnds(t *testing.T) {
	ctx := t.Context()
	settings := ConsumerPlacement{Enabled: true, Project: "project", SourceNamespace: "default", Gateway: "gw", Location: "dfw", Member: "member", Domain: "example.test"}
	gateway := &connect.ConnectGateway{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw", UID: "gateway-uid"}}
	source := &connect.ConnectGatewayPlacement{ObjectMeta: metav1.ObjectMeta{Name: placementName("gw", "dfw"), Namespace: "default", UID: "source-uid", OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(gateway, connect.GroupVersion.WithKind("ConnectGateway"))}}, Spec: connect.ConnectGatewayPlacementSpec{GatewayRef: "gw", LocationRef: "dfw"}}
	scheme := runtime.NewScheme()
	if err := connect.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	project := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gateway, source).WithStatusSubresource(source).Build()
	settings.Hub = fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{Create: func(ctx context.Context, hub client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		obj.SetUID(types.UID(obj.GetName() + obj.GetObjectKind().GroupVersionKind().Kind))
		return hub.Create(ctx, obj, opts...)
	}}).Build()
	key := client.ObjectKeyFromObject(source)
	for range 2 {
		if _, err := settings.sync(ctx, project, "project", key); err != nil {
			t.Fatal(err)
		}
	}
	children := settings.children("project", source)
	for _, child := range children {
		if err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(child), child); err != nil {
			t.Fatal(err)
		}
		child.SetFinalizers([]string{"test/hold"})
		if err := settings.Hub.Update(ctx, child); err != nil {
			t.Fatal(err)
		}
	}
	// A stopped cache makes the wait report False.
	settings.Enabled = false
	settings.HubCache = stoppedHubCache{}
	if result, err := settings.sync(ctx, project, "project", key); err != nil || result.RequeueAfter != hubWatchRetry {
		t.Fatalf("the wait with a stopped watch returned %+v, %v; want a requeue after %s", result, err, hubWatchRetry)
	}
	live := &connect.ConnectGatewayPlacement{}
	if err := project.Get(ctx, key, live); err != nil || meta.FindStatusCondition(live.Status.Conditions, hubWatchCondition) == nil {
		t.Fatalf("no %s condition during the wait: %v", hubWatchCondition, err)
	}
	// The children finish terminating, and the placement is released.
	for _, child := range children {
		if err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(child), child); err != nil {
			t.Fatal(err)
		}
		child.SetFinalizers(nil)
		if err := settings.Hub.Update(ctx, child); err != nil {
			t.Fatal(err)
		}
	}
	settings.HubCache = stoppedHubCache{synced: true}
	for range 4 {
		if _, err := settings.sync(ctx, project, "project", key); err != nil {
			t.Fatal(err)
		}
	}
	if err := project.Get(ctx, key, live); err == nil {
		if condition := meta.FindStatusCondition(live.Status.Conditions, hubWatchCondition); condition != nil {
			t.Fatalf("%s condition %+v outlived the wait", hubWatchCondition, condition)
		}
	}
}

// The hub watches are checked once at start, so a watch the hub identity may
// not run shows in the log and the gauge before any placement waits on it.
func TestHubWatchStartupCheckReportsWatchesThatDoNotSync(t *testing.T) {
	for _, test := range []struct {
		name    string
		cache   cache.Cache
		wantErr bool
		gauge   float64
	}{
		{"cache never started", stoppedHubCache{err: errors.New("the cache is not started")}, true, 0},
		{"cache not synced", stoppedHubCache{}, true, 0},
		{"cache synced", stoppedHubCache{synced: true}, false, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			settings := ConsumerPlacement{HubCache: test.cache}
			err := settings.checkHubWatchAtStart(t.Context(), 50*time.Millisecond)
			if (err != nil) != test.wantErr {
				t.Fatalf("startup check error = %v, want error %v", err, test.wantErr)
			}
			var metric dto.Metric
			if err := hubWatchRunningGauge.Write(&metric); err != nil {
				t.Fatal(err)
			}
			if got := metric.GetGauge().GetValue(); got != test.gauge {
				t.Fatalf("gauge = %v, want %v", got, test.gauge)
			}
		})
	}
}
