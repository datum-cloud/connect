package controller

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	policyapi "github.com/karmada-io/api/policy/v1alpha1"
	"github.com/prometheus/client_golang/prometheus"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	mcbuilder "sigs.k8s.io/multicluster-runtime/pkg/builder"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"
)

const (
	projectionFinalizer = "connect.datumapis.com/hub-placement"
	projectionUID       = "connect.datumapis.com/source-uid"
	projectionHostname  = "connect.datumapis.com/hostname"
	projectionNamespace = "masque-system"
)

type ConsumerPlacement struct {
	Enabled                                                     bool
	Project, SourceNamespace, Gateway, Location, Member, Domain string
	Hub                                                         client.Client
	// HubCache caches the hub children this controller projects, so a change
	// to one reaches the source placement at once. It is set whenever the
	// placement is enabled; without it the placement can only be finishing
	// the cleanup of a finalized source, which polls the hub child.
	HubCache cache.Cache
}

func (settings ConsumerPlacement) Validate() error {
	for field, value := range map[string]string{"project": settings.Project, "source namespace": settings.SourceNamespace, "gateway": settings.Gateway, "location": settings.Location, "member": settings.Member, "hostname": "cp-0000000000000000000000000000000000000000." + settings.Domain} {
		if issues := validation.IsDNS1123Subdomain(value); len(issues) > 0 {
			return fmt.Errorf("invalid %s: %v", field, issues)
		}
	}
	return nil
}

// NewHubCache caches the hub children the placement projects: those in the
// projection namespace that carry the source label. scheme must know the
// Connect and Karmada policy types.
func (settings ConsumerPlacement) NewHubCache(config *rest.Config, scheme *runtime.Scheme) (cache.Cache, error) {
	requirement, err := labels.NewRequirement(projectionUID, selection.Exists, nil)
	if err != nil {
		return nil, err
	}
	owned := cache.ByObject{Label: labels.NewSelector().Add(*requirement)}
	return cache.New(config, cache.Options{
		Scheme:            scheme,
		DefaultNamespaces: map[string]cache.Config{projectionNamespace: {}},
		ByObject:          map[client.Object]cache.ByObject{&connect.ConnectGatewayPlacement{}: owned, &policyapi.PropagationPolicy{}: owned},
		DefaultTransform:  cache.TransformStripManagedFields(),
	})
}

func (settings ConsumerPlacement) Setup(mgr mcmanager.Manager) error {
	_, err := settings.setup(mgr)
	return err
}

// setup registers the controller and returns the watches it added, as
// "consumer-gateway-placement/watch".
func (settings ConsumerPlacement) setup(mgr mcmanager.Manager) ([]string, error) {
	const controllerName = "consumer-gateway-placement"
	var registered []string
	bldr := mcbuilder.ControllerManagedBy(mgr).Named(controllerName).For(&connect.ConnectGatewayPlacement{}, mcbuilder.WithEngageWithLocalCluster(false))
	if settings.HubCache != nil {
		if err := mgr.GetLocalManager().Add(settings.HubCache); err != nil {
			return nil, fmt.Errorf("add hub placement cache: %w", err)
		}
		clusters := managerClusters(mgr)
		hubCache := settings.HubCache
		hubWatchCache.Store(&hubCache)
		registerHubWatchMetrics()
		if err := mgr.GetLocalManager().Add(hubWatchStartupCheck{settings: settings}); err != nil {
			return nil, fmt.Errorf("add hub watch check: %w", err)
		}
		registered = append(registered, controllerName+"/hub placements", controllerName+"/hub policies")
		bldr = bldr.
			WatchesRawSource(settings.hubChildSource(settings.HubCache, &connect.ConnectGatewayPlacement{}, clusters)).
			WatchesRawSource(settings.hubChildSource(settings.HubCache, &policyapi.PropagationPolicy{}, clusters))
	}
	err := bldr.Complete(mcreconcile.Func(func(ctx context.Context, req mcreconcile.Request) (ctrl.Result, error) {
		cluster, err := mgr.GetCluster(ctx, req.ClusterName)
		if err != nil {
			return ctrl.Result{}, err
		}
		return settings.sync(ctx, cluster.GetClient(), string(req.ClusterName), req.NamespacedName)
	}))
	return registered, err
}

// hubChildSource watches one kind of hub child, leniently: a hub identity
// without the right to watch it leaves the placement waiting for other events.
// A resync of a child that did not change wakes nothing.
func (settings ConsumerPlacement) hubChildSource(hub cache.Cache, child client.Object, clusters clusterReader) source.TypedSource[mcreconcile.Request] {
	return lenientRaw(source.TypedKind[client.Object, mcreconcile.Request](hub, child, settings.hubChildHandler(clusters), predicate.TypedResourceVersionChangedPredicate[client.Object]{}))
}

// hubChildHandler enqueues the source placement of a changed hub child. The
// child's label holds the source's UID, which no name can be derived from, so
// the source is the placement in the enabled project that has that UID. A
// child of another source belongs to another placement and wakes nothing.
func (settings ConsumerPlacement) hubChildHandler(clusters clusterReader) handler.TypedEventHandler[client.Object, mcreconcile.Request] {
	return handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, child client.Object) []mcreconcile.Request {
		uid := child.GetLabels()[projectionUID]
		if uid == "" || child.GetNamespace() != projectionNamespace {
			return nil
		}
		reader, err := clusters(ctx, multicluster.ClusterName(settings.Project))
		if err != nil {
			logMappingError(ctx, err, "project cluster")
			return nil
		}
		var sources connect.ConnectGatewayPlacementList
		if err := reader.List(ctx, &sources, client.InNamespace(settings.SourceNamespace)); err != nil {
			logMappingError(ctx, err, "source placements")
			return nil
		}
		for index := range sources.Items {
			if candidate := &sources.Items[index]; string(candidate.UID) == uid && settings.selected(settings.Project, client.ObjectKeyFromObject(candidate)) {
				return []mcreconcile.Request{{ClusterName: multicluster.ClusterName(settings.Project), Request: reconcile.Request{NamespacedName: client.ObjectKeyFromObject(candidate)}}}
			}
		}
		return nil
	})
}

func (settings ConsumerPlacement) selected(project string, key client.ObjectKey) bool {
	return project == settings.Project && key.Namespace == settings.SourceNamespace && key.Name == placementName(settings.Gateway, settings.Location)
}

func (settings ConsumerPlacement) children(projectName string, source *connect.ConnectGatewayPlacement) []*unstructured.Unstructured {
	digest := sha256.Sum256([]byte(projectName + "\x00" + source.Namespace + "\x00" + source.Name + "\x00" + string(source.UID)))
	name := fmt.Sprintf("cp-%x", digest[:20])
	placementKind := connect.GroupVersion.WithKind("ConnectGatewayPlacement")
	build := func(kind schema.GroupVersionKind, spec map[string]any) *unstructured.Unstructured {
		obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
		obj.SetGroupVersionKind(kind)
		obj.SetNamespace(projectionNamespace)
		obj.SetName(name)
		obj.SetLabels(map[string]string{projectionUID: string(source.UID)})
		return obj
	}
	placement := build(placementKind, map[string]any{"gatewayRef": source.Spec.GatewayRef, "locationRef": source.Spec.LocationRef})
	placement.SetAnnotations(map[string]string{projectionHostname: name + "." + settings.Domain})
	policy := build(schema.GroupVersionKind{Group: "policy.karmada.io", Version: "v1alpha1", Kind: "PropagationPolicy"}, map[string]any{
		"priority": int64(0), "preemption": "Never", "schedulerName": "default-scheduler", "conflictResolution": "Abort",
		"resourceSelectors": []any{map[string]any{"apiVersion": placementKind.GroupVersion().String(), "kind": placementKind.Kind, "namespace": projectionNamespace, "name": name}},
		"placement":         map[string]any{"clusterAffinity": map[string]any{"clusterNames": []any{settings.Member}}},
	})
	return []*unstructured.Unstructured{placement, policy}
}

func (settings ConsumerPlacement) sync(ctx context.Context, project client.Client, projectName string, key client.ObjectKey) (ctrl.Result, error) {
	source := &connect.ConnectGatewayPlacement{}
	if err := project.Get(ctx, key, source); err != nil {
		hubWaits.reset(waitKey(projectName, key))
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	tracked := controllerutil.ContainsFinalizer(source, projectionFinalizer)
	active := settings.Enabled && settings.selected(projectName, key) && source.DeletionTimestamp.IsZero() && source.Spec.GatewayRef == settings.Gateway && source.Spec.LocationRef == settings.Location
	if active {
		gateway := &connect.ConnectGateway{}
		err := project.Get(ctx, client.ObjectKey{Namespace: key.Namespace, Name: source.Spec.GatewayRef}, gateway)
		if err != nil && !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		owner := metav1.GetControllerOf(source)
		active = err == nil && gateway.DeletionTimestamp.IsZero() && gateway.UID != "" && source.Namespace == gateway.Namespace && source.Spec.GatewayRef == gateway.Name && owner != nil && owner.UID == gateway.UID && owner.Name == gateway.Name && owner.Kind == "ConnectGateway" && owner.APIVersion == connect.GroupVersion.String() && source.Name == placementName(gateway.Name, settings.Location)
	}
	if !active && !tracked {
		return ctrl.Result{}, nil
	}
	if source.UID == "" {
		return ctrl.Result{}, fmt.Errorf("source placement lacks UID")
	}
	if active && !tracked {
		// The update is an event on the source, which runs this again with
		// the finalizer in place.
		controllerutil.AddFinalizer(source, projectionFinalizer)
		return ctrl.Result{}, project.Update(ctx, source)
	}
	if settings.Hub == nil {
		return ctrl.Result{}, fmt.Errorf("restore --karmada-kubeconfig to reconcile finalized placement %s", key)
	}
	children := settings.children(projectName, source)
	missing := make([]bool, len(children))
	repairs := make([]*unstructured.Unstructured, 0, len(children))
	for index, desired := range children {
		current := &unstructured.Unstructured{}
		current.SetGroupVersionKind(desired.GroupVersionKind())
		err := settings.Hub.Get(ctx, client.ObjectKeyFromObject(desired), current)
		if apierrors.IsNotFound(err) {
			missing[index] = true
			continue
		}
		if err != nil {
			return ctrl.Result{}, err
		}
		if current.GetLabels()[projectionUID] != string(source.UID) {
			return ctrl.Result{}, fmt.Errorf("hub %s %s owned elsewhere", desired.GetKind(), desired.GetName())
		}
		if !active {
			uid, rv := current.GetUID(), current.GetResourceVersion()
			if uid == "" || rv == "" {
				return ctrl.Result{}, fmt.Errorf("hub child lacks deletion preconditions")
			}
			if current.GetDeletionTimestamp() == nil {
				if err := settings.Hub.Delete(ctx, current, client.Preconditions{UID: &uid, ResourceVersion: &rv}); client.IgnoreNotFound(err) != nil {
					return ctrl.Result{}, err
				}
			}
			return settings.waitForHubChild(ctx, project, source)
		}
		if current.GetDeletionTimestamp() != nil {
			return settings.waitForHubChild(ctx, project, source)
		}
		if repairChild(current, desired) {
			if current.GetUID() == "" || current.GetResourceVersion() == "" {
				return ctrl.Result{}, fmt.Errorf("hub child lacks update preconditions")
			}
			repairs = append(repairs, current)
		}
	}
	if !active {
		if err := settings.clearHubWatchCondition(ctx, project, source); err != nil {
			return ctrl.Result{}, err
		}
		controllerutil.RemoveFinalizer(source, projectionFinalizer)
		return ctrl.Result{}, project.Update(ctx, source)
	}
	for _, current := range repairs {
		if err := settings.Hub.Update(ctx, current); err != nil {
			return ctrl.Result{}, err
		}
	}
	for index, desired := range children {
		if missing[index] {
			if err := settings.Hub.Create(ctx, desired); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	// The hub children are watched, so a repair or a loss reaches this
	// placement at once.
	return ctrl.Result{}, settings.clearHubWatchCondition(ctx, project, source)
}

// The hub child watch metrics read live state at scrape time. running is 1
// while every hub child informer has synced and 0 otherwise, so it follows a
// late sync up and a dead watch down. waiting counts the placements now
// waiting on a hub child that no running watch will announce.
var (
	hubWatchCache atomic.Pointer[cache.Cache]
	hubWaits      hubWatchWaits
	hubWatchOnce  sync.Once
)

func registerHubWatchMetrics() {
	hubWatchOnce.Do(func() {
		metrics.Registry.MustRegister(
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{
				Name: "connect_consumer_placement_hub_watch_running",
				Help: "1 while the hub child watches of the consumer placement controller have synced, 0 while any has not or has stopped.",
			}, hubWatchRunningValue),
			prometheus.NewGaugeFunc(prometheus.GaugeOpts{
				Name: "connect_consumer_placement_hub_watch_waiting",
				Help: "Placements waiting on a hub child while the hub child watches are not running, so that nothing announces the child's removal.",
			}, func() float64 { return float64(hubWaits.len()) }),
		)
	})
}

// hubWatchRunningValue is 1 when the hub child informers exist and have
// synced, 0 when they do not or no hub cache is set.
func hubWatchRunningValue() float64 {
	hub := hubWatchCache.Load()
	if hub == nil || (ConsumerPlacement{HubCache: *hub}).hubWatchRunning(context.Background()) != nil {
		return 0
	}
	return 1
}

// hubWatchStartupWait is how long after start the watches have to sync before
// the startup check reports them as not running.
const hubWatchStartupWait = time.Minute

// The wait of a placement whose hub watch is down starts at hubWatchRetryMin,
// doubles for each look that finds it still down and stops at hubWatchRetryMax.
// It starts over once the watch runs. The controller's own error backoff would
// take it to about 16 minutes.
const (
	hubWatchRetryMin = 10 * time.Second
	hubWatchRetryMax = 2 * time.Minute
)

// hubWatchWaits holds, for each placement waiting on a hub child while the
// watch is down, how many looks have found it down.
type hubWatchWaits struct {
	mu    sync.Mutex
	looks map[string]int
}

// fail records a look that found the watch down and returns when to look
// again, and whether this is the first such look for the placement.
func (w *hubWatchWaits) fail(key string) (time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.looks == nil {
		w.looks = map[string]int{}
	}
	looks, found := w.looks[key]
	w.looks[key] = looks + 1
	return min(hubWatchRetryMin<<min(looks, 10), hubWatchRetryMax), !found
}

// reset ends the placement's wait and reports whether it was down.
func (w *hubWatchWaits) reset(key string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, found := w.looks[key]
	delete(w.looks, key)
	return found
}

func (w *hubWatchWaits) len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.looks)
}

func waitKey(projectName string, key client.ObjectKey) string {
	return projectName + "/" + key.String()
}

// hubWatchStartupCheck runs once at start and reports whether the hub child
// watches sync, in the log. It is not a poll: it looks once, when the watches
// are expected to have started. The metrics follow the watches after that.
type hubWatchStartupCheck struct{ settings ConsumerPlacement }

func (c hubWatchStartupCheck) NeedLeaderElection() bool { return false }

func (c hubWatchStartupCheck) Start(ctx context.Context) error {
	c.settings.checkHubWatchAtStart(ctx, hubWatchStartupWait)
	return nil
}

var _ manager.LeaderElectionRunnable = hubWatchStartupCheck{}

// checkHubWatchAtStart waits up to wait for the hub child informers to sync
// and reports the outcome.
func (settings ConsumerPlacement) checkHubWatchAtStart(ctx context.Context, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for _, child := range []client.Object{&connect.ConnectGatewayPlacement{}, &policyapi.PropagationPolicy{}} {
		informer, err := settings.HubCache.GetInformer(ctx, child, cache.BlockUntilSynced(false))
		if err == nil && !toolscache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
			err = fmt.Errorf("hub %T watch has not synced within %s", child, wait)
		}
		if err != nil {
			log.FromContext(ctx).Error(err, "the hub child watches are not running; a placement waiting on a hub child will retry on a short timer until they are. Check that the hub identity may list and watch them", "namespace", projectionNamespace)
			return err
		}
	}
	log.FromContext(ctx).Info("the hub child watches are running")
	return nil
}

// hubWatchCondition is False on a source placement while the watch that would
// wake it when its hub children change is not running, and True once it is.
const hubWatchCondition = "HubWatchRunning"

// hubWatchRunning reports whether the informers behind the hub child watches
// exist and have synced. A cache that is configured but not started, or whose
// watch the hub refuses (a missing list or watch right), never announces a
// removal.
func (settings ConsumerPlacement) hubWatchRunning(ctx context.Context) error {
	for _, child := range []client.Object{&connect.ConnectGatewayPlacement{}, &policyapi.PropagationPolicy{}} {
		informer, err := settings.HubCache.GetInformer(ctx, child, cache.BlockUntilSynced(false))
		if err != nil {
			return fmt.Errorf("hub %T watch is not running: %w", child, err)
		}
		if !informer.HasSynced() {
			return fmt.Errorf("hub %T watch has not synced; check that the hub identity may list and watch it in %s", child, projectionNamespace)
		}
	}
	return nil
}

// clearHubWatchCondition removes the HubWatchRunning condition once the
// placement no longer waits on a hub child, so a False left by an earlier wait
// does not outlive it.
func (settings ConsumerPlacement) clearHubWatchCondition(ctx context.Context, project client.Client, source *connect.ConnectGatewayPlacement) error {
	settings.endHubWatchWait(ctx, source)
	if !meta.RemoveStatusCondition(&source.Status.Conditions, hubWatchCondition) {
		return nil
	}
	return project.Status().Update(ctx, source)
}

// endHubWatchWait ends the backoff of a placement that is no longer waiting on
// a hub child, and logs that its watch is back when it had been down.
func (settings ConsumerPlacement) endHubWatchWait(ctx context.Context, source *connect.ConnectGatewayPlacement) {
	if hubWaits.reset(waitKey(settings.Project, client.ObjectKeyFromObject(source))) {
		log.FromContext(ctx).Info("the hub child watches are running again", "placement", client.ObjectKeyFromObject(source))
	}
}

// waitForHubChild is the wait for a hub child to finish being deleted. When
// the hub cache's watches are running they announce its removal, so there is
// nothing to poll. When they are not, nothing would wake this placement, so
// it reports that on the source's HubWatchRunning condition and looks again
// after a delay that doubles from hubWatchRetryMin to hubWatchRetryMax and
// starts over once the watch runs. Without the cache, which only a placement
// that is disabled and finishing its cleanup lacks, the child is looked at
// once a second.
func (settings ConsumerPlacement) waitForHubChild(ctx context.Context, project client.Client, source *connect.ConnectGatewayPlacement) (ctrl.Result, error) {
	if settings.HubCache == nil {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	err := settings.hubWatchRunning(ctx)
	condition := metav1.Condition{Type: hubWatchCondition, Status: metav1.ConditionTrue, Reason: "Running", Message: "the hub child watches are running", ObservedGeneration: source.Generation}
	if err != nil {
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, "NotRunning", err.Error()
	}
	if meta.SetStatusCondition(&source.Status.Conditions, condition) {
		if updateErr := project.Status().Update(ctx, source); updateErr != nil {
			return ctrl.Result{}, updateErr
		}
	}
	if err != nil {
		retry, first := hubWaits.fail(waitKey(settings.Project, client.ObjectKeyFromObject(source)))
		if first {
			// One line when the wait starts; the metrics and the condition
			// show it for as long as it lasts.
			log.FromContext(ctx).Error(err, "waiting on a hub child without a running watch", "placement", client.ObjectKeyFromObject(source))
		}
		return ctrl.Result{RequeueAfter: retry}, nil
	}
	settings.endHubWatchWait(ctx, source)
	return ctrl.Result{}, nil
}

func repairChild(current, desired *unstructured.Unstructured) bool {
	before := current.DeepCopy()
	spec, _ := current.Object["spec"].(map[string]any)
	if spec == nil {
		spec = map[string]any{}
		current.Object["spec"] = spec
	}
	for field, value := range desired.Object["spec"].(map[string]any) {
		if field == "placement" {
			placement, _ := spec[field].(map[string]any)
			if placement == nil {
				placement = map[string]any{}
				spec[field] = placement
			}
			delete(placement, "clusterAffinities")
			placement["clusterAffinity"] = value.(map[string]any)["clusterAffinity"]
		} else {
			spec[field] = value
		}
	}
	if hostname, owned := desired.GetAnnotations()[projectionHostname]; owned {
		annotations := current.GetAnnotations()
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations[projectionHostname] = hostname
		current.SetAnnotations(annotations)
	}
	return !reflect.DeepEqual(current.Object, before.Object)
}
