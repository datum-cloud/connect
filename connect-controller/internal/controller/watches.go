package controller

import (
	"context"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	mchandler "sigs.k8s.io/multicluster-runtime/pkg/handler"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"
	mcsource "sigs.k8s.io/multicluster-runtime/pkg/source"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

// The managed-endpoints mode (--managed-endpoints), which gateway demand
// replaces, still looks again on a timer: its endpoint is Ready only while its
// last verification is under ten seconds old, and no write announces when that
// lapses. These timers apply to it alone; gateway demand has none.
const (
	// legacyResync is how often a legacy managed binding looks again once it
	// is Ready, to catch an event it missed.
	legacyResync = 5 * time.Minute

	// legacyNotReadyRequeue is how soon a legacy managed binding that is not
	// Ready looks again, for state no watch reports.
	legacyNotReadyRequeue = 15 * time.Second

	// legacyGatewayRequeue is how soon a legacy managed gateway looks again.
	// Its endpoint is Ready only while its last verification is under ten
	// seconds old, and no write announces when that lapses.
	legacyGatewayRequeue = 5 * time.Second
)

// ExternalWatches are the informer caches for state a project-side reconciler
// reads but that lives outside the project clusters it engages. They are the
// endpoint controller's own caches, which it adds to the manager; a nil cache
// leaves the reconcilers without events for that state; see report.
type ExternalWatches struct {
	// ServiceProject caches the ConnectEndpoints the endpoint layer writes in
	// the service project.
	ServiceProject cache.Cache
	// Namespace is the service project namespace ServiceProject holds.
	Namespace string
	// Hub caches the Karmada hub's ResourceBindings in the runtime namespace.
	// It is only set in demand mode, where a gateway request's scheduling and
	// a key's reflected cell status are read from them.
	Hub cache.Cache
}

// report logs which external cache is not configured, so a reconciler that
// only resyncs for that state is not a surprise.
func (w *ExternalWatches) report(demand bool) {
	logger := log.Log.WithName("external-watches")
	if w == nil || w.ServiceProject == nil {
		logger.Info("the service project cache is off; gateways and bindings do not learn of endpoint changes until something else wakes them")
	}
	if demand && (w == nil || w.Hub == nil) {
		logger.Info("the hub cache is off; gateways and bindings do not learn of hub scheduling and key status until something else wakes them")
	}
}

// clusterReader returns a reader of one engaged project cluster.
type clusterReader func(ctx context.Context, name multicluster.ClusterName) (client.Reader, error)

// lenientSource starts a source without making its controller wait for it to
// sync, and does not fail the controller when it cannot start. A controller
// whose source fails exits the manager, which a missing permission or CRD on
// another cluster must not do: the source retries or stays off, and the
// reconcilers wait for another event.
type lenientSource struct {
	source.TypedSource[mcreconcile.Request]
}

func (l lenientSource) Start(ctx context.Context, queue workqueue.TypedRateLimitingInterface[mcreconcile.Request]) error {
	if err := l.TypedSource.Start(ctx, queue); err != nil {
		log.FromContext(ctx).Error(err, "watch is off; the reconcilers it feeds wait for other events")
	}
	return nil
}

// lenientClusters is lenientSource for a source engaged in every project.
type lenientClusters struct {
	mcsource.TypedSource[client.Object, mcreconcile.Request]
}

func (l lenientClusters) ForCluster(name multicluster.ClusterName, cl cluster.Cluster) (source.TypedSource[mcreconcile.Request], bool, error) {
	src, engage, err := l.TypedSource.ForCluster(name, cl)
	if err != nil || !engage {
		return src, engage, err
	}
	return lenientSource{src}, true, nil
}

// logMappingError reports a List that failed while mapping an event to the
// requests it wakes. The event is not retried, so the reconciles it would
// have woken wait for another event, and the log is the only trace.
func logMappingError(ctx context.Context, err error, list string) {
	log.FromContext(ctx).Error(err, "could not list objects to map an event to requests; the reconciles it would wake are not woken", "list", list)
}

// engagedRequest returns the request for an object of an engaged project, and
// nothing for a project this process does not engage: a request for it could
// never be served and would retry forever.
func engagedRequest(ctx context.Context, clusters clusterReader, project, namespace, name string) []mcreconcile.Request {
	if project == "" || namespace == "" || name == "" {
		return nil
	}
	if _, err := clusters(ctx, multicluster.ClusterName(project)); err != nil {
		// Any failure to find the project's cluster means this process cannot
		// serve it.
		return nil
	}
	return []mcreconcile.Request{{ClusterName: multicluster.ClusterName(project), Request: reconcile.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}}}}
}

// endpointGatewayRequests is the request for the gateway that owns an
// endpoint. The endpoint records the project it was reserved for as its
// cluster name.
func endpointGatewayRequests(ctx context.Context, clusters clusterReader, endpoint *connectv1alpha1.ConnectEndpoint) []mcreconcile.Request {
	spec := endpoint.Spec
	return engagedRequest(ctx, clusters, spec.CustomerProject, spec.GatewayNamespace, spec.GatewayName)
}

// sameConditions compares conditions by what they say, not when they were
// written.
func sameConditions(old, updated []metav1.Condition) bool {
	if len(old) != len(updated) {
		return false
	}
	for index := range old {
		a, b := old[index], updated[index]
		if a.Type != b.Type || a.Status != b.Status || a.Reason != b.Reason || a.Message != b.Message || a.ObservedGeneration != b.ObservedGeneration {
			return false
		}
	}
	return true
}

// endpointChanged is the update filter of the endpoint watch. It passes the
// changes readiness and key delivery follow: the spec (assignment, hostname,
// lifecycle), the conditions, the revisions, the certificate's expiry and the
// delivery receipts. It drops resyncs and writes that only move a timestamp,
// such as VerifiedAt or a condition's transition time.
var endpointChanged = predicate.TypedFuncs[*connectv1alpha1.ConnectEndpoint]{
	UpdateFunc: func(e event.TypedUpdateEvent[*connectv1alpha1.ConnectEndpoint]) bool {
		old, updated := e.ObjectOld, e.ObjectNew
		return !equality.Semantic.DeepEqual(old.Spec, updated.Spec) ||
			!sameConditions(old.Status.Conditions, updated.Status.Conditions) ||
			old.Status.Revision != updated.Status.Revision ||
			old.Status.ActivationRevision != updated.Status.ActivationRevision ||
			old.Status.CertificateRevision != updated.Status.CertificateRevision ||
			!equality.Semantic.DeepEqual(old.Status.PreviousServing, updated.Status.PreviousServing) ||
			!equality.Semantic.DeepEqual(old.Status.NotAfter, updated.Status.NotAfter) ||
			!equality.Semantic.DeepEqual(old.Status.DeliveryReceipts, updated.Status.DeliveryReceipts) ||
			!old.DeletionTimestamp.Equal(updated.DeletionTimestamp)
	},
}

// hubBindingChanged is the update filter of the hub ResourceBinding watches.
// Karmada rewrites a binding for many reasons; this passes a new generation,
// a new set of target clusters, a scheduling outcome, a cell's reflected
// status, and deletion.
var hubBindingChanged = predicate.TypedFuncs[*bindingapi.ResourceBinding]{
	UpdateFunc: func(e event.TypedUpdateEvent[*bindingapi.ResourceBinding]) bool {
		old, updated := e.ObjectOld, e.ObjectNew
		return old.Generation != updated.Generation ||
			!equality.Semantic.DeepEqual(old.Spec.Clusters, updated.Spec.Clusters) ||
			old.Status.SchedulerObservedGeneration != updated.Status.SchedulerObservedGeneration ||
			!sameConditions(old.Status.Conditions, updated.Status.Conditions) ||
			!equality.Semantic.DeepEqual(old.Status.AggregatedStatus, updated.Status.AggregatedStatus) ||
			!old.DeletionTimestamp.Equal(updated.DeletionTimestamp)
	},
}

// Hub kinds whose scheduling and reflected status the project-side
// reconcilers read, by their ResourceBinding's resource reference.
var (
	hubRequestKind = connectv1alpha1.GroupVersion.WithKind("GatewayProvisioningRequest")
	hubKeyKind     = schema.GroupVersionKind{Group: "galactic.datumapis.com", Version: "v1alpha1", Kind: "MASQUEAuthorizedKey"}
)

// hubResourceBindingEndpoint returns the endpoint behind a hub ResourceBinding
// of the given kind, or nil for another kind or an unknown endpoint. The
// binding's resource is named after its endpoint: a request exactly, a key
// with a suffix. One read of the endpoint cache finds it.
func (w *ExternalWatches) hubResourceBindingEndpoint(ctx context.Context, binding *bindingapi.ResourceBinding, kind schema.GroupVersionKind) (*connectv1alpha1.ConnectEndpoint, error) {
	ref := binding.Spec.Resource
	if ref.Kind != kind.Kind || ref.APIVersion != kind.GroupVersion().String() {
		return nil, nil
	}
	name, ok := endpoints.EndpointNameOf(ref.Name)
	if !ok || (kind == hubRequestKind) != (name == ref.Name) {
		return nil, nil
	}
	endpoint := &connectv1alpha1.ConnectEndpoint{}
	if err := w.ServiceProject.Get(ctx, client.ObjectKey{Namespace: w.Namespace, Name: name}, endpoint); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return endpoint, nil
}

// bindingsForGateway returns the requests of the network bindings that name a
// gateway.
func bindingsForGateway(ctx context.Context, reader client.Reader, namespace, gateway string) ([]reconcile.Request, error) {
	var list connectv1alpha1.ConnectNetworkBindingList
	if err := reader.List(ctx, &list, client.InNamespace(namespace)); err != nil {
		logMappingError(ctx, err, "bindings")
		return nil, err
	}
	var requests []reconcile.Request
	for index := range list.Items {
		if binding := &list.Items[index]; binding.Spec.GatewayRef == gateway {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(binding)})
		}
	}
	return requests, nil
}

// bindingRequests returns the requests of an engaged project's network
// bindings that match, for events outside the project cluster.
func bindingRequests(ctx context.Context, clusters clusterReader, project multicluster.ClusterName, namespace string, match func(*connectv1alpha1.ConnectNetworkBinding) bool) []mcreconcile.Request {
	reader, err := clusters(ctx, project)
	if err != nil {
		return nil
	}
	var list connectv1alpha1.ConnectNetworkBindingList
	if err := reader.List(ctx, &list, client.InNamespace(namespace)); err != nil {
		logMappingError(ctx, err, "list")
		return nil
	}
	var requests []mcreconcile.Request
	for index := range list.Items {
		if binding := &list.Items[index]; match(binding) {
			requests = append(requests, mcreconcile.Request{ClusterName: project, Request: reconcile.Request{NamespacedName: client.ObjectKeyFromObject(binding)}})
		}
	}
	return requests
}

// endpointBindingRequests maps an endpoint to the bindings of its gateway.
func endpointBindingRequests(ctx context.Context, clusters clusterReader, endpoint *connectv1alpha1.ConnectEndpoint) []mcreconcile.Request {
	spec := endpoint.Spec
	if spec.CustomerProject == "" || spec.GatewayNamespace == "" || spec.GatewayName == "" {
		return nil
	}
	return bindingRequests(ctx, clusters, multicluster.ClusterName(spec.CustomerProject), spec.GatewayNamespace, func(binding *connectv1alpha1.ConnectNetworkBinding) bool {
		return binding.Spec.GatewayRef == spec.GatewayName
	})
}

// lenientRaw wraps a source of a cache that another cluster's permissions
// decide.
func lenientRaw(src source.TypedSource[mcreconcile.Request]) source.TypedSource[mcreconcile.Request] {
	return lenientSource{src}
}

// endpointGatewaySource enqueues the gateway that owns each changed endpoint.
func (w *ExternalWatches) endpointGatewaySource(clusters clusterReader) source.TypedSource[mcreconcile.Request] {
	return lenientRaw(source.TypedKind(w.ServiceProject, &connectv1alpha1.ConnectEndpoint{}, handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, endpoint *connectv1alpha1.ConnectEndpoint) []mcreconcile.Request {
		return endpointGatewayRequests(ctx, clusters, endpoint)
	}), endpointChanged))
}

// endpointBindingSource enqueues the bindings of each changed endpoint's
// gateway.
func (w *ExternalWatches) endpointBindingSource(clusters clusterReader) source.TypedSource[mcreconcile.Request] {
	return lenientRaw(source.TypedKind(w.ServiceProject, &connectv1alpha1.ConnectEndpoint{}, handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, endpoint *connectv1alpha1.ConnectEndpoint) []mcreconcile.Request {
		return endpointBindingRequests(ctx, clusters, endpoint)
	}), endpointChanged))
}

// hubRequestGatewaySource enqueues the gateway whose endpoint's hub request
// was scheduled, rescheduled or left unscheduled: a Location no gateway
// cluster serves is read from the request's ResourceBinding.
func (w *ExternalWatches) hubRequestGatewaySource(clusters clusterReader) source.TypedSource[mcreconcile.Request] {
	return lenientRaw(source.TypedKind(w.Hub, &bindingapi.ResourceBinding{}, handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, obj *bindingapi.ResourceBinding) []mcreconcile.Request {
		endpoint, err := w.hubResourceBindingEndpoint(ctx, obj, hubRequestKind)
		if err != nil || endpoint == nil {
			return nil
		}
		return endpointGatewayRequests(ctx, clusters, endpoint)
	}), hubBindingChanged))
}

// stepSourceGatewayRequests is the request for the gateway whose endpoint a
// certificate request or DNS record of the service project belongs to. Both
// are named after their endpoint, so one read of the endpoint cache finds it.
func (w *ExternalWatches) stepSourceGatewayRequests(ctx context.Context, clusters clusterReader, obj client.Object) []mcreconcile.Request {
	name, ok := endpoints.EndpointNameOf(obj.GetName())
	if !ok || obj.GetNamespace() != w.Namespace {
		return nil
	}
	endpoint := &connectv1alpha1.ConnectEndpoint{}
	if err := w.ServiceProject.Get(ctx, client.ObjectKey{Namespace: w.Namespace, Name: name}, endpoint); err != nil {
		return nil
	}
	return endpointGatewayRequests(ctx, clusters, endpoint)
}

// stepSourceChanged is the update filter of the certificate request and DNS
// record watches. A placement's steps read the conditions the certificates
// and DNS services write, at the object's generation, so it passes a change
// to either and to deletion, and drops resyncs and every other write.
var stepSourceChanged = predicate.TypedFuncs[*unstructured.Unstructured]{
	UpdateFunc: func(e event.TypedUpdateEvent[*unstructured.Unstructured]) bool {
		old, updated := e.ObjectOld, e.ObjectNew
		before, _, _ := unstructured.NestedSlice(old.Object, "status", "conditions")
		after, _, _ := unstructured.NestedSlice(updated.Object, "status", "conditions")
		return old.GetGeneration() != updated.GetGeneration() ||
			!equality.Semantic.DeepEqual(before, after) ||
			!old.GetDeletionTimestamp().Equal(updated.GetDeletionTimestamp())
	},
}

// stepSourceGatewaySource enqueues the gateway whose endpoint's certificate
// request or DNS record was created, deleted or given a new condition: the
// gateway's placements report the certificate and DNS steps from them. It
// reads the informer the endpoint controller already runs for the kind, so it
// needs no permission the endpoint controller does not have.
func (w *ExternalWatches) stepSourceGatewaySource(clusters clusterReader, kind schema.GroupVersionKind) source.TypedSource[mcreconcile.Request] {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(kind)
	return lenientRaw(source.TypedKind(w.ServiceProject, obj, handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, obj *unstructured.Unstructured) []mcreconcile.Request {
		return w.stepSourceGatewayRequests(ctx, clusters, obj)
	}), stepSourceChanged))
}

// hubKeyBindingSource enqueues the bindings of the gateway whose endpoint
// holds an authorized key that changed on the hub. The cell reports a key's
// status through its ResourceBinding's aggregated status, and the bindings of
// the gateway follow it.
func (w *ExternalWatches) hubKeyBindingSource(clusters clusterReader) source.TypedSource[mcreconcile.Request] {
	return lenientRaw(source.TypedKind(w.Hub, &bindingapi.ResourceBinding{}, handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, obj *bindingapi.ResourceBinding) []mcreconcile.Request {
		endpoint, err := w.hubResourceBindingEndpoint(ctx, obj, hubKeyKind)
		if err != nil || endpoint == nil {
			return nil
		}
		return endpointBindingRequests(ctx, clusters, endpoint)
	}), hubBindingChanged))
}

// inputWatch is a watch of an object in every engaged project cluster that a
// reconciler reads. handler maps an event to the requests of the reconciled
// kind in the same cluster.
type inputWatch struct {
	name       string
	obj        client.Object
	handler    func(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request
	predicates []predicate.Predicate
	// changed, when set, is told which project an object changed in, before the
	// requests handler maps it to are queued.
	changed func(project string)
}

// multicluster is the watch as a source engaged in each project. It is
// lenient: a project missing the kind's CRD or permission leaves its
// reconcilers on the resync instead of stopping the controller.
func (w inputWatch) multicluster() mcsource.TypedSource[client.Object, mcreconcile.Request] {
	return lenientClusters{mcsource.TypedKind[client.Object, mcreconcile.Request](w.obj, clusterMapped(w.handler, w.changed), w.predicates...)}
}

// clusterMapped adapts a map function that reads the engaged cluster the
// event came from into a handler for objects in that cluster. changed, when set,
// is told the cluster first.
func clusterMapped(fn func(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request, changed func(project string)) mchandler.TypedEventHandlerFunc[client.Object, mcreconcile.Request] {
	return func(name multicluster.ClusterName, cl cluster.Cluster) handler.TypedEventHandler[client.Object, mcreconcile.Request] {
		return mchandler.TypedInjectCluster[client.Object, mcreconcile.Request](handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []mcreconcile.Request {
			if changed != nil {
				changed(string(name))
			}
			requests := fn(ctx, cl.GetClient(), obj)
			result := make([]mcreconcile.Request, 0, len(requests))
			for _, request := range requests {
				result = append(result, mcreconcile.Request{ClusterName: name, Request: request})
			}
			return result
		}))(name, cl)
	}
}

// gatewayInputWatches are what a managed gateway's placements are built from.
func gatewayInputWatches() []inputWatch {
	return []inputWatch{{name: "location", obj: locationObject(), handler: locationGateways, predicates: []predicate.Predicate{predicate.Funcs{UpdateFunc: locationChanged}}}}
}

// bindingInputWatches are what a managed binding is resolved from. In demand
// mode they include the claims, Networks and NetworkContexts its key is built
// from.
func bindingInputWatches(demand bool) []inputWatch {
	watches := []inputWatch{
		{name: "placement", obj: &connectv1alpha1.ConnectGatewayPlacement{}, handler: placementBindings},
		{name: "gateway", obj: &connectv1alpha1.ConnectGateway{}, handler: gatewayBindings},
		{name: "connector", obj: &connectv1alpha1.Connector{}, handler: connectorBindings},
		{name: "policy", obj: &connectv1alpha1.ConnectConnectionPolicy{}, handler: policyBindings},
		{name: "network", obj: networkObject(), handler: networkBindings},
	}
	if demand {
		watches = append(watches,
			inputWatch{name: "networkcontext", obj: networkContextObject(), handler: networkContextBindings, predicates: []predicate.Predicate{predicate.Funcs{UpdateFunc: networkContextChanged}}},
			inputWatch{name: "ipclaim", obj: ipClaimObject(), handler: ipClaimBindings, predicates: []predicate.Predicate{ipClaimChanged}},
		)
	}
	return watches
}

// placementBindings maps a placement to the bindings of its gateway.
func placementBindings(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	placement, ok := obj.(*connectv1alpha1.ConnectGatewayPlacement)
	if !ok {
		return nil
	}
	requests, _ := bindingsForGateway(ctx, reader, placement.Namespace, placement.Spec.GatewayRef)
	return requests
}

// gatewayBindings maps a gateway to its bindings.
func gatewayBindings(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	requests, _ := bindingsForGateway(ctx, reader, obj.GetNamespace(), obj.GetName())
	return requests
}

// connectorBindings maps a Connector to its own bindings and to the bindings
// of the gateways they name: which Connector owns a private DNS name is
// decided among all the Connectors of a gateway (uniqueDNSOwners), so a
// Connector's change can change a sibling's key.
func connectorBindings(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	var list connectv1alpha1.ConnectNetworkBindingList
	if err := reader.List(ctx, &list, client.InNamespace(obj.GetNamespace())); err != nil {
		logMappingError(ctx, err, "list")
		return nil
	}
	gateways := map[string]bool{}
	for index := range list.Items {
		if binding := &list.Items[index]; binding.Spec.ConnectorRef == obj.GetName() {
			gateways[binding.Spec.GatewayRef] = true
		}
	}
	var requests []reconcile.Request
	for index := range list.Items {
		if binding := &list.Items[index]; binding.Spec.ConnectorRef == obj.GetName() || gateways[binding.Spec.GatewayRef] {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(binding)})
		}
	}
	return requests
}

// policyBindings maps a connection policy to every binding of its namespace:
// a policy selects gateways and Connectors by labels.
func policyBindings(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	var list connectv1alpha1.ConnectNetworkBindingList
	if err := reader.List(ctx, &list, client.InNamespace(obj.GetNamespace())); err != nil {
		logMappingError(ctx, err, "list")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for index := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[index])})
	}
	return requests
}

// networkBindings maps a Network to the bindings that follow it: those whose
// gateway's Spec.NetworkRef names it and those that name it themselves. A new
// binding learns the Network's prefix from this.
func networkBindings(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	return bindingsOfNetwork(ctx, reader, obj.GetNamespace(), obj.GetName())
}

func bindingsOfNetwork(ctx context.Context, reader client.Reader, namespace, network string) []reconcile.Request {
	if network == "" {
		return nil
	}
	var gateways connectv1alpha1.ConnectGatewayList
	if err := reader.List(ctx, &gateways, client.InNamespace(namespace)); err != nil {
		logMappingError(ctx, err, "gateways")
		return nil
	}
	named := map[string]bool{}
	for index := range gateways.Items {
		if gateways.Items[index].Spec.NetworkRef == network {
			named[gateways.Items[index].Name] = true
		}
	}
	var bindings connectv1alpha1.ConnectNetworkBindingList
	if err := reader.List(ctx, &bindings, client.InNamespace(namespace)); err != nil {
		logMappingError(ctx, err, "bindings")
		return nil
	}
	var requests []reconcile.Request
	for index := range bindings.Items {
		if binding := &bindings.Items[index]; binding.Spec.NetworkRef == network || named[binding.Spec.GatewayRef] {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(binding)})
		}
	}
	return requests
}

// networkContextBindings maps a NetworkContext to the bindings of the Network
// it belongs to. The private DNS resolver of a binding's key comes from it.
func networkContextBindings(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	network, _, _ := unstructured.NestedString(obj.(*unstructured.Unstructured).Object, "spec", "network", "name")
	return bindingsOfNetwork(ctx, reader, obj.GetNamespace(), network)
}

// networkContextChanged passes the changes of what a resolver is derived
// from: the Network a context belongs to and its DNS.
func networkContextChanged(e event.UpdateEvent) bool {
	old, ok := e.ObjectOld.(*unstructured.Unstructured)
	updated, newOK := e.ObjectNew.(*unstructured.Unstructured)
	if !ok || !newOK {
		return true
	}
	oldNetwork, _, _ := unstructured.NestedString(old.Object, "spec", "network", "name")
	newNetwork, _, _ := unstructured.NestedString(updated.Object, "spec", "network", "name")
	oldDNS, _, _ := unstructured.NestedFieldNoCopy(old.Object, "spec", "dns")
	newDNS, _, _ := unstructured.NestedFieldNoCopy(updated.Object, "spec", "dns")
	return oldNetwork != newNetwork || !equality.Semantic.DeepEqual(oldDNS, newDNS)
}

// ipClaimBindings maps a claim to the bindings of the gateway that owns it.
func ipClaimBindings(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	owner := metav1.GetControllerOf(obj)
	if owner == nil || owner.Kind != "ConnectGateway" {
		return nil
	}
	requests, _ := bindingsForGateway(ctx, reader, obj.GetNamespace(), owner.Name)
	return requests
}

// ipClaimChanged passes the claims Connect made for a gateway's keys, and
// of those only a change to spec or status.
var ipClaimChanged = predicate.Funcs{
	CreateFunc:  func(e event.CreateEvent) bool { return hasLabel(e.Object, demandAddressGatewayLabel) },
	DeleteFunc:  func(e event.DeleteEvent) bool { return hasLabel(e.Object, demandAddressGatewayLabel) },
	GenericFunc: func(e event.GenericEvent) bool { return hasLabel(e.Object, demandAddressGatewayLabel) },
	UpdateFunc: func(e event.UpdateEvent) bool {
		old, ok := e.ObjectOld.(*unstructured.Unstructured)
		updated, newOK := e.ObjectNew.(*unstructured.Unstructured)
		if !ok || !newOK || (!hasLabel(old, demandAddressGatewayLabel) && !hasLabel(updated, demandAddressGatewayLabel)) {
			return false
		}
		return !equality.Semantic.DeepEqual(old.Object["spec"], updated.Object["spec"]) ||
			!equality.Semantic.DeepEqual(old.Object["status"], updated.Object["status"]) ||
			!old.GetDeletionTimestamp().Equal(updated.GetDeletionTimestamp())
	},
}

func hasLabel(obj client.Object, label string) bool {
	_, ok := obj.GetLabels()[label]
	return ok
}

// locationGateways maps a Location to every managed gateway in the project,
// since the Locations a gateway's selector matches are read at reconcile.
func locationGateways(ctx context.Context, reader client.Reader, _ client.Object) []reconcile.Request {
	var list connectv1alpha1.ConnectGatewayList
	if err := reader.List(ctx, &list); err != nil {
		logMappingError(ctx, err, "list")
		return nil
	}
	var requests []reconcile.Request
	for index := range list.Items {
		if gateway := &list.Items[index]; effectiveGatewayContract(gateway.Spec) == managedGatewayContract {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gateway)})
		}
	}
	return requests
}

// locationChanged passes the changes a gateway's placements follow: a
// Location's topology labels, spec, readiness and deletion. A Location
// appearing or going is a create or delete event.
func locationChanged(e event.UpdateEvent) bool {
	oldLocation, ok := e.ObjectOld.(*unstructured.Unstructured)
	newLocation, newOK := e.ObjectNew.(*unstructured.Unstructured)
	if !ok || !newOK {
		return true
	}
	return !equality.Semantic.DeepEqual(oldLocation.GetLabels(), newLocation.GetLabels()) ||
		!equality.Semantic.DeepEqual(oldLocation.Object["spec"], newLocation.Object["spec"]) ||
		!equality.Semantic.DeepEqual(oldLocation.Object["status"], newLocation.Object["status"]) ||
		!oldLocation.GetDeletionTimestamp().Equal(newLocation.GetDeletionTimestamp())
}

func unstructuredOf(gvk schema.GroupVersionKind) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(gvk)
	return obj
}

func locationObject() *unstructured.Unstructured {
	return unstructuredOf(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"})
}

func networkObject() *unstructured.Unstructured {
	return unstructuredOf(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"})
}

func networkContextObject() *unstructured.Unstructured {
	return unstructuredOf(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkContext"})
}

func ipClaimObject() *unstructured.Unstructured { return unstructuredOf(ipClaimGVK) }

// bindingRequeue is when a managed binding looks again without an event.
//
// A legacy managed binding polls (see legacyResync). A demand binding follows
// its inputs through watches, so it waits only for deadlines it knows: a
// binding waiting for the Location it prefers moves to another placement once
// demandPreferredGrace has passed. The end of a private DNS hold and a key
// pending for KeyPendingDeadline are reported by the code that knows them,
// through endpoints.WakeAfter.
func bindingRequeue(binding *connectv1alpha1.ConnectNetworkBinding, now time.Time, demand bool) time.Duration {
	ready := meta.FindStatusCondition(binding.Status.Conditions, "Ready")
	isReady := ready != nil && ready.Status == metav1.ConditionTrue
	if !demand {
		if isReady {
			return legacyResync
		}
		return legacyNotReadyRequeue
	}
	if !isReady && binding.Spec.PreferredLocation != "" {
		if remaining := demandPreferredGrace - now.Sub(binding.CreationTimestamp.Time); remaining > 0 {
			return remaining + time.Second
		}
	}
	return 0
}
