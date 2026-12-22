package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/source"
	mcbuilder "sigs.k8s.io/multicluster-runtime/pkg/builder"
	mccontroller "sigs.k8s.io/multicluster-runtime/pkg/controller"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"
	mcsource "sigs.k8s.io/multicluster-runtime/pkg/source"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
)

type ConnectReconciler struct {
	Endpoints *endpoints.Service
	// Watches carry state outside the project clusters to the reconcilers
	// that read it; see ExternalWatches. Nil leaves them on their resync.
	Watches     *ExternalWatches
	mgr         mcmanager.Manager
	kind        string
	classClient client.Client
	// seen is the last generation of each object this reconciler woke
	// endpoints for; see kickReason.
	seen seenGenerations
	// registered lists every watch this reconciler's setup added, as
	// "controller/watch". The controllers it builds add a watch only through
	// watchSource, rawSource and ownedBy. The consumer placement controller
	// (ConsumerPlacement.setup) and the endpoint controller (Service.Watches)
	// list theirs the same way.
	registered []string
}

func (r *ConnectReconciler) record(controller, watch string) {
	r.registered = append(r.registered, controller+"/"+watch)
}

// ownedBy makes a controller watch the objects it owns.
func (r *ConnectReconciler) ownedBy(bldr *mcbuilder.Builder, controller string, owned client.Object) *mcbuilder.Builder {
	r.record(controller, "owns "+reflect.TypeOf(owned).Elem().Name())
	return bldr.Owns(owned)
}

// rawSource makes a controller watch a source outside its project clusters.
func (r *ConnectReconciler) rawSource(bldr *mcbuilder.Builder, controller, name string, src source.TypedSource[mcreconcile.Request]) *mcbuilder.Builder {
	r.record(controller, name)
	return bldr.WatchesRawSource(src)
}

// watchSource makes a built controller watch an object in every engaged
// project cluster.
func (r *ConnectReconciler) watchSource(built mccontroller.Controller, controller, name string, src mcsource.TypedSource[client.Object, mcreconcile.Request]) error {
	r.record(controller, name)
	return built.MultiClusterWatch(src)
}

// +kubebuilder:rbac:groups=connect.datumapis.com,resources=connectorclasses;connectgatewayclasses;connectors;connectoradvertisements;connectgateways;connectgatewayplacements;connectconnectionpolicies;connectnetworkbindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=connect.datumapis.com,resources=connectorclasses/status;connectgatewayclasses/status;connectors/status;connectoradvertisements/status;connectgateways/status;connectgatewayplacements/status;connectconnectionpolicies/status;connectnetworkbindings/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=compute.datumapis.com,resources=workloads,verbs=get;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=configmaps;secrets,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=core,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=locations.miloapis.com,resources=locations,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.datumapis.com,resources=networks;networkcontexts,verbs=get;list;watch
// +kubebuilder:rbac:groups=ipam.miloapis.com,resources=ipclaims,verbs=get;list;watch;create;delete

func (r *ConnectReconciler) SetupWithManager(mgr mcmanager.Manager) error {
	local := mgr.GetLocalManager()
	if err := builder.ControllerManagedBy(local).Named("connectorclass").For(&connectv1alpha1.ConnectorClass{}).Complete(&ConnectorClassReconciler{client: local.GetClient()}); err != nil {
		return fmt.Errorf("register ConnectorClass controller: %w", err)
	}
	demand := r.Endpoints != nil && r.Endpoints.Demand != nil
	if r.Endpoints != nil {
		r.Watches.report(demand)
	}
	clusters := managerClusters(mgr)
	for _, item := range []struct {
		name string
		obj  client.Object
	}{
		{"connectgatewayclass", &connectv1alpha1.ConnectGatewayClass{}},
		{"connector", &connectv1alpha1.Connector{}},
		{"connectoradvertisement", &connectv1alpha1.ConnectorAdvertisement{}},
		{"connectgateway", &connectv1alpha1.ConnectGateway{}},
		{"connectconnectionpolicy", &connectv1alpha1.ConnectConnectionPolicy{}},
		{"connectnetworkbinding", &connectv1alpha1.ConnectNetworkBinding{}},
	} {
		bldr := mcbuilder.ControllerManagedBy(mgr).Named(item.name).For(item.obj,
			mcbuilder.WithEngageWithLocalCluster(false))
		if item.name == "connectgateway" {
			bldr = r.ownedBy(bldr, item.name, &connectv1alpha1.ConnectGatewayPlacement{})
		}
		var inputs []inputWatch
		var classes []classSource
		switch item.name {
		case "connectgateway":
			if r.Endpoints != nil {
				bldr = r.watchGatewayInputs(bldr, item.name, clusters)
			}
			inputs = gatewayInputWatches()
		case "connectnetworkbinding":
			if r.Endpoints != nil {
				bldr = r.watchBindingInputs(bldr, item.name, clusters)
			}
			inputs = bindingInputWatches(demand)
		case "connector":
			// The platform class a Connector names is in this cluster, and
			// two Connectors with one key decide between themselves.
			classes = append(classes, classSource{classes: local.GetCache(), requests: connectorsOfClass})
			inputs = connectorInputWatches()
		case "connectoradvertisement":
			inputs = advertisementInputWatches()
		case "connectconnectionpolicy":
			inputs = policyInputWatches()
		}
		built, err := bldr.Build(&ConnectReconciler{mgr: mgr, kind: item.name, classClient: local.GetClient(), Endpoints: r.Endpoints})
		if err != nil {
			return fmt.Errorf("register %s controller: %w", item.name, err)
		}
		for _, input := range inputs {
			if err := r.watchSource(built, item.name, input.name, input.multicluster()); err != nil {
				return fmt.Errorf("watch %s for the %s controller: %w", input.name, item.name, err)
			}
		}
		for _, class := range classes {
			if err := r.watchSource(built, item.name, "platform classes", class); err != nil {
				return fmt.Errorf("watch platform classes for the %s controller: %w", item.name, err)
			}
		}
	}
	return nil
}

func (r *ConnectReconciler) demand() bool { return r.Endpoints != nil && r.Endpoints.Demand != nil }

// kickNamespaceGateways wakes the endpoints of every gateway in a namespace.
func (r *ConnectReconciler) kickNamespaceGateways(ctx context.Context, c client.Reader, project, namespace string) {
	if !r.demand() {
		return
	}
	var gateways connectv1alpha1.ConnectGatewayList
	if err := c.List(ctx, &gateways, client.InNamespace(namespace)); err != nil {
		logMappingError(ctx, err, "gateways")
		return
	}
	for index := range gateways.Items {
		r.Endpoints.KickGateway(ctx, project, namespace, gateways.Items[index].Name)
	}
}

// kickConnectorGateways wakes the endpoints of the gateways whose bindings
// name a Connector, and counts the kick as reason. Without demand mode the
// endpoints read no Connector, so nothing is woken and nothing is counted.
func (r *ConnectReconciler) kickConnectorGateways(ctx context.Context, c client.Reader, project string, key client.ObjectKey, reason string) {
	if !r.demand() {
		return
	}
	recordKick("connector", reason)
	var bindings connectv1alpha1.ConnectNetworkBindingList
	if err := c.List(ctx, &bindings, client.InNamespace(key.Namespace)); err != nil {
		logMappingError(ctx, err, "bindings")
		return
	}
	kicked := map[string]bool{}
	for index := range bindings.Items {
		if gateway := bindings.Items[index].Spec.GatewayRef; bindings.Items[index].Spec.ConnectorRef == key.Name && !kicked[gateway] {
			kicked[gateway] = true
			r.Endpoints.KickGateway(ctx, project, key.Namespace, gateway)
		}
	}
}

// kickPolicyGateways wakes the endpoints of the gateways in a policy's
// namespace, and counts the kick as reason. A policy's gateways are chosen by
// name or label and change with the policy, so every gateway of the namespace
// is woken.
func (r *ConnectReconciler) kickPolicyGateways(ctx context.Context, c client.Reader, project, namespace, reason string) {
	if !r.demand() {
		return
	}
	recordKick("policy", reason)
	r.kickNamespaceGateways(ctx, c, project, namespace)
}

// managerClusters reads the engaged project clusters of a manager.
func managerClusters(mgr mcmanager.Manager) clusterReader {
	return func(ctx context.Context, name multicluster.ClusterName) (client.Reader, error) {
		cl, err := mgr.GetCluster(ctx, name)
		if err != nil {
			return nil, err
		}
		return cl.GetClient(), nil
	}
}

// watchGatewayInputs makes a managed gateway follow the endpoints the endpoint
// layer writes for it in the service project, and the scheduling of their hub
// requests, instead of polling for them. Its Locations are watched with
// gatewayInputWatches, and its placements are owned.
func (r *ConnectReconciler) watchGatewayInputs(bldr *mcbuilder.Builder, controller string, clusters clusterReader) *mcbuilder.Builder {
	if r.Watches == nil {
		return bldr
	}
	if r.Watches.ServiceProject != nil {
		bldr = r.rawSource(bldr, controller, "endpoints", r.Watches.endpointGatewaySource(clusters))
		if r.Watches.Hub != nil && r.Endpoints.Demand != nil {
			bldr = r.rawSource(bldr, controller, "hub requests", r.Watches.hubRequestGatewaySource(clusters))
		}
		if r.Endpoints.Demand != nil {
			// The placements' certificate and DNS steps are read from
			// these; see endpoints.StepKinds.
			for _, kind := range endpoints.StepKinds() {
				bldr = r.rawSource(bldr, controller, strings.ToLower(kind.Kind)+" conditions", r.Watches.stepSourceGatewaySource(clusters, kind))
			}
		}
	}
	return bldr
}

// watchBindingInputs makes a managed binding follow the gateway's endpoints
// and, in demand mode, the cell's reflected key status, instead of polling for
// them. The objects in the project cluster are watched with
// bindingInputWatches.
func (r *ConnectReconciler) watchBindingInputs(bldr *mcbuilder.Builder, controller string, clusters clusterReader) *mcbuilder.Builder {
	if r.Watches == nil || r.Watches.ServiceProject == nil {
		return bldr
	}
	bldr = r.rawSource(bldr, controller, "endpoints", r.Watches.endpointBindingSource(clusters))
	if r.Watches.Hub != nil && r.Endpoints.Demand != nil {
		bldr = r.rawSource(bldr, controller, "hub keys", r.Watches.hubKeyBindingSource(clusters))
	}
	return bldr
}

// SetupProjectedConnectorClassesWithManager registers ConnectorClass status
// reconciliation on an entitlement-scoped multicluster manager. The caller is
// responsible for engaging only projects with an active Connect entitlement.
//
// It reads the platform classes from mgr's local cluster. A change to one is an
// event for the class projected from it in each project.
func SetupProjectedConnectorClassesWithManager(mgr mcmanager.Manager) error {
	_, err := setupProjectedConnectorClasses(mgr)
	return err
}

// setupProjectedConnectorClasses registers the controller and returns the
// watches it added.
func setupProjectedConnectorClasses(mgr mcmanager.Manager) ([]string, error) {
	const name = "connectorclass-projected"
	local := mgr.GetLocalManager()
	r := &ConnectReconciler{mgr: mgr, kind: "connectorclass", classClient: local.GetClient()}
	built, err := mcbuilder.ControllerManagedBy(mgr).
		Named(name).
		For(&connectv1alpha1.ConnectorClass{}, mcbuilder.WithEngageWithLocalCluster(false)).
		Build(r)
	if err != nil {
		return nil, fmt.Errorf("register projected ConnectorClass controller: %w", err)
	}
	if err := r.watchSource(built, name, "platform classes", classSource{classes: local.GetCache(), requests: projectedClassOf}); err != nil {
		return nil, fmt.Errorf("watch platform classes for the projected ConnectorClass controller: %w", err)
	}
	return r.registered, nil
}

func (r *ConnectReconciler) Reconcile(ctx context.Context, req mcreconcile.Request) (result ctrl.Result, err error) {
	logger := log.FromContext(ctx).WithValues("projectCluster", req.ClusterName)
	cl, err := r.mgr.GetCluster(ctx, req.ClusterName)
	if err != nil {
		return ctrl.Result{}, err
	}
	c := cl.GetClient()
	key := req.NamespacedName
	// Each registered controller reconciles its own kind; absent objects are normal.
	switch r.kind {
	case "connectorclass":
		var obj connectv1alpha1.ConnectorClass
		if err := c.Get(ctx, key, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, err
		}
		if err := reconcileProjectedClass(ctx, c, r.classClient, &obj); err != nil {
			logger.Error(err, "reconcile projected ConnectorClass")
			return ctrl.Result{}, err
		}
		// The platform class it follows is watched; see classSource.
		return ctrl.Result{}, nil
	case "connectgatewayclass":
		var obj connectv1alpha1.ConnectGatewayClass
		if err := c.Get(ctx, key, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, err
		}
		if err := reconcileGatewayClass(ctx, c, r.classClient, &obj); err != nil {
			logger.Error(err, "reconcile ConnectGatewayClass")
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Minute}, nil
	case "connector":
		// A Connector that is gone, disabled or changed changes the keys its
		// bindings' gateways authorize, and revoking one must not wait for the
		// endpoint resync, so wake those endpoints when the reconcile changed
		// something, whatever else it did; see kickReason.
		tracker := trackWrites(c)
		c = tracker
		seenKey := req.String()
		var obj connectv1alpha1.Connector
		if err := c.Get(ctx, key, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				r.seen.forget(seenKey)
				r.kickConnectorGateways(ctx, c, string(req.ClusterName), key, kickGone)
				return ctrl.Result{}, nil
			}
			r.kickConnectorGateways(ctx, c, string(req.ClusterName), key, kickFailed)
			return ctrl.Result{}, err
		}
		tracker.reconciling(&obj)
		read := obj.GetResourceVersion()
		defer func() {
			if reason, kick := r.kickReason(seenKey, &obj, tracker, err, read); kick {
				r.kickConnectorGateways(ctx, c, string(req.ClusterName), key, reason)
			}
		}()
		if err := reconcileConnector(ctx, c, r.classClient, &obj); err != nil {
			logger.Error(err, "reconcile Connector")
			return ctrl.Result{}, err
		}
		// The referenced management-cluster class and the Connectors that
		// share its key are watched; see classSource and connectorInputWatches.
		return ctrl.Result{}, nil
	case "connectoradvertisement":
		var obj connectv1alpha1.ConnectorAdvertisement
		if err := c.Get(ctx, key, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				return ctrl.Result{}, nil
			}
			return ctrl.Result{}, err
		}
		if err := reconcileAdvertisement(ctx, c, &obj); err != nil {
			logger.Error(err, "reconcile ConnectorAdvertisement")
			return ctrl.Result{}, err
		}
		// A binding of the Connector gaining or losing its range changes
		// status.routes without changing the advertisement, and so does
		// another advertisement taking or giving up a network; the Connector,
		// its bindings and the other advertisements are watched, see
		// advertisementInputWatches.
	case "connectgateway":
		tracker := trackWrites(c)
		c = tracker
		seenKey := req.String()
		var obj connectv1alpha1.ConnectGateway
		if err := c.Get(ctx, key, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				// The gateway's endpoints end because it is gone; wake them
				// now rather than at the next resync.
				r.seen.forget(seenKey)
				if r.Endpoints != nil {
					recordKick("gateway", kickGone)
					r.Endpoints.KickGateway(ctx, string(req.ClusterName), key.Namespace, key.Name)
				}
				return ctrl.Result{}, nil
			}
			if r.Endpoints != nil {
				recordKick("gateway", kickFailed)
				r.Endpoints.KickGateway(ctx, string(req.ClusterName), key.Namespace, key.Name)
			}
			return ctrl.Result{}, err
		}
		tracker.reconciling(&obj)
		read := obj.GetResourceVersion()
		if r.Endpoints != nil {
			// The endpoints are woken when this reconcile changed something,
			// the gateway is deleting or was edited, and whenever it fails,
			// including before Sync, so that revoking one never waits on the
			// gateway reconciler being healthy. A reconcile that finds
			// everything as it was wakes nothing: it only repeats what the
			// endpoints already saw.
			defer func() {
				// Policies select gateways by label, and the endpoints'
				// network presence follows the policies that select the
				// gateway, so a label edit wakes them like a spec edit.
				if reason, kick := r.kickReasonWithLabels(seenKey, &obj, tracker, err, read, true); kick {
					recordKick("gateway", reason)
					r.Endpoints.KickGateway(ctx, string(req.ClusterName), obj.Namespace, obj.Name)
				}
			}()
		}
		if effectiveGatewayContract(obj.Spec) == managedGatewayContract {
			locations, listErr := listPlacementLocations(ctx, c)
			if listErr != nil {
				return ctrl.Result{}, listErr
			}
			if err := reconcileManagedGatewayPlacements(ctx, c, &obj, locations, r.Endpoints != nil); err != nil {
				logger.Error(err, "reconcile managed ConnectGateway placements")
				return ctrl.Result{}, err
			}
			if r.Endpoints != nil {
				if err := validateManagedGatewaySpec(obj.Spec); err != nil {
					return ctrl.Result{}, nil
				}
				selector, err := metav1.LabelSelectorAsSelector(&obj.Spec.Placement.LocationSelector)
				if err != nil {
					return ctrl.Result{}, err
				}
				selected := selectedEndpointLocations(selector, locations)
				if err := r.Endpoints.Sync(ctx, c, string(req.ClusterName), &obj, selected); err != nil {
					return ctrl.Result{}, err
				}
				if err := updateManagedEndpointStatus(ctx, c, &obj, selected); err != nil {
					return ctrl.Result{}, err
				}
				if r.Endpoints.Demand == nil {
					return ctrl.Result{RequeueAfter: legacyGatewayRequeue}, nil
				}
				// The endpoint layer's writes and the hub's scheduling
				// reach this gateway through watches; see
				// watchGatewayInputs. Nothing else is waited for.
				return ctrl.Result{}, nil
			}
			// Locations are watched (gatewayInputWatches) and placements
			// are owned, so the gateway is only reconciled when they change.
			return ctrl.Result{}, nil
		}
		if err := reconcileGateway(ctx, c, r.classClient, string(req.ClusterName), &obj, time.Now()); err != nil {
			logger.Error(err, "reconcile ConnectGateway")
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 20 * time.Second}, nil
	case "connectconnectionpolicy":
		seenKey := req.String()
		var obj connectv1alpha1.ConnectConnectionPolicy
		if err := c.Get(ctx, key, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				// The networks a gateway's endpoints advertise follow the
				// policies that select it, so a policy that is gone changes
				// them.
				r.seen.forget(seenKey)
				r.kickPolicyGateways(ctx, c, string(req.ClusterName), key.Namespace, kickGone)
				return ctrl.Result{}, nil
			}
			r.kickPolicyGateways(ctx, c, string(req.ClusterName), key.Namespace, kickFailed)
			return ctrl.Result{}, err
		}
		// An edit that changes the networks or gateways a policy names
		// changes what the endpoints advertise, and the reconcile it starts
		// writes only the policy's own status, so wake them for the edit.
		if !obj.GetDeletionTimestamp().IsZero() {
			r.kickPolicyGateways(ctx, c, string(req.ClusterName), key.Namespace, kickDeleting)
		} else if r.seen.changed(seenKey, obj.GetUID(), obj.GetGeneration(), "") {
			r.kickPolicyGateways(ctx, c, string(req.ClusterName), key.Namespace, kickSpec)
		}
		demand := r.Endpoints != nil && r.Endpoints.Demand != nil
		if err := reconcileConnectionPolicy(ctx, c, &obj, demand); err != nil {
			return ctrl.Result{}, err
		}
		// The gateways it resolves are watched; see policyInputWatches.
		return ctrl.Result{}, nil
	case "connectnetworkbinding":
		tracker := trackWrites(c)
		c = tracker
		seenKey := req.String()
		var obj connectv1alpha1.ConnectNetworkBinding
		if err := c.Get(ctx, key, &obj); err != nil {
			if apierrors.IsNotFound(err) {
				// A removed binding revokes its Connector's key. Its
				// gateway is no longer known, so wake the namespace's.
				r.seen.forget(seenKey)
				if r.demand() {
					recordKick("binding", kickGone)
				}
				r.kickNamespaceGateways(ctx, c, string(req.ClusterName), key.Namespace)
				return ctrl.Result{}, nil
			}
			if r.demand() {
				recordKick("binding", kickFailed)
				r.kickNamespaceGateways(ctx, c, string(req.ClusterName), key.Namespace)
			}
			return ctrl.Result{}, err
		}
		tracker.reconciling(&obj)
		read := obj.GetResourceVersion()
		if r.demand() {
			// Adding a key, changing one and removing one wake the gateway's
			// endpoints now: a binding that is deleting, was edited, failed
			// or changed the project wakes them. A reconcile that finds the
			// binding as it was wakes nothing.
			defer func() {
				if reason, kick := r.kickReason(seenKey, &obj, tracker, err, read); kick {
					recordKick("binding", reason)
					r.Endpoints.KickGateway(ctx, string(req.ClusterName), obj.Namespace, obj.Spec.GatewayRef)
				}
			}()
		}
		var gateway connectv1alpha1.ConnectGateway
		gatewayErr := c.Get(ctx, types.NamespacedName{Namespace: obj.Namespace, Name: obj.Spec.GatewayRef}, &gateway)
		if gatewayErr == nil && effectiveGatewayContract(gateway.Spec) == managedGatewayContract {
			var wakes func() time.Duration
			ctx, wakes = endpoints.CollectWakes(ctx)
			if err := reconcileManagedNetworkBinding(ctx, c, &obj, &gateway, r.Endpoints); err != nil {
				return ctrl.Result{}, err
			}
			// The binding follows its inputs through watches; see
			// watchBindingInputs and bindingInputWatches. It waits for
			// the deadlines the reconcile found and no others.
			now := time.Now()
			if r.Endpoints != nil {
				now = demandNow(r.Endpoints)
			}
			after := bindingRequeue(&obj, now, r.demand())
			if wake := wakes(); wake > 0 && (after == 0 || wake < after) {
				after = wake
			}
			return ctrl.Result{RequeueAfter: after}, nil
		}
		if gatewayErr != nil && !apierrors.IsNotFound(gatewayErr) {
			return ctrl.Result{}, gatewayErr
		}
		if err := reconcileNetworkBinding(ctx, c, string(req.ClusterName), &obj); err != nil {
			logger.Error(err, "reconcile ConnectNetworkBinding")
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: 20 * time.Second}, nil
	}
	return ctrl.Result{}, nil
}

type ConnectorClassReconciler struct{ client client.Client }

func (r *ConnectorClassReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var obj connectv1alpha1.ConnectorClass
	if err := r.client.Get(ctx, req.NamespacedName, &obj); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if err := reconcileClass(ctx, r.client, &obj); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

const gatewayControllerName = "connect.datum.net/gateway-controller"

func reconcileGatewayClass(ctx context.Context, projectClient, parameterClient client.Client, obj *connectv1alpha1.ConnectGatewayClass) error {
	before := obj.Status.DeepCopy()
	accepted, acceptedReason, acceptedMessage := metav1.ConditionTrue, "Accepted", "gateway class is accepted by this controller"
	ready, readyReason, readyMessage := metav1.ConditionTrue, "Ready", "gateway class implementation parameters are available"
	if obj.Spec.ControllerName != gatewayControllerName {
		accepted, acceptedReason, acceptedMessage = metav1.ConditionFalse, "UnsupportedController", "gateway class is assigned to a different controller"
		ready, readyReason, readyMessage = metav1.ConditionFalse, "NotAccepted", "gateway class is not accepted by this controller"
	} else if err := validateGatewayClassSpec(obj); err != nil {
		accepted, acceptedReason, acceptedMessage = metav1.ConditionFalse, "InvalidParameters", err.Error()
		ready, readyReason, readyMessage = metav1.ConditionFalse, "NotAccepted", "gateway class configuration is invalid"
	} else if _, err := loadGatewayClassConfig(ctx, parameterClient, obj); err != nil {
		if !apierrors.IsNotFound(err) && !errors.As(err, new(*gatewayClassParameterError)) {
			return err
		}
		ready, readyReason, readyMessage = metav1.ConditionFalse, "ParametersNotReady", err.Error()
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Accepted", Status: accepted, Reason: acceptedReason, Message: acceptedMessage, ObservedGeneration: obj.Generation})
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Ready", Status: ready, Reason: readyReason, Message: readyMessage, ObservedGeneration: obj.Generation})
	obj.Status.ObservedGeneration = obj.Generation
	if reflect.DeepEqual(before, &obj.Status) {
		return nil
	}
	return projectClient.Status().Update(ctx, obj)
}

func reconcileClass(ctx context.Context, c client.Client, obj *connectv1alpha1.ConnectorClass) error {
	before := obj.Status.DeepCopy()
	status, reason, message := metav1.ConditionTrue, "Valid", "ConnectorClass is valid"
	if len(obj.Spec.Transports) == 0 {
		status, reason, message = metav1.ConditionFalse, "NoTransport", "at least one transport must be configured"
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: message, ObservedGeneration: obj.Generation})
	obj.Status.ObservedGeneration = obj.Generation
	if reflect.DeepEqual(before, &obj.Status) {
		return nil
	}
	return c.Status().Update(ctx, obj)
}

func reconcileProjectedClass(ctx context.Context, projectClient, classClient client.Client, obj *connectv1alpha1.ConnectorClass) error {
	before := obj.Status.DeepCopy()
	status, reason, message := metav1.ConditionFalse, "BackingClassNotFound", "the platform ConnectorClass is not available"
	var backing connectv1alpha1.ConnectorClass
	if err := classClient.Get(ctx, types.NamespacedName{Name: obj.Name}, &backing); err != nil {
		if !apierrors.IsNotFound(err) {
			return err
		}
	} else if !reflect.DeepEqual(obj.Spec, backing.Spec) {
		reason, message = "ProjectionMismatch", "the projected ConnectorClass does not match the platform class"
	} else if condition := meta.FindStatusCondition(backing.Status.Conditions, "Ready"); condition == nil || condition.Status != metav1.ConditionTrue || condition.ObservedGeneration != backing.Generation {
		reason, message = "BackingClassNotReady", "the platform ConnectorClass is not Ready"
	} else {
		status, reason, message = metav1.ConditionTrue, "BackingClassReady", "the platform ConnectorClass is Ready"
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: message, ObservedGeneration: obj.Generation})
	obj.Status.ObservedGeneration = obj.Generation
	if reflect.DeepEqual(before, &obj.Status) {
		return nil
	}
	return projectClient.Status().Update(ctx, obj)
}

func reconcileConnector(ctx context.Context, c, classClient client.Client, obj *connectv1alpha1.Connector) error {
	before := obj.Status.DeepCopy()
	accepted, acceptedReason, acceptedMessage := metav1.ConditionTrue, "Accepted", "Connector class and identity are valid"
	if !obj.DeletionTimestamp.IsZero() {
		accepted, acceptedReason, acceptedMessage = metav1.ConditionFalse, "Deleting", "Connector is being deleted"
	} else if _, err := hex.DecodeString(obj.Spec.PublicKey); err != nil || len(obj.Spec.PublicKey) != 64 {
		accepted, acceptedReason, acceptedMessage = metav1.ConditionFalse, "InvalidPublicKey", "publicKey must be a 32-byte hexadecimal iroh public key"
	} else if errs := validation.IsDNS1123Subdomain(obj.Spec.ClassRef); len(errs) > 0 {
		accepted, acceptedReason, acceptedMessage = metav1.ConditionFalse, "InvalidClassReference", "classRef must be a DNS subdomain resource name"
	} else {
		var class connectv1alpha1.ConnectorClass
		err := classClient.Get(ctx, types.NamespacedName{Name: obj.Spec.ClassRef}, &class)
		if apierrors.IsNotFound(err) {
			accepted, acceptedReason, acceptedMessage = metav1.ConditionFalse, "ClassNotFound", "referenced ConnectorClass does not exist in the management cluster"
		} else if err != nil {
			return err
		} else if !contains(class.Spec.Transports, "masque-v1") {
			accepted, acceptedReason, acceptedMessage = metav1.ConditionFalse, "TransportUnsupported", "ConnectorClass does not advertise masque-v1"
		}
	}
	if accepted == metav1.ConditionTrue {
		reason, message, err := duplicateKeyRefusal(ctx, c, obj)
		if err != nil {
			return err
		}
		if reason != "" {
			accepted, acceptedReason, acceptedMessage = metav1.ConditionFalse, reason, message
		}
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Accepted", Status: accepted, Reason: acceptedReason, Message: acceptedMessage, ObservedGeneration: obj.Generation})
	ready, readyReason, readyMessage := metav1.ConditionFalse, "NotReady", "waiting for a valid Connector configuration"
	if accepted == metav1.ConditionTrue {
		ready, readyReason, readyMessage = metav1.ConditionTrue, "Configured", "Connector identity and class are valid"
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Ready", Status: ready, Reason: readyReason, Message: readyMessage, ObservedGeneration: obj.Generation})
	obj.Status.ObservedGeneration = obj.Generation
	if reflect.DeepEqual(before, &obj.Status) {
		return nil
	}
	return c.Status().Update(ctx, obj)
}

// duplicateKeyRefusal says why obj may not hold its public key because another
// Connector in the project holds it, as a reason and message, or returns ""
// when obj may hold it. A Connector already accepted with the key keeps it;
// otherwise the oldest one does and every later one is refused with
// DuplicatePublicKey. That refusal stays until the refused Connector's spec
// changes, so deleting the original does not hand its key to a copy, and a
// refused Connector never blocks another.
//
// Creation times have one-second resolution, so a copy can share the
// original's. Neither name nor UID says which came first, so when neither
// holds the key both are refused with DuplicatePublicKeyTie. That refusal is
// decided again on every reconcile: once either is deleted, the other is
// accepted.
func duplicateKeyRefusal(ctx context.Context, c client.Client, obj *connectv1alpha1.Connector) (string, string, error) {
	if previous := meta.FindStatusCondition(obj.Status.Conditions, "Accepted"); previous != nil && previous.Reason == "DuplicatePublicKey" && previous.ObservedGeneration == obj.Generation {
		return previous.Reason, previous.Message, nil
	}
	var connectors connectv1alpha1.ConnectorList
	if err := c.List(ctx, &connectors); err != nil {
		return "", "", err
	}
	key := normalizedPublicKey(obj)
	self := client.ObjectKeyFromObject(obj)
	// Only an acceptance granted for the Connector's current generation counts.
	// An older one may have been granted for another key, so a Connector that
	// edits its spec cannot carry it onto a key it did not hold.
	holds := func(connector *connectv1alpha1.Connector) bool {
		accepted := meta.FindStatusCondition(connector.Status.Conditions, "Accepted")
		return accepted != nil && accepted.Status == metav1.ConditionTrue && accepted.ObservedGeneration == connector.Generation
	}
	var tie *connectv1alpha1.Connector
	for index := range connectors.Items {
		other := &connectors.Items[index]
		if client.ObjectKeyFromObject(other) == self || normalizedPublicKey(other) != key {
			continue
		}
		// A refused copy holds nothing, so it cannot lock out the device
		// that owns the key when that device registers again.
		if refused := meta.FindStatusCondition(other.Status.Conditions, "Accepted"); refused != nil && refused.Reason == "DuplicatePublicKey" {
			continue
		}
		switch {
		case holds(other) && !holds(obj):
		case holds(obj) && !holds(other):
			continue
		case other.CreationTimestamp.Before(&obj.CreationTimestamp):
		case other.CreationTimestamp.Equal(&obj.CreationTimestamp):
			tie = other
			continue
		default:
			continue
		}
		return "DuplicatePublicKey", fmt.Sprintf("Connector %s already holds this public key", client.ObjectKeyFromObject(other)), nil
	}
	if tie != nil {
		return "DuplicatePublicKeyTie", fmt.Sprintf("Connector %s was created in the same second with this public key; delete the one that is not this device's", client.ObjectKeyFromObject(tie)), nil
	}
	return "", "", nil
}

func reconcileAdvertisement(ctx context.Context, c client.Client, obj *connectv1alpha1.ConnectorAdvertisement) error {
	before := obj.Status.DeepCopy()
	status, reason, message := metav1.ConditionTrue, "Accepted", "advertisement is accepted"
	var connector connectv1alpha1.Connector
	err := c.Get(ctx, types.NamespacedName{Name: obj.Spec.ConnectorRef, Namespace: obj.Namespace}, &connector)
	if apierrors.IsNotFound(err) {
		status, reason, message = metav1.ConditionFalse, "ConnectorNotFound", "referenced Connector does not exist in this project"
	} else if err != nil {
		return err
	} else if !connector.DeletionTimestamp.IsZero() || !meta.IsStatusConditionTrue(connector.Status.Conditions, "Ready") {
		status, reason, message = metav1.ConditionFalse, "ConnectorNotReady", "referenced Connector is not ready"
	}
	for _, service := range obj.Spec.Services {
		if service.Port < 1 || service.Port > 65535 || (service.Protocol != "TCP" && service.Protocol != "UDP") {
			status, reason, message = metav1.ConditionFalse, "InvalidService", "services must use TCP or UDP and ports from 1 to 65535"
			break
		}
	}
	networks := make([]netip.Prefix, 0, len(obj.Spec.Networks))
	for _, value := range obj.Spec.Networks {
		network, err := advertisedNetwork(value)
		if err != nil {
			status, reason, message = metav1.ConditionFalse, "InvalidNetwork", fmt.Sprintf("network %q: %v", value, err)
			break
		}
		networks = append(networks, network)
	}
	if status == metav1.ConditionTrue && len(networks) > 0 {
		holder, network, err := overlappingAdvertisement(ctx, c, obj, networks)
		if err != nil {
			return err
		}
		if holder != "" {
			status, reason, message = metav1.ConditionFalse, "NetworkOverlap", fmt.Sprintf("network %q overlaps a network ConnectorAdvertisement %q advertises for another Connector", network, holder)
		}
	}
	var routes []connectv1alpha1.AdvertisedRoute
	if status == metav1.ConditionTrue && len(networks) > 0 {
		if routes, err = advertisedRoutes(ctx, c, obj, networks); err != nil {
			return err
		}
	}
	obj.Status.Routes = routes
	// A Connector that is not ready keeps the networks its advertisement
	// held. Otherwise an outage, or a restart, would hand them to whoever
	// asked next.
	held := obj.Status.Networks
	obj.Status.Networks = nil
	switch {
	case status == metav1.ConditionTrue:
		obj.Status.Networks = append([]string(nil), obj.Spec.Networks...)
	case reason == "ConnectorNotReady":
		for _, network := range held {
			if slices.Contains(obj.Spec.Networks, network) {
				obj.Status.Networks = append(obj.Status.Networks, network)
			}
		}
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Accepted", Status: status, Reason: reason, Message: message, ObservedGeneration: obj.Generation})
	obj.Status.ObservedGeneration = obj.Generation
	if reflect.DeepEqual(before, &obj.Status) {
		return nil
	}
	return c.Status().Update(ctx, obj)
}

// overlappingAdvertisement names an advertisement for another Connector
// that keeps obj from a network, and the network of obj it overlaps. An IPv4
// address must lead to one Connector for a host at another site to reach it.
//
// An advertisement holds the networks it was last accepted with, for as long
// as its spec lists them. A network that is held cannot be taken: whoever
// asks for it later is refused, whatever the age of either object, so
// editing an old advertisement gains nothing. Age decides only between two
// advertisements that ask for a free network at once, or that both came to
// hold it in the same moment: the older keeps it, by creation time and then
// name. An advertisement refused for another reason asks for nothing. One
// whose Connector is not ready keeps what it held, so an outage does not
// hand a site's network to whoever asks next.
func overlappingAdvertisement(ctx context.Context, c client.Client, obj *connectv1alpha1.ConnectorAdvertisement, networks []netip.Prefix) (string, netip.Prefix, error) {
	var advertisements connectv1alpha1.ConnectorAdvertisementList
	if err := c.List(ctx, &advertisements, client.InNamespace(obj.Namespace)); err != nil {
		return "", netip.Prefix{}, err
	}
	sort.Slice(advertisements.Items, func(i, j int) bool { return advertisements.Items[i].Name < advertisements.Items[j].Name })
	own := heldNetworks(obj)
	holds := func(held []netip.Prefix, network netip.Prefix) bool {
		for _, candidate := range held {
			if candidate.Overlaps(network) {
				return true
			}
		}
		return false
	}
	for i := range advertisements.Items {
		other := &advertisements.Items[i]
		if other.Name == obj.Name || other.Spec.ConnectorRef == obj.Spec.ConnectorRef {
			continue
		}
		older := other.CreationTimestamp.Before(&obj.CreationTimestamp) ||
			(other.CreationTimestamp.Equal(&obj.CreationTimestamp) && other.Name < obj.Name)
		theirs := heldNetworks(other)
		condition := meta.FindStatusCondition(other.Status.Conditions, "Accepted")
		asks := condition == nil || condition.Status == metav1.ConditionTrue || condition.Reason == "NetworkOverlap"
		for _, value := range other.Spec.Networks {
			wanted, err := advertisedNetwork(value)
			if err != nil {
				break
			}
			for _, network := range networks {
				if !wanted.Overlaps(network) {
					continue
				}
				switch theirHold, ourHold := holds(theirs, network), holds(own, network); {
				case theirHold && !ourHold:
					return other.Name, network, nil
				case ourHold && !theirHold:
				case theirHold == ourHold && older && (theirHold || asks):
					return other.Name, network, nil
				}
			}
		}
	}
	return "", netip.Prefix{}, nil
}

// heldNetworks are the networks an advertisement was last accepted with and
// still lists. It keeps them while its Connector is not ready, and loses them
// when it is refused for any other reason.
func heldNetworks(obj *connectv1alpha1.ConnectorAdvertisement) []netip.Prefix {
	condition := meta.FindStatusCondition(obj.Status.Conditions, "Accepted")
	if condition == nil || (condition.Status != metav1.ConditionTrue && condition.Reason != "ConnectorNotReady") {
		return nil
	}
	var held []netip.Prefix
	for _, value := range obj.Status.Networks {
		if !slices.Contains(obj.Spec.Networks, value) {
			continue
		}
		if network, err := advertisedNetwork(value); err == nil {
			held = append(held, network)
		}
	}
	return held
}

// unroutedNetworks are the IPv4 ranges a Connector never forwards to: its
// own loopback, link-local (which holds cloud metadata services), multicast
// and the reserved blocks. An advertised network may not overlap any of them.
var unroutedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func advertisedNetwork(value string) (netip.Prefix, error) {
	network, err := netip.ParsePrefix(value)
	switch {
	case err != nil || !network.Addr().Is4():
		return netip.Prefix{}, errors.New("must be an IPv4 CIDR")
	case network != network.Masked():
		return netip.Prefix{}, fmt.Errorf("must be masked: use %s", network.Masked())
	}
	for _, unrouted := range unroutedNetworks {
		if network.Overlaps(unrouted) {
			return netip.Prefix{}, fmt.Errorf("overlaps %s, which a Connector never forwards to", unrouted)
		}
	}
	return network, nil
}

// advertisedRoute is the part of a binding's /96 that maps to network: the
// /96 with the IPv4 address as its last 32 bits.
func advertisedRoute(assigned, network netip.Prefix) netip.Prefix {
	address := assigned.Addr().As16()
	host := network.Addr().As4()
	copy(address[12:], host[:])
	return netip.PrefixFrom(netip.AddrFrom16(address), 96+network.Bits())
}

func advertisedRoutes(ctx context.Context, c client.Client, obj *connectv1alpha1.ConnectorAdvertisement, networks []netip.Prefix) ([]connectv1alpha1.AdvertisedRoute, error) {
	var bindings connectv1alpha1.ConnectNetworkBindingList
	if err := c.List(ctx, &bindings, client.InNamespace(obj.Namespace)); err != nil {
		return nil, err
	}
	var routes []connectv1alpha1.AdvertisedRoute
	for _, binding := range bindings.Items {
		if binding.Spec.ConnectorRef != obj.Spec.ConnectorRef || binding.Status.NetworkPlan == nil {
			continue
		}
		assigned, err := netip.ParsePrefix(binding.Status.NetworkPlan.ExpectedPrefix)
		if err != nil || !assigned.Addr().Is6() || assigned.Addr().Is4In6() || assigned.Bits() != 96 || assigned != assigned.Masked() {
			continue
		}
		for _, network := range networks {
			routes = append(routes, connectv1alpha1.AdvertisedRoute{Network: network.String(), Binding: binding.Name, Prefix: advertisedRoute(assigned, network).String()})
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Binding != routes[j].Binding {
			return routes[i].Binding < routes[j].Binding
		}
		return routes[i].Network < routes[j].Network
	})
	return routes, nil
}

type gatewayClassConfig struct {
	image        string
	instanceType string
	mode         string
	idleTimeout  time.Duration
}

type gatewayClassParameterError struct{ message string }

func (e *gatewayClassParameterError) Error() string { return e.message }

func validateGatewayClassSpec(class *connectv1alpha1.ConnectGatewayClass) error {
	mode := class.Spec.Scaling.Mode
	if mode == "" {
		mode = "OnDemand"
	}
	if mode != "OnDemand" && mode != "AlwaysOn" {
		return fmt.Errorf("scaling mode must be OnDemand or AlwaysOn")
	}
	if mode == "OnDemand" && class.Spec.Scaling.IdleTimeout.Duration != 0 && class.Spec.Scaling.IdleTimeout.Duration < time.Minute {
		return fmt.Errorf("OnDemand idleTimeout must be at least one minute")
	}
	if class.Spec.ParametersRef.Name == "" || class.Spec.ParametersRef.Namespace == "" {
		return fmt.Errorf("parametersRef name and namespace are required")
	}
	if len(class.Spec.RelayURLs) > 5 {
		return fmt.Errorf("relayURLs cannot contain more than 5 entries")
	}
	seenRelays := map[string]bool{}
	for _, relay := range class.Spec.RelayURLs {
		parsed, err := url.Parse(relay)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("relay URL %q must be an HTTPS URL without credentials, query, or fragment", relay)
		}
		if seenRelays[relay] {
			return fmt.Errorf("relay URL %q is duplicated", relay)
		}
		seenRelays[relay] = true
	}
	return nil
}

func loadGatewayClassConfig(ctx context.Context, c client.Client, class *connectv1alpha1.ConnectGatewayClass) (gatewayClassConfig, error) {
	if err := validateGatewayClassSpec(class); err != nil {
		return gatewayClassConfig{}, err
	}
	config := gatewayClassConfig{mode: class.Spec.Scaling.Mode, idleTimeout: class.Spec.Scaling.IdleTimeout.Duration}
	if config.mode == "" {
		config.mode = "OnDemand"
	}
	if config.mode == "OnDemand" {
		if config.idleTimeout == 0 {
			config.idleTimeout = 10 * time.Minute
		}
	}
	parameters := &corev1.ConfigMap{}
	key := types.NamespacedName{Name: class.Spec.ParametersRef.Name, Namespace: class.Spec.ParametersRef.Namespace}
	if err := c.Get(ctx, key, parameters); err != nil {
		if apierrors.IsNotFound(err) {
			return config, fmt.Errorf("referenced gateway parameters ConfigMap %s/%s does not exist: %w", key.Namespace, key.Name, err)
		}
		return config, err
	}
	config.image = strings.TrimSpace(parameters.Data["image"])
	config.instanceType = strings.TrimSpace(parameters.Data["instanceType"])
	if config.image == "" {
		return config, &gatewayClassParameterError{message: fmt.Sprintf("gateway parameters ConfigMap %s/%s must contain a non-empty image", key.Namespace, key.Name)}
	}
	if config.instanceType == "" {
		config.instanceType = "datumcloud/d1-standard-2"
	}
	return config, nil
}

func reconcileGateway(ctx context.Context, c, parameterClient client.Client, project string, obj *connectv1alpha1.ConnectGateway, now time.Time) error {
	before := obj.Status.DeepCopy()
	status, reason, message := metav1.ConditionUnknown, "Provisioning", "gateway resources are being reconciled"
	if err := validateGatewaySpec(obj.Spec); err != nil {
		status, reason, message = metav1.ConditionFalse, "InvalidSpec", err.Error()
	} else {
		var class connectv1alpha1.ConnectGatewayClass
		err := c.Get(ctx, types.NamespacedName{Name: obj.Spec.GatewayClassRef}, &class)
		if apierrors.IsNotFound(err) {
			status, reason, message = metav1.ConditionFalse, "GatewayClassNotFound", "referenced ConnectGatewayClass does not exist in this project"
		} else if err != nil {
			return err
		} else if class.Spec.ControllerName != gatewayControllerName || !meta.IsStatusConditionTrue(class.Status.Conditions, "Ready") {
			status, reason, message = metav1.ConditionFalse, "GatewayClassNotReady", "referenced ConnectGatewayClass is not ready"
		} else if config, err := loadGatewayClassConfig(ctx, parameterClient, &class); err != nil {
			if !apierrors.IsNotFound(err) && !errors.As(err, new(*gatewayClassParameterError)) {
				return err
			}
			status, reason, message = metav1.ConditionFalse, "GatewayClassNotReady", err.Error()
		} else if err := reconcileGatewayResources(ctx, c, project, obj, config, now); err != nil {
			var capacityError *gatewayPeerRouteCapacityError
			if errors.As(err, &capacityError) {
				status, reason, message = metav1.ConditionFalse, "PeerRouteCapacityExceeded", capacityError.Error()
			} else {
				return err
			}
		} else if obj.Status.WorkloadRef == "" {
			status, reason, message = metav1.ConditionFalse, "GatewayDormant", "gateway has no live attached Connectors and its Compute Workload is stopped"
		} else {
			workload := &unstructured.Unstructured{}
			workload.SetGroupVersionKind(WorkloadGVK)
			if err := c.Get(ctx, types.NamespacedName{Name: obj.Status.WorkloadRef, Namespace: obj.Namespace}, workload); err != nil {
				return err
			}
			if gatewayWorkloadReady(workload) && gatewayWorkloadConfigApplied(ctx, c, obj, workload) {
				status, reason, message = metav1.ConditionTrue, "GatewayAvailable", "gateway Workload is available in the requested VPC"
			} else {
				status, reason, message = metav1.ConditionUnknown, "WorkloadProvisioning", "waiting for the Compute gateway Workload to apply its current configuration and become available"
			}
		}
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: message, ObservedGeneration: obj.Generation})
	phase := "Provisioning"
	if reason == "GatewayDormant" {
		phase = "Dormant"
	} else if reason == "GatewayAvailable" {
		phase = "Available"
	} else if reason == "WorkloadProvisioning" && obj.Status.Phase == "Scaling" {
		phase = "Scaling"
	}
	obj.Status.Phase = phase
	dormantStatus := metav1.ConditionFalse
	dormantReason, dormantMessage := "GatewayActive", "gateway Compute Workload is running or provisioning"
	if obj.Status.WorkloadRef == "" && reason == "GatewayDormant" {
		dormantStatus, dormantReason, dormantMessage = metav1.ConditionTrue, "GatewayDormant", message
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Dormant", Status: dormantStatus, Reason: dormantReason, Message: dormantMessage, ObservedGeneration: obj.Generation})
	scalingStatus := metav1.ConditionFalse
	scalingReason, scalingMessage := "Stable", "gateway capacity is stable"
	if obj.Status.Phase == "Scaling" {
		scalingStatus, scalingReason, scalingMessage = metav1.ConditionTrue, "WorkloadChanging", "gateway Compute capacity is changing"
	}
	meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: "Scaling", Status: scalingStatus, Reason: scalingReason, Message: scalingMessage, ObservedGeneration: obj.Generation})
	obj.Status.ClassRef = obj.Spec.GatewayClassRef
	obj.Status.ObservedGeneration = obj.Generation
	if reflect.DeepEqual(before, &obj.Status) {
		return nil
	}
	return c.Status().Update(ctx, obj)
}

func validateGatewaySpec(spec connectv1alpha1.ConnectGatewaySpec) error {
	for name, value := range map[string]string{"gatewayClassRef": spec.GatewayClassRef, "networkRef": spec.NetworkRef, "locationRef": spec.LocationRef} {
		if value == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	if len(spec.Routes) == 0 || len(spec.Routes) > 32 {
		return fmt.Errorf("routes must contain between 1 and 32 IPv6 prefixes")
	}
	if len(spec.RelayURLs) > 5 {
		return fmt.Errorf("relayURLs cannot contain more than 5 entries")
	}
	seenRelays := map[string]bool{}
	for _, relay := range spec.RelayURLs {
		parsed, err := url.Parse(relay)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("relay URL %q must be an HTTPS URL without credentials, query, or fragment", relay)
		}
		if seenRelays[relay] {
			return fmt.Errorf("relay URL %q is duplicated", relay)
		}
		seenRelays[relay] = true
	}
	parsed := make([]netip.Prefix, 0, len(spec.Routes))
	for _, route := range spec.Routes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
			return fmt.Errorf("route %q must be a valid IPv6 prefix", route)
		}
		if prefix.Bits() < 2 {
			return fmt.Errorf("route %q is too broad for a relay-only gateway", route)
		}
		for _, previous := range parsed {
			if previous.Contains(prefix.Addr()) || prefix.Contains(previous.Addr()) {
				return fmt.Errorf("routes %q and %q overlap", previous, prefix)
			}
		}
		parsed = append(parsed, prefix)
	}
	return nil
}

// ServiceName is Connect's canonical service name in service-catalog.
const ServiceName = "connect.datumapis.com"

// serviceNameLabel, valued ServiceName, marks the gateway Workload for the
// consumer provider, which deletes it when the project stops using Connect.
// service-catalog does not export the key.
const serviceNameLabel = "services.miloapis.com/service-name"

// WorkloadGVK is the kind of the gateway Workload. The consumer provider
// deletes the objects of this kind that carry serviceNameLabel.
var WorkloadGVK = schema.GroupVersionKind{Group: "compute.datumapis.com", Version: "v1alpha", Kind: "Workload"}

func reconcileGatewayResources(ctx context.Context, c client.Client, project string, gateway *connectv1alpha1.ConnectGateway, class gatewayClassConfig, now time.Time) error {
	scheme := schemeForGateway()
	secretName := gatewayChildName(gateway.Name, "identity")
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: gateway.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, c, secret, func() error {
		if len(secret.Data["key"]) != ed25519.SeedSize {
			seed := make([]byte, ed25519.SeedSize)
			if _, err := rand.Read(seed); err != nil {
				return err
			}
			secret.Data = map[string][]byte{"key": seed}
		}
		secret.Type = corev1.SecretTypeOpaque
		return controllerutil.SetControllerReference(gateway, secret, scheme)
	})
	if err != nil {
		return fmt.Errorf("reconcile gateway identity Secret: %w", err)
	}
	seed := secret.Data["key"]
	publicKey := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	endpointID := hex.EncodeToString(publicKey)
	gateway.Status.EndpointID = endpointID
	peerGrants, err := readyGatewayGrants(ctx, c, project, gateway, endpointID)
	if err != nil {
		return err
	}
	if gateway.Spec.PeerRouting && len(gateway.Spec.Routes)+max(len(peerGrants)-1, 0) > 32 {
		return &gatewayPeerRouteCapacityError{vpcRoutes: len(gateway.Spec.Routes), connectors: len(peerGrants)}
	}
	grants := make([]interface{}, 0, len(peerGrants))
	for _, peerGrant := range peerGrants {
		grant := map[string]interface{}{"network": gateway.Spec.NetworkRef, "peer": peerGrant.peer, "client_address": peerGrant.clientAddress, "gateway_address": peerGrant.gatewayAddress, "routes": gateway.Spec.Routes, "interface_name": peerGrant.interfaceName, "mtu": 1280}
		if gateway.Spec.PeerRouting {
			grant["peer_routes"] = peerRoutes(peerGrants, peerGrant.peer)
		}
		grants = append(grants, grant)
	}
	grantJSON, err := json.Marshal(map[string]interface{}{"grants": grants})
	if err != nil {
		return err
	}
	gatewayYAML := "ipv6_addr: \"[::]:0\"\ndiscovery_mode: default\ntransport: masque\nip_config: /etc/connect/gateway/grants.json\n"
	configMap := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: gatewayChildName(gateway.Name, "config"), Namespace: gateway.Namespace}}
	_, err = controllerutil.CreateOrUpdate(ctx, c, configMap, func() error {
		configMap.Data = map[string]string{"gateway.yaml": gatewayYAML, "grants.json": string(grantJSON)}
		return controllerutil.SetControllerReference(gateway, configMap, scheme)
	})
	if err != nil {
		return fmt.Errorf("reconcile gateway config ConfigMap: %w", err)
	}
	active, err := activeGatewayConnectors(ctx, c, gateway)
	if err != nil {
		return err
	}
	workload := &unstructured.Unstructured{}
	workload.SetGroupVersionKind(WorkloadGVK)
	workload.SetName(gatewayChildName(gateway.Name, "workload"))
	workload.SetNamespace(gateway.Namespace)
	workloadExists := true
	if err := c.Get(ctx, client.ObjectKeyFromObject(workload), workload); err != nil {
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("get Compute gateway Workload: %w", err)
		}
		workloadExists = false
	}
	shouldRun := class.mode == "AlwaysOn" || active > 0
	if !shouldRun {
		if gateway.Status.IdleSince == nil {
			idleSince := metav1.NewTime(now)
			gateway.Status.IdleSince = &idleSince
		}
		if !workloadExists {
			gateway.Status.WorkloadRef = ""
			gateway.Status.Phase = "Dormant"
			return nil
		}
		if now.Sub(gateway.Status.IdleSince.Time) >= class.idleTimeout {
			if err := c.Delete(ctx, workload); err != nil && !apierrors.IsNotFound(err) {
				return fmt.Errorf("delete idle Compute gateway Workload: %w", err)
			}
			gateway.Status.WorkloadRef = ""
			gateway.Status.Phase = "Scaling"
			return nil
		}
	} else {
		gateway.Status.IdleSince = nil
	}
	desired := gatewayWorkloadSpec(gateway.Spec, class, configMap.Name, secretName)
	template := desired["template"].(map[string]interface{})
	template["metadata"] = map[string]interface{}{"annotations": map[string]interface{}{
		"connect.datumapis.com/config-hash": fmt.Sprintf("%x", sha256.Sum256([]byte(gatewayYAML+"\x00"+string(grantJSON)))),
	}}
	_, err = controllerutil.CreateOrUpdate(ctx, c, workload, func() error {
		if err := controllerutil.SetControllerReference(gateway, workload, scheme); err != nil {
			return err
		}
		workload.SetLabels(map[string]string{"app.kubernetes.io/managed-by": "connect-controller", "connect.datumapis.com/gateway": gateway.Name, serviceNameLabel: ServiceName})
		return unstructured.SetNestedMap(workload.Object, desired, "spec")
	})
	if err != nil {
		return fmt.Errorf("reconcile Compute gateway Workload: %w", err)
	}
	if !workloadExists {
		gateway.Status.Phase = "Scaling"
	}
	legacyWorkloadName := legacyGatewayWorkloadName(gateway.Name)
	if legacyWorkloadName != workload.GetName() {
		legacy := &unstructured.Unstructured{}
		legacy.SetGroupVersionKind(WorkloadGVK)
		legacy.SetName(legacyWorkloadName)
		legacy.SetNamespace(gateway.Namespace)
		if err := c.Get(ctx, types.NamespacedName{Name: legacyWorkloadName, Namespace: gateway.Namespace}, legacy); err == nil {
			if metav1.IsControlledBy(legacy, gateway) {
				if err := c.Delete(ctx, legacy); err != nil && !apierrors.IsNotFound(err) {
					return fmt.Errorf("remove legacy Compute gateway Workload: %w", err)
				}
			}
		} else if !apierrors.IsNotFound(err) {
			return fmt.Errorf("get legacy Compute gateway Workload: %w", err)
		}
	}
	gateway.Status.WorkloadRef = workload.GetName()
	return nil
}

func activeGatewayConnectors(ctx context.Context, c client.Client, gateway *connectv1alpha1.ConnectGateway) (int, error) {
	bindings := &connectv1alpha1.ConnectNetworkBindingList{}
	if err := c.List(ctx, bindings, client.InNamespace(gateway.Namespace)); err != nil {
		return 0, err
	}
	active := map[string]struct{}{}
	for i := range bindings.Items {
		binding := &bindings.Items[i]
		if binding.Spec.GatewayRef != gateway.Name || binding.DeletionTimestamp != nil {
			continue
		}
		var connector connectv1alpha1.Connector
		if err := c.Get(ctx, types.NamespacedName{Name: binding.Spec.ConnectorRef, Namespace: binding.Namespace}, &connector); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return 0, err
		}
		if connector.DeletionTimestamp == nil && meta.IsStatusConditionTrue(connector.Status.Conditions, "Accepted") && meta.IsStatusConditionTrue(connector.Status.Conditions, "Ready") {
			active[connector.Name] = struct{}{}
		}
	}
	return len(active), nil
}

func reconcileNetworkBinding(ctx context.Context, c client.Client, project string, binding *connectv1alpha1.ConnectNetworkBinding) error {
	before := binding.Status.DeepCopy()
	clearSession(binding)
	status, reason, message := metav1.ConditionFalse, "GatewayNotFound", "referenced ConnectGateway does not exist in this project"
	var gateway connectv1alpha1.ConnectGateway
	err := c.Get(ctx, types.NamespacedName{Name: binding.Spec.GatewayRef, Namespace: binding.Namespace}, &gateway)
	if err == nil {
		var connector connectv1alpha1.Connector
		err = c.Get(ctx, types.NamespacedName{Name: binding.Spec.ConnectorRef, Namespace: binding.Namespace}, &connector)
		if apierrors.IsNotFound(err) {
			reason, message = "ConnectorNotFound", "referenced Connector does not exist in this project"
		} else if err != nil {
			return err
		} else if !connector.DeletionTimestamp.IsZero() || !meta.IsStatusConditionTrue(connector.Status.Conditions, "Ready") {
			status, reason, message = metav1.ConditionFalse, "ConnectorNotReady", "referenced Connector is not configured"
		} else if gateway.Status.EndpointID == "" {
			status, reason, message = metav1.ConditionUnknown, "GatewayProvisioning", "waiting for the gateway identity to be created"
		} else {
			clientAddress, peerAddress, _ := gatewayPeerAddresses(project, gateway.Spec.NetworkRef, strings.ToLower(connector.Spec.PublicKey), strings.ToLower(gateway.Status.EndpointID))
			binding.Status.EndpointID = gateway.Status.EndpointID
			binding.Status.AssignedAddress = clientAddress + "/128"
			binding.Status.PeerAddress = peerAddress + "/128"
			binding.Status.Routes = append([]string(nil), gateway.Spec.Routes...)
			capacityExceeded := false
			if gateway.Spec.PeerRouting {
				peerGrants, grantsErr := readyGatewayGrants(ctx, c, project, &gateway, gateway.Status.EndpointID)
				if grantsErr != nil {
					return grantsErr
				}
				connectorPeerRoutes := peerRoutes(peerGrants, strings.ToLower(connector.Spec.PublicKey))
				if len(binding.Status.Routes)+len(connectorPeerRoutes) > 32 {
					capacityExceeded = true
					binding.Status.Routes = nil
					status, reason, message = metav1.ConditionFalse, "PeerRouteCapacityExceeded", "VPC and peer routes would exceed the 32-route limit"
				} else {
					binding.Status.Routes = append(binding.Status.Routes, connectorPeerRoutes...)
				}
			}
			binding.Status.RelayURLs = append([]string(nil), gateway.Spec.RelayURLs...)
			if !capacityExceeded {
				workload := &unstructured.Unstructured{}
				workload.SetGroupVersionKind(WorkloadGVK)
				if gateway.Status.WorkloadRef == "" {
					status, reason, message = metav1.ConditionUnknown, "GatewayProvisioning", "waiting for the gateway Workload to be created"
				} else if err := c.Get(ctx, types.NamespacedName{Name: gateway.Status.WorkloadRef, Namespace: gateway.Namespace}, workload); err != nil {
					if !apierrors.IsNotFound(err) {
						return err
					}
					status, reason, message = metav1.ConditionUnknown, "GatewayProvisioning", "waiting for the gateway Workload to be created"
				} else if !gatewayWorkloadReady(workload) || !gatewayWorkloadConfigApplied(ctx, c, &gateway, workload) || !gatewayConfigIncludesConnector(ctx, c, &gateway, strings.ToLower(connector.Spec.PublicKey)) {
					status, reason, message = metav1.ConditionUnknown, "GatewayApplyingGrant", "waiting for the gateway Workload to apply this Connector grant and become available"
				} else {
					status, reason, message = metav1.ConditionTrue, "Approved", "gateway Workload is available with this Connector approved for its configured routes"
				}
			}
		}
	} else if !apierrors.IsNotFound(err) {
		return err
	}
	meta.SetStatusCondition(&binding.Status.Conditions, metav1.Condition{Type: "Accepted", Status: status, Reason: reason, Message: message, ObservedGeneration: binding.Generation})
	binding.Status.ObservedGeneration = binding.Generation
	if reflect.DeepEqual(before, &binding.Status) {
		return nil
	}
	return c.Status().Update(ctx, binding)
}

type gatewayGrant struct {
	peer           string
	clientAddress  string
	gatewayAddress string
	interfaceName  string
}

type gatewayPeerRouteCapacityError struct {
	vpcRoutes  int
	connectors int
}

func (e *gatewayPeerRouteCapacityError) Error() string {
	return fmt.Sprintf("peer routing for %d Connectors plus %d VPC routes would advertise more than 32 routes per Connector; reduce routes or attached Connectors", e.connectors, e.vpcRoutes)
}

func readyGatewayGrants(ctx context.Context, c client.Client, project string, gateway *connectv1alpha1.ConnectGateway, endpointID string) ([]gatewayGrant, error) {
	bindings := &connectv1alpha1.ConnectNetworkBindingList{}
	if err := c.List(ctx, bindings, client.InNamespace(gateway.Namespace)); err != nil {
		return nil, err
	}
	byPeer := make(map[string]gatewayGrant, len(bindings.Items))
	for i := range bindings.Items {
		binding := &bindings.Items[i]
		if binding.Spec.GatewayRef != gateway.Name || binding.DeletionTimestamp != nil {
			continue
		}
		var connector connectv1alpha1.Connector
		if err := c.Get(ctx, types.NamespacedName{Name: binding.Spec.ConnectorRef, Namespace: binding.Namespace}, &connector); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return nil, err
		}
		if !connector.DeletionTimestamp.IsZero() || !meta.IsStatusConditionTrue(connector.Status.Conditions, "Accepted") {
			continue
		}
		peer := strings.ToLower(connector.Spec.PublicKey)
		clientAddress, gatewayAddress, interfaceName := gatewayPeerAddresses(project, gateway.Spec.NetworkRef, peer, strings.ToLower(endpointID))
		byPeer[peer] = gatewayGrant{peer: peer, clientAddress: clientAddress + "/128", gatewayAddress: gatewayAddress + "/128", interfaceName: interfaceName}
	}
	peers := make([]string, 0, len(byPeer))
	for peer := range byPeer {
		peers = append(peers, peer)
	}
	sort.Strings(peers)
	grants := make([]gatewayGrant, 0, len(peers))
	for _, peer := range peers {
		grants = append(grants, byPeer[peer])
	}
	return grants, nil
}

func peerRoutes(grants []gatewayGrant, localPeer string) []string {
	capacity := len(grants)
	if capacity > 0 {
		capacity--
	}
	routes := make([]string, 0, capacity)
	for _, grant := range grants {
		if grant.peer != localPeer {
			routes = append(routes, grant.clientAddress)
		}
	}
	return routes
}

func gatewayWorkloadReady(workload *unstructured.Unstructured) bool {
	available := false
	conditions, _, _ := unstructured.NestedSlice(workload.Object, "status", "conditions")
	for _, raw := range conditions {
		condition, ok := raw.(map[string]interface{})
		if ok && condition["type"] == "Available" && condition["status"] == "True" {
			available = true
		}
	}
	generation := workload.GetGeneration()
	observedGeneration, _, _ := unstructured.NestedInt64(workload.Object, "status", "observedGeneration")
	desiredReplicas, _, _ := unstructured.NestedInt64(workload.Object, "status", "desiredReplicas")
	readyReplicas, _, _ := unstructured.NestedInt64(workload.Object, "status", "readyReplicas")
	updatedReplicas, _, _ := unstructured.NestedInt64(workload.Object, "status", "updatedReplicas")
	return available && observedGeneration >= generation && desiredReplicas > 0 && readyReplicas >= desiredReplicas && updatedReplicas >= desiredReplicas
}

func gatewayWorkloadConfigApplied(ctx context.Context, c client.Client, gateway *connectv1alpha1.ConnectGateway, workload *unstructured.Unstructured) bool {
	config := &corev1.ConfigMap{}
	if err := c.Get(ctx, types.NamespacedName{Name: gatewayChildName(gateway.Name, "config"), Namespace: gateway.Namespace}, config); err != nil {
		return false
	}
	expectedHash := fmt.Sprintf("%x", sha256.Sum256([]byte(config.Data["gateway.yaml"]+"\x00"+config.Data["grants.json"])))
	workloadHash, found, err := unstructured.NestedString(workload.Object, "spec", "template", "metadata", "annotations", "connect.datumapis.com/config-hash")
	return err == nil && found && workloadHash == expectedHash
}

func gatewayConfigIncludesConnector(ctx context.Context, c client.Client, gateway *connectv1alpha1.ConnectGateway, publicKey string) bool {
	config := &corev1.ConfigMap{}
	if err := c.Get(ctx, types.NamespacedName{Name: gatewayChildName(gateway.Name, "config"), Namespace: gateway.Namespace}, config); err != nil {
		return false
	}
	var grants struct {
		Grants []struct {
			Peer string `json:"peer"`
		} `json:"grants"`
	}
	if err := json.Unmarshal([]byte(config.Data["grants.json"]), &grants); err != nil {
		return false
	}
	for _, grant := range grants.Grants {
		if strings.EqualFold(grant.Peer, publicKey) {
			return true
		}
	}
	return false
}

func gatewayWorkloadSpec(spec connectv1alpha1.ConnectGatewaySpec, class gatewayClassConfig, configName, secretName string) map[string]interface{} {
	container := map[string]interface{}{"name": "connect-gateway", "image": class.image, "command": []interface{}{"/bin/sh", "-ec"}, "args": []interface{}{"mkdir -p /dev/net && (test -c /dev/net/tun || mknod /dev/net/tun c 10 200) && install -D -m 600 /etc/connect/key/key /run/connect-inputs/key && install -D -m 600 /etc/connect/gateway/gateway.yaml /run/connect-inputs/gateway.yaml && install -D -m 600 /etc/connect/gateway/grants.json /run/connect-inputs/grants.json && exec /usr/local/bin/iroh-gateway --config-file=/run/connect-inputs/gateway.yaml --key-file=/run/connect-inputs/key"}, "securityContext": map[string]interface{}{"capabilities": map[string]interface{}{"add": []interface{}{"NET_ADMIN", "MKNOD"}}}, "volumeAttachments": []interface{}{map[string]interface{}{"name": "connect-config", "mountPath": "/etc/connect/gateway"}, map[string]interface{}{"name": "connect-key", "mountPath": "/etc/connect/key"}}}
	container["args"] = []interface{}{"mkdir -p /dev/net && (test -c /dev/net/tun || mknod /dev/net/tun c 10 200) && install -D -m 600 /etc/connect/key/key /run/connect-inputs/key && install -D -m 600 /etc/connect/gateway/gateway.yaml /run/connect-inputs/gateway.yaml && install -D -m 600 /etc/connect/gateway/grants.json /run/connect-inputs/grants.json && exec /usr/local/bin/iroh-gateway --config-file=/run/connect-inputs/gateway.yaml --key-file=/run/connect-inputs/key --ip-config=/run/connect-inputs/grants.json --metrics-addr=127.0.0.1 --metrics-port=9090"}
	if len(spec.RelayURLs) > 0 {
		container["env"] = []interface{}{map[string]interface{}{"name": "IROH_GATEWAY_RELAY_URLS", "value": strings.Join(spec.RelayURLs, ",")}}
	}
	return map[string]interface{}{
		"placements": []interface{}{map[string]interface{}{"name": "gateway", "locations": []interface{}{map[string]interface{}{"name": spec.LocationRef}}, "scaleSettings": map[string]interface{}{"minReplicas": int64(1), "instanceManagementPolicy": "OrderedReady"}}},
		"template": map[string]interface{}{"spec": map[string]interface{}{
			"networkInterfaces": []interface{}{map[string]interface{}{"name": "eth0", "network": map[string]interface{}{"name": spec.NetworkRef}, "ipFamilies": []interface{}{"IPv6"}}},
			"runtime": map[string]interface{}{"class": "general-purpose", "resources": map[string]interface{}{"instanceType": class.instanceType}, "sandbox": map[string]interface{}{
				"sysctls":    []interface{}{map[string]interface{}{"name": "net.ipv6.conf.all.forwarding", "value": "1"}, map[string]interface{}{"name": "net.ipv6.conf.default.forwarding", "value": "1"}},
				"containers": []interface{}{container},
			}},
			"volumes": []interface{}{map[string]interface{}{"name": "connect-config", "configMap": map[string]interface{}{"name": configName}}, map[string]interface{}{"name": "connect-key", "secret": map[string]interface{}{"secretName": secretName, "defaultMode": int64(256)}}},
		}},
	}
}

func sortGatewayBindings(bindings []connectv1alpha1.ConnectNetworkBinding) {
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].Name < bindings[j].Name })
}

func gatewayChildName(parent, suffix string) string {
	hash := sha256.Sum256([]byte(parent + "/" + suffix))
	if suffix == "workload" {
		return fmt.Sprintf("connect-gw-%x", hash[:4])
	}
	name := strings.Trim(strings.ToLower(parent), "-")
	if len(name) > 37 {
		name = name[:37]
	}
	return fmt.Sprintf("connect-%s-%s-%x", name, suffix, hash[:4])
}

func legacyGatewayWorkloadName(parent string) string {
	name := strings.Trim(strings.ToLower(parent), "-")
	if len(name) > 37 {
		name = name[:37]
	}
	hash := sha256.Sum256([]byte(parent + "/workload"))
	return fmt.Sprintf("connect-%s-workload-%x", name, hash[:4])
}

func gatewayPeerAddresses(project, network, clientKey, gatewayKey string) (string, string, string) {
	a, b := clientKey, gatewayKey
	if b < a {
		a, b = b, a
	}
	address := func(key string) string {
		digest := gatewayDigest(project, network, a, b, key)
		var address [16]byte
		copy(address[:], digest[:16])
		address[0] = 0xfd
		return netip.AddrFrom16(address).String()
	}
	// The gateway creates one TUN interface per peer grant. Include both peer
	// identities so multiple Connectors on the same gateway don't collide.
	label := gatewayDigest(project, network, a, b)
	return address(clientKey), address(gatewayKey), fmt.Sprintf("d%x", label[:7])
}

func gatewayDigest(parts ...string) [32]byte {
	hash := sha256.New()
	hash.Write([]byte("datum-connect/peer-host/v1\x00"))
	var length [8]byte
	for _, part := range parts {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		hash.Write(length[:])
		hash.Write([]byte(part))
	}
	var out [32]byte
	copy(out[:], hash.Sum(nil))
	return out
}

func schemeForGateway() *runtime.Scheme {
	s := runtime.NewScheme()
	_ = corev1.AddToScheme(s)
	_ = connectv1alpha1.AddToScheme(s)
	return s
}

func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
