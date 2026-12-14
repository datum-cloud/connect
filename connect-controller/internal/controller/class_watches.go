package controller

import (
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/cluster"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
)

// classSource watches the platform's ConnectorClasses, which live in the
// controller's own cluster, for every engaged project: a class change is an
// event for the objects of each project that read it. The project-side
// reconcilers used to look at them again every minute for this.
type classSource struct {
	// classes is the controller's own cluster cache.
	classes cache.Cache
	// requests maps a changed class to the requests of one project, read from
	// that project's cluster.
	requests func(ctx context.Context, reader client.Reader, class *connectv1alpha1.ConnectorClass) []reconcile.Request
}

func (s classSource) ForCluster(name multicluster.ClusterName, cl cluster.Cluster) (source.TypedSource[mcreconcile.Request], bool, error) {
	reader := cl.GetClient()
	return lenientSource{source.TypedKind(s.classes, &connectv1alpha1.ConnectorClass{}, handler.TypedEnqueueRequestsFromMapFunc(func(ctx context.Context, class *connectv1alpha1.ConnectorClass) []mcreconcile.Request {
		requests := s.requests(ctx, reader, class)
		result := make([]mcreconcile.Request, 0, len(requests))
		for _, request := range requests {
			result = append(result, mcreconcile.Request{ClusterName: name, Request: request})
		}
		return result
	}), classChanged)}, true, nil
}

// classChanged passes what a Connector and a projected class read of a
// platform class: whether it exists, its transports and its readiness.
var classChanged = predicate.TypedFuncs[*connectv1alpha1.ConnectorClass]{
	UpdateFunc: func(e event.TypedUpdateEvent[*connectv1alpha1.ConnectorClass]) bool {
		old, updated := e.ObjectOld, e.ObjectNew
		return old.Generation != updated.Generation || !sameConditions(old.Status.Conditions, updated.Status.Conditions)
	},
}

// connectorsOfClass maps a platform class to the Connectors that name it.
func connectorsOfClass(ctx context.Context, reader client.Reader, class *connectv1alpha1.ConnectorClass) []reconcile.Request {
	var connectors connectv1alpha1.ConnectorList
	if err := reader.List(ctx, &connectors); err != nil {
		logMappingError(ctx, err, "connectors")
		return nil
	}
	var requests []reconcile.Request
	for index := range connectors.Items {
		if connector := &connectors.Items[index]; connector.Spec.ClassRef == class.Name {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(connector)})
		}
	}
	return requests
}

// projectedClassOf maps a platform class to the class projected from it into
// a project, which has the same name.
func projectedClassOf(_ context.Context, _ client.Reader, class *connectv1alpha1.ConnectorClass) []reconcile.Request {
	return []reconcile.Request{{NamespacedName: client.ObjectKey{Name: class.Name}}}
}

// connectorInputWatches are what a Connector's acceptance reads besides its
// class: another Connector holding the same public key, which decides which
// of them keeps it.
func connectorInputWatches() []inputWatch {
	return []inputWatch{{name: "connector-key-holders", obj: &connectv1alpha1.Connector{}, handler: connectorsSharingKey, predicates: []predicate.Predicate{predicate.Funcs{UpdateFunc: connectorAcceptanceChanged}}}}
}

// connectorsSharingKey maps a Connector to the other Connectors that hold the
// same public key.
func connectorsSharingKey(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	changed, ok := obj.(*connectv1alpha1.Connector)
	if !ok {
		return nil
	}
	var connectors connectv1alpha1.ConnectorList
	if err := reader.List(ctx, &connectors); err != nil {
		logMappingError(ctx, err, "connectors")
		return nil
	}
	var requests []reconcile.Request
	for index := range connectors.Items {
		other := &connectors.Items[index]
		if client.ObjectKeyFromObject(other) != client.ObjectKeyFromObject(changed) && normalizedPublicKey(other) == normalizedPublicKey(changed) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(other)})
		}
	}
	return requests
}

// connectorAcceptanceChanged passes the changes of what other Connectors and
// advertisements read of a Connector: its key, whether it is accepted and
// Ready, and its deletion.
func connectorAcceptanceChanged(e event.UpdateEvent) bool {
	old, ok := e.ObjectOld.(*connectv1alpha1.Connector)
	updated, newOK := e.ObjectNew.(*connectv1alpha1.Connector)
	if !ok || !newOK {
		return true
	}
	return old.Generation != updated.Generation || !sameConditions(old.Status.Conditions, updated.Status.Conditions) || !old.DeletionTimestamp.Equal(updated.DeletionTimestamp)
}

// advertisementInputWatches are what an advertisement's status is derived
// from: its Connector's readiness, the other advertisements it may overlap and
// the prefixes its Connector's bindings were assigned.
func advertisementInputWatches() []inputWatch {
	return []inputWatch{
		{name: "connector", obj: &connectv1alpha1.Connector{}, handler: connectorAdvertisements, predicates: []predicate.Predicate{predicate.Funcs{UpdateFunc: connectorAcceptanceChanged}}},
		{name: "advertisement", obj: &connectv1alpha1.ConnectorAdvertisement{}, handler: siblingAdvertisements, predicates: []predicate.Predicate{predicate.Funcs{UpdateFunc: advertisementHeldChanged}}},
		{name: "binding", obj: &connectv1alpha1.ConnectNetworkBinding{}, handler: bindingAdvertisements, predicates: []predicate.Predicate{predicate.Funcs{UpdateFunc: bindingPlanChanged}}},
	}
}

func advertisementsWhere(ctx context.Context, reader client.Reader, namespace string, match func(*connectv1alpha1.ConnectorAdvertisement) bool) []reconcile.Request {
	var advertisements connectv1alpha1.ConnectorAdvertisementList
	if err := reader.List(ctx, &advertisements, client.InNamespace(namespace)); err != nil {
		logMappingError(ctx, err, "advertisements")
		return nil
	}
	var requests []reconcile.Request
	for index := range advertisements.Items {
		if advertisement := &advertisements.Items[index]; match(advertisement) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(advertisement)})
		}
	}
	return requests
}

// connectorAdvertisements maps a Connector to the advertisements that name it.
func connectorAdvertisements(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	return advertisementsWhere(ctx, reader, obj.GetNamespace(), func(advertisement *connectv1alpha1.ConnectorAdvertisement) bool {
		return advertisement.Spec.ConnectorRef == obj.GetName()
	})
}

// siblingAdvertisements maps an advertisement to the others of its namespace,
// whose networks it may overlap.
func siblingAdvertisements(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	return advertisementsWhere(ctx, reader, obj.GetNamespace(), func(advertisement *connectv1alpha1.ConnectorAdvertisement) bool {
		return advertisement.Name != obj.GetName()
	})
}

// bindingAdvertisements maps a binding to the advertisements of its Connector,
// whose routes are derived from the prefixes its bindings were assigned.
func bindingAdvertisements(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	binding, ok := obj.(*connectv1alpha1.ConnectNetworkBinding)
	if !ok {
		return nil
	}
	return advertisementsWhere(ctx, reader, binding.Namespace, func(advertisement *connectv1alpha1.ConnectorAdvertisement) bool {
		return advertisement.Spec.ConnectorRef == binding.Spec.ConnectorRef
	})
}

// advertisementHeldChanged passes the changes of what another advertisement
// reads of one: the networks it asks for and holds, and whether it is
// accepted.
func advertisementHeldChanged(e event.UpdateEvent) bool {
	old, ok := e.ObjectOld.(*connectv1alpha1.ConnectorAdvertisement)
	updated, newOK := e.ObjectNew.(*connectv1alpha1.ConnectorAdvertisement)
	if !ok || !newOK {
		return true
	}
	return old.Generation != updated.Generation || !equality.Semantic.DeepEqual(old.Status.Networks, updated.Status.Networks) || !sameConditions(old.Status.Conditions, updated.Status.Conditions)
}

// bindingPlanChanged passes the changes of the prefix a binding was assigned.
func bindingPlanChanged(e event.UpdateEvent) bool {
	old, ok := e.ObjectOld.(*connectv1alpha1.ConnectNetworkBinding)
	updated, newOK := e.ObjectNew.(*connectv1alpha1.ConnectNetworkBinding)
	if !ok || !newOK {
		return true
	}
	return old.Spec.ConnectorRef != updated.Spec.ConnectorRef || expectedPrefix(old) != expectedPrefix(updated)
}

func expectedPrefix(binding *connectv1alpha1.ConnectNetworkBinding) string {
	if binding.Status.NetworkPlan == nil {
		return ""
	}
	return binding.Status.NetworkPlan.ExpectedPrefix
}

// policyInputWatches are what a connection policy's resolved gateways are
// read from: the gateways of its namespace, by name and labels.
func policyInputWatches() []inputWatch {
	return []inputWatch{{name: "gateway", obj: &connectv1alpha1.ConnectGateway{}, handler: gatewayPolicies, predicates: []predicate.Predicate{predicate.Funcs{UpdateFunc: gatewayLabelsChanged}}}}
}

// gatewayPolicies maps a gateway to the policies of its namespace.
func gatewayPolicies(ctx context.Context, reader client.Reader, obj client.Object) []reconcile.Request {
	var policies connectv1alpha1.ConnectConnectionPolicyList
	if err := reader.List(ctx, &policies, client.InNamespace(obj.GetNamespace())); err != nil {
		logMappingError(ctx, err, "policies")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(policies.Items))
	for index := range policies.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&policies.Items[index])})
	}
	return requests
}

// gatewayLabelsChanged passes the changes of what a policy reads of a
// gateway: its labels. A gateway appearing or going is a create or delete.
func gatewayLabelsChanged(e event.UpdateEvent) bool {
	return !equality.Semantic.DeepEqual(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels()) || !e.ObjectOld.GetDeletionTimestamp().Equal(e.ObjectNew.GetDeletionTimestamp())
}
