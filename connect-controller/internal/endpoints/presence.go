package endpoints

import (
	"context"
	"fmt"
	"reflect"
	"strings"

	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.miloapis.com/milo/pkg/downstreamclient"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var placementGVK = connect.GroupVersion.WithKind("ConnectGatewayPlacement")
var bindingGVK = schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "NetworkBinding"}

// PresenceLabels select the NetworkBindings the gateway presence manages.
func PresenceLabels() map[string]string { return map[string]string{presenceManagerLabel: "gateway"} }

const networkUIDLabel = "networking.datumapis.com/network-uid"
const claimNetworkUID = "connect.datumapis.com/presence-network-uid"
const presenceManagerLabel = "connect.datumapis.com/presence-manager"

func (s *Service) mappedNamespace(ctx context.Context, project client.Client, endpoint *connect.ConnectEndpoint) (string, error) {
	mapper := downstreamclient.NewMappedNamespaceResourceStrategy(endpoint.Spec.CustomerProject, project, s.Demand.Karmada)
	mapped, err := mapper.GetDownstreamNamespaceNameForUpstreamNamespace(ctx, endpoint.Spec.GatewayNamespace)
	if err != nil {
		return "", err
	}
	if mapped == "ns-" || mapped == s.Demand.RuntimeNamespace {
		return "", fmt.Errorf("invalid mapped namespace")
	}
	expected := map[string]string{downstreamclient.UpstreamOwnerClusterNameLabel: "cluster-" + strings.ReplaceAll(endpoint.Spec.CustomerProject, "/", "_"), downstreamclient.UpstreamOwnerNamespaceLabel: endpoint.Spec.GatewayNamespace}
	namespace := &corev1.Namespace{}
	if err := s.Demand.Karmada.Get(ctx, client.ObjectKey{Name: mapped}, namespace); apierrors.IsNotFound(err) {
		namespace.Name = mapped
		namespace.Labels = expected
		// Another endpoint of the gateway may create the namespace first;
		// what is there is checked below either way.
		if err := s.Demand.Karmada.Create(ctx, namespace); apierrors.IsAlreadyExists(err) {
			if err := s.Demand.Karmada.Get(ctx, client.ObjectKey{Name: mapped}, namespace); err != nil {
				return "", err
			}
		} else if err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	if namespace.UID == "" || namespace.DeletionTimestamp != nil {
		return "", fmt.Errorf("mapped namespace unavailable")
	}
	for key, value := range expected {
		if namespace.Labels[key] != value {
			return "", fmt.Errorf("mapped namespace routing mismatch")
		}
	}
	return mapped, nil
}

func (s *Service) syncPresence(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	project, err := s.Customer(ctx, endpoint.Spec.CustomerProject)
	if err != nil {
		return err
	}
	gateway := &connect.ConnectGateway{}
	if err := project.Get(ctx, client.ObjectKey{Namespace: endpoint.Spec.GatewayNamespace, Name: endpoint.Spec.GatewayName}, gateway); err != nil {
		return err
	}
	if string(gateway.UID) != endpoint.Spec.GatewayUID || gateway.DeletionTimestamp != nil {
		return fmt.Errorf("gateway identity changed")
	}
	gone, err := demandLocationGone(ctx, project, gateway, endpoint.Spec.Metro)
	if err != nil {
		return err
	}
	if gone {
		return fmt.Errorf("gateway no longer selects Location %s for managed demand", endpoint.Spec.Metro)
	}
	// Where no cell can serve, no cell would ever program the networks.
	if !CanServe(endpoint) {
		return s.withdrawPresence(ctx, endpoint, false, ReasonCapacityPending)
	}
	networks, err := s.PresenceNetworks(ctx, project, gateway)
	if err != nil {
		return err
	}
	if len(networks) == 0 {
		return s.withdrawPresence(ctx, endpoint, true, "NoNetworksRequested")
	}
	namespace, err := s.mappedNamespace(ctx, project, endpoint)
	if err != nil {
		return err
	}
	owner := object(placementGVK, namespace, endpoint.Name)
	owner.Object["spec"] = map[string]interface{}{"gatewayRef": gateway.Name, "locationRef": endpoint.Spec.Metro}
	for _, receipt := range endpoint.Status.DeliveryReceipts {
		if receipt.Kind == placementGVK.Kind && receipt.State != "Removed" && receipt.Namespace != namespace {
			return fmt.Errorf("mapped namespace incarnation changed")
		}
	}
	if err := s.ensurePlacement(ctx, endpoint, owner); err != nil {
		return err
	}
	if err := s.Demand.Karmada.Get(ctx, client.ObjectKeyFromObject(owner), owner); err != nil {
		return err
	}
	receipt := deliveryReceipt(endpoint, owner)
	if receipt == nil || receipt.UID == "" || string(owner.GetUID()) != receipt.UID || owner.GetDeletionTimestamp() != nil {
		return fmt.Errorf("hub placement owner changed")
	}
	ready, err := s.reconcileClaims(ctx, owner, endpoint.Spec.Metro, networks)
	if err != nil {
		return err
	}
	if ready {
		return s.presenceCondition(ctx, endpoint, true, "DeclaredNetworksPresent")
	}
	return s.presenceCondition(ctx, endpoint, false, "AwaitingNetworkPresence")
}

func (s *Service) presenceCondition(ctx context.Context, endpoint *connect.ConnectEndpoint, ready bool, reason string) error {
	state := metav1.ConditionFalse
	if ready {
		state = metav1.ConditionTrue
	}
	if !meta.SetStatusCondition(&endpoint.Status.Conditions, metav1.Condition{Type: "NetworkPresenceReady", Status: state, ObservedGeneration: endpoint.Generation, Reason: reason, Message: "NSO network presence only; does not grant access"}) {
		return nil
	}
	return s.Reconciler.Project.Status().Update(ctx, endpoint)
}

// placementWatchRunning reports whether the placements informer exists and
// has synced. A cache that was configured but never started, or whose watch
// the hub refuses, announces nothing, and a wait that relied on it would
// never end.
func (s *Service) placementWatchRunning(ctx context.Context) bool {
	if s.sources.Placements == nil {
		return false
	}
	informer, err := s.sources.Placements.GetInformer(ctx, metadataOf(placementGVK), cache.BlockUntilSynced(false))
	return err == nil && informer.HasSynced()
}

// ensurePlacement creates or verifies the hub placement. Unlike a gateway
// request, a recorded one that is gone is made again, as it is only a mirror.
// One with no UID is an interrupted creation, which ensureDemandChild resumes.
func (s *Service) ensurePlacement(ctx context.Context, endpoint *connect.ConnectEndpoint, owner *unstructured.Unstructured) error {
	if receipt := deliveryReceipt(endpoint, owner); receipt != nil && receipt.UID != "" {
		if _, err := s.recordedPlacement(ctx, endpoint, owner.DeepCopy()); err != nil {
			return err
		}
	}
	return s.Demand.ensureDemandChild(ctx, endpoint, owner)
}

// recordedPlacement reads the hub placement a receipt names into owner. It
// records one that is gone as removed, and waits for one that is terminating.
func (s *Service) recordedPlacement(ctx context.Context, endpoint *connect.ConnectEndpoint, owner *unstructured.Unstructured) (gone bool, err error) {
	err = s.Demand.Karmada.Get(ctx, client.ObjectKeyFromObject(owner), owner)
	if apierrors.IsNotFound(err) {
		return true, s.Demand.markRemoved(ctx, endpoint, owner)
	}
	if err == nil && owner.GetDeletionTimestamp() != nil {
		err = s.placementTerminating(ctx)
	}
	return false, err
}

// placementTerminating is the wait for a hub placement to terminate. Its
// removal is an event on the placements cache while that cache's watch is
// running; otherwise nothing announces it.
func (s *Service) placementTerminating(ctx context.Context) error {
	if s.placementWatchRunning(ctx) {
		return waiting("waiting for hub placement to terminate")
	}
	return waitingUnwatched("waiting for hub placement to terminate")
}

// withdrawPresence reports the condition once the presence is removed.
func (s *Service) withdrawPresence(ctx context.Context, endpoint *connect.ConnectEndpoint, ready bool, reason string) error {
	if err := s.removePresence(ctx, endpoint); err != nil {
		return err
	}
	return s.presenceCondition(ctx, endpoint, ready, reason)
}

func (s *Service) removePresence(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	for _, receipt := range endpoint.Status.DeliveryReceipts {
		if receipt.Kind != placementGVK.Kind || receipt.APIVersion != placementGVK.GroupVersion().String() || receipt.State == "Removed" {
			continue
		}
		if receipt.Namespace == "" || receipt.Namespace == s.Demand.RuntimeNamespace || receipt.Name != endpoint.Name {
			return fmt.Errorf("invalid hub placement receipt")
		}
		owner := object(placementGVK, receipt.Namespace, receipt.Name)
		desired := owner.DeepCopy()
		desired.Object["spec"] = map[string]interface{}{"gatewayRef": endpoint.Spec.GatewayName, "locationRef": endpoint.Spec.Metro}
		if gone, err := s.recordedPlacement(ctx, endpoint, owner); err != nil {
			return err
		} else if gone {
			continue
		}
		if err := s.Demand.verifyDemandChild(ctx, endpoint, desired, owner); err != nil {
			return err
		}
		empty, err := s.reconcileClaims(ctx, owner, "", nil)
		if err != nil {
			return err
		}
		if !empty {
			return waiting("waiting for owned network bindings to terminate")
		}
		gone, err := s.Demand.deleteRecordedDelivery(ctx, deliveryReceipt(endpoint, owner), owner)
		if err != nil {
			return err
		}
		if !gone {
			return s.placementTerminating(ctx)
		}
		if err := s.Demand.markRemoved(ctx, endpoint, owner); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) reconcileClaims(ctx context.Context, owner *unstructured.Unstructured, location string, networks map[string]string) (bool, error) {
	hub := s.Demand.Karmada
	desired := map[string]string{}
	for network := range networks {
		desired[Name(string(owner.GetUID()), network, "presence")] = network
	}
	list := &unstructured.UnstructuredList{}
	list.SetGroupVersionKind(bindingGVK.GroupVersion().WithKind("NetworkBindingList"))
	if err := hub.List(ctx, list, client.InNamespace(owner.GetNamespace())); err != nil {
		return false, err
	}
	ready := true
	remove := func(binding *unstructured.Unstructured) error {
		uid, rv := binding.GetUID(), binding.GetResourceVersion()
		if uid == "" || rv == "" {
			return fmt.Errorf("missing binding identity")
		}
		return client.IgnoreNotFound(hub.Delete(ctx, binding, client.Preconditions{UID: &uid, ResourceVersion: &rv}))
	}
	for index := range list.Items {
		binding := &list.Items[index]
		network, wanted := desired[binding.GetName()]
		ref := metav1.GetControllerOf(binding)
		owned := ref != nil && ref.APIVersion == placementGVK.GroupVersion().String() && ref.Kind == placementGVK.Kind && ref.Name == owner.GetName() && ref.UID == owner.GetUID()
		if !owned {
			if wanted {
				return false, fmt.Errorf("network binding name collision")
			}
			continue
		}
		delete(desired, binding.GetName())
		if binding.GetDeletionTimestamp() != nil {
			ready = false
			continue
		}
		spec := presenceSpec(owner.GetName(), network, location)
		if !wanted || !reflect.DeepEqual(binding.Object["spec"], spec) || binding.GetAnnotations()[claimNetworkUID] != networks[network] {
			if err := remove(binding); err != nil {
				return false, err
			}
			ready = false
			continue
		}
		if binding.GetLabels()[networkUIDLabel] != networks[network] || !currentConditions(binding, "Ready") {
			ready = false
		}
	}
	for name, network := range desired {
		binding := object(bindingGVK, owner.GetNamespace(), name)
		binding.Object["spec"] = presenceSpec(owner.GetName(), network, location)
		ref := metav1.NewControllerRef(owner, placementGVK)
		ref.BlockOwnerDeletion = nil
		binding.SetOwnerReferences([]metav1.OwnerReference{*ref})
		binding.SetAnnotations(map[string]string{claimNetworkUID: networks[network]})
		labels := map[string]string{"networking.datumapis.com/location": location, presenceManagerLabel: "gateway"}
		if len(validation.IsValidLabelValue(network)) == 0 {
			labels["networking.datumapis.com/network"] = network
		}
		binding.SetLabels(labels)
		if err := hub.Create(ctx, binding); err != nil {
			return false, err
		}
		ready = false
	}
	return ready, nil
}

func presenceSpec(owner, network, location string) map[string]interface{} {
	return map[string]interface{}{"network": map[string]interface{}{"name": network}, "location": map[string]interface{}{"name": location}, "consumer": map[string]interface{}{"apiGroup": placementGVK.Group, "kind": placementGVK.Kind, "name": owner}}
}
