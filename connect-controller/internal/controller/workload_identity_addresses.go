package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	mccontroller "sigs.k8s.io/multicluster-runtime/pkg/controller"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	"go.datum.net/connect-controller/internal/workloadidentity"
)

// Labels of the claims that hold a network's workload session addresses, and
// the two ranges claimed.
const (
	workloadAddressNetworkLabel  = "connect.datum.net/workload-network-uid"
	workloadAddressLocationLabel = "connect.datum.net/workload-location"

	workloadAddressSessions = "sessions"
	workloadAddressGateway  = "gateway"
)

// workloadNetwork is the network whose workload sessions need addresses.
type workloadNetwork struct {
	Namespace, Name string
	UID             types.UID
	// Prefix is the network's own prefix, from its status, which the
	// project's roles can't write.
	Prefix netip.Prefix
}

// workloadAddressClaimName names the claim of one of a network's ranges at a
// Location. The network's UID is part of it, so a network created again under
// the same name never takes over its predecessor's claims.
func workloadAddressClaimName(network workloadNetwork, location, role string) string {
	sum := sha256.Sum256([]byte(network.Namespace + "\x00" + string(network.UID) + "\x00" + location + "\x00" +
		demandAddressClass))
	return "connect-workload-" + role + "-" + hex.EncodeToString(sum[:16])
}

func workloadAddressLabels(network workloadNetwork, location string) map[string]string {
	return map[string]string{workloadAddressNetworkLabel: string(network.UID), workloadAddressLocationLabel: location}
}

// workloadAddressSpec is the claim of one /96 from the network's subnet at
// location, the class a workload interface and a Connector draw theirs from.
// The block goes back as soon as the claim is deleted, so Connect deletes it only
// once no session can be using it (Writer.Revoke). Retained, it would keep the
// IPAM service from freeing the network's own range, and so the network from
// being deleted, for as long as the class retains blocks.
func workloadAddressSpec(network workloadNetwork, location string) map[string]any {
	return map[string]any{
		"className":     demandAddressClass,
		"ipFamily":      "IPv6",
		"reclaimPolicy": "Delete",
		"ownerRef":      map[string]any{"apiGroup": networkGVK.Group, "kind": networkGVK.Kind, "name": network.Name},
		"scope": map[string]any{
			"location": map[string]any{"apiGroup": networkGVK.Group, "kind": "Location", "name": location},
			"network":  map[string]any{"apiGroup": networkGVK.Group, "kind": networkGVK.Kind, "name": network.Name},
		},
	}
}

// isWorkloadAddressClaim reports whether claim is as Connect makes the one for
// network at location: its labels have the expected values, its spec is exactly
// the one Connect sets, and nothing owns it. An owner would have it deleted along
// with it, while sessions may still use its block. Anyone who can write claims in
// the project can make one like it, which then is as good as Connect's.
func isWorkloadAddressClaim(claim *unstructured.Unstructured, network workloadNetwork, location string) bool {
	if len(claim.GetOwnerReferences()) != 0 {
		return false
	}
	labels := claim.GetLabels()
	for name, value := range workloadAddressLabels(network, location) {
		if labels[name] != value {
			return false
		}
	}
	spec, _, _ := unstructured.NestedMap(claim.Object, "spec")
	return isDemandAddressSpec(spec, workloadAddressSpec(network, location))
}

// workloadAddresses returns the pool network's workload sessions take their
// addresses from at location, claimed from the IPAM service out of the
// network's subnet there. It creates the claims when they are absent. While
// the ranges aren't usable it returns why, and no pool. A read or write that
// fails is an error, and says nothing about the claims.
func workloadAddresses(ctx context.Context, customer client.Client, network workloadNetwork, location string) (
	workloadidentity.Pool, string, error) {
	var reason string
	ranges := make([]netip.Prefix, 0, 2)
	// Both claims are made before either is judged, so they bind together.
	for _, role := range []string{workloadAddressSessions, workloadAddressGateway} {
		claim, err := ensureWorkloadAddressClaim(ctx, customer, network, location, role)
		if err != nil {
			return workloadidentity.Pool{}, "", err
		}
		block, why := workloadAddressRange(claim, network, location)
		if why != "" {
			reason = why
			continue
		}
		ranges = append(ranges, block)
	}
	switch {
	case reason != "":
		return workloadidentity.Pool{}, reason, nil
	case ranges[0] == ranges[1]:
		return workloadidentity.Pool{}, fmt.Sprintf("the IPAM service bound both ranges to %s", ranges[0]), nil
	}
	return workloadidentity.Pool{Prefix: ranges[0].String(), ClientPool: ranges[1].String()}, "", nil
}

func ensureWorkloadAddressClaim(ctx context.Context, customer client.Client, network workloadNetwork, location,
	role string) (*unstructured.Unstructured, error) {
	claim := &unstructured.Unstructured{}
	claim.SetGroupVersionKind(ipClaimGVK)
	claim.SetNamespace(network.Namespace)
	claim.SetName(workloadAddressClaimName(network, location, role))
	err := customer.Get(ctx, client.ObjectKeyFromObject(claim), claim)
	if !apierrors.IsNotFound(err) {
		return claim, err
	}
	claim.SetLabels(workloadAddressLabels(network, location))
	claim.Object["spec"] = workloadAddressSpec(network, location)
	if err := customer.Create(ctx, claim); err != nil && !apierrors.IsAlreadyExists(err) {
		return nil, fmt.Errorf("claim the workload %s range: %w", role, err)
	}
	return claim, nil
}

// workloadAddressRange returns the /96 claim is bound to, or why it can't be
// used: the claim isn't Connect's, isn't bound, or is bound to anything but a
// /96 inside the network.
func workloadAddressRange(claim *unstructured.Unstructured, network workloadNetwork, location string) (netip.Prefix,
	string) {
	name := claim.GetName()
	if !isWorkloadAddressClaim(claim, network, location) {
		return netip.Prefix{}, fmt.Sprintf("IPClaim %s is not the one Connect makes for this network", name)
	}
	if claim.GetDeletionTimestamp() != nil {
		return netip.Prefix{}, fmt.Sprintf("IPClaim %s is being released", name)
	}
	if phase, _, _ := unstructured.NestedString(claim.Object, "status", "phase"); phase != "Bound" {
		return netip.Prefix{}, fmt.Sprintf("the IPAM service has not bound IPClaim %s", name)
	}
	allocated, _, _ := unstructured.NestedString(claim.Object, "status", "allocatedCIDR")
	block, err := netip.ParsePrefix(allocated)
	if err != nil || !block.Addr().Is6() || block.Addr().Is4In6() || block.Bits() != 96 || block != block.Masked() {
		return netip.Prefix{}, fmt.Sprintf("IPClaim %s is bound to %q, not an IPv6 /96", name, allocated)
	}
	if network.Prefix.Bits() > block.Bits() || !network.Prefix.Contains(block.Addr()) {
		return netip.Prefix{}, fmt.Sprintf("IPClaim %s is bound to %s, outside the network's %s", name, block,
			network.Prefix)
	}
	return block, ""
}

// releaseWorkloadAddresses deletes the claims Connect holds for the network
// whose UID is networkUID at location. It is called once no session can be using
// them. Nothing else deletes a claim, so one that changed meanwhile is an error,
// which is tried again, and one read as missing must be confirmed gone.
func releaseWorkloadAddresses(ctx context.Context, customer client.Client, namespace, name, networkUID,
	location string) error {
	network := workloadNetwork{Namespace: namespace, Name: name, UID: types.UID(networkUID)}
	var result error
	for _, role := range []string{workloadAddressSessions, workloadAddressGateway} {
		claim := &unstructured.Unstructured{}
		claim.SetGroupVersionKind(ipClaimGVK)
		key := client.ObjectKey{Namespace: namespace, Name: workloadAddressClaimName(network, location, role)}
		switch err := customer.Get(ctx, key, claim); {
		case apierrors.IsNotFound(err):
			gone, err := confirmedGone(ctx, customer, ipClaimGVK, key)
			if err == nil && !gone {
				err = fmt.Errorf("IPClaim %s: read as missing, yet listed", key)
			}
			result = errors.Join(result, err)
			continue
		case err != nil:
			result = errors.Join(result, err)
			continue
		}
		if !isWorkloadAddressClaim(claim, network, location) || claim.GetDeletionTimestamp() != nil {
			continue
		}
		uid, version := claim.GetUID(), claim.GetResourceVersion()
		err := customer.Delete(ctx, claim, client.Preconditions{UID: &uid, ResourceVersion: &version})
		result = errors.Join(result, client.IgnoreNotFound(err))
	}
	return result
}

// strayAddresses are the claims Connect holds that no object on the hub names,
// by when each was first found so, by its UID. The sweep, which follows those
// objects, never finds them: nothing was delivered on them yet, or what was is
// already gone.
type strayAddresses map[types.UID]time.Time

// releaseStrays gives back the claims in project, read through c, that no hub
// object has delivered on for ReleaseAfter, and returns how many of Connect's
// claims are left, stray or not. namespace and uid, when set, narrow it to one network's. It
// releases nothing when the claims or the hub can't be read.
func (r *WorkloadIdentityRenderer) releaseStrays(ctx context.Context, project string, c client.Client, namespace string,
	uid types.UID) (int, error) {
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(ipClaimGVK.GroupVersion().WithKind(ipClaimGVK.Kind + "List"))
	options := []client.ListOption{client.HasLabels{workloadAddressNetworkLabel}}
	if uid != "" {
		options = []client.ListOption{client.InNamespace(namespace), client.MatchingLabels{workloadAddressNetworkLabel: string(uid)}}
	}
	if err := c.List(ctx, &list, options...); err != nil {
		return 0, err
	}
	claims := slices.DeleteFunc(list.Items, func(claim unstructured.Unstructured) bool { return hubObjectOf(project, &claim) == "" })
	if len(claims) == 0 {
		r.strayLongEnough(project+"/"+string(uid), nil)
		return 0, nil
	}
	var objects unstructured.UnstructuredList
	objects.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK.GroupVersion().
		WithKind(workloadidentity.NetworkWorkloadIdentityGVK.Kind + "List"))
	if err := r.Hub.List(ctx, &objects, client.InNamespace(r.Writer.Namespace)); err != nil {
		return 0, err
	}
	delivers := map[string]string{}
	for i := range objects.Items {
		delivers[objects.Items[i].GetName()], _, _ = unstructured.NestedString(objects.Items[i].Object, "spec", "networkUID")
	}
	var strays []*unstructured.Unstructured
	for i := range claims {
		networkUID, named := delivers[hubObjectOf(project, &claims[i])]
		if !named || networkUID != claims[i].GetLabels()[workloadAddressNetworkLabel] {
			strays = append(strays, &claims[i])
		}
	}
	left := len(claims)
	var result error
	for _, claim := range r.strayLongEnough(project+"/"+string(uid), strays) {
		claimUID, version := claim.GetUID(), claim.GetResourceVersion()
		err := c.Delete(ctx, claim, client.Preconditions{UID: &claimUID, ResourceVersion: &version})
		if client.IgnoreNotFound(err) != nil {
			result = errors.Join(result, err)
			continue
		}
		left--
	}
	return left, result
}

// hubObjectOf is the name of the hub object that would deliver project's network
// on claim's block, or nothing when the claim isn't as Connect makes one.
func hubObjectOf(project string, claim *unstructured.Unstructured) string {
	name, _, _ := unstructured.NestedString(claim.Object, "spec", "scope", "network", "name")
	location := claim.GetLabels()[workloadAddressLocationLabel]
	network := workloadNetwork{Namespace: claim.GetNamespace(), Name: name,
		UID: types.UID(claim.GetLabels()[workloadAddressNetworkLabel])}
	if claim.GetName() != workloadAddressClaimName(network, location, workloadAddressSessions) &&
		claim.GetName() != workloadAddressClaimName(network, location, workloadAddressGateway) ||
		!isWorkloadAddressClaim(claim, network, location) {
		return ""
	}
	return workloadidentity.ObjectName(project, network.Namespace, name, location)
}

// strayLongEnough returns those of strays, the stray claims of scope now, that
// have been for ReleaseAfter, and remembers since when each of them is.
func (r *WorkloadIdentityRenderer) strayLongEnough(scope string, strays []*unstructured.Unstructured) []*unstructured.Unstructured {
	r.straysMu.Lock()
	defer r.straysMu.Unlock()
	now, since := r.Now(), strayAddresses{}
	var due []*unstructured.Unstructured
	for _, claim := range strays {
		found, known := r.strays[scope][claim.GetUID()]
		if !known {
			found = now
		}
		since[claim.GetUID()] = found
		if now.Sub(found) >= workloadidentity.ReleaseAfter {
			due = append(due, claim)
		}
	}
	if r.strays == nil {
		r.strays = map[string]strayAddresses{}
	}
	if r.strays[scope] = since; len(since) == 0 {
		delete(r.strays, scope)
	}
	return due
}

// deletedNetworks gives back the addresses of each network being deleted that
// nothing on the hub names, which would otherwise keep it from ever going: the
// network's range can't be freed while they are in it. It follows networks and not
// gateways, since a network's gateways may be gone before it.
type deletedNetworks struct{ *WorkloadIdentityRenderer }

// setup registers the controller for every project's networks. Its watch is
// lenient, as the renderer's are.
func (r deletedNetworks) setup(mgr mcmanager.Manager) error {
	built, err := mccontroller.New("workload-address-release", mgr, mccontroller.Options{Reconciler: r})
	if err != nil {
		return err
	}
	return built.MultiClusterWatch(deletedNetworkWatch().multicluster())
}

// Reconcile looks again for as long as the network is there, since a delivery
// that began before the network's deletion may still make a claim.
func (r deletedNetworks) Reconcile(ctx context.Context, req mcreconcile.Request) (ctrl.Result, error) {
	cluster, err := r.mgr.GetCluster(ctx, req.ClusterName)
	if err != nil {
		return ctrl.Result{}, err
	}
	return r.release(ctx, string(req.ClusterName), cluster.GetClient(), req.NamespacedName)
}

func (r deletedNetworks) release(ctx context.Context, project string, c client.Client, key client.ObjectKey) (ctrl.Result,
	error) {
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(networkGVK)
	if err := c.Get(ctx, key, network); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if network.GetDeletionTimestamp() == nil {
		return ctrl.Result{}, nil
	}
	_, err := r.releaseStrays(ctx, project, c, key.Namespace, network.GetUID())
	return ctrl.Result{RequeueAfter: WorkloadIdentityResync}, err
}

// deletedNetworkWatch maps a network being deleted to itself.
func deletedNetworkWatch() inputWatch {
	return inputWatch{name: "deleted network", obj: unstructuredOf(networkGVK),
		handler: func(_ context.Context, _ client.Reader, network client.Object) []reconcile.Request {
			return []reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(network)}}
		},
		predicates: []predicate.Predicate{predicate.NewPredicateFuncs(func(network client.Object) bool {
			return network.GetDeletionTimestamp() != nil
		})}}
}
