package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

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
// The block is retained when the claim is deleted, for the class's retention
// lease: a claim made again under the same name gets it back, and no other new
// claim does while sessions in it may still be ending. Over a class that deletes
// its blocks, the IPAM service accepts this only under a lease, on the class or
// its pool.
func workloadAddressSpec(network workloadNetwork, location string) map[string]any {
	return map[string]any{
		"className":     demandAddressClass,
		"ipFamily":      "IPv6",
		"reclaimPolicy": "Retain",
		"ownerRef":      map[string]any{"apiGroup": networkGVK.Group, "kind": networkGVK.Kind, "name": network.Name},
		"scope": map[string]any{
			"location": map[string]any{"apiGroup": networkGVK.Group, "kind": "Location", "name": location},
			"network":  map[string]any{"apiGroup": networkGVK.Group, "kind": networkGVK.Kind, "name": network.Name},
		},
	}
}

// isWorkloadAddressClaim reports whether claim is the one Connect makes for
// network at location: the network is its controller, by UID, its labels have
// the expected values, and its spec is exactly the one Connect sets. Anyone
// who can write claims in the project can set a name or a label, so neither
// is enough.
func isWorkloadAddressClaim(claim *unstructured.Unstructured, network workloadNetwork, location string) bool {
	owner := metav1.GetControllerOfNoCopy(claim)
	if owner == nil || owner.UID != network.UID || owner.Kind != networkGVK.Kind ||
		owner.APIVersion != networkGVK.GroupVersion().String() || owner.Name != network.Name {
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
	owner := &unstructured.Unstructured{}
	owner.SetName(network.Name)
	owner.SetUID(network.UID)
	claim.SetLabels(workloadAddressLabels(network, location))
	claim.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(owner, networkGVK)})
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
// whose UID is networkUID at location. It is called once every cell has removed
// the network's settings there.
func releaseWorkloadAddresses(ctx context.Context, customer client.Client, namespace, name, networkUID,
	location string) error {
	network := workloadNetwork{Namespace: namespace, Name: name, UID: types.UID(networkUID)}
	var result error
	for _, role := range []string{workloadAddressSessions, workloadAddressGateway} {
		claim := &unstructured.Unstructured{}
		claim.SetGroupVersionKind(ipClaimGVK)
		key := client.ObjectKey{Namespace: namespace, Name: workloadAddressClaimName(network, location, role)}
		if err := customer.Get(ctx, key, claim); err != nil {
			result = errors.Join(result, client.IgnoreNotFound(err))
			continue
		}
		if !isWorkloadAddressClaim(claim, network, location) || claim.GetDeletionTimestamp() != nil {
			continue
		}
		uid, version := claim.GetUID(), claim.GetResourceVersion()
		if err := customer.Delete(ctx, claim, client.Preconditions{UID: &uid, ResourceVersion: &version}); err != nil &&
			!apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			result = errors.Join(result, err)
		}
	}
	return result
}
