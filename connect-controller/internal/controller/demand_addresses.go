package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
)

// ipClaimGVK is the IPAM service's claim. Connect writes it as an
// unstructured object in the customer project.
var ipClaimGVK = schema.GroupVersionKind{Group: "ipam.miloapis.com", Version: "v1alpha1", Kind: "IPClaim"}

const (
	// demandAddressClass is the IPAM class a workload interface on a Network
	// draws its /96 from. A Connector's ranges come from the same subnet.
	demandAddressClass = "datum-endpoint-ipv6"

	// Labels of the claims Connect holds for a gateway's Connector keys.
	demandAddressGatewayLabel  = "connect.datum.net/address-gateway-uid"
	demandAddressKeyLabel      = "connect.datum.net/address-key"
	demandAddressNetworkLabel  = "connect.datum.net/address-network"
	demandAddressLocationLabel = "connect.datum.net/address-location"

	demandAddressClient = "client"
	demandAddressPool   = "gateway"
)

// demandAddressKey is the label value that ties a claim to a public key. A
// label value holds 63 characters, one short of the hex key.
func demandAddressKey(publicKey string) string {
	sum := sha256.Sum256([]byte(publicKey))
	return hex.EncodeToString(sum[:16])
}

// demandAddressClaimName names the claim of one range a public key holds on
// a gateway's Network at a Location.
func demandAddressClaimName(gateway *connectv1alpha1.ConnectGateway, publicKey, network, location, role string) string {
	sum := sha256.Sum256([]byte(string(gateway.UID) + "\x00" + publicKey + "\x00" + network + "\x00" + location))
	return "connect-" + role + "-" + hex.EncodeToString(sum[:16])
}

func demandAddressLabels(gateway *connectv1alpha1.ConnectGateway, publicKey, network, location string) map[string]string {
	return map[string]string{demandAddressGatewayLabel: string(gateway.UID), demandAddressKeyLabel: demandAddressKey(publicKey), demandAddressNetworkLabel: network, demandAddressLocationLabel: location}
}

func demandAddressSpec(gateway *connectv1alpha1.ConnectGateway, network, location string) map[string]interface{} {
	return map[string]interface{}{
		"className":     demandAddressClass,
		"ipFamily":      "IPv6",
		"reclaimPolicy": "Delete",
		"ownerRef":      map[string]interface{}{"apiGroup": connectv1alpha1.GroupVersion.Group, "kind": "ConnectGateway", "name": gateway.Name},
		"scope": map[string]interface{}{
			"location": map[string]interface{}{"apiGroup": "networking.datumapis.com", "kind": "Location", "name": location},
			"network":  map[string]interface{}{"apiGroup": "networking.datumapis.com", "kind": "Network", "name": network},
		},
	}
}

// isDemandAddressClaim reports whether an existing claim is the one Connect
// would have made for the key: the gateway is its controller, its labels have
// the expected values, and its spec is exactly the one Connect sets. A
// matching name or label alone is not enough, since anyone who can write
// claims can set them.
func isDemandAddressClaim(claim *unstructured.Unstructured, gateway *connectv1alpha1.ConnectGateway, publicKey, network, location string) bool {
	owner := metav1.GetControllerOfNoCopy(claim)
	if owner == nil || owner.UID != gateway.UID || owner.Kind != "ConnectGateway" || !strings.HasPrefix(owner.APIVersion, connectv1alpha1.GroupVersion.Group+"/") {
		return false
	}
	labels := claim.GetLabels()
	for name, value := range demandAddressLabels(gateway, publicKey, network, location) {
		if labels[name] != value {
			return false
		}
	}
	spec, _, _ := unstructured.NestedMap(claim.Object, "spec")
	return isDemandAddressSpec(spec, demandAddressSpec(gateway, network, location))
}

// isDemandAddressSpec reports whether a claim's spec is exactly the one
// Connect writes. Any field Connect does not set refuses the claim, so a
// planted claim cannot choose its block with spec.address, spec.prefixLength
// or spec.target, and a field added to IPClaim later fails closed.
//
// Two fields are exempt because the IPAM service rewrites them on create,
// whoever made the claim: spec.addressScope is copied from the class, and
// spec.ownerRef is replaced by the project the request came from. Neither
// tells Connect's claim apart from another project writer's.
func isDemandAddressSpec(got, want map[string]interface{}) bool {
	for name, value := range got {
		switch name {
		case "addressScope", "ownerRef":
			continue
		case "target":
			if value != "" && value != "Block" {
				return false
			}
			continue
		}
		if _, ok := want[name]; !ok {
			return false
		}
	}
	for name, value := range want {
		if name == "ownerRef" {
			continue
		}
		if !reflect.DeepEqual(got[name], value) {
			return false
		}
	}
	return true
}

// demandAddresses returns the /96 a Connector key has on a gateway and the
// range the gateway's side of its tunnel uses, both claimed from the IPAM
// service out of the Network's subnet at the Location. It creates the claims
// when they are absent. When the ranges are not usable it returns the reason
// and a message in their place: AddressPending while a claim is not bound,
// AddressReleasing while a claim is being deleted, AddressInvalid when the
// IPAM service bound something other than two distinct /96s, and
// AddressConflict when a claim of that name is not the one Connect would have
// made for the key, and AddressQuotaExceeded when the project's quota refuses
// a claim. A pair this call began is released again when the quota refuses its
// other half, so it does not leave one address held, and the next reconcile
// tries the pair again.
// AddressPending and AddressQuotaExceeded are reported only when they are the
// sole problem, since their key is held rather than revoked. The gateway owns the
// claims, so they go when it does; pruneDemandAddresses removes the others
// that are no longer needed.
func demandAddresses(ctx context.Context, customer client.Client, gateway *connectv1alpha1.ConnectGateway, publicKey, network, location string) (prefix, pool, reason, message string, err error) {
	ranges := make([]string, 0, 2)
	// created holds the claims this call made, so a refused pair can be
	// released instead of leaving one address of it held.
	var created []*unstructured.Unstructured
	// Both claims are made before either is judged, so they bind together.
	refuse := func(why, detail string) {
		if reason == "" || reason == "AddressPending" {
			reason, message = why, detail
		}
	}
	for _, role := range []string{demandAddressClient, demandAddressPool} {
		claim := &unstructured.Unstructured{}
		claim.SetGroupVersionKind(ipClaimGVK)
		claim.SetNamespace(gateway.Namespace)
		claim.SetName(demandAddressClaimName(gateway, publicKey, network, location, role))
		err := customer.Get(ctx, client.ObjectKeyFromObject(claim), claim)
		if apierrors.IsNotFound(err) {
			claim.SetLabels(demandAddressLabels(gateway, publicKey, network, location))
			claim.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(gateway, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))})
			claim.Object["spec"] = demandAddressSpec(gateway, network, location)
			if err := customer.Create(ctx, claim); apierrors.IsForbidden(err) && quotaRefusal(err) {
				// A claim that cannot be released stays for the next
				// reconcile to find; the quota reason is still what the
				// binding reports.
				if err := releaseDemandClaims(ctx, customer, created); err != nil {
					log.FromContext(ctx).Error(err, "could not release half of a refused address pair", "gateway", gateway.Name)
				}
				return "", "", "AddressQuotaExceeded", fmt.Sprintf("the project's quota refused the %s range: %v", role, err), nil
			} else if err != nil && !apierrors.IsAlreadyExists(err) {
				return "", "", "", "", fmt.Errorf("claim the %s range: %w", role, err)
			} else if err == nil {
				created = append(created, claim.DeepCopy())
			}
		} else if err != nil {
			return "", "", "", "", err
		}
		if !isDemandAddressClaim(claim, gateway, publicKey, network, location) {
			refuse("AddressConflict", fmt.Sprintf("IPClaim %s is not this gateway's", claim.GetName()))
			continue
		}
		if claim.GetDeletionTimestamp() != nil {
			refuse("AddressReleasing", fmt.Sprintf("IPClaim %s is being released", claim.GetName()))
			continue
		}
		phase, _, _ := unstructured.NestedString(claim.Object, "status", "phase")
		if phase != "Bound" {
			refuse("AddressPending", fmt.Sprintf("the IPAM service has not bound IPClaim %s", claim.GetName()))
			continue
		}
		allocated, _, _ := unstructured.NestedString(claim.Object, "status", "allocatedCIDR")
		block, err := netip.ParsePrefix(allocated)
		if err != nil || !block.Addr().Is6() || block.Addr().Is4In6() || block.Bits() != 96 || block != block.Masked() {
			refuse("AddressInvalid", fmt.Sprintf("IPClaim %s is bound to %q, not an IPv6 /96", claim.GetName(), allocated))
			continue
		}
		ranges = append(ranges, block.String())
	}
	if reason != "" {
		return "", "", reason, message, nil
	}
	if ranges[0] == ranges[1] {
		return "", "", "AddressInvalid", "the IPAM service bound the client and gateway ranges to the same /96 " + ranges[0], nil
	}
	return ranges[0], ranges[1], "", "", nil
}

// quotaRefusal reports whether err is a quota refusal: the API server's
// "exceeded quota" as a whole ": "-separated part of its message, or the
// message of Milo's quota admission plugin, which gates IPClaims. It matches
// the same two forms as quotaDenial in connect-daemon's binding writer.
func quotaRefusal(err error) bool {
	for _, part := range strings.Split(err.Error(), ": ") {
		if part == "exceeded quota" || strings.HasPrefix(part, "You've reached your quota for this resource type") {
			return true
		}
	}
	return false
}

// releaseDemandClaims deletes claims this reconcile made before the quota
// refused the other of their pair. A claim already gone is not an error. The
// binding reconcile reaches this outside the gateway's key-sync lock, which is
// safe: the claims have fixed names and the delete is bound to the UID made
// here, so a concurrent reader that saw one finds it missing and makes it again
// on its next reconcile, at worst a retry sooner. A half pair that already
// existed before this call is not released here.
func releaseDemandClaims(ctx context.Context, customer client.Client, claims []*unstructured.Unstructured) error {
	var result error
	for _, claim := range claims {
		uid := claim.GetUID()
		if err := customer.Delete(ctx, claim, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
			result = errors.Join(result, fmt.Errorf("release IPClaim %s: %w", claim.GetName(), err))
		}
	}
	return result
}

// listDemandAddresses lists the gateway's claims.
func listDemandAddresses(ctx context.Context, customer client.Client, gateway *connectv1alpha1.ConnectGateway) ([]unstructured.Unstructured, error) {
	claims := &unstructured.UnstructuredList{}
	claims.SetGroupVersionKind(ipClaimGVK.GroupVersion().WithKind("IPClaimList"))
	if err := customer.List(ctx, claims, client.InNamespace(gateway.Namespace), client.MatchingLabels{demandAddressGatewayLabel: string(gateway.UID)}); err != nil {
		return nil, err
	}
	return claims.Items, nil
}

// pruneDemandAddresses deletes those of claims the gateway no longer needs:
// for a public key no Connector in the project holds, for a Network other
// than the gateway's, or for a Location the gateway has no active endpoint
// at that a cell can serve. A Connector that is merely not Ready keeps its
// ranges, so it returns to the same addresses. claims must have been listed
// before connectors, so a claim made for a Connector that appeared in between
// is not in it.
func pruneDemandAddresses(ctx context.Context, customer client.Client, claims []unstructured.Unstructured, connectors []connectv1alpha1.Connector, network string, locations map[string]bool) error {
	held := map[string]bool{}
	for index := range connectors {
		if connectors[index].DeletionTimestamp.IsZero() {
			held[demandAddressKey(normalizedPublicKey(&connectors[index]))] = true
		}
	}
	var result error
	for index := range claims {
		claim := &claims[index]
		labels := claim.GetLabels()
		if claim.GetDeletionTimestamp() != nil || (held[labels[demandAddressKeyLabel]] && labels[demandAddressNetworkLabel] == network && locations[labels[demandAddressLocationLabel]]) {
			continue
		}
		uid, version := claim.GetUID(), claim.GetResourceVersion()
		if err := customer.Delete(ctx, claim, client.Preconditions{UID: &uid, ResourceVersion: &version}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			result = errors.Join(result, err)
		}
	}
	return result
}
