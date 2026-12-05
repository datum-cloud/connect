package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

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
	demandAddressGatewayLabel = "connect.datum.net/address-gateway-uid"
	demandAddressKeyLabel     = "connect.datum.net/address-key"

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

// demandAddresses returns the /96 a Connector key has on a gateway and the
// range the gateway's side of its tunnel uses, both claimed from the IPAM
// service out of the Network's subnet at the Location. It creates the claims
// when they are absent. Claims that are not yet bound return ok false. The
// gateway owns the claims, so they go when it does; pruneDemandAddresses
// removes those of keys no Connector holds any more.
func demandAddresses(ctx context.Context, customer client.Client, gateway *connectv1alpha1.ConnectGateway, publicKey, network, location string) (prefix, pool string, ok bool, err error) {
	ranges := make([]string, 0, 2)
	for _, role := range []string{demandAddressClient, demandAddressPool} {
		claim := &unstructured.Unstructured{}
		claim.SetGroupVersionKind(ipClaimGVK)
		claim.SetNamespace(gateway.Namespace)
		claim.SetName(demandAddressClaimName(gateway, publicKey, network, location, role))
		err := customer.Get(ctx, client.ObjectKeyFromObject(claim), claim)
		if apierrors.IsNotFound(err) {
			claim.SetLabels(map[string]string{demandAddressGatewayLabel: string(gateway.UID), demandAddressKeyLabel: demandAddressKey(publicKey)})
			claim.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(gateway, connectv1alpha1.GroupVersion.WithKind("ConnectGateway"))})
			claim.Object["spec"] = map[string]interface{}{
				"className":     demandAddressClass,
				"ipFamily":      "IPv6",
				"reclaimPolicy": "Delete",
				"ownerRef":      map[string]interface{}{"apiGroup": connectv1alpha1.GroupVersion.Group, "kind": "ConnectGateway", "name": gateway.Name},
				"scope": map[string]interface{}{
					"location": map[string]interface{}{"apiGroup": "networking.datumapis.com", "kind": "Location", "name": location},
					"network":  map[string]interface{}{"apiGroup": "networking.datumapis.com", "kind": "Network", "name": network},
				},
			}
			if err := customer.Create(ctx, claim); err != nil && !apierrors.IsAlreadyExists(err) {
				return "", "", false, fmt.Errorf("claim the %s range: %w", role, err)
			}
		} else if err != nil {
			return "", "", false, err
		}
		if claim.GetLabels()[demandAddressGatewayLabel] != string(gateway.UID) || claim.GetDeletionTimestamp() != nil {
			continue
		}
		phase, _, _ := unstructured.NestedString(claim.Object, "status", "phase")
		allocated, _, _ := unstructured.NestedString(claim.Object, "status", "allocatedCIDR")
		block, err := netip.ParsePrefix(allocated)
		if phase != "Bound" || err != nil || !block.Addr().Is6() || block.Addr().Is4In6() || block.Bits() != 96 || block != block.Masked() {
			continue
		}
		ranges = append(ranges, block.String())
	}
	if len(ranges) != 2 || ranges[0] == ranges[1] {
		return "", "", false, nil
	}
	return ranges[0], ranges[1], true, nil
}

// pruneDemandAddresses deletes the gateway's claims for public keys that no
// Connector in the project holds. A Connector that is merely not Ready keeps
// its ranges, so it returns to the same addresses.
func pruneDemandAddresses(ctx context.Context, customer client.Client, gateway *connectv1alpha1.ConnectGateway, connectors []connectv1alpha1.Connector) error {
	held := map[string]bool{}
	for index := range connectors {
		if connectors[index].DeletionTimestamp.IsZero() {
			held[demandAddressKey(normalizedPublicKey(&connectors[index]))] = true
		}
	}
	claims := &unstructured.UnstructuredList{}
	claims.SetGroupVersionKind(ipClaimGVK.GroupVersion().WithKind("IPClaimList"))
	if err := customer.List(ctx, claims, client.InNamespace(gateway.Namespace), client.MatchingLabels{demandAddressGatewayLabel: string(gateway.UID)}); err != nil {
		return err
	}
	for index := range claims.Items {
		claim := &claims.Items[index]
		if held[claim.GetLabels()[demandAddressKeyLabel]] || claim.GetDeletionTimestamp() != nil {
			continue
		}
		uid, version := claim.GetUID(), claim.GetResourceVersion()
		if err := customer.Delete(ctx, claim, client.Preconditions{UID: &uid, ResourceVersion: &version}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}
