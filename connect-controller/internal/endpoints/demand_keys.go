package endpoints

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"

	workapi "github.com/karmada-io/api/work/v1alpha1"
	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.miloapis.com/milo/pkg/downstreamclient"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// authorizedKeyGVK is Galactic's MASQUEAuthorizedKey. Connect writes it on
// the hub as an unstructured object; it takes no Go dependency on Galactic.
var authorizedKeyGVK = schema.GroupVersionKind{Group: "galactic.datumapis.com", Version: "v1alpha1", Kind: "MASQUEAuthorizedKey"}

var mappedNamespacePattern = regexp.MustCompile(`^ns-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Reasons the controller itself reports for an authorized key that is not
// Ready. Galactic's own reasons (VPCNotFound, KeyConflict, ...) pass through.
const (
	ReasonAuthorizationPending = "AuthorizationPending"
	ReasonPlacementMismatch    = "PlacementMismatch"
)

// VPCRef names a Galactic VPC on a cell.
type VPCRef struct {
	Namespace string
	Name      string
}

// Selector is the Galactic-VPC header value a client sends for the VPC.
func (vpc VPCRef) Selector() string { return vpc.Namespace + "/" + vpc.Name }

// AuthorizedKey is one public key the controller wants authorized on a
// demand endpoint for a VPC, with the routes the client is offered.
type AuthorizedKey struct {
	PublicKey string
	VPC       VPCRef
	Routes    []string
}

// KeyState is the reflected state of an authorized key on its cell.
type KeyState struct {
	Ready   bool
	Prefix  string
	Reason  string
	Message string
}

// AuthorizedKeyName names the hub key and its policy. Galactic allows one
// resource per key and VPC on a cell, so bindings that share a Connector and
// Network share one object; the endpoint prefix keeps it with its request.
func AuthorizedKeyName(endpoint string, key AuthorizedKey) string {
	sum := sha256.Sum256([]byte(key.PublicKey + "\x00" + key.VPC.Namespace + "\x00" + key.VPC.Name))
	return endpoint + "-" + hex.EncodeToString(sum[:16])
}

// DemandVPC derives the cell VPC a customer Network reaches through a demand
// endpoint without reading the cell: NSO names the VPC after the
// NetworkContext, "<network>-<location>", in the Milo mapped namespace that
// also holds the gateway's presence NetworkBindings.
func (s *Service) DemandVPC(ctx context.Context, endpoint *connect.ConnectEndpoint, network string) (VPCRef, error) {
	project, err := s.Customer(ctx, endpoint.Spec.CustomerProject)
	if err != nil {
		return VPCRef{}, err
	}
	mapper := downstreamclient.NewMappedNamespaceResourceStrategy(endpoint.Spec.CustomerProject, project, s.Demand.Karmada)
	namespace, err := mapper.GetDownstreamNamespaceNameForUpstreamNamespace(ctx, endpoint.Spec.GatewayNamespace)
	if err != nil {
		return VPCRef{}, err
	}
	if !mappedNamespacePattern.MatchString(namespace) || network == "" || endpoint.Spec.Metro == "" {
		return VPCRef{}, fmt.Errorf("cannot derive the VPC for network %q", network)
	}
	return VPCRef{Namespace: namespace, Name: network + "-" + endpoint.Spec.Metro}, nil
}

// authorizedKeyChildren returns the hub key and the policy that places it on
// the same Location and single gateway cluster as the endpoint's request.
func authorizedKeyChildren(endpoint *connect.ConnectEndpoint, key AuthorizedKey, namespace string) (*unstructured.Unstructured, *unstructured.Unstructured) {
	name := AuthorizedKeyName(endpoint.Name, key)
	routes := make([]interface{}, 0, len(key.Routes))
	for _, route := range key.Routes {
		routes = append(routes, route)
	}
	authorized := object(authorizedKeyGVK, namespace, name)
	authorized.Object["spec"] = map[string]interface{}{
		"endpointRef": map[string]interface{}{"name": endpoint.Name},
		"publicKey":   key.PublicKey,
		"vpcRef":      map[string]interface{}{"namespace": key.VPC.Namespace, "name": key.VPC.Name},
		"routes":      routes,
		"enabled":     true,
	}
	_, requestPolicy := demandChildren(endpoint, namespace)
	policy := object(policyGVK, namespace, name)
	spec := requestPolicy.Object["spec"].(map[string]interface{})
	spec["resourceSelectors"] = []interface{}{map[string]interface{}{"apiVersion": authorizedKeyGVK.GroupVersion().String(), "kind": authorizedKeyGVK.Kind, "namespace": namespace, "name": name}}
	policy.Object["spec"] = spec
	return authorized, policy
}

// syncAuthorizedKeys converges the endpoint's hub keys on the set the
// customer project currently authorizes. A failed read never revokes.
func (s *Service) syncAuthorizedKeys(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	customer, err := s.Customer(ctx, endpoint.Spec.CustomerProject)
	if err != nil {
		return err
	}
	desired, err := s.AuthorizedKeys(ctx, customer, endpoint)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	var result error
	for _, key := range desired {
		keep[AuthorizedKeyName(endpoint.Name, key)] = true
		result = errors.Join(result, s.Demand.ensureAuthorizedKey(ctx, endpoint, key))
	}
	_, err = s.Demand.removeAuthorizedKeys(ctx, endpoint, keep)
	return errors.Join(result, err)
}

// ensureAuthorizedKey places the policy before the key so the key is never
// unplaced, then creates the key or moves it to the desired routes.
func (d *KubernetesDriver) ensureAuthorizedKey(ctx context.Context, endpoint *connect.ConnectEndpoint, key AuthorizedKey) error {
	authorized, policy := authorizedKeyChildren(endpoint, key, d.RuntimeNamespace)
	if err := d.ensureHubChild(ctx, endpoint, policy, false); err != nil {
		return err
	}
	return d.ensureHubChild(ctx, endpoint, authorized, true)
}

// ensureHubChild creates desired under a persisted attempt nonce and records
// its UID, or verifies the recorded incarnation and, when mutable, updates
// its spec after advancing the receipt digest.
func (d *KubernetesDriver) ensureHubChild(ctx context.Context, endpoint *connect.ConnectEndpoint, desired *unstructured.Unstructured, mutable bool) error {
	current := object(desired.GroupVersionKind(), desired.GetNamespace(), desired.GetName())
	err := d.Karmada.Get(ctx, client.ObjectKeyFromObject(current), current)
	if apierrors.IsNotFound(err) {
		// An absent object's receipt (an interrupted attempt or a key removed
		// behind the controller's back) is forgotten so it can be recreated.
		if err := d.forgetDelivery(ctx, endpoint, desired); err != nil {
			return err
		}
		nonce := rand.Text()
		if err := d.prepareDeliveryAttempt(ctx, endpoint, desired, nonce); err != nil {
			return err
		}
		created := desired.DeepCopy()
		created.SetAnnotations(map[string]string{demandNonceAnnotation: nonce})
		if err := d.Karmada.Create(ctx, created); err != nil {
			return err
		}
		return d.rememberDelivery(ctx, endpoint, created)
	}
	if err != nil {
		return err
	}
	if err := ownedHubChild(endpoint, current); err != nil {
		return err
	}
	if !reflect.DeepEqual(current.Object["spec"], desired.Object["spec"]) {
		receipt := deliveryReceipt(endpoint, current)
		if !mutable || receipt.UID == "" {
			return fmt.Errorf("hub %s %s differs from its immutable spec", current.GetKind(), current.GetName())
		}
		digest, err := deliveryDigest(desired)
		if err != nil {
			return err
		}
		if receipt.ContentDigest != digest {
			updated := endpoint.DeepCopy()
			deliveryReceipt(updated, current).ContentDigest = digest
			if err := d.Project.Status().Update(ctx, updated); err != nil {
				return err
			}
			*endpoint = *updated
		}
		current.Object["spec"] = desired.Object["spec"]
		if err := d.Karmada.Update(ctx, current); err != nil {
			return err
		}
	}
	return d.rememberDelivery(ctx, endpoint, current)
}

// ownedHubChild accepts only the live incarnation this endpoint recorded, or
// the one its persisted attempt nonce created before the UID was recorded.
func ownedHubChild(endpoint *connect.ConnectEndpoint, current *unstructured.Unstructured) error {
	receipt := deliveryReceipt(endpoint, current)
	switch {
	case current.GetDeletionTimestamp() != nil:
		return fmt.Errorf("hub %s %s is terminating", current.GetKind(), current.GetName())
	case receipt == nil || receipt.State == "Removed":
		return fmt.Errorf("unrecorded hub %s %s", current.GetKind(), current.GetName())
	case receipt.UID != "" && receipt.UID != string(current.GetUID()):
		return fmt.Errorf("hub %s %s incarnation changed", current.GetKind(), current.GetName())
	case receipt.UID == "" && (receipt.AttemptNonce == "" || current.GetAnnotations()[demandNonceAnnotation] != receipt.AttemptNonce):
		return fmt.Errorf("hub %s %s has no matching creation evidence", current.GetKind(), current.GetName())
	}
	return nil
}

// removeAuthorizedKeys deletes every recorded key of the endpoint that keep
// does not name, then its policy, and reports whether none remains.
func (d *KubernetesDriver) removeAuthorizedKeys(ctx context.Context, endpoint *connect.ConnectEndpoint, keep map[string]bool) (bool, error) {
	pattern := regexp.MustCompile(`^` + regexp.QuoteMeta(endpoint.Name) + `-[0-9a-f]{32}$`)
	var names []string
	for _, receipt := range endpoint.Status.DeliveryReceipts {
		recorded := (receipt.APIVersion == authorizedKeyGVK.GroupVersion().String() && receipt.Kind == authorizedKeyGVK.Kind) || (receipt.APIVersion == policyGVK.GroupVersion().String() && receipt.Kind == policyGVK.Kind)
		if recorded && receipt.State != "Removed" && receipt.Namespace == d.RuntimeNamespace && pattern.MatchString(receipt.Name) && !keep[receipt.Name] && !slices.Contains(names, receipt.Name) {
			names = append(names, receipt.Name)
		}
	}
	slices.Sort(names)
	done := true
	var result error
	for _, name := range names {
		gone, err := d.removeHubChild(ctx, endpoint, object(authorizedKeyGVK, d.RuntimeNamespace, name))
		if err == nil && gone {
			gone, err = d.removeHubChild(ctx, endpoint, object(policyGVK, d.RuntimeNamespace, name))
		}
		done = done && gone && err == nil
		result = errors.Join(result, err)
	}
	return done, result
}

// removeHubChild deletes the recorded incarnation with UID and
// resourceVersion preconditions and forgets its receipt once it is absent.
func (d *KubernetesDriver) removeHubChild(ctx context.Context, endpoint *connect.ConnectEndpoint, child *unstructured.Unstructured) (bool, error) {
	current := child.DeepCopy()
	err := d.Karmada.Get(ctx, client.ObjectKeyFromObject(child), current)
	if apierrors.IsNotFound(err) {
		return true, d.forgetDelivery(ctx, endpoint, child)
	}
	if err != nil {
		return false, err
	}
	if current.GetDeletionTimestamp() != nil {
		return false, nil
	}
	if err := ownedHubChild(endpoint, current); err != nil {
		return false, err
	}
	uid, version := current.GetUID(), current.GetResourceVersion()
	if uid == "" || version == "" {
		return false, fmt.Errorf("hub %s %s has no identity", current.GetKind(), current.GetName())
	}
	return false, client.IgnoreNotFound(d.Karmada.Delete(ctx, current, client.Preconditions{UID: &uid, ResourceVersion: &version}))
}

// forgetDelivery drops the receipts of an object confirmed absent. Keys come
// and go with bindings, so their receipts are not kept as Removed.
func (d *KubernetesDriver) forgetDelivery(ctx context.Context, endpoint *connect.ConnectEndpoint, resource client.Object) error {
	gvk := deliveryGVK(resource)
	updated := endpoint.DeepCopy()
	updated.Status.DeliveryReceipts = slices.DeleteFunc(updated.Status.DeliveryReceipts, func(receipt connect.EndpointDeliveryReceipt) bool {
		return receipt.APIVersion == gvk.GroupVersion().String() && receipt.Kind == gvk.Kind && receipt.Namespace == resource.GetNamespace() && receipt.Name == resource.GetName()
	})
	if len(updated.Status.DeliveryReceipts) == len(endpoint.Status.DeliveryReceipts) {
		return nil
	}
	if err := d.Project.Status().Update(ctx, updated); err != nil {
		return err
	}
	*endpoint = *updated
	return nil
}

// keyReflection is what the authorized key status hook projects into the
// Work: the member spec it describes and, when the status is current for the
// member generation, the Ready condition and the allocated prefix.
type keyReflection struct {
	SourceUID   string            `json:"sourceUID"`
	Current     bool              `json:"current"`
	PublicKey   string            `json:"publicKey"`
	EndpointRef map[string]string `json:"endpointRef"`
	VPCRef      map[string]string `json:"vpcRef"`
	Routes      []string          `json:"routes"`
	Enabled     bool              `json:"enabled"`
	Prefix      string            `json:"prefix"`
	Ready       *struct {
		Status  string `json:"status"`
		Reason  string `json:"reason"`
		Message string `json:"message"`
	} `json:"ready"`
}

// AuthorizedKeyState reads the key's reflected cell status from its Work on
// the hub. It is Ready only when the key was placed on the endpoint's own
// cell and the reflection describes the current hub spec.
func (s *Service) AuthorizedKeyState(ctx context.Context, endpoint *connect.ConnectEndpoint, key AuthorizedKey) (KeyState, error) {
	hub, namespace := s.Demand.Karmada, s.Demand.RuntimeNamespace
	pending := func(message string) (KeyState, error) {
		return KeyState{Reason: ReasonAuthorizationPending, Message: message}, nil
	}
	desired, _ := authorizedKeyChildren(endpoint, key, namespace)
	current := desired.DeepCopy()
	if err := hub.Get(ctx, client.ObjectKeyFromObject(desired), current); apierrors.IsNotFound(err) {
		return pending("the authorized key is not yet delivered")
	} else if err != nil {
		return KeyState{}, err
	}
	receipt := deliveryReceipt(endpoint, current)
	if receipt == nil || receipt.State != "Created" || receipt.UID != string(current.GetUID()) || current.GetDeletionTimestamp() != nil || !reflect.DeepEqual(current.Object["spec"], desired.Object["spec"]) {
		return pending("the authorized key delivery is not current")
	}
	cell := endpoint.Spec.Assignment.Cell
	if cell == "" {
		return pending("the gateway has not reported its serving cell")
	}
	bindings := new(bindingapi.ResourceBindingList)
	if err := hub.List(ctx, bindings, client.InNamespace(namespace)); err != nil {
		return KeyState{}, err
	}
	var binding *bindingapi.ResourceBinding
	for index := range bindings.Items {
		item := &bindings.Items[index]
		ref := item.Spec.Resource
		if ref.APIVersion == current.GetAPIVersion() && ref.Kind == current.GetKind() && ref.Namespace == current.GetNamespace() && ref.Name == current.GetName() && ref.UID == current.GetUID() && metav1.IsControlledBy(item, current) && item.DeletionTimestamp == nil {
			if binding != nil {
				return pending("the authorized key has ambiguous placements")
			}
			binding = item
		}
	}
	if binding == nil || len(binding.Spec.Clusters) != 1 || binding.Labels[bindingapi.ResourceBindingPermanentIDLabel] == "" {
		return pending("the authorized key is not scheduled to a single cell")
	}
	if binding.Spec.Clusters[0].Name != cell {
		return KeyState{Reason: ReasonPlacementMismatch, Message: fmt.Sprintf("the authorized key was placed on %s, not the gateway's cell %s", binding.Spec.Clusters[0].Name, cell)}, nil
	}
	works := new(workapi.WorkList)
	if err := hub.List(ctx, works, client.MatchingLabels{bindingapi.ResourceBindingPermanentIDLabel: binding.Labels[bindingapi.ResourceBindingPermanentIDLabel]}); err != nil {
		return KeyState{}, err
	}
	if len(works.Items) != 1 || works.Items[0].Namespace != "karmada-es-"+cell || works.Items[0].DeletionTimestamp != nil {
		return pending("the authorized key has no single Work on its cell")
	}
	identifier := workapi.ResourceIdentifier{Group: authorizedKeyGVK.Group, Version: authorizedKeyGVK.Version, Kind: authorizedKeyGVK.Kind, Namespace: current.GetNamespace(), Name: current.GetName()}
	var raw []byte
	for _, status := range works.Items[0].Status.ManifestStatuses {
		if status.Identifier == identifier && status.Status != nil {
			raw = status.Status.Raw
		}
	}
	var reflection keyReflection
	if raw == nil || json.Unmarshal(raw, &reflection) != nil {
		return pending("the cell has not reported the authorized key")
	}
	spec := desired.Object["spec"].(map[string]interface{})
	if reflection.SourceUID != string(current.GetUID()) || reflection.PublicKey != key.PublicKey || reflection.EndpointRef["name"] != endpoint.Name || reflection.VPCRef["namespace"] != key.VPC.Namespace || reflection.VPCRef["name"] != key.VPC.Name || !slices.Equal(reflection.Routes, key.Routes) || reflection.Enabled != spec["enabled"] {
		return pending("the cell has not reported the current authorized key")
	}
	if !reflection.Current || reflection.Ready == nil {
		return pending("the cell has not reported the current authorized key generation")
	}
	if reflection.Ready.Status != string(metav1.ConditionTrue) {
		reason := reflection.Ready.Reason
		if reason == "" {
			reason = ReasonAuthorizationPending
		}
		return KeyState{Reason: reason, Message: reflection.Ready.Message}, nil
	}
	prefix, err := netip.ParsePrefix(reflection.Prefix)
	if err != nil || !prefix.Addr().Is6() || prefix.Bits() != 96 || prefix != prefix.Masked() {
		return pending("the cell reported no valid /96 for the authorized key")
	}
	return KeyState{Ready: true, Prefix: prefix.String(), Reason: "Authorized", Message: reflection.Ready.Message}, nil
}
