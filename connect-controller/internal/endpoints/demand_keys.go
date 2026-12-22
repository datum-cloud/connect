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
	"strings"
	"sync"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	galactic "go.datum.net/galactic/api/v1alpha1"
	"go.miloapis.com/milo/pkg/downstreamclient"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// authorizedKeyGVK is Galactic's MASQUEAuthorizedKey. Connect builds its spec
// from Galactic's Go type and writes it on the hub as an unstructured object,
// so the hub client needs no Galactic scheme.
var authorizedKeyGVK = galactic.GroupVersion.WithKind("MASQUEAuthorizedKey")

var mappedNamespacePattern = regexp.MustCompile(`^ns-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Reasons the controller itself reports for an authorized key that is not
// Ready. Galactic's own reasons (VPCNotFound, KeyConflict, ...) pass through.
const (
	ReasonAuthorizationPending = "AuthorizationPending"
	ReasonAuthorizationStalled = "AuthorizationStalled"
	ReasonPlacementMismatch    = "PlacementMismatch"
)

// KeyPendingDeadline is how long a key may stay AuthorizationPending before
// it is reported AuthorizationStalled: delivery and a cell report normally
// take seconds, so a key pending this long needs an operator.
const KeyPendingDeadline = 5 * time.Minute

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
	// Prefix is the /96 the key has on the endpoint and ClientPool the range
	// the gateway's side of its tunnel uses, both assigned by the IPAM
	// service. Galactic uses them in place of its own ledger.
	Prefix     string
	ClientPool string
}

// KeyState is the reflected state of an authorized key on its cell.
type KeyState struct {
	Ready   bool
	Prefix  string
	Reason  string
	Message string
	// Session is the key's forwarding session on the cell, or nil when the
	// cell reports none. Only a Ready key has one.
	Session *KeySession
}

// KeySession is the forwarding session Galactic reports for an authorized
// key: a client holding the key is connected to the gateway.
type KeySession struct {
	// Transport is h3 or h2, or empty when Galactic did not report it.
	Transport string
	// Since is when Galactic admitted the session, or nil when it did not
	// report it.
	Since *metav1.Time
}

// AuthorizedKeyName names the hub key and its policy. Bindings that share a
// Connector and Network on one gateway share one object; the endpoint prefix
// gives each gateway its own and keeps it with its request.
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

// demandKeyTrafficPolicy is the traffic policy every authorized key carries:
// the Connector and the Network's private addresses may reach each other, in
// both directions. A Connector bound to a gateway's Network gets this access
// to the whole Network. Without rules Galactic denies the key's sessions all
// traffic.
func demandKeyTrafficPolicy() *galactic.MASQUEAuthorizedKeyTrafficPolicy {
	direction := func() *galactic.TrafficPolicySpec {
		return &galactic.TrafficPolicySpec{Rules: []galactic.TrafficRule{{
			Name: "allow-private", Action: galactic.ActionAllow, Match: &galactic.TrafficRuleMatch{Path: new(galactic.PathPrivate)},
		}}}
	}
	return &galactic.MASQUEAuthorizedKeyTrafficPolicy{Ingress: direction(), Egress: direction()}
}

// authorizedKeySpec is the Galactic MASQUEAuthorizedKey spec for the key.
// Building it from Galactic's type ties the hub object to the schema of the
// Galactic version this module pins.
func authorizedKeySpec(endpoint *connect.ConnectEndpoint, key AuthorizedKey) galactic.MASQUEAuthorizedKeySpec {
	return galactic.MASQUEAuthorizedKeySpec{
		EndpointRef:   galactic.MASQUEAuthorizedKeyEndpointReference{Name: endpoint.Name},
		PublicKey:     key.PublicKey,
		VPCRef:        galactic.MASQUEAuthorizedKeyVPCReference{Namespace: key.VPC.Namespace, Name: key.VPC.Name},
		Routes:        key.Routes,
		Prefix:        key.Prefix,
		ClientPool:    key.ClientPool,
		TrafficPolicy: demandKeyTrafficPolicy(),
		Enabled:       true,
	}
}

// authorizedKeyChildren returns the hub key and the policy that places it on
// the same Location and single gateway cluster as the endpoint's request.
func authorizedKeyChildren(endpoint *connect.ConnectEndpoint, key AuthorizedKey, namespace string) (*unstructured.Unstructured, *unstructured.Unstructured) {
	name := AuthorizedKeyName(endpoint.Name, key)
	authorized := object(authorizedKeyGVK, namespace, name)
	keySpec := authorizedKeySpec(endpoint, key)
	if keySpec.Prefix == "" {
		// Galactic accepts prefix and clientPool only together.
		keySpec.ClientPool = ""
	}
	converted, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&keySpec)
	if err != nil {
		// The spec holds only strings, a bool and nested structs of them.
		panic(fmt.Sprintf("convert MASQUEAuthorizedKey spec: %v", err))
	}
	authorized.Object["spec"] = converted
	_, requestPolicy := demandChildren(endpoint, namespace)
	policy := object(policyGVK, namespace, name)
	spec := requestPolicy.Object["spec"].(map[string]interface{})
	spec["resourceSelectors"] = []interface{}{map[string]interface{}{"apiVersion": authorizedKeyGVK.GroupVersion().String(), "kind": authorizedKeyGVK.Kind, "namespace": namespace, "name": name}}
	policy.Object["spec"] = spec
	return authorized, policy
}

// syncAuthorizedKeys converges the endpoint's hub keys on the set the
// customer project currently authorizes. A failed read never revokes: a
// failure for the whole endpoint stops the sweep, and one for a single key
// holds only that key, so other keys are still revoked. A revoked key is
// disabled and deleted only once its cell reports it disabled; until then
// the endpoint reports RevocationPending. A key that Karmada scheduled away
// from the request's cluster is deleted with its policy and created again
// after a capped backoff.
func (s *Service) syncAuthorizedKeys(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	// A gateway's endpoints, one per Location, share its Connector address
	// claims, and the sync that creates and releases them assumes it is the
	// only one reading them. Endpoints of other gateways run in parallel.
	defer s.gatewayLocks.lock(endpoint.Spec.CustomerProject + "/" + endpoint.Spec.GatewayNamespace + "/" + endpoint.Spec.GatewayName)()
	customer, err := s.Customer(ctx, endpoint.Spec.CustomerProject)
	if err != nil {
		return err
	}
	desired, err := s.AuthorizedKeys(ctx, customer, endpoint)
	if err != nil {
		return err
	}
	if !CanServe(endpoint) {
		return errors.Join(desired.Err, s.dropAuthorizedKeys(ctx, endpoint))
	}
	now := s.now()
	keep := map[string]bool{}
	for _, name := range desired.Held {
		keep[name] = true
	}
	result := desired.Err
	var placed []string
	for _, key := range desired.Keys {
		name := AuthorizedKeyName(endpoint.Name, key)
		keep[name] = true
		if s.keyRetries.waiting(name, now) {
			requeueIn(ctx, s.keyRetries.until(name, now))
			continue
		}
		if err := s.Demand.ensureAuthorizedKey(ctx, endpoint, key); err != nil {
			result = errors.Join(result, err)
			continue
		}
		placed = append(placed, name)
	}
	revoking, err := s.Demand.revokeAuthorizedKeys(ctx, endpoint, keep)
	s.keyRetries.retain(endpoint.Name, keep)
	s.keyPending.retain(endpoint.Name, keep)
	return errors.Join(result, err, s.revocationCondition(ctx, endpoint, revoking), s.healKeyPlacement(ctx, endpoint, placed, now))
}

// dropAuthorizedKeys deletes the keys of an endpoint no cell can serve. Unlike
// a revocation it does not wait for a cell to report them disabled: a cluster
// without the gateway stack never would.
func (s *Service) dropAuthorizedKeys(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	var result error
	for _, name := range s.Demand.unwantedKeys(endpoint, nil) {
		result = errors.Join(result, s.Demand.removeAuthorizedKey(ctx, endpoint, name))
	}
	s.keyRetries.retain(endpoint.Name, nil)
	s.keyPending.retain(endpoint.Name, nil)
	left := s.Demand.unwantedKeys(endpoint, nil)
	if len(left) > 0 {
		markUnwatched(ctx)
	}
	return errors.Join(result, s.revocationCondition(ctx, endpoint, left))
}

// ConditionRevocationPending is the endpoint condition that is True while a
// revoked key waits for its cell to report it disabled. It is absent
// otherwise.
const ConditionRevocationPending = "RevocationPending"

// revocationCondition reports the keys still waiting on their cell.
func (s *Service) revocationCondition(ctx context.Context, endpoint *connect.ConnectEndpoint, revoking []string) error {
	var changed bool
	if len(revoking) == 0 {
		changed = meta.RemoveStatusCondition(&endpoint.Status.Conditions, ConditionRevocationPending)
	} else {
		shown := revoking
		if len(shown) > 5 {
			shown = shown[:5]
		}
		message := fmt.Sprintf("waiting for the gateway's cell to report %d revoked authorized key(s) disabled: %s", len(revoking), strings.Join(shown, ", "))
		changed = meta.SetStatusCondition(&endpoint.Status.Conditions, metav1.Condition{Type: ConditionRevocationPending, Status: metav1.ConditionTrue, Reason: "AwaitingCell", Message: message, ObservedGeneration: endpoint.Generation})
	}
	if !changed {
		return nil
	}
	return s.Reconciler.Project.Status().Update(ctx, endpoint)
}

// healKeyPlacement checks each delivered key's binding against the request's
// and re-delivers a key scheduled to another cluster.
func (s *Service) healKeyPlacement(ctx context.Context, endpoint *connect.ConnectEndpoint, names []string, now time.Time) error {
	if len(names) == 0 {
		return nil
	}
	driver := s.Demand
	bindings, err := driver.listBindings(ctx, false)
	if err != nil {
		return err
	}
	var result error
	var live []bindingapi.ResourceBinding
	for _, name := range names {
		receipt := deliveryReceipt(endpoint, object(authorizedKeyGVK, driver.RuntimeNamespace, name))
		if receipt == nil || receipt.State != "Created" || receipt.UID == "" {
			continue
		}
		placement, _, _ := driver.placedWithRequest(endpoint, bindings, authorizedKeyGVK.GroupVersion().String(), authorizedKeyGVK.Kind, driver.RuntimeNamespace, name, types.UID(receipt.UID))
		if placement == placementMismatched {
			// The key is about to be deleted and delivered again, so the
			// API server, not a cache that may lag, has to agree.
			if live == nil {
				if live, err = driver.listBindings(ctx, true); err != nil {
					result = errors.Join(result, err)
					continue
				}
			}
			placement, _, _ = driver.placedWithRequest(endpoint, live, authorizedKeyGVK.GroupVersion().String(), authorizedKeyGVK.Kind, driver.RuntimeNamespace, name, types.UID(receipt.UID))
		}
		switch placement {
		case placementMatched:
			s.keyRetries.reset(name)
		case placementMismatched:
			s.keyRetries.fail(name, now)
			requeueIn(ctx, s.keyRetries.until(name, now))
			result = errors.Join(result, driver.removeAuthorizedKey(ctx, endpoint, name))
		}
	}
	return result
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
	fromCache, err := d.getHubChild(ctx, current)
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
	return d.settleHubChild(ctx, current, fromCache, func(current *unstructured.Unstructured) error {
		if err := ownedHubChild(endpoint, current); err != nil {
			return err
		}
		if !reflect.DeepEqual(current.Object["spec"], desired.Object["spec"]) {
			if !mutable {
				return fmt.Errorf("hub %s %s differs from its immutable spec", current.GetKind(), current.GetName())
			}
			if deliveryReceipt(endpoint, current).UID == "" {
				// ownedHubChild matched the attempt nonce, so this is the object
				// an interrupted create made. Record its UID before changing it.
				if err := d.rememberDelivery(ctx, endpoint, current); err != nil {
					return err
				}
			}
			receipt := deliveryReceipt(endpoint, current)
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
	})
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

// unwantedKeys lists the recorded keys of the endpoint that keep does not
// name, from the receipts of either the key or its policy.
func (d *KubernetesDriver) unwantedKeys(endpoint *connect.ConnectEndpoint, keep map[string]bool) []string {
	pattern := regexp.MustCompile(`^` + regexp.QuoteMeta(endpoint.Name) + `-[0-9a-f]{32}$`)
	var names []string
	for _, receipt := range endpoint.Status.DeliveryReceipts {
		recorded := (receipt.APIVersion == authorizedKeyGVK.GroupVersion().String() && receipt.Kind == authorizedKeyGVK.Kind) || (receipt.APIVersion == policyGVK.GroupVersion().String() && receipt.Kind == policyGVK.Kind)
		if recorded && receipt.State != "Removed" && receipt.Namespace == d.RuntimeNamespace && pattern.MatchString(receipt.Name) && !keep[receipt.Name] && !slices.Contains(names, receipt.Name) {
			names = append(names, receipt.Name)
		}
	}
	slices.Sort(names)
	return names
}

// revokeAuthorizedKeys revokes every recorded key of the endpoint that keep
// does not name. Deleting a hub key only asks Karmada to remove the cell's
// copy, and a cell that is unreachable keeps accepting it, so the key is
// first disabled on the hub. It and its policy are deleted, and its receipt
// forgotten, only once its cell reports the key disabled, or when Karmada
// never propagated it. It returns the keys still waiting on their cell.
func (d *KubernetesDriver) revokeAuthorizedKeys(ctx context.Context, endpoint *connect.ConnectEndpoint, keep map[string]bool) ([]string, error) {
	names := d.unwantedKeys(endpoint, keep)
	if len(names) == 0 {
		return nil, nil
	}
	bindings, err := d.listBindings(ctx, false)
	if err != nil {
		return names, err
	}
	var revoking []string
	var result error
	for _, name := range names {
		key := object(authorizedKeyGVK, d.RuntimeNamespace, name)
		err := d.Karmada.Get(ctx, client.ObjectKeyFromObject(key), key)
		switch {
		case apierrors.IsNotFound(err):
			// The key is gone; removeHubChild forgets it and the policy goes.
		case err != nil:
			revoking = append(revoking, name)
			result = errors.Join(result, err)
			continue
		case key.GetDeletionTimestamp() == nil && !d.keyRevoked(ctx, bindings, key):
			if err := d.disableAuthorizedKey(ctx, endpoint, key); err != nil {
				result = errors.Join(result, err)
			}
			revoking = append(revoking, name)
			continue
		}
		gone, err := d.removeHubChild(ctx, endpoint, object(authorizedKeyGVK, d.RuntimeNamespace, name))
		if err == nil && gone {
			gone, err = d.removeHubChild(ctx, endpoint, object(policyGVK, d.RuntimeNamespace, name))
		}
		if err != nil {
			// A key whose delete is merely in flight waits on no cell.
			revoking = append(revoking, name)
		}
		result = errors.Join(result, err)
	}
	return revoking, result
}

// keyRevoked is cellRevokedKey, with the answer that lets the key be deleted
// confirmed against the API server. A binding the cache has not seen yet reads
// as "Karmada never propagated the key", which must not delete an enabled key.
func (d *KubernetesDriver) keyRevoked(ctx context.Context, cached []bindingapi.ResourceBinding, key *unstructured.Unstructured) bool {
	if !cellRevokedKey(cached, d.RuntimeNamespace, key) {
		return false
	}
	live, err := d.listBindings(ctx, true)
	return err == nil && cellRevokedKey(live, d.RuntimeNamespace, key)
}

// disableAuthorizedKey sets enabled to false on the recorded incarnation of a
// hub key, advancing its receipt digest first as ensureHubChild does.
func (d *KubernetesDriver) disableAuthorizedKey(ctx context.Context, endpoint *connect.ConnectEndpoint, key *unstructured.Unstructured) error {
	if enabled, _, _ := unstructured.NestedBool(key.Object, "spec", "enabled"); !enabled {
		return nil
	}
	if err := ownedHubChild(endpoint, key); err != nil {
		return err
	}
	if deliveryReceipt(endpoint, key).UID == "" {
		if err := d.rememberDelivery(ctx, endpoint, key); err != nil {
			return err
		}
	}
	disabled := key.DeepCopy()
	if err := unstructured.SetNestedField(disabled.Object, false, "spec", "enabled"); err != nil {
		return err
	}
	digest, err := deliveryDigest(disabled)
	if err != nil {
		return err
	}
	if receipt := deliveryReceipt(endpoint, key); receipt.ContentDigest != digest {
		updated := endpoint.DeepCopy()
		deliveryReceipt(updated, key).ContentDigest = digest
		if err := d.Project.Status().Update(ctx, updated); err != nil {
			return err
		}
		*endpoint = *updated
	}
	return d.Karmada.Update(ctx, disabled)
}

// cellRevokedKey reports whether no cell can still accept the hub key: no
// ResourceBinding names this incarnation, so Karmada never propagated it, or
// every cell its binding schedules or reports on reflects this incarnation,
// disabled, at its current generation and not Ready. Galactic authorizes no
// disabled key. A propagated hub key that is still enabled is never revoked.
func cellRevokedKey(bindings []bindingapi.ResourceBinding, namespace string, key *unstructured.Unstructured) bool {
	uid := key.GetUID()
	var found *bindingapi.ResourceBinding
	for index := range bindings {
		ref := bindings[index].Spec.Resource
		if ref.APIVersion != authorizedKeyGVK.GroupVersion().String() || ref.Kind != authorizedKeyGVK.Kind || ref.Namespace != namespace || ref.Name != key.GetName() {
			continue
		}
		if ref.UID != uid && ref.UID != "" {
			// A binding left by an earlier incarnation says nothing about
			// this one.
			continue
		}
		if found != nil {
			return false
		}
		found = &bindings[index]
	}
	if found == nil {
		return true
	}
	if enabled, _, _ := unstructured.NestedBool(key.Object, "spec", "enabled"); enabled {
		return false
	}
	reported := map[string]bool{}
	for _, item := range found.Status.AggregatedStatus {
		if !item.Applied || item.Status == nil {
			return false
		}
		var reflection keyReflection
		if json.Unmarshal(item.Status.Raw, &reflection) != nil {
			return false
		}
		if reflection.SourceUID != string(uid) || reflection.Enabled || !reflection.Current || reflection.Ready == nil || reflection.Ready.Status == string(metav1.ConditionTrue) {
			return false
		}
		reported[item.ClusterName] = true
	}
	for _, cluster := range found.Spec.Clusters {
		if !reported[cluster.Name] {
			return false
		}
	}
	return true
}

// removeAuthorizedKeys deletes every recorded key of the endpoint that keep
// does not name, then its policy, and reports whether none remains. It does
// not wait for the cell: endpoint teardown uses it.
func (d *KubernetesDriver) removeAuthorizedKeys(ctx context.Context, endpoint *connect.ConnectEndpoint, keep map[string]bool) (bool, error) {
	names := d.unwantedKeys(endpoint, keep)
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

// removeAuthorizedKey deletes one key and then its policy. The key has no
// finalizer, so the second pass normally confirms its delete in this round.
func (d *KubernetesDriver) removeAuthorizedKey(ctx context.Context, endpoint *connect.ConnectEndpoint, name string) error {
	for _, kind := range []schema.GroupVersionKind{authorizedKeyGVK, policyGVK} {
		gone := false
		for attempt := 0; attempt < 2 && !gone; attempt++ {
			var err error
			if gone, err = d.removeHubChild(ctx, endpoint, object(kind, d.RuntimeNamespace, name)); err != nil {
				return err
			}
		}
		if !gone {
			return nil
		}
	}
	return nil
}

// keyRetries is the process-local backoff for keys re-delivered after
// Karmada placed them away from their request: 5s, doubling, capped at five
// minutes, so a cell that keeps attracting the key is retried without a
// tight loop and without the key staying stuck.
type keyRetries struct {
	mu      sync.Mutex
	entries map[string]*keyRetry
}

type keyRetry struct {
	attempts  int
	notBefore time.Time
}

const (
	keyRetryBase = 5 * time.Second
	keyRetryMax  = 5 * time.Minute
)

func (retries *keyRetries) waiting(name string, now time.Time) bool {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	entry := retries.entries[name]
	return entry != nil && now.Before(entry.notBefore)
}

// until returns how long the key waits before it may be delivered again.
func (retries *keyRetries) until(name string, now time.Time) time.Duration {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	if entry := retries.entries[name]; entry != nil {
		return max(entry.notBefore.Sub(now), 0)
	}
	return 0
}

func (retries *keyRetries) fail(name string, now time.Time) {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	if retries.entries == nil {
		retries.entries = map[string]*keyRetry{}
	}
	entry := retries.entries[name]
	if entry == nil {
		entry = &keyRetry{}
		retries.entries[name] = entry
	}
	delay := keyRetryMax
	if entry.attempts < 6 {
		delay = min(keyRetryBase<<entry.attempts, keyRetryMax)
	}
	entry.attempts++
	entry.notBefore = now.Add(delay)
}

func (retries *keyRetries) reset(name string) {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	delete(retries.entries, name)
}

// attempts reports how many times the key was re-delivered for placement.
func (retries *keyRetries) attempts(name string) int {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	if entry := retries.entries[name]; entry != nil {
		return entry.attempts
	}
	return 0
}

// retain forgets backoff for the endpoint's keys that are no longer wanted.
func (retries *keyRetries) retain(endpoint string, keep map[string]bool) {
	retries.mu.Lock()
	defer retries.mu.Unlock()
	for name := range retries.entries {
		if strings.HasPrefix(name, endpoint+"-") && !keep[name] {
			delete(retries.entries, name)
		}
	}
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

// keyReflection is what the authorized key status hook projects; Karmada
// aggregates it onto the key's ResourceBinding. It echoes the member spec it
// describes and, when the status is current for the member generation, the
// Ready condition and the allocated prefix.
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
	Session *struct {
		Transport string `json:"transport"`
		Since     string `json:"since"`
	} `json:"session"`
}

// keySession returns the session a reflection carries, or nil. A transport
// Galactic does not define is dropped and a start time that does not parse
// is left out, so an unexpected session never costs the key its Ready state.
func (reflection keyReflection) keySession() *KeySession {
	if reflection.Session == nil {
		return nil
	}
	session := &KeySession{}
	if transport := reflection.Session.Transport; transport == "h3" || transport == "h2" {
		session.Transport = transport
	}
	if since, err := time.Parse(time.RFC3339, reflection.Session.Since); err == nil {
		// Whole seconds in the local zone is what the API server returns
		// for a stored time, so an unchanged session compares equal.
		session.Since = new(metav1.NewTime(since.Truncate(time.Second).Local()))
	}
	return session
}

// keyPending is the process-local record of when each key was first seen
// AuthorizationPending. A restart starts the clock again, so a stall is
// never reported early.
type keyPending struct {
	mu    sync.Mutex
	since map[string]time.Time
}

// observe records the key as pending at now, unless it already is, and
// returns since when it has been pending and whether this call began that.
func (pending *keyPending) observe(name string, now time.Time) (time.Time, bool) {
	pending.mu.Lock()
	defer pending.mu.Unlock()
	if pending.since == nil {
		pending.since = map[string]time.Time{}
	}
	since, found := pending.since[name]
	if !found {
		since = now
		pending.since[name] = since
	}
	return since, !found
}

func (pending *keyPending) clear(name string) {
	pending.mu.Lock()
	defer pending.mu.Unlock()
	delete(pending.since, name)
}

// retain forgets the endpoint's keys that are no longer wanted.
func (pending *keyPending) retain(endpoint string, keep map[string]bool) {
	pending.mu.Lock()
	defer pending.mu.Unlock()
	for name := range pending.since {
		if strings.HasPrefix(name, endpoint+"-") && !keep[name] {
			delete(pending.since, name)
		}
	}
}

func (s *Service) keyClock() time.Time {
	if s.Reconciler != nil && s.Reconciler.Now != nil {
		return s.Reconciler.Now()
	}
	return time.Now()
}

// AuthorizedKeyState reads the key's reflected cell status from its own
// ResourceBinding's aggregatedStatus on the hub, never from a Work. It is
// Ready only when the key's binding names exactly the request's cluster, that
// cluster is the gateway's reported cell, and the reflection describes the
// current hub spec. A key that stays AuthorizationPending for
// KeyPendingDeadline is reported AuthorizationStalled with the same message.
func (s *Service) AuthorizedKeyState(ctx context.Context, endpoint *connect.ConnectEndpoint, key AuthorizedKey) (KeyState, error) {
	state, err := s.authorizedKeyState(ctx, endpoint, key, false)
	if err == nil && !state.Ready && s.Demand.HubCache != nil {
		// A key reported not ready from the cache is confirmed on the API
		// server, since a cache a moment behind a delivery says the same.
		// This costs one read while a key is on its way; a Ready key is read
		// from the cache alone.
		state, err = s.authorizedKeyState(ctx, endpoint, key, true)
	}
	if err != nil {
		return state, err
	}
	name := AuthorizedKeyName(endpoint.Name, key)
	if state.Reason != ReasonAuthorizationPending {
		s.keyPending.clear(name)
		return state, nil
	}
	// A key still pending is delivered by the endpoint's reconcile. The
	// customer project is not watched by it, so a binding that first finds its
	// key pending asks for one. Asking again on every later look would run the
	// endpoint for a key it is already working on: its progress reaches the
	// binding through the hub watches, and the binding's own reconcile wakes it
	// whenever the binding changes.
	now := s.keyClock()
	since, first := s.keyPending.observe(name, now)
	if first {
		s.kick(endpoint.Name)
	}
	// The key is reported stalled when the deadline passes, which no object
	// announces, so the binding looks again then.
	requeueIn(ctx, KeyPendingDeadline-now.Sub(since))
	if now.Sub(since) >= KeyPendingDeadline {
		state.Reason = ReasonAuthorizationStalled
		state.Message = fmt.Sprintf("the authorized key has been pending for over %s: %s", KeyPendingDeadline, state.Message)
	}
	return state, nil
}

func (s *Service) authorizedKeyState(ctx context.Context, endpoint *connect.ConnectEndpoint, key AuthorizedKey, live bool) (KeyState, error) {
	hub, namespace := s.Demand.Karmada, s.Demand.RuntimeNamespace
	pending := func(message string) (KeyState, error) {
		return KeyState{Reason: ReasonAuthorizationPending, Message: message}, nil
	}
	desired, _ := authorizedKeyChildren(endpoint, key, namespace)
	name := desired.GetName()
	current := desired.DeepCopy()
	var readErr error
	if live {
		readErr = hub.Get(ctx, client.ObjectKeyFromObject(desired), current)
	} else {
		_, readErr = s.Demand.getHubChild(ctx, current)
	}
	if err := readErr; apierrors.IsNotFound(err) {
		if attempts := s.keyRetries.attempts(name); attempts > 0 {
			return KeyState{Reason: ReasonPlacementMismatch, Message: fmt.Sprintf("the authorized key was placed on another cell; re-delivery %d is pending", attempts)}, nil
		}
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
	bindings, err := s.Demand.listBindings(ctx, false)
	if err != nil {
		return KeyState{}, err
	}
	placement, binding, requestCell := s.Demand.placedWithRequest(endpoint, bindings, authorizedKeyGVK.GroupVersion().String(), authorizedKeyGVK.Kind, s.Demand.RuntimeNamespace, name, current.GetUID())
	switch {
	case placement == placementMismatched:
		return KeyState{Reason: ReasonPlacementMismatch, Message: fmt.Sprintf("the authorized key was placed away from the gateway's cell %s and is being re-delivered", requestCell)}, nil
	case placement != placementMatched:
		return pending("the authorized key is not scheduled to a single cell")
	case requestCell != cell:
		return pending("the gateway request moved from its reported cell")
	}
	// Karmada aggregates each applied Work's reflected status here, naming the
	// cluster from the Work's execution namespace.
	if len(binding.Status.AggregatedStatus) != 1 || binding.Status.AggregatedStatus[0].ClusterName != cell || !binding.Status.AggregatedStatus[0].Applied || binding.Status.AggregatedStatus[0].Status == nil {
		return pending("the cell has not reported the authorized key")
	}
	var reflection keyReflection
	if json.Unmarshal(binding.Status.AggregatedStatus[0].Status.Raw, &reflection) != nil {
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
	return KeyState{Ready: true, Prefix: prefix.String(), Reason: "Authorized", Message: reflection.Ready.Message, Session: reflection.keySession()}, nil
}
