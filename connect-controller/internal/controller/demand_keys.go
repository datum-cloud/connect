package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"go.datum.net/connect-controller/internal/networkdns"
)

// demandGrant is a binding's key on one demand endpoint: the key Connect
// pushes to the cell and what the client is told once the cell reports it
// Ready.
type demandGrant struct {
	endpoint  *connectv1alpha1.ConnectEndpoint
	resolver  *networkdns.Candidate
	placement string
	location  string
	revision  string
	key       endpoints.AuthorizedKey
}

// connectorKey returns the Connector's normalized public key when the
// Connector may hold a key on the project's gateways, or the reason it may
// not.
func connectorKey(connector *connectv1alpha1.Connector) (string, string, string) {
	if !connector.DeletionTimestamp.IsZero() || !meta.IsStatusConditionTrue(connector.Status.Conditions, "Ready") {
		return "", "ConnectorNotReady", "referenced Connector is not Ready"
	}
	publicKey := normalizedPublicKey(connector)
	if raw, err := hex.DecodeString(publicKey); err != nil || len(raw) != 32 {
		return "", "ConnectorKeyInvalid", "referenced Connector has no 32-byte hex public key"
	}
	return publicKey, "", ""
}

func normalizedPublicKey(connector *connectv1alpha1.Connector) string {
	return strings.ToLower(connector.Spec.PublicKey)
}

// demandGatewayNetwork returns the gateway's own Network and its prefix, or
// the reason it has none. Demand keys always target this Network's VPC.
func demandGatewayNetwork(ctx context.Context, c client.Client, gateway *connectv1alpha1.ConnectGateway) (string, string, string, string, error) {
	if gateway.UID == "" || !gateway.DeletionTimestamp.IsZero() || effectiveGatewayContract(gateway.Spec) != managedGatewayContract {
		return "", "", "GatewayUnavailable", "the gateway is not an active managed gateway", nil
	}
	if gateway.Spec.NetworkRef == "" {
		return "", "", "NetworkNotReady", "the gateway names no Network", nil
	}
	prefix, err := networkPrefix(ctx, c, gateway.Namespace, gateway.Spec.NetworkRef)
	if err != nil {
		// Only a Network that is absent or was read in an unusable state
		// counts as not ready. A failed read must not revoke keys.
		var state networkStateError
		if !apierrors.IsNotFound(err) && !errors.As(err, &state) {
			return "", "", "", "", err
		}
		return "", "", "NetworkNotReady", err.Error(), nil
	}
	return gateway.Spec.NetworkRef, prefix, "", "", nil
}

// demandAccessRevision stands in for the connection policy revision the
// client contract requires. It changes whenever the authorized key's VPC or
// routes change.
func demandAccessRevision(key endpoints.AuthorizedKey) string {
	sum := sha256.Sum256([]byte(key.VPC.Selector() + "\x00" + strings.Join(key.Routes, ",")))
	return "project-connectors-" + hex.EncodeToString(sum[:8])
}

// resolveDemandBinding finds the key a binding's Connector holds on the
// gateway's selected placement. A nil grant carries the reason the binding is
// not Ready; an error is a failed read and must never revoke anything.
func resolveDemandBinding(ctx context.Context, c client.Client, service *endpoints.Service, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway) (*demandGrant, string, string, error) {
	placement, err := selectDemandPlacement(ctx, c, binding, gateway)
	if err != nil {
		return nil, "", "", err
	}
	return resolveDemandGrant(ctx, c, service, binding, gateway, placement)
}

// resolveDemandGrant is resolveDemandBinding for a chosen placement, which is
// nil when the gateway has none to serve from.
func resolveDemandGrant(ctx context.Context, c client.Client, service *endpoints.Service, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway, placement *connectv1alpha1.ConnectGatewayPlacement) (*demandGrant, string, string, error) {
	if !binding.DeletionTimestamp.IsZero() {
		return nil, "Deleting", "binding is being deleted", nil
	}
	networkName, prefix, reason, message, err := demandGatewayNetwork(ctx, c, gateway)
	if err != nil || reason != "" {
		return nil, reason, message, err
	}
	if !matchesDNSBinding(binding, gateway, networkName) {
		return nil, "NetworkNotReady", "binding must identify the gateway's network", nil
	}
	connector := &connectv1alpha1.Connector{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: binding.Namespace, Name: binding.Spec.ConnectorRef}, connector); apierrors.IsNotFound(err) {
		return nil, "ConnectorNotFound", "referenced Connector does not exist", nil
	} else if err != nil {
		return nil, "", "", err
	}
	publicKey, reason, message := connectorKey(connector)
	if reason != "" {
		return nil, reason, message, nil
	}
	// Demand mode authorizes a Connector through its binding alone.
	// ConnectConnectionPolicy is not consulted yet; the managed path still
	// enforces it.
	if placement == nil {
		return nil, "NoReadyPlacement", "logical gateway has no ready placement", nil
	}
	endpoint, err := demandEndpoint(ctx, service, gateway, placement.Status.Metro)
	if err != nil {
		return nil, "", "", err
	}
	if endpoint == nil {
		return nil, "NoReadyPlacement", "the placement has no active gateway endpoint", nil
	}
	vpc, err := service.DemandVPC(ctx, endpoint, networkName)
	if err != nil {
		return nil, "", "", err
	}
	assigned, pool, reason, message, err := demandAddresses(ctx, c, gateway, publicKey, networkName, endpoint.Spec.Metro)
	if err != nil || reason != "" {
		return nil, reason, message, err
	}
	key := endpoints.AuthorizedKey{PublicKey: publicKey, VPC: vpc, Routes: []string{prefix}, Prefix: assigned, ClientPool: pool}
	resolver, conflict, err := demandResolver(ctx, c, service, endpoint, networkName, prefix, vpc)
	if err != nil {
		return nil, "", "", err
	}
	if conflict != "" {
		return nil, "ResolverRouteConflict", conflict, nil
	}
	if resolver != nil {
		var connectors connectv1alpha1.ConnectorList
		if err := c.List(ctx, &connectors); err != nil {
			return nil, "", "", err
		}
		if uniqueDNSOwners(connectors.Items)[publicKey] == client.ObjectKeyFromObject(connector) {
			key.Routes = append(key.Routes, resolver.Resolver.String())
		} else {
			resolver = nil
		}
	}
	return &demandGrant{resolver: resolver, endpoint: endpoint, placement: placement.Name, location: placement.Spec.LocationRef, revision: demandAccessRevision(key), key: key}, "", "", nil
}

// demandResolverHoldDown is how long a demand endpoint keeps granting a
// resolver its NetworkContext no longer yields. Galactic ends every session
// whose key routes change, so a resolver that is missing for less than this
// changes no key.
const demandResolverHoldDown = 2 * time.Minute

// demandResolver returns the private DNS resolver the endpoint grants on the
// network, or a conflict with the baseline route. A resolver the
// NetworkContext stops yielding is still returned for demandResolverHoldDown;
// one that moves, or a Network that is gone, takes effect at once. A context
// that has no spec.dns yet yields no resolver and the grant carries the
// baseline route only. The network services operator writes spec.dns only
// once the network has an attached consumer, so the first key can never carry
// the resolver; the key is rewritten when spec.dns appears, which reconnects
// the first client once.
func demandResolver(ctx context.Context, customer client.Client, service *endpoints.Service, endpoint *connectv1alpha1.ConnectEndpoint, networkName, prefix string, vpc endpoints.VPCRef) (candidate *networkdns.Candidate, conflict string, err error) {
	if !service.PrivateDNS || endpoint.Spec.CustomerProject == "" {
		return nil, "", nil
	}
	read := func(kind, name string) (*unstructured.Unstructured, error) {
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: kind})
		key := client.ObjectKey{Namespace: endpoint.Spec.GatewayNamespace, Name: name}
		if err := customer.Get(ctx, key, obj); apierrors.IsNotFound(err) {
			return nil, nil
		} else if err != nil {
			return nil, fmt.Errorf("read %s %s for private DNS: %w", kind, key, err)
		}
		return obj, nil
	}
	network, err := read("Network", networkName)
	if err != nil || network == nil || network.GetDeletionTimestamp() != nil {
		// A held resolver is keyed by the Network's UID, so a Network that
		// is gone or recreated never inherits it.
		return nil, "", err
	}
	held := endpoints.ResolverKeyPrefix(endpoint) + networkName + "/" + string(network.GetUID())
	// The resolver comes from spec because propagation to a cell carries
	// spec, not status. Only the network services operator may write
	// spec.dns; its admission policy refuses project writers.
	observation, err := read("NetworkContext", vpc.Name)
	if err != nil {
		return nil, "", err
	}
	if observation != nil {
		if name, _, _ := unstructured.NestedString(observation.Object, "spec", "network", "name"); name == networkName {
			candidate = networkdns.Derive(observation, string(network.GetUID()), endpoint.Spec.Metro)
		}
	}
	candidate, holdLeft := service.Resolvers.Observe(held, candidate, demandNow(service), demandResolverHoldDown)
	// Nothing announces the end of the hold: the key changes when it ends, so
	// the binding and the endpoint look again then, and at no other time.
	endpoints.WakeAfter(ctx, holdLeft)
	// Only a resolver that would be granted can conflict. A context that
	// yields none leaves the baseline route as it is.
	if candidate == nil {
		return nil, "", nil
	}
	baseline, err := netip.ParsePrefix(prefix)
	if err != nil {
		return nil, "invalid baseline IPv6 prefix", nil
	}
	if baseline.Contains(candidate.Resolver.Addr()) {
		return nil, fmt.Sprintf("baseline route %s includes configured resolver %s", prefix, candidate.Resolver.Addr()), nil
	}
	return candidate, "", nil
}

// selectDemandPlacement returns the placement a binding should be served from:
// its preferred Location when the gateway has a ready placement there,
// otherwise the one the controller would choose without a preference.
func selectDemandPlacement(ctx context.Context, c client.Client, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway) (*connectv1alpha1.ConnectGatewayPlacement, error) {
	target, _, _, err := selectDemandPlacements(ctx, c, binding, gateway)
	return target, err
}

// selectDemandPlacements returns the target placement, the one the binding
// would keep without a preference (current) and every Ready placement by
// Location name (ready). Without a preference current
// keeps the previously selected placement while it is Ready, moves to the
// first Ready one by Location name otherwise, and keeps the previous one when
// none is Ready, so a brief gateway outage does not revoke and re-push every
// key. A preferred Location that is Ready overrides that, even when the
// binding is served elsewhere; one that is not Ready, or that the gateway
// does not have, is ignored.
func selectDemandPlacements(ctx context.Context, c client.Client, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway) (target, current *connectv1alpha1.ConnectGatewayPlacement, ready []*connectv1alpha1.ConnectGatewayPlacement, err error) {
	var placements connectv1alpha1.ConnectGatewayPlacementList
	if err := c.List(ctx, &placements, client.InNamespace(binding.Namespace), client.MatchingLabels{"connect.datum.net/gateway": gateway.Name}); err != nil {
		return nil, nil, nil, err
	}
	sort.Slice(placements.Items, func(i, j int) bool {
		return placements.Items[i].Spec.LocationRef < placements.Items[j].Spec.LocationRef
	})
	preferredLocation := binding.Spec.PreferredLocation
	var previous, preferred *connectv1alpha1.ConnectGatewayPlacement
	known := false
	for index := range placements.Items {
		placement := &placements.Items[index]
		if !connectv1alpha1.OwnsPlacement(gateway, placement) || !placement.DeletionTimestamp.IsZero() {
			continue
		}
		known = known || (preferredLocation != "" && placement.Spec.LocationRef == preferredLocation)
		if placement.Status.Metro == "" {
			continue
		}
		isReady := meta.IsStatusConditionTrue(placement.Status.Conditions, "Ready")
		if placement.Name == binding.Status.SelectedPlacementRef {
			previous = placement
		}
		if isReady {
			ready = append(ready, placement)
		}
		if preferred == nil && isReady && preferredLocation != "" && placement.Spec.LocationRef == preferredLocation {
			preferred = placement
		}
	}
	switch {
	case previous != nil && meta.IsStatusConditionTrue(previous.Status.Conditions, "Ready"):
		current = previous
	case len(ready) > 0:
		current = ready[0]
	default:
		current = previous
	}
	if preferredLocation != "" && !known {
		log.FromContext(ctx).V(1).Info("ignoring preferred Location the gateway has no placement in", "binding", binding.Name, "gateway", gateway.Name, "location", preferredLocation)
	}
	if preferred != nil {
		return preferred, current, ready, nil
	}
	return current, current, ready, nil
}

// demandEndpoint returns the active demand reservation serving the gateway in
// metro, or nil when there is none.
func demandEndpoint(ctx context.Context, service *endpoints.Service, gateway *connectv1alpha1.ConnectGateway, metro string) (*connectv1alpha1.ConnectEndpoint, error) {
	var reservations connectv1alpha1.ConnectEndpointList
	if err := service.Reconciler.Project.List(ctx, &reservations, client.InNamespace(service.Namespace)); err != nil {
		return nil, err
	}
	return activeEndpoint(reservations.Items, gateway, metro)
}

// activeEndpoint returns the one of reservations that is the active demand
// reservation serving the gateway in metro, or nil when there is none.
func activeEndpoint(reservations []connectv1alpha1.ConnectEndpoint, gateway *connectv1alpha1.ConnectGateway, metro string) (*connectv1alpha1.ConnectEndpoint, error) {
	var selected *connectv1alpha1.ConnectEndpoint
	for index := range reservations {
		endpoint := &reservations[index]
		if endpoint.Spec.GatewayUID != string(gateway.UID) || endpoint.Spec.GatewayName != gateway.Name || endpoint.Spec.GatewayNamespace != gateway.Namespace || endpoint.Spec.Metro != metro {
			continue
		}
		if selected != nil {
			return nil, fmt.Errorf("ambiguous endpoint reservation for %s", metro)
		}
		selected = endpoint
	}
	if selected == nil || selected.Spec.Lifecycle != "Active" || !selected.DeletionTimestamp.IsZero() || selected.Name != endpoints.Name(selected.Spec.CustomerProjectUID, selected.Spec.GatewayUID, selected.Spec.Metro) {
		return nil, nil
	}
	return selected, nil
}

// demandLocations returns the Locations where the gateway's Connectors keep
// addresses: those with an active demand endpoint that a cell can serve.
func demandLocations(ctx context.Context, service *endpoints.Service, gateway *connectv1alpha1.ConnectGateway) (map[string]bool, error) {
	var reservations connectv1alpha1.ConnectEndpointList
	if err := service.Reconciler.Project.List(ctx, &reservations, client.InNamespace(service.Namespace)); err != nil {
		return nil, err
	}
	locations := map[string]bool{}
	for index := range reservations.Items {
		endpoint := &reservations.Items[index]
		if endpoint.Spec.GatewayUID == string(gateway.UID) && endpoint.Spec.Lifecycle == "Active" && endpoint.DeletionTimestamp.IsZero() && endpoints.CanServe(endpoint) {
			locations[endpoint.Spec.Metro] = true
		}
	}
	return locations, nil
}

func matchesDNSBinding(binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway, networkName string) bool {
	return binding.DeletionTimestamp.IsZero() && binding.Namespace == gateway.Namespace && binding.Spec.GatewayRef == gateway.Name && binding.Spec.ConnectorRef != "" && managedBindingNetwork(binding, gateway) == networkName
}

func uniqueDNSOwners(connectors []connectv1alpha1.Connector) map[string]client.ObjectKey {
	owners := make(map[string]client.ObjectKey, len(connectors))
	for index := range connectors {
		connector := &connectors[index]
		// Only a Connector that may hold its key can own its DNS. A copy of
		// another Connector's key is refused and must not make it ambiguous.
		if _, reason, _ := connectorKey(connector); reason != "" {
			continue
		}
		key := normalizedPublicKey(connector)
		if _, exists := owners[key]; exists {
			owners[key] = client.ObjectKey{}
		} else {
			owners[key] = client.ObjectKeyFromObject(connector)
		}
	}
	return owners
}

// DemandAuthorizedKeys lists the keys pushed for a demand endpoint: one for
// each Ready Connector with a valid public key and a binding to the gateway's
// own Network, at the endpoint's Location. Deleting the binding revokes the
// key. An endpoint no cell has reported it can serve gets no key and claims
// no addresses, which count against the project's quota. Connection policies
// are not consulted yet. A bound Connector whose address claim cannot be read
// or written, or is not bound right now, has its key held: whatever was
// delivered for it stays as it is, and every other key is still delivered or
// revoked.
func DemandAuthorizedKeys(ctx context.Context, customer client.Client, service *endpoints.Service, endpoint *connectv1alpha1.ConnectEndpoint) (endpoints.DesiredKeys, error) {
	gateway := &connectv1alpha1.ConnectGateway{}
	if err := customer.Get(ctx, client.ObjectKey{Namespace: endpoint.Spec.GatewayNamespace, Name: endpoint.Spec.GatewayName}, gateway); apierrors.IsNotFound(err) {
		return endpoints.DesiredKeys{}, nil
	} else if err != nil {
		return endpoints.DesiredKeys{}, err
	}
	if string(gateway.UID) != endpoint.Spec.GatewayUID {
		return endpoints.DesiredKeys{}, nil
	}
	networkName, prefix, reason, _, err := demandGatewayNetwork(ctx, customer, gateway)
	if err != nil || reason != "" {
		return endpoints.DesiredKeys{}, err
	}
	vpc, err := service.DemandVPC(ctx, endpoint, networkName)
	if err != nil {
		return endpoints.DesiredKeys{}, err
	}
	// Claims are listed before Connectors, so pruning never sees a claim
	// made for a Connector that the Connector list is too old to hold.
	claims, err := listDemandAddresses(ctx, customer, gateway)
	if err != nil {
		return endpoints.DesiredKeys{}, err
	}
	var connectors connectv1alpha1.ConnectorList
	if err := customer.List(ctx, &connectors); err != nil {
		return endpoints.DesiredKeys{}, err
	}
	keys := map[string]endpoints.AuthorizedKey{}
	resolver, conflict, err := demandResolver(ctx, customer, service, endpoint, networkName, prefix, vpc)
	if err != nil || conflict != "" {
		return endpoints.DesiredKeys{}, err
	}
	// Only a Connector bound to this gateway's Network gets a key.
	var bindings connectv1alpha1.ConnectNetworkBindingList
	if err := customer.List(ctx, &bindings, client.InNamespace(gateway.Namespace)); err != nil {
		return endpoints.DesiredKeys{}, err
	}
	var desired endpoints.DesiredKeys
	// A Location demands addresses once its endpoint is active and a cell is
	// assigned, which can be before it serves.
	canServe := endpoints.CanServe(endpoint)
	bound := map[client.ObjectKey]bool{}
	for index := range bindings.Items {
		binding := &bindings.Items[index]
		if matchesDNSBinding(binding, gateway, networkName) {
			bound[client.ObjectKey{Namespace: binding.Namespace, Name: binding.Spec.ConnectorRef}] = true
		}
	}
	var dnsOwners map[string]client.ObjectKey
	if resolver != nil {
		dnsOwners = uniqueDNSOwners(connectors.Items)
	}
	for index := range connectors.Items {
		connector := &connectors.Items[index]
		if !canServe || !bound[client.ObjectKeyFromObject(connector)] {
			continue
		}
		publicKey, reason, _ := connectorKey(connector)
		if reason != "" {
			continue
		}
		// Leaving out a key whose addresses are unknown would revoke one
		// already delivered, so it is held instead. Holding it alone keeps
		// one Connector's failing claim from blocking every other revocation.
		held := endpoints.AuthorizedKeyName(endpoint.Name, endpoints.AuthorizedKey{PublicKey: publicKey, VPC: vpc})
		assigned, pool, reason, message, err := demandAddresses(ctx, customer, gateway, publicKey, networkName, endpoint.Spec.Metro)
		if err != nil {
			desired.Held = append(desired.Held, held)
			desired.Err = errors.Join(desired.Err, fmt.Errorf("Connector %s: %w", connectors.Items[index].Name, err))
			continue
		}
		if reason == "AddressPending" {
			// A new key is delivered once the IPAM service binds its ranges;
			// a delivered one keeps its spec while its claim is not bound.
			desired.Held = append(desired.Held, held)
			continue
		}
		if reason == "AddressQuotaExceeded" {
			// Nothing wakes the endpoint when quota frees up, so it waits and
			// tries the pair again on a slow backoff, not as a failure. The
			// binding reports the reason.
			desired.Held = append(desired.Held, held)
			desired.Err = errors.Join(desired.Err, endpoints.WaitingQuota("Connector %s: %s", connectors.Items[index].Name, message))
			continue
		}
		if reason != "" {
			continue
		}
		key := endpoints.AuthorizedKey{PublicKey: publicKey, VPC: vpc, Routes: []string{prefix}, Prefix: assigned, ClientPool: pool}
		if resolver != nil && bound[dnsOwners[publicKey]] {
			key.Routes = append(key.Routes, resolver.Resolver.String())
		}
		keys[endpoints.AuthorizedKeyName(endpoint.Name, key)] = key
	}
	// Releasing unneeded addresses is best effort and never blocks keys.
	// Pruning is safe against a Connector list that is behind only because
	// the claims were listed first, from the API server: IPClaims are
	// unstructured, which the customer client never caches. If they were ever
	// cached, this ordering would no longer hold and a claim just made for a
	// Connector the cache has not seen could be released.
	if locations, err := demandLocations(ctx, service, gateway); err != nil {
		log.FromContext(ctx).Error(err, "skipped releasing Connector addresses", "gateway", gateway.Name)
	} else if err := pruneDemandAddresses(ctx, customer, claims, connectors.Items, networkName, locations); err != nil {
		log.FromContext(ctx).Error(err, "could not release Connector addresses", "gateway", gateway.Name)
	}
	names := make([]string, 0, len(keys))
	for name := range keys {
		names = append(names, name)
	}
	sort.Strings(names)
	desired.Keys = make([]endpoints.AuthorizedKey, 0, len(names))
	for _, name := range names {
		desired.Keys = append(desired.Keys, keys[name])
	}
	sort.Strings(desired.Held)
	desired.Held = slices.Compact(desired.Held)
	return desired, nil
}

// DemandTransportType names the transport a binding's status describes: a
// CONNECT-IP tunnel to a Galactic MASQUE endpoint, authenticated with tokens
// the client signs with its Connector key.
const DemandTransportType = "masque.connect.datum.net/v1"

// demandPreferredGrace is how long a new binding waits for its preferred
// placement before it is served from another Location.
const demandPreferredGrace = 60 * time.Second

func demandNow(service *endpoints.Service) time.Time {
	if service.Reconciler != nil && service.Reconciler.Now != nil {
		return service.Reconciler.Now()
	}
	return time.Now()
}

// demandOutcome is a binding's grant on one placement and the cell's report
// on its key. A nil grant carries the reason the binding is not Ready.
type demandOutcome struct {
	grant           *demandGrant
	reason, message string
	state           endpoints.KeyState
}

// ready reports whether the grant resolves and the cell reports its key Ready
// with the address the IPAM service assigned.
func (o demandOutcome) ready() bool {
	return o.grant != nil && o.state.Ready && o.state.Prefix == o.grant.key.Prefix
}

func evaluateDemandPlacement(ctx context.Context, c client.Client, service *endpoints.Service, binding *connectv1alpha1.ConnectNetworkBinding, gateway *connectv1alpha1.ConnectGateway, placement *connectv1alpha1.ConnectGatewayPlacement) (demandOutcome, error) {
	grant, reason, message, err := resolveDemandGrant(ctx, c, service, binding, gateway, placement)
	if err != nil || grant == nil {
		return demandOutcome{reason: reason, message: message}, err
	}
	state, err := service.AuthorizedKeyState(ctx, grant.endpoint, grant.key)
	return demandOutcome{grant: grant, state: state}, err
}

// reasonRoutesChanging is the Ready=False reason of a binding that was served
// and whose key routes are changing. Galactic ends a session whose key routes
// change, so a connected client is about to reconnect.
const reasonRoutesChanging = "RoutesChanging"

// demandRoutesChanging reports whether a binding whose previous status is
// before is being moved to a key with revision: it was served with another
// revision, or was already reporting the change.
func demandRoutesChanging(before *connectv1alpha1.ConnectNetworkBindingStatus, revision string) bool {
	ready := meta.FindStatusCondition(before.Conditions, "Ready")
	if ready == nil || before.EffectivePolicyRevision == "" {
		return false
	}
	return ready.Reason == reasonRoutesChanging || (ready.Status == metav1.ConditionTrue && before.EffectivePolicyRevision != revision)
}

// ConditionConnected is the binding condition that says whether a client
// holding the Connector's key is connected to the gateway.
const ConditionConnected = "Connected"

// connectedCondition is the Connected condition for the binding's session.
// The session comes from the key's reflected cell status, which reaches the
// binding through the hub key watch (hubKeyBindingSource), so the condition
// follows a connect or disconnect without a timer. It is the cell's last
// report, not a liveness check. A binding that is not Ready has no report
// to go by and says Unknown.
func connectedCondition(binding *connectv1alpha1.ConnectNetworkBinding) metav1.Condition {
	condition := metav1.Condition{Type: ConditionConnected, ObservedGeneration: binding.Generation}
	switch {
	case !meta.IsStatusConditionTrue(binding.Status.Conditions, "Ready"):
		condition.Status, condition.Reason, condition.Message = metav1.ConditionUnknown, "NotReady", "the binding is not Ready, so the gateway reports no sessions for this Connector's key"
	case binding.Status.Session == nil:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, "NoSession", "the gateway last reported no open session for this Connector's key"
	default:
		condition.Status, condition.Reason, condition.Message = metav1.ConditionTrue, "SessionOpen", "the gateway last reported an open session for this Connector's key"
	}
	return condition
}

// clearSession removes what a binding says about its client's session, for a
// binding the demand path does not serve.
func clearSession(binding *connectv1alpha1.ConnectNetworkBinding) {
	binding.Status.Session = nil
	meta.RemoveStatusCondition(&binding.Status.Conditions, ConditionConnected)
}

// reconcileDemandNetworkBinding publishes, once the cell reports the binding's
// key Ready for its current generation, everything a client needs to connect
// except a credential: the client signs its own token with its Connector key.
// before is the status the binding had when its reconcile began, which the
// caller has since cleared of the fields it sets for other gateways.
func reconcileDemandNetworkBinding(ctx context.Context, c client.Client, binding *connectv1alpha1.ConnectNetworkBinding, before *connectv1alpha1.ConnectNetworkBindingStatus, gateway *connectv1alpha1.ConnectGateway, service *endpoints.Service) error {
	setCondition := func(status metav1.ConditionStatus, reason, message string) error {
		binding.Status.ObservedGeneration = binding.Generation
		meta.SetStatusCondition(&binding.Status.Conditions, metav1.Condition{Type: "Ready", Status: status, Reason: reason, Message: message, ObservedGeneration: binding.Generation})
		meta.SetStatusCondition(&binding.Status.Conditions, connectedCondition(binding))
		if equality.Semantic.DeepEqual(before, &binding.Status) {
			return nil
		}
		return c.Status().Update(ctx, binding)
	}
	binding.Status.NetworkPlan = nil
	binding.Status.Transport = nil
	binding.Status.Session = nil
	target, current, ready, err := selectDemandPlacements(ctx, c, binding, gateway)
	if err != nil {
		return err
	}
	outcome, err := evaluateDemandPlacement(ctx, c, service, binding, gateway, target)
	if err != nil {
		return err
	}
	// A device moves to its preferred placement only once the grant there is
	// ready, so a move never leaves it without a working key: until then the
	// binding keeps being served from the placement it is on, and the next
	// reconcile tries again. A binding that is not served yet waits for its
	// preferred placement for demandPreferredGrace, then takes the first other
	// Ready placement, by Location name, whose key is Ready, and moves later by
	// the same rule.
	if !outcome.ready() && target != nil {
		var fallbacks []*connectv1alpha1.ConnectGatewayPlacement
		switch {
		case current != nil && current.Name != target.Name && current.Name == binding.Status.SelectedPlacementRef:
			fallbacks = []*connectv1alpha1.ConnectGatewayPlacement{current}
		case binding.Spec.PreferredLocation != "" && target.Spec.LocationRef == binding.Spec.PreferredLocation &&
			demandNow(service).Sub(binding.CreationTimestamp.Time) >= demandPreferredGrace:
			// Only a binding waiting for the Location it prefers falls back.
			// One with no preference, or whose preference names no Ready
			// placement, stays on its placement while the key there is not
			// Ready, as it did before preferences existed. The preferred
			// placement may sort anywhere, so every other one is a candidate.
			for _, placement := range ready {
				if placement.Name != target.Name {
					fallbacks = append(fallbacks, placement)
				}
			}
		}
		for _, fallback := range fallbacks {
			kept, err := evaluateDemandPlacement(ctx, c, service, binding, gateway, fallback)
			if err != nil {
				return err
			}
			if kept.ready() {
				outcome = kept
				break
			}
		}
	}
	grant, state := outcome.grant, outcome.state
	if grant == nil {
		binding.Status.SelectedPlacementRef = ""
		binding.Status.Location = ""
		binding.Status.EffectivePolicyRevision = ""
		return setCondition(metav1.ConditionFalse, outcome.reason, outcome.message)
	}
	binding.Status.SelectedPlacementRef = grant.placement
	binding.Status.Location = grant.location
	binding.Status.EffectivePolicyRevision = grant.revision
	if !state.Ready {
		if state.Reason == endpoints.ReasonAuthorizationPending && demandRoutesChanging(before, grant.revision) {
			return setCondition(metav1.ConditionFalse, reasonRoutesChanging, fmt.Sprintf("the gateway's routes for this Connector change to %s: the gateway ends the connected session, and the client reconnects with the new routes once the cell reports the updated key", strings.Join(grant.key.Routes, ", ")))
		}
		return setCondition(metav1.ConditionFalse, state.Reason, state.Message)
	}
	if state.Prefix != grant.key.Prefix {
		// The cell allocated on its own: its key API predates assigned
		// ranges and dropped them.
		return setCondition(metav1.ConditionFalse, "AddressMismatch", fmt.Sprintf("the gateway reports %s for this Connector, not the %s the IPAM service assigned", state.Prefix, grant.key.Prefix))
	}
	// The gateway assigns the whole range and reports only that. A client
	// that follows the SDK contract takes the first address after the
	// range's own, so the binding shows that address.
	address, err := demandClientAddress(state.Prefix)
	if err != nil {
		return setCondition(metav1.ConditionFalse, "AddressMismatch", fmt.Sprintf("the gateway reports %q for this Connector, which is not an IPv6 /96", state.Prefix))
	}
	binding.Status.NetworkPlan = &connectv1alpha1.ConnectNetworkPlanSummary{ExpectedPrefix: state.Prefix, DestinationPrefixes: grant.key.Routes, MTU: 1280}
	if resolver := grant.resolver; resolver != nil {
		binding.Status.NetworkPlan.ResolverIntent = &connectv1alpha1.ConnectResolverIntent{Project: grant.endpoint.Spec.CustomerProject, Network: gateway.Spec.NetworkRef, Binding: binding.Name, PolicyRevision: grant.revision, VPCSelector: grant.key.VPC.Selector(), Authority: grant.endpoint.Spec.Hostname, Host: resolver.Resolver.String(), Suffix: resolver.Suffix}
	}
	binding.Status.AssignedAddress = address
	binding.Status.Routes = slices.Clone(grant.key.Routes)
	if session := state.Session; session != nil {
		binding.Status.Session = &connectv1alpha1.ConnectNetworkBindingSession{Transport: session.Transport, Since: session.Since}
	}
	binding.Status.Transport = &connectv1alpha1.ConnectTransportSummary{Type: DemandTransportType, Authority: grant.endpoint.Spec.Hostname, VPCSelector: grant.key.VPC.Selector(), Transports: endpoints.AdvertisedTransports(grant.endpoint.Spec.Assignment.ListenerRef)}
	return setCondition(metav1.ConditionTrue, "Authorized", "the gateway accepts this Connector's key for the network")
}

// demandClientAddress returns the address a client that follows the SDK
// contract uses in the range the gateway assigned it: the first address after
// the range's own. For 2001:db8:1::/96 that is 2001:db8:1::1. A demand
// gateway assigns /96 ranges, so any other prefix is an error.
func demandClientAddress(prefix string) (string, error) {
	parsed, err := netip.ParsePrefix(prefix)
	if err != nil {
		return "", err
	}
	if !parsed.Addr().Is6() || parsed.Addr().Is4In6() || parsed.Bits() != 96 {
		return "", fmt.Errorf("%s is not an IPv6 /96", prefix)
	}
	return parsed.Masked().Addr().Next().String(), nil
}
