package binding

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrConnectorNotFound reports that the device's Connector does not exist
	// and the call was not allowed to create it. Deleting a Connector revokes
	// the device: refreshing an enrolled device does not bring it back.
	ErrConnectorNotFound = errors.New("binding: the Connector does not exist")
	// ErrNetworkNotFound reports that the project has no Network of the name.
	ErrNetworkNotFound = errors.New("binding: the project has no such Network")
	// ErrBindingChanged reports that a binding changed or was replaced
	// between being read and being deleted, so the preconditioned delete was
	// refused. Reading it again and retrying is safe.
	ErrBindingChanged = errors.New("binding: the ConnectNetworkBinding changed while it was being deleted")
)

// OwnershipError reports an existing object that is not this device's to
// use: a Connector with another public key, or a binding for another
// Connector, network or gateway. Nothing is adopted or overwritten.
type OwnershipError struct {
	// Resource names the object, as "kind/name".
	Resource string
	// Reason says what does not match.
	Reason string
}

func (e *OwnershipError) Error() string {
	return fmt.Sprintf("binding: %s is not owned by this Connector: %s", e.Resource, e.Reason)
}

// QuotaError reports that project quota admission refused a create. Quota
// admission runs before the API server checks whether the object already
// exists, so a create of an existing object can see it too.
type QuotaError struct {
	// Resource is the request path below the project control plane.
	Resource string
}

func (e *QuotaError) Error() string {
	return fmt.Sprintf("project quota exceeded for %s; delete unused resources or request a higher limit", e.Resource)
}

// ValidationError reports a 422 from the API server. It holds the reason and
// the paths of the rejected fields, never their values.
type ValidationError struct {
	Method   string
	Resource string
	Reason   string
	Fields   []string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("control plane rejected %s %s (HTTP 422): %s; invalid fields: %s",
		e.Method, e.Resource, e.Reason, strings.Join(e.Fields, ", "))
}

// UnavailableError reports that the project cannot serve the request as it
// is set up: no usable ConnectorClass or managed gateway, an object the
// controller did not make Ready in time, or a binding the controller
// rejected. The message says what an administrator or the user can do. Err,
// when set, is the condition that says why, a *NotReadyError.
type UnavailableError struct {
	Message string
	Err     error
}

func (e *UnavailableError) Error() string { return e.Message }
func (e *UnavailableError) Unwrap() error { return e.Err }

// ConnectorIdentity is the device's Connector as the control plane holds it.
type ConnectorIdentity struct {
	Name      string
	UID       string
	PublicKey string
}

// Joined is the outcome of EnsureBinding: a Ready binding.
type Joined struct {
	// Binding is the ConnectNetworkBinding's name.
	Binding string
	// Gateway is the managed ConnectGateway it attaches through.
	Gateway string
	// Created is whether this call created the binding.
	Created bool
	// PreferredLocation is the Location the binding asks to be served from
	// when the join ends: the nearest one this call measured, or the one the
	// binding already had. It is empty when there is no preference.
	PreferredLocation string
	// GatewaySource says why the join attached through Gateway.
	GatewaySource GatewaySource
}

// GatewaySource says why a join attached through its gateway. The local API
// sends it as gateway_selected_by.
type GatewaySource string

const (
	// GatewayFromBinding: the Connector's binding for the network already
	// named the gateway.
	GatewayFromBinding GatewaySource = "binding"
	// GatewayFromFlag: the user named the gateway for this join.
	GatewayFromFlag GatewaySource = "flag"
	// GatewayFromSaved: the daemon saved the gateway from an earlier join.
	GatewayFromSaved GatewaySource = "saved"
	// GatewayFromOnly: it is the project's only managed gateway for the
	// network.
	GatewayFromOnly GatewaySource = "only"
	// GatewayFromDefault: an administrator labelled it the project's
	// default among several (DefaultGatewayLabel).
	GatewayFromDefault GatewaySource = "default"
	// GatewayFromCreated: this join created it.
	GatewayFromCreated GatewaySource = "created"
)

// WriterConfig configures a Writer. APIURL, Project, Connector, PublicKey and
// Tokens are required.
type WriterConfig struct {
	// APIURL is the Datum API's base URL.
	APIURL string
	// Project is the project ID.
	Project string
	// Connector is the Connector's resource name.
	Connector string
	// PublicKey is the Connector's Ed25519 public key, whose private half
	// signs the device's key tokens.
	PublicKey ed25519.PublicKey
	// Tokens supplies the bearer token for the Datum API.
	Tokens TokenSource
	// HTTPClient replaces the default client.
	HTTPClient *http.Client
	// Logger receives the writer's logs. Nil means slog.Default.
	Logger *slog.Logger

	// PollInterval is how often a wait re-reads an object. Zero means 2
	// seconds.
	PollInterval time.Duration
	// ConnectorTimeout bounds the wait for the Connector to become Ready.
	// Zero means 60 seconds.
	ConnectorTimeout time.Duration
	// ConnectorClassTimeout bounds the wait for the platform to create a
	// Ready ConnectorClass, which it does shortly after Connect is enabled
	// for a project. Zero means 60 seconds.
	ConnectorClassTimeout time.Duration
	// BindingTimeout bounds the wait for a binding to become Ready, counted
	// from when the wait starts and capped by JoinBudget. Zero means 240
	// seconds, so JoinBudget is what ends the wait by default.
	BindingTimeout time.Duration
	// JoinBudget bounds the whole EnsureBinding, from its start: gateway
	// create, Connector wait, binding create and binding wait. The binding
	// wait ends at the earliest of this, BindingTimeout and the context's
	// deadline, so the answer reaches a client whose request budget is
	// longer. Zero means DefaultJoinBudget.
	JoinBudget time.Duration
	// ProvisionWait is how long a join waits for a gateway that is being
	// set up, from the start of EnsureBinding, before it answers with a
	// *GatewayProvisioningError so the client can show progress and ask
	// again. It does not apply to a gateway that is Ready. Zero means
	// DefaultProvisionWait.
	ProvisionWait time.Duration
}

// DefaultProvisionWait is how long a join waits for a gateway that is not
// Ready before it reports that the gateway is being set up. It is short so
// the client can tell the user at once, and each repeat of the join
// continues where the last one stopped.
const DefaultProvisionWait = 10 * time.Second

// DefaultJoinBudget is the time EnsureBinding may take. The plugin's join
// request budget is 4 minutes; this leaves it a margin of 40 seconds, more
// than one API request's timeout, so a join that is still waiting ends with
// an error the plugin can show, not a client timeout.
const DefaultJoinBudget = 200 * time.Second

// Writer creates and removes one device's objects in one project's control
// plane for a managed gateway, the same objects the Rust daemon of earlier
// releases created:
//
//   - the Connector, named by the caller, with the device's public key and
//     the one Ready ConnectorClass that advertises masque-v1;
//   - a ConnectNetworkBinding per network, named by Name, attaching the
//     Connector to the project's managed gateway for that network;
//   - the deletion of that binding, preconditioned on the UID and
//     resourceVersion it was read with.
//
// Every create is idempotent: an object that exists and matches is used as
// it is, and one that does not match is an *OwnershipError, never an
// overwrite. The Writer creates a gateway only on the caller's instruction
// (GatewayChoice.Create) and never assigns an address; the controller does
// both.
type Writer struct {
	api       *client
	connector string
	publicKey string
	log       *slog.Logger
	// prober measures the connection time to a gateway's Locations.
	prober prober
	// minMeasure is the least time left in the join for which it measures.
	minMeasure time.Duration

	poll             time.Duration
	connectorTimeout time.Duration
	classTimeout     time.Duration
	bindingTimeout   time.Duration
	joinBudget       time.Duration
	provisionWait    time.Duration
	// watchBackoff and watchMaxBackoff bound the wait before the placement
	// watch is opened again.
	watchBackoff    time.Duration
	watchMaxBackoff time.Duration
	// watchStable is how long a placement watch stream must stay open for
	// the wait before the next one to start over.
	watchStable time.Duration

	// misses holds, per network, the preference the last look found
	// unreachable and in how many looks in a row.
	missMu sync.Mutex
	misses map[string]miss
}

// NewWriter returns a Writer. It makes no request.
func NewWriter(cfg WriterConfig) (*Writer, error) {
	api, err := newClient(cfg.APIURL, cfg.Project, cfg.Tokens, cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	if !validName(cfg.Connector) {
		return nil, errors.New("binding: the Connector name is not a valid resource name")
	}
	if len(cfg.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("binding: the Connector public key must be an Ed25519 public key")
	}
	w := &Writer{
		api:              api,
		connector:        cfg.Connector,
		publicKey:        hex.EncodeToString(cfg.PublicKey),
		log:              cfg.Logger,
		prober:           newProber(),
		minMeasure:       defaultMinMeasureTime,
		poll:             cfg.PollInterval,
		connectorTimeout: cfg.ConnectorTimeout,
		classTimeout:     cfg.ConnectorClassTimeout,
		bindingTimeout:   cfg.BindingTimeout,
		joinBudget:       cfg.JoinBudget,
		provisionWait:    cfg.ProvisionWait,
		watchBackoff:     placementWatchBackoff,
		watchMaxBackoff:  placementWatchMaxBackoff,
		watchStable:      placementWatchStable,
	}
	if w.log == nil {
		w.log = slog.Default()
	}
	if w.poll <= 0 {
		w.poll = 2 * time.Second
	}
	if w.connectorTimeout <= 0 {
		w.connectorTimeout = 60 * time.Second
	}
	if w.classTimeout <= 0 {
		w.classTimeout = 60 * time.Second
	}
	if w.bindingTimeout <= 0 {
		w.bindingTimeout = 240 * time.Second
	}
	if w.joinBudget <= 0 {
		w.joinBudget = DefaultJoinBudget
	}
	if w.provisionWait <= 0 {
		w.provisionWait = DefaultProvisionWait
	}
	return w, nil
}

// clusterResource returns the path of a cluster-scoped Connect collection.
func clusterResource(plural string) string { return "/apis/" + connectAPI + "/" + plural }

// networkResource returns the path of the project's Network.
func networkResource(name string) string {
	return "/apis/" + networkingAPI + "/namespaces/default/networks/" + url.PathEscape(name)
}

// EnsureConnector creates the device's Connector when it does not exist,
// and waits until the controller reports it Ready. It is the Rust daemon's
// ensure_connect_connector, which a first `up` and every join use.
//
// An existing Connector of the name with another public key is an
// *OwnershipError. More or fewer than one Ready ConnectorClass advertising
// masque-v1, or a Connector that is not Ready within the timeout, is an
// *UnavailableError.
func (w *Writer) EnsureConnector(ctx context.Context) (ConnectorIdentity, error) {
	return w.connectorReady(ctx, true)
}

// RefreshConnector reads the device's Connector and waits until it is Ready,
// without creating it: it matches ErrConnectorNotFound when the Connector is
// gone. It is the Rust daemon's refresh_connect_connector, which an `up` of an
// enrolled device uses, so that deleting the Connector revokes the device.
func (w *Writer) RefreshConnector(ctx context.Context) (ConnectorIdentity, error) {
	return w.connectorReady(ctx, false)
}

func (w *Writer) connectorReady(ctx context.Context, create bool) (ConnectorIdentity, error) {
	path := resource("connectors", w.connector)
	var connector connectorObject
	found, err := w.api.get(ctx, path, &connector)
	if err != nil {
		return ConnectorIdentity{}, err
	}
	if !found {
		if !create {
			return ConnectorIdentity{}, fmt.Errorf("%w: %s", ErrConnectorNotFound, w.connector)
		}
		class, err := w.connectorClass(ctx)
		if err != nil {
			return ConnectorIdentity{}, err
		}
		desired := connectorObject{
			APIVersion: connectAPI,
			Kind:       connectorKind,
			Metadata:   objectMeta{Name: w.connector},
			Spec:       connectorSpec{ClassRef: class, PublicKey: w.publicKey},
		}
		w.log.Info("creating the Connector", "connector", w.connector, "connector_class", class, "stage", "connector_create")
		if _, err := w.create(ctx, "connectors", w.connector, desired, &connector); err != nil {
			return ConnectorIdentity{}, err
		}
	}
	deadline := time.Now().Add(w.connectorTimeout)
	for {
		if !strings.EqualFold(connector.Spec.PublicKey, w.publicKey) {
			return ConnectorIdentity{}, &OwnershipError{
				Resource: "connectors/" + w.connector,
				Reason:   "it holds another device's public key",
			}
		}
		if current(connector.Metadata, connector.conditions(), "Ready") {
			if connector.Metadata.UID == "" {
				return ConnectorIdentity{}, fmt.Errorf("%w: the Connector %s has no uid", ErrInvalidStatus, w.connector)
			}
			return ConnectorIdentity{Name: connector.Metadata.Name, UID: connector.Metadata.UID, PublicKey: w.publicKey}, nil
		}
		if !time.Now().Before(deadline) {
			reason := "waiting for controller"
			if c := find(connector.conditions(), "Ready"); c != nil && c.Reason != "" {
				reason = c.Reason
			}
			return ConnectorIdentity{}, &UnavailableError{
				Message: fmt.Sprintf("Connect Connector %s is not Ready (%s); check ConnectorClass and controller readiness", w.connector, reason),
			}
		}
		if err := sleep(ctx, w.poll); err != nil {
			return ConnectorIdentity{}, err
		}
		found, err := w.api.get(ctx, path, &connector)
		if err != nil {
			return ConnectorIdentity{}, err
		}
		if !found {
			return ConnectorIdentity{}, &APIError{Status: http.StatusNotFound, Resource: path}
		}
	}
}

// connectorClass returns the one Ready ConnectorClass that advertises
// masque-v1. Right after Connect is enabled for a project the platform has
// not created the class yet, so it waits for one to appear; two or more are
// an error at once.
func (w *Writer) connectorClass(ctx context.Context) (string, error) {
	deadline := time.Now().Add(w.classTimeout)
	logged := false
	for {
		var classes connectorClassList
		found, err := w.api.get(ctx, clusterResource("connectorclasses"), &classes)
		if err != nil {
			return "", err
		}
		if !found {
			return "", &APIError{Status: http.StatusNotFound, Resource: clusterResource("connectorclasses")}
		}
		var ready []string
		for _, class := range classes.Items {
			if slices.Contains(class.Spec.Transports, connectorTransport) && current(class.Metadata, class.Status.Conditions, "Ready") {
				ready = append(ready, class.Metadata.Name)
			}
		}
		switch len(ready) {
		case 1:
			return ready[0], nil
		case 0:
			if !time.Now().Before(deadline) {
				return "", &UnavailableError{Message: "Connect is enabled but its connector class is not ready yet; retry in a minute"}
			}
			if !logged {
				w.log.Info("waiting for the Connect connector class to become ready")
				logged = true
			}
			if err := sleep(ctx, w.poll); err != nil {
				return "", err
			}
		default:
			return "", &UnavailableError{Message: fmt.Sprintf("expected one Ready Connect ConnectorClass advertising %s; found %d", connectorTransport, len(ready))}
		}
	}
}

// EnsureBinding attaches the Connector to network through the project's
// managed gateway and waits until the binding is Ready. It is the managed
// path of the Rust daemon's join_gateway_network:
//
//  1. The project must have the Network, or the error matches
//     ErrNetworkNotFound.
//  2. The Connector's binding for the network is looked for by its
//     connectorRef and networkRef, whatever its name (see findBinding). One
//     that exists keeps the gateway it names; a choice marked Explicit of
//     another gateway is a *GatewayConflictError.
//  3. Otherwise the gateway is the chosen one, which must be a ConnectGateway
//     of contract managed-network-v1 whose networkRef names the network (else a
//     *GatewayNotFoundError when Explicit), else the project's only such
//     gateway, else the one of several labelled DefaultGatewayLabel=true.
//     With several, no usable choice and not exactly one default, the error
//     is an *AmbiguousGatewayError naming them; with none, see below.
//  4. The Connector is created if it does not exist, as EnsureConnector does:
//     a gateway that starts on demand waits for a Ready Connector.
//  5. The binding is created under the name Name gives, unless it exists.
//     One that names another Connector, network or gateway is an
//     *OwnershipError.
//  6. It waits for the binding's Ready condition at its current generation.
//     A binding whose Accepted condition is False for a reason other than
//     ConnectorNotReady, or one not Ready in time, is an *UnavailableError.
//
// When the project has no managed gateway for the network and no binding
// exists, the gateway is created only if choice.Create is set: one
// managed-network-v1 gateway for the network that runs in every Location
// with a region and needs one of them Ready (setUpGateway). Without it the
// error is a *GatewaySetupRequiredError naming the gateway, so the caller can
// ask the user, whose gateway it is for the whole project. The
// Rust daemon created a legacy-v1 gateway in the nearest location instead;
// the controller publishes no transport for a binding to such a gateway.
//
// When the wait of step 6 runs out and the gateway is not Ready, the error is
// a *GatewayProvisioningError: the join is idempotent, so running it again
// continues. A gateway whose placement matches no Location is an
// *UnavailableError at once.
func (w *Writer) EnsureBinding(ctx context.Context, network string, choice GatewayChoice) (Joined, error) {
	started := time.Now()
	end := w.joinEnd(ctx, started)
	if !validName(network) {
		return Joined{}, errors.New("binding: the network name is not a valid resource name")
	}
	if choice.Name != "" && !validName(choice.Name) {
		return Joined{}, &GatewayNotFoundError{Network: network, Gateway: choice.Name}
	}
	var gateways gatewayList
	if _, err := w.api.get(ctx, resource("connectgateways", ""), &gateways); err != nil {
		return Joined{}, err
	}
	var networkObject struct {
		Metadata objectMeta `json:"metadata"`
	}
	found, err := w.api.get(ctx, networkResource(network), &networkObject)
	if err != nil {
		return Joined{}, err
	}
	if !found {
		return Joined{}, fmt.Errorf("%w: %s", ErrNetworkNotFound, network)
	}
	var managed []gatewayItem
	var candidates []string
	for _, gateway := range gateways.Items {
		if servesNetwork(gateway, network) {
			managed = append(managed, gateway)
			candidates = append(candidates, gateway.Metadata.Name)
		}
	}
	slices.Sort(candidates)
	byName := func(name string) (gatewayItem, bool) {
		i := slices.IndexFunc(managed, func(g gatewayItem) bool { return g.Metadata.Name == name })
		if i < 0 {
			return gatewayItem{}, false
		}
		return managed[i], true
	}

	existing, exists, err := findBinding(ctx, w.api, w.connector, network, "")
	var duplicate *DuplicateBindingError
	switch {
	case errors.As(err, &duplicate):
		return Joined{}, err
	case errors.Is(err, ErrNotOwned):
		return Joined{}, &OwnershipError{Resource: "connectnetworkbindings/" + Name(network, w.connector), Reason: "the existing binding belongs to another Connector or network"}
	case err != nil:
		return Joined{}, err
	}
	name := Name(network, w.connector)
	var gateway gatewayItem
	var source GatewaySource
	gatewayCreated := false
	if exists {
		// A binding that exists already chose its gateway.
		source = GatewayFromBinding
		name = existing.name
		ref := existing.object.Spec.GatewayRef
		if choice.Explicit && choice.Name != ref {
			return Joined{}, &GatewayConflictError{Network: network, Binding: name, Gateway: ref, Chosen: choice.Name}
		}
		var ok bool
		if gateway, ok = byName(ref); !ok {
			for _, g := range gateways.Items {
				if g.Metadata.Name == ref && g.Spec.ContractVersion != managedContract && g.Spec.NetworkRef == network {
					return Joined{}, &UnavailableError{Message: fmt.Sprintf(
						"ConnectNetworkBinding %s attaches through ConnectGateway %s, which is not a managed-network-v1 gateway; this daemon joins only through managed gateways. Run `datumctl connect leave %s`, then join again",
						name, g.Metadata.Name, network)}
				}
				if g.Metadata.Name == ref && g.Spec.ContractVersion == managedContract && g.Spec.NetworkRef == "" {
					return Joined{}, &UnavailableError{Message: fmt.Sprintf(
						"ConnectNetworkBinding %s attaches through ConnectGateway %s, which names no network, so the control plane cannot serve it. Run `datumctl connect leave %s --remove-binding`, then join again to use or create a gateway for the network",
						name, g.Metadata.Name, network)}
				}
			}
			return Joined{}, &OwnershipError{Resource: "connectnetworkbindings/" + name, Reason: "the existing binding references an unavailable or incompatible gateway"}
		}
	} else {
		chosen := false
		if choice.Name != "" {
			if gateway, chosen = byName(choice.Name); !chosen {
				if choice.Explicit {
					return Joined{}, &GatewayNotFoundError{Network: network, Gateway: choice.Name, Candidates: candidates}
				}
				w.log.Info("the gateway saved for the network no longer serves it; choosing again", "network", network, "gateway", choice.Name)
			}
		}
		switch {
		case chosen && choice.Explicit:
			source = GatewayFromFlag
		case chosen:
			source = GatewayFromSaved
		default:
			switch len(managed) {
			case 0:
				// Only here, with no managed gateway and no binding, does a
				// gateway get created, and only when the caller asked for it.
				if gateway, gatewayCreated, err = w.setUpGateway(ctx, network, choice.Create); err != nil {
					return Joined{}, err
				}
				// A create that found the gateway another device just made
				// used the only one there is.
				source = GatewayFromOnly
				if gatewayCreated {
					source = GatewayFromCreated
				}
			case 1:
				gateway, source = managed[0], GatewayFromOnly
			default:
				defaults := defaultGateways(managed)
				if len(defaults) != 1 {
					return Joined{}, ambiguous(network, managed, defaults)
				}
				gateway, source = defaults[0], GatewayFromDefault
			}
		}
	}
	w.log.Info("selected project ConnectGateway", "network", network, "gateway", gateway.Metadata.Name, "selected_by", string(source),
		"location", "controller-selected", "stage", "gateway_selected")

	// Register the Connector before its binding: a gateway that starts on
	// demand stays dormant until a Ready Connector's binding exists.
	if _, err := w.EnsureConnector(ctx); err != nil {
		return Joined{}, err
	}

	owned := func(b *bindingObject) error {
		if b.Spec.ConnectorRef != w.connector || b.Spec.GatewayRef != gateway.Metadata.Name ||
			(b.Spec.NetworkRef != network && !(b.Spec.NetworkRef == "" && gateway.Spec.NetworkRef == network)) {
			return &OwnershipError{Resource: "connectnetworkbindings/" + name, Reason: fmt.Sprintf(
				"it already targets another Connector or gateway; remove it with `datumctl connect leave %s` first", network)}
		}
		return nil
	}
	path := resource("connectnetworkbindings", name)
	var b bindingObject
	found, err = w.api.get(ctx, path, &b)
	if err != nil {
		return Joined{}, err
	}
	created := false
	// measure is whether this join asks for the nearest Location. The
	// placements are listed once per join: at the start when the gateway is
	// Ready, else in the wait below, once it is.
	measure := !choice.NoMeasure
	measuredAtStart := false
	startMeasure := func(currentLocation string) measurement {
		if !measure || !current(gateway.Metadata, gateway.Status.Conditions, "Ready") {
			return measurement{}
		}
		measuredAtStart = true
		return w.nearestLocation(ctx, end, gateway.Metadata.Name, currentLocation)
	}
	if !found {
		m := startMeasure("")
		desired := newBinding{
			APIVersion: connectAPI,
			Kind:       bindingKind,
			Metadata:   objectMeta{Name: name},
			Spec: bindingSpec{
				GatewayRef: gateway.Metadata.Name, ConnectorRef: w.connector, NetworkRef: network,
				PreferredLocation: m.Location,
			},
		}
		w.log.Info("creating the ConnectNetworkBinding", "network", network, "binding", name, "gateway", gateway.Metadata.Name,
			"preferred_location", m.Location, "stage", "binding_create")
		if created, err = w.create(ctx, "connectnetworkbindings", name, desired, &b); err != nil {
			return Joined{}, err
		}
		if err := owned(&b); err != nil {
			return Joined{}, err
		}
		if !created && m.Location != "" && b.Spec.PreferredLocation != m.Location {
			// Another join made the binding in between.
			if err := w.preferLocationBy(ctx, end, path, &b, m.Location); err != nil {
				return Joined{}, err
			}
		}
	} else {
		if err := owned(&b); err != nil {
			return Joined{}, err
		}
		m := startMeasure(b.Spec.PreferredLocation)
		if m.Location != "" && m.Location != b.Spec.PreferredLocation && !keepCurrent(&b, m) {
			if err := w.preferLocationBy(ctx, end, path, &b, m.Location); err != nil {
				return Joined{}, err
			}
		}
	}

	deadline := time.Now().Add(w.bindingTimeout)
	if end.Before(deadline) {
		deadline = end
	}
	connectorWaitLogged, gatewayWaitLogged := false, false
	gatewayPath := resource("connectgateways", gateway.Metadata.Name)
	for {
		conditions := b.Status.Conditions
		if current(b.Metadata, conditions, "Ready") {
			return Joined{Binding: name, Gateway: gateway.Metadata.Name, Created: created, PreferredLocation: b.Spec.PreferredLocation,
				GatewaySource: source}, nil
		}
		if accepted := find(conditions, "Accepted"); accepted != nil && accepted.Status == "False" {
			if accepted.Reason != "ConnectorNotReady" {
				return Joined{}, &UnavailableError{
					Message: fmt.Sprintf("ConnectNetworkBinding %s was rejected (%s)", name, orUnknown(accepted.Reason)),
					Err:     ready(name, b.Metadata.Generation, conditions),
				}
			}
			if !connectorWaitLogged {
				w.log.Info("waiting for Connector readiness to reconcile", "network", network, "binding", name, "stage", "connector_readiness")
				connectorWaitLogged = true
			}
		}
		if accepted := find(conditions, "Accepted"); !gatewayWaitLogged && accepted != nil &&
			(accepted.Reason == "GatewayProvisioning" || accepted.Reason == "GatewayApplyingGrant") {
			w.log.Info("waiting for the gateway to become ready", "network", network, "gateway", gateway.Metadata.Name, "reason", accepted.Reason, "stage", "gateway_workload_startup")
			gatewayWaitLogged = true
		}
		var gw gatewayItem
		if _, err := w.api.get(ctx, gatewayPath, &gw); err != nil {
			return Joined{}, err
		}
		// A binding made before any Location of its gateway was Ready: once
		// the gateway is, measure once and ask for the nearest Location. Only
		// a join that is waiting does this, with the gateway read the wait
		// made anyway, and the binding being Ready was checked first.
		if measure && !measuredAtStart && b.Spec.PreferredLocation == "" && current(gw.Metadata, gw.Status.Conditions, "Ready") {
			measuredAtStart = true
			if m := w.nearestLocation(ctx, deadline, gateway.Metadata.Name, ""); m.Location != "" {
				if err := w.preferLocationBy(ctx, deadline, path, &b, m.Location); err != nil {
					return Joined{}, err
				}
			}
		}
		if stalled := gatewayStalled(gw); stalled != "" {
			return Joined{}, &UnavailableError{Err: ready(name, b.Metadata.Generation, conditions), Message: fmt.Sprintf(
				"ConnectGateway %s has no location available yet (%s). A location can appear later: run the same join again later, and if it keeps failing ask an administrator to check the gateway",
				gateway.Metadata.Name, stalled)}
		}
		// A gateway being set up is reported after a short wait, not at the
		// end of the budget, so the client can show it. Only a gateway this
		// join made or one whose status shows progress is waited for; the
		// end of the budget handles any other.
		if !connectorWaitLogged && !current(gw.Metadata, gw.Status.Conditions, "Ready") &&
			(gatewayCreated || gatewayProgressing(gw)) && !time.Now().Before(started.Add(w.provisionWait)) {
			return Joined{}, &GatewayProvisioningError{Network: network, Gateway: gateway.Metadata.Name, Binding: name,
				Err: ready(name, b.Metadata.Generation, conditions), Progress: w.placementProgress(ctx, gateway.Metadata.Name)}
		}
		if !time.Now().Before(deadline) {
			why := ready(name, b.Metadata.Generation, conditions)
			gatewayReady := current(gw.Metadata, gw.Status.Conditions, "Ready")
			// Still being set up only when this join made the gateway or its
			// status shows progress; any other gateway that is not Ready
			// needs an administrator, so waiting again would not help.
			if !connectorWaitLogged && !gatewayReady && (gatewayCreated || gatewayProgressing(gw)) {
				return Joined{}, &GatewayProvisioningError{Network: network, Gateway: gateway.Metadata.Name, Binding: name, Err: why}
			}
			if connectorWaitLogged {
				return Joined{}, &UnavailableError{Err: why, Message: fmt.Sprintf(
					"ConnectNetworkBinding %s is still rejected because Connector %s is not Ready; check its Ready condition and retry `datumctl connect join %s`",
					name, w.connector, network)}
			}
			notReady := ""
			if !gatewayReady {
				notReady = fmt.Sprintf(" ConnectGateway %s is not Ready and shows no progress (%s); ask an administrator to check it.",
					gateway.Metadata.Name, conditionSummary(ready(gateway.Metadata.Name, gw.Metadata.Generation, gw.Status.Conditions)))
			}
			return Joined{}, &UnavailableError{Err: why, Message: fmt.Sprintf(
				"timed out waiting for ConnectNetworkBinding %s approval (%s); the gateway may still be starting.%s Inspect `datumctl get connectnetworkbindings %s` and retry `datumctl connect join %s`",
				name, conditionSummary(why), notReady, name, network)}
		}
		if err := sleep(ctx, w.poll); err != nil {
			return Joined{}, err
		}
		b = bindingObject{}
		found, err := w.api.get(ctx, path, &b)
		if err != nil {
			return Joined{}, err
		}
		if !found {
			return Joined{}, &APIError{Status: http.StatusNotFound, Resource: path}
		}
		if err := owned(&b); err != nil {
			return Joined{}, err
		}
	}
}

// joinEnd is when EnsureBinding must be done: the join budget from started,
// or a little before the context's own deadline, whichever is first.
func (w *Writer) joinEnd(ctx context.Context, started time.Time) time.Time {
	end := started.Add(w.joinBudget)
	if d, ok := ctx.Deadline(); ok {
		// Answer before the caller's own deadline, with time to send it.
		if d = d.Add(-min(2*time.Second, time.Until(d)/4)); d.Before(end) {
			end = d
		}
	}
	return end
}

// RemoveBinding deletes the binding that attaches the Connector to network,
// found by its connectorRef and networkRef whatever its name (see
// findBinding). It reports false when there is none. A binding of another Connector is an
// *OwnershipError and is left alone. The delete is preconditioned on the UID
// and resourceVersion just read, so an object replaced or changed in between
// is not deleted: the error then matches ErrBindingChanged. A binding that is
// gone by the time of the delete counts as removed.
func (w *Writer) RemoveBinding(ctx context.Context, network string) (bool, error) {
	if !validName(network) {
		return false, errors.New("binding: the network name is not a valid resource name")
	}
	existing, found, err := findBinding(ctx, w.api, w.connector, network, "")
	var duplicate *DuplicateBindingError
	switch {
	case errors.As(err, &duplicate):
		return false, err
	case errors.Is(err, ErrNotOwned):
		return false, &OwnershipError{Resource: "connectnetworkbindings/" + Name(network, w.connector), Reason: "it belongs to another Connector"}
	case err != nil || !found:
		return false, err
	}
	name, b := existing.name, existing.object
	path := resource("connectnetworkbindings", name)
	if b.Metadata.UID == "" || b.Metadata.ResourceVersion == "" {
		return false, fmt.Errorf("%w: the ConnectNetworkBinding %s has no uid or resourceVersion", ErrInvalidStatus, name)
	}
	options := deleteOptions{APIVersion: "v1", Kind: "DeleteOptions"}
	options.Preconditions.UID = b.Metadata.UID
	options.Preconditions.ResourceVersion = b.Metadata.ResourceVersion
	body, err := json.Marshal(options)
	if err != nil {
		return false, fmt.Errorf("binding: encode the delete options: %w", err)
	}
	status, _, err := w.api.send(ctx, http.MethodDelete, path, body)
	switch {
	case err != nil:
		return false, err
	case status >= 200 && status <= 299, status == http.StatusNotFound:
		w.log.Info("deleted the ConnectNetworkBinding", "network", network, "binding", name, "stage", "binding_delete")
		return true, nil
	case status == http.StatusConflict:
		return false, fmt.Errorf("%w: %s", ErrBindingChanged, name)
	}
	return false, &APIError{Status: status, Resource: path}
}

// create posts object to the collection plural and decodes the stored object
// into out. When the object exists already, the API's 409, it reads the
// existing one into out instead, so a retried create is idempotent; the
// caller then checks it is the one it wanted. It reports whether this call
// created the object.
func (w *Writer) create(ctx context.Context, plural, name string, object, out any) (bool, error) {
	body, err := json.Marshal(object)
	if err != nil {
		return false, fmt.Errorf("binding: encode the %s object: %w", plural, err)
	}
	collection := resource(plural, "")
	status, data, err := w.api.send(ctx, http.MethodPost, collection, body)
	if err != nil {
		return false, err
	}
	switch {
	case status >= 200 && status <= 299:
		if err := json.Unmarshal(data, out); err != nil {
			return false, fmt.Errorf("binding: the response for %s is not the expected JSON", collection)
		}
		return true, nil
	case status == http.StatusConflict:
		path := resource(plural, name)
		found, err := w.api.get(ctx, path, out)
		if err != nil {
			return false, err
		}
		if !found {
			return false, &APIError{Status: http.StatusNotFound, Resource: path}
		}
		return false, nil
	}
	return false, refusal(http.MethodPost, collection, status, data)
}

// refusal turns a refused write into its error: a *QuotaError for a quota
// denial, a *ValidationError for a 422, and an *APIError otherwise.
func refusal(method, path string, status int, data []byte) error {
	var body statusBody
	_ = json.Unmarshal(data, &body)
	switch {
	case status == http.StatusForbidden && method == http.MethodPost && quotaDenial(body.Message):
		return &QuotaError{Resource: path}
	case status == http.StatusUnprocessableEntity:
		fields := make([]string, 0, 8)
		for _, cause := range body.Details.Causes {
			if len(fields) == cap(fields) {
				break
			}
			fields = append(fields, identifier(cause.Field))
		}
		return &ValidationError{Method: method, Resource: path, Reason: identifier(body.Reason), Fields: fields}
	}
	return &APIError{Status: status, Resource: path}
}

// quotaDenial reports whether a 403's message is the quota admission
// plugin's. Admission prefixes its own text, so each ": "-separated part is
// looked at.
func quotaDenial(message string) bool {
	for part := range strings.SplitSeq(message, ": ") {
		if part == "exceeded quota" ||
			strings.HasPrefix(part, "You've reached your quota for this resource type.") ||
			strings.HasPrefix(part, "You've reached your quota for this resource type (") {
			return true
		}
	}
	return false
}

// identifier keeps an API reason or field path safe to show: at most 160
// characters of letters, digits and . _ - [ ].
func identifier(text string) string {
	if text == "" {
		return "unknown"
	}
	var b strings.Builder
	for i, r := range text {
		if i >= 160 {
			break
		}
		if r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-[]", r)) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// current reports whether the condition kind is True for the object's
// current generation.
func current(meta objectMeta, conditions []condition, kind string) bool {
	c := find(conditions, kind)
	return c != nil && meta.Generation > 0 && c.Status == "True" && c.ObservedGeneration == meta.Generation
}

func find(conditions []condition, kind string) *condition {
	for i := range conditions {
		if conditions[i].Type == kind {
			return &conditions[i]
		}
	}
	return nil
}

func orUnknown(reason string) string {
	if reason == "" {
		return "unknown reason"
	}
	return reason
}

// conditionSummary describes why an object is not Ready, without the
// "binding: ... is not ready" prefix of a NotReadyError.
func conditionSummary(err error) string {
	var notReady *NotReadyError
	if !errors.As(err, &notReady) || notReady.Condition == "" {
		return "no Ready condition reported yet"
	}
	summary := fmt.Sprintf("%s=%s, reason %s", notReady.Condition, notReady.Status, orUnknown(notReady.Reason))
	if notReady.Message != "" {
		summary += ": " + notReady.Message
	}
	if notReady.Stale {
		summary += " (reported for an earlier generation)"
	}
	return summary
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
