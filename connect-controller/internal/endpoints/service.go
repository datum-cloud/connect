package endpoints

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connect "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/networkdns"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

func (s *Service) EndpointForGateway(ctx context.Context, gateway *connect.ConnectGateway, metro string) (*connect.ConnectEndpoint, error) {
	if gateway.UID == "" || metro == "" {
		return nil, fmt.Errorf("gateway identity and metro required")
	}
	var reservations connect.ConnectEndpointList
	if err := s.Reconciler.Project.List(ctx, &reservations, client.InNamespace(s.Namespace)); err != nil {
		return nil, err
	}
	var selected *connect.ConnectEndpoint
	for index := range reservations.Items {
		endpoint := &reservations.Items[index]
		if endpoint.Spec.GatewayUID != string(gateway.UID) || endpoint.Spec.Metro != metro || endpoint.Spec.GatewayName != gateway.Name || endpoint.Spec.GatewayNamespace != gateway.Namespace {
			continue
		}
		if selected != nil {
			return nil, fmt.Errorf("ambiguous endpoint reservation")
		}
		selected = endpoint
	}
	if selected == nil {
		return nil, fmt.Errorf("endpoint reservation unavailable")
	}
	return selected, nil
}

func (s *Service) ValidateBindingIdentity(ctx context.Context, bindingUID, networkUID, cell string, vpc connect.EndpointVPCReference) error {
	var receipts connect.ConnectGrantList
	if err := s.Reconciler.Project.List(ctx, &receipts, client.InNamespace(s.Namespace)); err != nil {
		return err
	}
	for _, receipt := range receipts.Items {
		if receipt.Spec.BindingUID != bindingUID {
			continue
		}
		if receipt.Spec.NetworkUID != networkUID || (receipt.Spec.Cell == cell && receipt.Spec.VPC != vpc) {
			return fmt.Errorf("network identity changed; recreate the binding to authorize the replacement")
		}
	}
	return nil
}

func (s *Service) ResolveVPC(networkUID, cell string) (connect.EndpointVPCReference, error) {
	var result connect.EndpointVPCReference
	for _, mapping := range s.Reachability {
		if mapping.NetworkUID == networkUID && mapping.Cell == cell {
			if result.UID != "" {
				return result, fmt.Errorf("ambiguous network reachability")
			}
			result = mapping.VPC
		}
	}
	if result.UID == "" || result.Name == "" || result.Namespace == "" {
		return result, fmt.Errorf("selected cell does not support network")
	}
	return result, nil
}

type Capacity struct {
	Metro      string                     `json:"metro"`
	Assignment connect.EndpointAssignment `json:"assignment"`
}

type Reachability struct {
	NetworkUID string                       `json:"networkUID"`
	Cell       string                       `json:"cell"`
	VPC        connect.EndpointVPCReference `json:"vpcRef"`
}

type CellConfig struct {
	Kubeconfig      string `json:"kubeconfig"`
	GrantKubeconfig string `json:"grantKubeconfig,omitempty"`
}

type Config struct {
	Reachability []Reachability        `json:"reachability"`
	Capacity     []Capacity            `json:"capacity"`
	Cells        map[string]CellConfig `json:"cells"`
	ProbeURL     string                `json:"probeURL"`
}

type Service struct {
	PrivateDNS bool
	// Resolvers holds each demand endpoint's last private DNS resolver
	// through a brief loss, so its key routes do not flap.
	Resolvers        networkdns.HoldDown
	PresenceNetworks func(context.Context, client.Client, *connect.ConnectGateway) (map[string]string, error)
	Demand           *KubernetesDriver
	Reachability     []Reachability
	Reconciler       *Reconciler
	Root             client.Client
	Customer         func(context.Context, string) (client.Client, error)
	Namespace        string
	Domain           string
	Capacity         []Capacity
	Provision        bool
	tracker          demandTracker
	probes           demandProbes
	keyRetries       keyRetries
	keyPending       keyPending
	// sweepBindings is set only while Sweep runs; Sweep is the only caller
	// of serveDemand and runs on one goroutine.
	sweepBindings *sweepBindings

	// AuthorizedKeys returns the Connector keys the customer project
	// authorizes on a demand endpoint; nil disables key delivery.
	AuthorizedKeys func(context.Context, client.Client, *connect.ConnectEndpoint) (DesiredKeys, error)

	// CheckReachability verifies, from outside the cell, that a demand
	// endpoint's public addresses answer for its hostname over HTTP/3 and
	// HTTP/2 with the given certificate revision and a publicly trusted chain.
	// Demand mode publishes DNS and reports Serving only after it passes; nil
	// keeps every demand endpoint from Serving. Checks run off the sweep, at
	// most one at a time per endpoint, and must bound their own duration.
	CheckReachability func(ctx context.Context, hostname, certificateRevision string, addresses connect.EndpointAddresses) error

	// RunReachabilityCheck runs one reachability check; nil starts it on its
	// own goroutine. Tests run checks inline to make results deterministic.
	RunReachabilityCheck func(check func())

	// ReachabilityDisabled skips the external reachability gate, so provider
	// acknowledgments alone establish Serving and a programmed endpoint stays
	// Ready across a controller restart.
	ReachabilityDisabled bool
}

// DesiredKeys is the set of keys a demand endpoint should carry. An error
// returned alongside it means nothing is known and the sweep revokes nothing.
type DesiredKeys struct {
	// Keys are delivered with exactly this spec.
	Keys []AuthorizedKey
	// Held names keys whose spec is unknown this sweep, such as a key whose
	// address claim could not be read or is not bound right now. A held key
	// keeps whatever was delivered: it is neither updated nor revoked.
	Held []string
	// Err collects the failures that held keys. The rest of the sweep,
	// including revocation of other keys, still runs and reports it.
	Err error
}

func (s *Service) Sync(ctx context.Context, customer client.Client, projectName string, gateway *connect.ConnectGateway, locations map[string]string) error {
	scope := locationScope
	if s.Demand != nil {
		scope = demandScope
	}
	metros, err := locationKeys(locations)
	if err != nil {
		return err
	}
	project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", projectName)
	if err := s.Root.Get(ctx, client.ObjectKeyFromObject(project), project); err != nil {
		return err
	}
	if project.GetUID() == "" || gateway.UID == "" {
		return fmt.Errorf("project and gateway UIDs are required")
	}
	if !gateway.DeletionTimestamp.IsZero() || !project.GetDeletionTimestamp().IsZero() {
		metros = nil
	}
	var existing connect.ConnectEndpointList
	if err := s.Reconciler.Project.List(ctx, &existing, client.InNamespace(s.Namespace)); err != nil {
		return err
	}
	if gateway.DeletionTimestamp.IsZero() {
		for index := range existing.Items {
			endpoint := &existing.Items[index]
			if endpoint.Spec.CustomerProjectUID != string(project.GetUID()) || endpoint.Spec.GatewayUID != string(gateway.UID) || endpoint.Annotations[allocationScopeAnnotation] == scope {
				continue
			}
			if endpoint.Spec.Lifecycle != "Retired" || slices.Contains(metros, endpoint.Spec.Metro) {
				return fmt.Errorf("reservation %s requires explicit migration or drain before per-Location reconciliation", endpoint.Name)
			}
		}
	}
	for index := range existing.Items {
		endpoint := &existing.Items[index]
		if (endpoint.Annotations[allocationScopeAnnotation] == demandScope) != (s.Demand != nil) {
			continue
		}
		if endpoint.Spec.CustomerProjectUID == string(project.GetUID()) && endpoint.Spec.GatewayUID == string(gateway.UID) && endpoint.Spec.Lifecycle == "Active" && !slices.Contains(metros, endpoint.Spec.Metro) {
			if s.Demand != nil && gateway.DeletionTimestamp.IsZero() && project.GetDeletionTimestamp().IsZero() {
				// A demand hostname is never reused once retired, so a Location
				// that stops matching keeps its endpoint through the hold.
				if released, err := s.locationReleased(ctx, endpoint, true); err != nil || !released {
					if err != nil {
						return err
					}
					continue
				}
			}
			endpoint.Spec.Lifecycle = "Deleting"
			if err := s.Reconciler.Project.Update(ctx, endpoint); err != nil {
				return err
			}
		}
	}
	desired := map[string]*connect.ConnectEndpoint{}
	fenced := map[string]bool{}
	for _, metro := range metros {
		key := client.ObjectKey{Namespace: s.Namespace, Name: Name(string(project.GetUID()), string(gateway.UID), metro)}
		endpoint := &connect.ConnectEndpoint{}
		err := s.Reconciler.Project.Get(ctx, key, endpoint)
		if apierrors.IsNotFound(err) && s.Provision {
			endpoint, err = reserve(ctx, s.Reconciler.Project, s.Namespace, s.Domain, connect.ConnectEndpointSpec{CustomerProjectUID: string(project.GetUID()), GatewayUID: string(gateway.UID), Metro: metro, CustomerProject: projectName, GatewayNamespace: gateway.Namespace, GatewayName: gateway.Name}, scope)
		}
		if err != nil {
			return err
		}
		if endpoint.Annotations[allocationScopeAnnotation] != scope || endpoint.Spec.Metro != metro || endpoint.Spec.CustomerProjectUID != string(project.GetUID()) || endpoint.Spec.GatewayUID != string(gateway.UID) || endpoint.Spec.CustomerProject != projectName || endpoint.Spec.GatewayNamespace != gateway.Namespace || endpoint.Spec.GatewayName != gateway.Name {
			return fmt.Errorf("reservation %s does not match requested Location identity", endpoint.Name)
		}
		if s.Demand != nil && endpoint.Spec.Lifecycle == "Retired" && endpoint.Status.CertificateRef.Name != "" {
			// Demand mode has no authoritative DNS withdrawal evidence, so a
			// hostname that was ever certified or published is never reused.
			fenced[metro] = true
			continue
		}
		if endpoint.Spec.Lifecycle == "Retired" && endpoint.Status.CleanupStep == "Retired" && s.Provision {
			drained := true
			var err error
			if s.Demand == nil {
				drained, err = s.Reconciler.dnsDrained(ctx, endpoint)
			}
			if err != nil {
				return err
			}
			if !drained {
				return fmt.Errorf("DNS withdrawal pending before reactivation")
			}
			endpoint.Spec.Lifecycle = "Active"
			if err := s.Reconciler.Project.Update(ctx, endpoint); err != nil {
				return err
			}
		}
		if endpoint.Spec.Lifecycle != "Active" {
			return fmt.Errorf("endpoint is draining or retired")
		}
		if s.Demand != nil {
			if _, err := s.locationReleased(ctx, endpoint, false); err != nil {
				return err
			}
		}
		if s.Demand == nil && endpoint.Spec.Assignment.Cell == "" {
			for _, capacity := range s.Capacity {
				if capacity.Metro == metro {
					endpoint.Spec.Assignment = capacity.Assignment
					if err := s.Reconciler.Project.Update(ctx, endpoint); err != nil {
						return err
					}
					break
				}
			}
		}
		desired[metro] = endpoint
	}
	var placements connect.ConnectGatewayPlacementList
	if err := customer.List(ctx, &placements, client.InNamespace(gateway.Namespace), client.MatchingLabels{"connect.datum.net/gateway": gateway.Name}); err != nil {
		return err
	}
	// The request bindings are listed at most once per Sync, and only when
	// a placement needs them.
	var bindings []bindingapi.ResourceBinding
	bindingsRead := false
	for index := range placements.Items {
		placement := &placements.Items[index]
		if !connect.OwnsPlacement(gateway, placement) {
			continue
		}
		endpoint := desired[locations[placement.Spec.LocationRef]]
		condition := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "EndpointPending", Message: "waiting for managed endpoint", ObservedGeneration: placement.Generation}
		placement.Status.AssignmentRef = ""
		placement.Status.Hostname = ""
		placement.Status.Metro = locations[placement.Spec.LocationRef]
		if fenced[placement.Status.Metro] {
			condition.Reason = "HostnameRetired"
			condition.Message = "the Location's retired hostname is never reused; recreate the gateway to serve it again"
		}
		if endpoint != nil {
			placement.Status.Hostname = endpoint.Spec.Hostname
			// In demand mode the endpoint is Ready once the sweep programmed
			// it (Serving evidence for its current revision and
			// certificate); see ServingReady.
			if ServingReady(endpoint, s.Reconciler.Now(), s.Reconciler.ExpiryMargin) {
				condition.Status = metav1.ConditionTrue
				condition.Reason = "EndpointReady"
				condition.Message = "managed endpoint verified"
			} else if s.Demand != nil && endpoint.Spec.Assignment.Cell == "" {
				// An endpoint that never served has no assignment. Karmada
				// finding no fit cluster for its request at the current
				// generation means no eligible gateway cluster is available
				// for the Location. A failed read is "not known": the
				// placement stays pending and the loop goes on.
				if !bindingsRead {
					bindingsRead = true
					list := new(bindingapi.ResourceBindingList)
					if err := s.Demand.Karmada.List(ctx, list, client.InNamespace(s.Demand.RuntimeNamespace)); err != nil {
						log.FromContext(ctx).V(1).Info("gateway request scheduling unavailable", "reason", err.Error())
					} else {
						bindings = list.Items
					}
				}
				if s.Demand.requestUnscheduled(endpoint, bindings) {
					condition.Reason = ReasonLocationNotServed
					condition.Message = locationNotServedMessage
				}
			}
		}
		placement.Status.ObservedGeneration = placement.Generation
		meta.SetStatusCondition(&placement.Status.Conditions, condition)
		if err := customer.Status().Update(ctx, placement); err != nil {
			return err
		}
	}
	return nil
}

// sweepBindings holds the runtime namespace's ResourceBindings for one
// Sweep, listed at most once, and counts the requests found unscheduled.
type sweepBindings struct {
	items       []bindingapi.ResourceBinding
	read        bool
	failed      bool
	unscheduled int
}

// requestBindings lists the runtime namespace's ResourceBindings once per
// Sweep, or on every call outside one. False means the list failed and
// scheduling is not known.
func (s *Service) requestBindings(ctx context.Context) ([]bindingapi.ResourceBinding, bool) {
	cache := s.sweepBindings
	if cache == nil {
		cache = &sweepBindings{}
	}
	if !cache.read {
		cache.read = true
		list := new(bindingapi.ResourceBindingList)
		if err := s.Demand.Karmada.List(ctx, list, client.InNamespace(s.Demand.RuntimeNamespace)); err != nil {
			log.FromContext(ctx).V(1).Info("gateway request scheduling unavailable", "reason", err.Error())
			cache.failed = true
		} else {
			cache.items = list.Items
		}
	}
	return cache.items, !cache.failed
}

func (s *Service) Sweep(ctx context.Context) error {
	// The unscheduled gauge changes only after a Sweep visits every
	// endpoint, so a failed list keeps the last count instead of clearing it.
	complete := false
	if s.Demand != nil {
		s.sweepBindings = &sweepBindings{}
		defer func() {
			if complete && !s.sweepBindings.failed {
				requestsUnscheduled.Set(float64(s.sweepBindings.unscheduled))
			}
			s.sweepBindings = nil
		}()
	}
	var endpoints connect.ConnectEndpointList
	if err := s.Reconciler.Project.List(ctx, &endpoints, client.InNamespace(s.Namespace)); err != nil {
		return err
	}
	sort.Slice(endpoints.Items, func(left, right int) bool { return endpoints.Items[left].Name < endpoints.Items[right].Name })
	for index := range endpoints.Items {
		endpoint := &endpoints.Items[index]
		if (endpoint.Annotations[allocationScopeAnnotation] == demandScope) != (s.Demand != nil) {
			continue
		}
		if endpoint.Spec.Lifecycle == "Retired" {
			continue
		}
		if endpoint.Spec.Lifecycle == "Active" {
			gone, err := s.ownerGone(ctx, endpoint)
			if err != nil {
				log.FromContext(ctx).Error(err, "check endpoint owner", "endpoint", endpoint.Name)
				if s.Demand != nil {
					continue
				}
			} else if gone {
				endpoint.Spec.Lifecycle = "Deleting"
				if err := s.Reconciler.Project.Update(ctx, endpoint); err != nil {
					continue
				}
			}
		}
		if s.Demand != nil {
			if endpoint.Spec.Lifecycle == "Deleting" {
				// A withdrawn gateway Location revokes its keys at once,
				// before the endpoint drains.
				if _, err := s.Demand.removeAuthorizedKeys(ctx, endpoint, nil); err != nil {
					log.FromContext(ctx).Error(err, "revoke authorized keys", "endpoint", endpoint.Name)
				}
			}
			if s.PresenceNetworks != nil && endpoint.Spec.Lifecycle == "Deleting" {
				if err := s.removePresence(ctx, endpoint); err != nil {
					log.FromContext(ctx).Error(err, "withdraw network presence")
				}
			}
			if err := s.syncDemandEndpoint(ctx, endpoint); err != nil {
				log.FromContext(ctx).Error(err, "sync gateway demand", "endpoint", endpoint.Name)
			}
			if s.AuthorizedKeys != nil && endpoint.Spec.Lifecycle == "Active" {
				if err := s.syncAuthorizedKeys(ctx, endpoint); err != nil {
					log.FromContext(ctx).Error(err, "reconcile authorized keys", "endpoint", endpoint.Name)
				}
			}
			if s.PresenceNetworks != nil && endpoint.Spec.Lifecycle == "Active" {
				if err := s.syncPresence(ctx, endpoint); err != nil {
					log.FromContext(ctx).Error(err, "reconcile network presence", "endpoint", endpoint.Name)
					if statusErr := s.presenceCondition(ctx, endpoint, false, "PresenceUnverified"); statusErr != nil {
						log.FromContext(ctx).Error(statusErr, "mark network presence unverified")
					}
				}
			}
			continue
		}
		if endpoint.Spec.Assignment.Cell == "" && endpoint.Spec.Lifecycle == "Active" {
			continue
		}
		if err := s.Reconciler.Reconcile(ctx, client.ObjectKeyFromObject(endpoint)); err != nil {
			log.FromContext(ctx).V(1).Info("managed endpoint pending", "endpoint", endpoint.Name, "reason", err.Error())
		}
	}
	complete = true
	return nil
}

func (s *Service) syncDemandEndpoint(ctx context.Context, endpoint *connect.ConnectEndpoint) error {
	switch endpoint.Spec.Lifecycle {
	case "Active":
		return s.serveDemand(ctx, endpoint)
	case "Deleting":
		drained, err := s.drainDemand(ctx, endpoint)
		if err != nil || !drained {
			return err
		}
		if err := s.Demand.syncDemand(ctx, endpoint); err != nil {
			return err
		}
		if endpoint.Spec.Lifecycle == "Retired" {
			s.tracker.forget(endpoint.UID)
			s.probes.forget(endpoint.UID)
			s.Demand.scheduleRetries.reset(endpoint.Name)
		}
		return nil
	default:
		return s.Demand.syncDemand(ctx, endpoint)
	}
}

func (s *Service) ownerGone(ctx context.Context, endpoint *connect.ConnectEndpoint) (bool, error) {
	project := object(schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}, "", endpoint.Spec.CustomerProject)
	if err := s.Root.Get(ctx, client.ObjectKeyFromObject(project), project); err != nil {
		return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
	}
	if string(project.GetUID()) != endpoint.Spec.CustomerProjectUID || !project.GetDeletionTimestamp().IsZero() {
		return true, nil
	}
	customer, err := s.Customer(ctx, endpoint.Spec.CustomerProject)
	if err != nil {
		return false, err
	}
	gateway := &connect.ConnectGateway{}
	if err := customer.Get(ctx, client.ObjectKey{Namespace: endpoint.Spec.GatewayNamespace, Name: endpoint.Spec.GatewayName}, gateway); err != nil {
		return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
	}
	if string(gateway.UID) != endpoint.Spec.GatewayUID || !gateway.DeletionTimestamp.IsZero() {
		return true, nil
	}
	if s.Demand == nil {
		return false, nil
	}
	if demandGatewayUnplaced(gateway) {
		return true, nil
	}
	unmatched, err := demandLocationGone(ctx, customer, gateway, endpoint.Spec.Metro)
	if err != nil || !unmatched {
		// Sync, which sees every selected Location, ends the hold.
		return false, err
	}
	return s.locationReleased(ctx, endpoint, true)
}

// LocationHold is how long a demand endpoint's Location must stay missing or
// unmatched by the gateway's selector before the endpoint drains. Draining
// retires the hostname for good, so a brief Location edit or outage must not.
const LocationHold = 10 * time.Minute

// locationUnmatchedAnnotation records, in RFC 3339, when the endpoint's
// Location was first seen missing or unmatched. Metadata changes leave the
// reservation generation, and so the placement epoch, alone.
const locationUnmatchedAnnotation = "connect.datum.net/location-unmatched-since"

// locationReleased tracks the Location hold. With unmatched false it ends the
// hold. With unmatched true it starts the hold if none is running and reports
// whether the hold has lasted LocationHold.
func (s *Service) locationReleased(ctx context.Context, endpoint *connect.ConnectEndpoint, unmatched bool) (bool, error) {
	recorded, held := endpoint.Annotations[locationUnmatchedAnnotation]
	if !unmatched {
		if !held {
			return false, nil
		}
		delete(endpoint.Annotations, locationUnmatchedAnnotation)
		return false, s.Reconciler.Project.Update(ctx, endpoint)
	}
	now := s.now()
	since, err := time.Parse(time.RFC3339, recorded)
	if held && err == nil && !since.After(now) {
		return now.Sub(since) >= LocationHold, nil
	}
	if endpoint.Annotations == nil {
		endpoint.Annotations = map[string]string{}
	}
	endpoint.Annotations[locationUnmatchedAnnotation] = now.UTC().Format(time.RFC3339)
	log.FromContext(ctx).Info("gateway Location no longer matches; holding endpoint", "endpoint", endpoint.Name, "location", endpoint.Spec.Metro, "hold", LocationHold)
	return false, s.Reconciler.Project.Update(ctx, endpoint)
}

// demandGatewayUnplaced reports a gateway that no longer selects Locations for
// managed demand at all.
func demandGatewayUnplaced(gateway *connect.ConnectGateway) bool {
	if gateway.Spec.ContractVersion != "managed-network-v1" || gateway.Spec.Placement == nil {
		return true
	}
	selector, err := metav1.LabelSelectorAsSelector(&gateway.Spec.Placement.LocationSelector)
	return err != nil || selector.Empty()
}

func demandLocationGone(ctx context.Context, customer client.Client, gateway *connect.ConnectGateway, metro string) (bool, error) {
	if gateway.Spec.ContractVersion != "managed-network-v1" || gateway.Spec.Placement == nil {
		return true, nil
	}
	selector, err := metav1.LabelSelectorAsSelector(&gateway.Spec.Placement.LocationSelector)
	if err != nil || selector.Empty() {
		return true, nil
	}
	location := object(schema.GroupVersionKind{Group: "locations.miloapis.com", Version: "v1alpha1", Kind: "Location"}, "", metro)
	if err := customer.Get(ctx, client.ObjectKeyFromObject(location), location); err != nil {
		return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
	}
	topology, _, err := unstructured.NestedStringMap(location.Object, "spec", "topology")
	if err != nil {
		return false, err
	}
	return location.GetDeletionTimestamp() != nil || !selector.Matches(labels.Set(topology)), nil
}

func (s *Service) Start(ctx context.Context) error {
	changed := make(chan struct{}, 1)
	if s.Demand != nil {
		if hub, ok := s.Demand.Karmada.(client.WithWatch); ok {
			go watchPresence(ctx, hub, changed)
		}
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if err := s.Sweep(ctx); err != nil {
			log.FromContext(ctx).Error(err, "managed endpoint sweep")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case <-changed:
		}
	}
}

func (s *Service) NeedLeaderElection() bool { return true }
