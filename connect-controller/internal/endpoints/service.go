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
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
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
	// ServingCertificateNamespace, when set, is the cell namespace the
	// request's certificate Secret is read from instead of CellNamespace. It
	// comes from the agent's flag, not from the configuration file.
	ServingCertificateNamespace string `json:"-"`
}

// secretNamespace is the cell namespace holding the certificate Secrets.
func (c Capacity) secretNamespace() string {
	if c.ServingCertificateNamespace != "" {
		return c.ServingCertificateNamespace
	}
	return CellNamespace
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
	// ProjectMetadata, when set, answers whether a customer Project is alive
	// from the controller's cache of Project metadata, which already wakes
	// the endpoints of a Project that is going away. Nil reads through Root.
	ProjectMetadata client.Reader
	Customer        func(context.Context, string) (client.Client, error)
	Namespace       string
	Domain          string
	Capacity        []Capacity
	Provision       bool
	// Workers is how many endpoints the controller reconciles at once;
	// DefaultWorkers when zero.
	Workers    int
	tracker    demandTracker
	keyRetries keyRetries
	keyPending keyPending
	// unscheduled holds the endpoints whose request Karmada found no cluster
	// for, as their last sync saw them. The gauge is its size, so any worker
	// may update it.
	unscheduled unscheduledSet
	// causes tells why each endpoint reconcile started.
	causes reconcileCauses
	// failures paces the retry of endpoints whose last sync failed.
	failures syncFailures
	// unwatched paces the rechecks of endpoints waiting on something no
	// watch covers.
	unwatched unwatchedWaits
	// quotaWaits paces the rechecks of endpoints waiting for quota.
	quotaWaits unwatchedWaits
	// gatewayLocks serializes the key sync of the endpoints of one gateway,
	// which share its address claims.
	gatewayLocks keyedMutex
	// kicks carries wakeups from outside the controller's watches, such as a
	// change to a customer gateway, to its queue. Nil outside the controller.
	kicks chan event.GenericEvent
	// kickBacklog holds the wakes the kicks channel had no room for.
	kickBacklog kickPending
	// sources are what the controller watches; see SetupWithManager.
	sources Sources
	// registered names the sources Watches built, for tests of the wiring.
	registered []string

	// AuthorizedKeys returns the Connector keys the customer project
	// authorizes on a demand endpoint; nil disables key delivery.
	AuthorizedKeys func(context.Context, client.Client, *connect.ConnectEndpoint) (DesiredKeys, error)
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

// ResolverKeyPrefix starts the keys of an endpoint in the resolver
// hold-down table. It carries the endpoint's namespace, so ending one
// endpoint's entries never reaches a same-named endpoint in another namespace.
func ResolverKeyPrefix(endpoint *connect.ConnectEndpoint) string {
	return endpoint.Namespace + "/" + endpoint.Name + "/"
}

func (s *Service) Sync(ctx context.Context, customer client.Client, projectName string, gateway *connect.ConnectGateway, locations map[string]string) error {
	// The endpoint controller does not watch the customer project, so the
	// gateway's reconcile wakes its endpoints (see KickGateway) when it changed
	// something, the gateway is deleting or the reconcile failed. Sync does not
	// wake them itself: the endpoints it writes reach the controller through
	// its watch, and a Sync that changes nothing has nothing to announce.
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
		if !inMode(endpoint, s.Demand != nil) {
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
		before := placement.Status.DeepCopy()
		condition := metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse, Reason: "EndpointPending", Message: "waiting for managed endpoint", ObservedGeneration: placement.Generation}
		placement.Status.AssignmentRef = ""
		placement.Status.Hostname = ""
		placement.Status.Metro = locations[placement.Spec.LocationRef]
		if fenced[placement.Status.Metro] {
			condition.Reason = ReasonHostnameRetired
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
				// finding no fit cluster for its request means no eligible
				// gateway cluster is available for the Location. A failed read is "not known": the
				// placement stays pending and the loop goes on.
				if !bindingsRead {
					bindingsRead = true
					bindings, _ = s.requestBindings(ctx)
				}
				if s.Demand.requestUnscheduled(endpoint, bindings) {
					condition.Reason = ReasonLocationNotServed
					condition.Message = locationNotServedMessage
				}
			}
		}
		// The steps say which part of becoming Ready the placement is on.
		// They are read from the endpoint and from the certificate request
		// and address records its steps create, all of which the gateway
		// controller watches.
		var steps []metav1.Condition
		if endpoint != nil && s.Demand != nil {
			sources := s.Demand.readStepSources(ctx, endpoint)
			sources.unscheduled = condition.Reason == ReasonLocationNotServed
			steps = placementSteps(endpoint, sources, s.now(), s.Reconciler.ExpiryMargin, placement.Generation)
		}
		placement.Status.ObservedGeneration = placement.Generation
		meta.SetStatusCondition(&placement.Status.Conditions, condition)
		setPlacementSteps(placement, steps, s.now())
		// A status that is already what Sync computed is not written, so a
		// Sync that changes nothing is not a change.
		if equality.Semantic.DeepEqual(before, &placement.Status) {
			continue
		}
		if err := customer.Status().Update(ctx, placement); err != nil {
			return err
		}
		observeStepDurations(before.Conditions, placement.Status.Conditions)
	}
	return nil
}

// requestBindings lists the runtime namespace's ResourceBindings from the hub
// cache. False means the read failed and scheduling is not known.
func (s *Service) requestBindings(ctx context.Context) ([]bindingapi.ResourceBinding, bool) {
	items, err := s.Demand.listBindings(ctx, false)
	if err != nil {
		log.FromContext(ctx).V(1).Info("gateway request scheduling unavailable", "reason", err.Error())
		return nil, false
	}
	return items, true
}

// Sweep reconciles every endpoint once, in name order, on the calling
// goroutine. The controller does not use it: it reconciles each endpoint when
// something the endpoint depends on changes. Sweep is for callers that need
// one deterministic pass, and must not run while the controller does.
func (s *Service) Sweep(ctx context.Context) error {
	listedAt := time.Now()
	var endpoints connect.ConnectEndpointList
	if err := s.Reconciler.Project.List(ctx, &endpoints, client.InNamespace(s.Namespace)); err != nil {
		return err
	}
	sort.Slice(endpoints.Items, func(left, right int) bool { return endpoints.Items[left].Name < endpoints.Items[right].Name })
	names := map[string]bool{}
	for index := range endpoints.Items {
		names[endpoints.Items[index].Name] = true
	}
	s.unscheduled.retain(names, listedAt)
	for index := range endpoints.Items {
		if _, err := s.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&endpoints.Items[index])}); err != nil {
			return err
		}
	}
	return nil
}

// Reconcile advances one endpoint. The controller calls it for an endpoint
// at a time, so one endpoint is never reconciled by two workers at once. It
// returns the earliest time the endpoint needs to run again for a wait it
// knows the end of; any other change reaches it through a watch.
func (s *Service) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	ctx, wake := withWakeup(ctx)
	started := time.Now()
	endpointReconciles.WithLabelValues(s.causes.start(req.Name, started)).Inc()
	failed, retry := s.reconcileEndpoint(ctx, req.NamespacedName)
	after := wake.earliest()
	cause := reconcileCauseWake
	if failed {
		if backoff := s.failures.fail(req.Name); after == 0 || backoff < after {
			after, cause = backoff, reconcileCauseRetry
		}
	} else {
		s.failures.reset(req.Name)
	}
	if wake.waitsUnwatched() {
		if backoff := s.unwatched.next(req.Name, waitRecheck); after == 0 || backoff < after {
			after, cause = backoff, reconcileCauseRetry
		}
	} else {
		s.unwatched.reset(req.Name)
	}
	if wake.waitsQuota() {
		if backoff := s.quotaWaits.next(req.Name, quotaRecheck); after == 0 || backoff < after {
			after, cause = backoff, reconcileCauseRetry
		}
	} else {
		s.quotaWaits.reset(req.Name)
	}
	if retry > 0 && (after == 0 || retry < after) {
		after, cause = retry, reconcileCauseWake
	}
	s.causes.finish(req.Name, started, after, cause)
	return reconcile.Result{RequeueAfter: after}, nil
}

// legacyRecheck is how often an endpoint of the legacy managed mode is
// reconciled: its Ready needs a verification no older than ten seconds.
const legacyRecheck = 2 * time.Second

// reconcileEndpoint is the body Sweep ran for each endpoint. It reports
// whether a step failed, which retries the endpoint with backoff, and a fixed
// recheck interval.
func (s *Service) reconcileEndpoint(ctx context.Context, key client.ObjectKey) (failed bool, retry time.Duration) {
	// Read the endpoint from the API, not a cache: this reconcile writes it
	// back, and a cached copy that has not seen the previous reconcile's
	// writes would conflict.
	endpoint := &connect.ConnectEndpoint{}
	if err := s.Reconciler.Project.Get(ctx, key, endpoint); err != nil {
		if apierrors.IsNotFound(err) {
			s.unscheduled.set(key.Name, false)
			return false, 0
		}
		s.step(ctx, &failed, "read", err, "read endpoint", "endpoint", key.Name)
		return failed, 0
	}
	demand := s.Demand != nil
	if !inMode(endpoint, demand) {
		return false, 0
	}
	if endpoint.Spec.Lifecycle != "Active" {
		s.unscheduled.set(endpoint.Name, false)
	}
	if endpoint.Spec.Lifecycle == "Retired" {
		return false, 0
	}
	if endpoint.Spec.Lifecycle == "Active" {
		gone, err := s.ownerGone(ctx, endpoint)
		if err != nil {
			s.step(ctx, &failed, "owner", err, "check endpoint owner", "endpoint", endpoint.Name)
			if demand {
				return failed, 0
			}
		} else if gone {
			endpoint.Spec.Lifecycle = "Deleting"
			if err := s.Reconciler.Project.Update(ctx, endpoint); err != nil {
				s.step(ctx, &failed, "owner", err, "end endpoint", "endpoint", endpoint.Name)
				return failed, 0
			}
		}
	}
	if demand {
		return s.reconcileDemand(ctx, endpoint), 0
	}
	if endpoint.Spec.Assignment.Cell == "" && endpoint.Spec.Lifecycle == "Active" {
		return false, 0
	}
	if err := s.Reconciler.Reconcile(ctx, client.ObjectKeyFromObject(endpoint)); err != nil {
		log.FromContext(ctx).V(1).Info("managed endpoint pending", "endpoint", endpoint.Name, "reason", err.Error())
	}
	return false, legacyRecheck
}

// reconcileDemand runs the demand-mode steps in order and reports whether any
// failed. A failed step does not stop the later ones.
func (s *Service) reconcileDemand(ctx context.Context, endpoint *connect.ConnectEndpoint) (failed bool) {
	if endpoint.Spec.Lifecycle == "Deleting" {
		// A withdrawn gateway Location revokes its keys at once, before the
		// endpoint drains.
		_, err := s.Demand.removeAuthorizedKeys(ctx, endpoint, nil)
		s.step(ctx, &failed, "revoke", err, "revoke authorized keys", "endpoint", endpoint.Name)
		if s.PresenceNetworks != nil {
			s.step(ctx, &failed, "presence", s.removePresence(ctx, endpoint), "withdraw network presence", "endpoint", endpoint.Name)
		}
	}
	s.step(ctx, &failed, "sync", s.syncDemandEndpoint(ctx, endpoint), "sync gateway demand", "endpoint", endpoint.Name)
	if s.AuthorizedKeys != nil && endpoint.Spec.Lifecycle == "Active" {
		s.step(ctx, &failed, "keys", s.syncAuthorizedKeys(ctx, endpoint), "reconcile authorized keys", "endpoint", endpoint.Name)
	}
	if s.PresenceNetworks != nil && endpoint.Spec.Lifecycle == "Active" {
		if err := s.syncPresence(ctx, endpoint); err != nil {
			s.step(ctx, &failed, "presence", err, "reconcile network presence", "endpoint", endpoint.Name)
			if statusErr := s.presenceCondition(ctx, endpoint, false, presenceErrorReason(endpoint, err)); statusErr != nil {
				log.FromContext(ctx).Error(statusErr, "mark network presence unverified")
			}
		}
	}
	return failed
}

// presenceErrorReason is the NetworkPresenceReady reason for an error of
// syncPresence. With no capacity only the removal waits, and that is why.
func presenceErrorReason(endpoint *connect.ConnectEndpoint, err error) string {
	if isWaiting(err) && !CanServe(endpoint) {
		return ReasonCapacityPending
	}
	return "PresenceUnverified"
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
			s.Demand.scheduleRetries.reset(endpoint.Name)
		}
		return nil
	default:
		return s.Demand.syncDemand(ctx, endpoint)
	}
}

// projectAlive reports whether the cache holds the endpoint's customer Project,
// not deleting, with the UID the endpoint was reserved for. Only that answer is
// trusted from the cache: an endpoint ends when its Project is absent, deleting
// or another incarnation, and a cache a moment behind a Project's creation
// would say so too, so every other answer is confirmed on the API server.
func (s *Service) projectAlive(ctx context.Context, endpoint *connect.ConnectEndpoint) bool {
	if s.ProjectMetadata == nil || endpoint.Spec.CustomerProjectUID == "" {
		return false
	}
	project := metadataOf(projectGVK)
	if err := s.ProjectMetadata.Get(ctx, client.ObjectKey{Name: endpoint.Spec.CustomerProject}, project); err != nil {
		return false
	}
	return string(project.GetUID()) == endpoint.Spec.CustomerProjectUID && project.GetDeletionTimestamp().IsZero()
}

func (s *Service) ownerGone(ctx context.Context, endpoint *connect.ConnectEndpoint) (bool, error) {
	if !s.projectAlive(ctx, endpoint) {
		// Live read: see projectAlive.
		project := object(projectGVK, "", endpoint.Spec.CustomerProject)
		if err := s.Root.Get(ctx, client.ObjectKeyFromObject(project), project); err != nil {
			return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
		}
		if string(project.GetUID()) != endpoint.Spec.CustomerProjectUID || !project.GetDeletionTimestamp().IsZero() {
			return true, nil
		}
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
		if now.Sub(since) < LocationHold {
			requeueIn(ctx, LocationHold-now.Sub(since))
		}
		return now.Sub(since) >= LocationHold, nil
	}
	requeueIn(ctx, LocationHold)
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
