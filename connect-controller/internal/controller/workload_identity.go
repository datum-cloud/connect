package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	mcbuilder "sigs.k8s.io/multicluster-runtime/pkg/builder"
	mcmanager "sigs.k8s.io/multicluster-runtime/pkg/manager"
	"sigs.k8s.io/multicluster-runtime/pkg/multicluster"
	mcreconcile "sigs.k8s.io/multicluster-runtime/pkg/reconcile"

	"go.miloapis.com/milo/pkg/downstreamclient"

	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"go.datum.net/connect-controller/internal/workloadidentity"
)

// WorkloadIdentityResync is how often a network's delivery is checked again.
// Issuers and network rules are watched, so a change to one reaches the hub at
// once; placements and endpoints are read, not watched, so it bounds how long
// a change to them takes to reach the hub. It also backs up those watches.
const WorkloadIdentityResync = 30 * time.Second

// WorkloadIdentityPendingRecheck is how soon a gateway's network is first
// checked again while its addresses are being bound or a Location is applying
// its settings, neither of which is watched. The wait then grows with the time
// spent waiting, up to WorkloadIdentityResync.
const WorkloadIdentityPendingRecheck = 3 * time.Second

// WorkloadIdentityWithdrawAfter is how long a Location must stay without an
// endpoint serving a network before the sweep revokes that network's settings
// there, as the demand path withdraws an endpoint's records only once it has
// stayed unserved this long. A placement briefly not Ready, or a pass that
// briefly finds no endpoint, ends no session.
const WorkloadIdentityWithdrawAfter = 2 * time.Minute

var (
	workloadIdentityIssuerGVK = schema.GroupVersionKind{Group: "iam.miloapis.com", Version: "v1alpha1",
		Kind: "WorkloadIdentityIssuer"}
	workloadIdentityIssuerListGVK = workloadIdentityIssuerGVK.GroupVersion().WithKind("WorkloadIdentityIssuerList")
	networkRuleListGVK            = workloadidentity.NetworkRuleGVK.GroupVersion().WithKind("NetworkAccessRuleList")
	networkGVK                    = schema.GroupVersionKind{Group: "networking.datumapis.com", Version: "v1alpha", Kind: "Network"}
	projectGVK                    = schema.GroupVersionKind{Group: "resourcemanager.miloapis.com", Version: "v1alpha1", Kind: "Project"}
)

// +kubebuilder:rbac:groups=iam.miloapis.com,resources=workloadidentityissuers,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.datumapis.com,resources=networkaccessrules,verbs=get;list;watch
// +kubebuilder:rbac:groups=networking.datumapis.com,resources=networkaccessrules/status,verbs=get;update;patch

// WorkloadIdentityRenderer delivers each network's workload identity settings
// to the Galactic cells that serve it: for every network a project's managed
// gateways serve, one NetworkWorkloadIdentity on the Karmada hub per Location
// where those gateways are placed and have an active endpoint. A network's
// settings admit the workloads its network rules name, and no others. It is the
// only judge of those rules, and reports on each one's Accepted condition.
type WorkloadIdentityRenderer struct {
	mgr mcmanager.Manager
	// Root reads Projects from Milo's root, for their suspension and to tell
	// a deleted project from an unreachable one. SetupWithManager requires it.
	Root client.Client
	// ProjectClient returns a project's client for a sweep; nil means the
	// manager's cluster of that name.
	ProjectClient func(ctx context.Context, project string) (client.Client, error)
	// Service reads the service project's endpoint reservations, through
	// Service.Reconciler.Project in Service.Namespace.
	Service *endpoints.Service
	// Reservations returns the endpoint reservations of a gateway, by its UID,
	// from a cache, and false when that isn't ready. They are then read from
	// Service, whose client the endpoints of connectors share and which lists
	// every project's. Nil means always.
	Reservations func(ctx context.Context, gatewayUID string) ([]connectv1alpha1.ConnectEndpoint, bool)
	// Hub is the Karmada hub, which Writer writes.
	Hub    client.Client
	Writer *workloadidentity.Writer
	// HubNames, when set, tells Writer which objects on the hub deliver a
	// network, so that a check needn't list them all.
	HubNames *HubNames
	// Locations are the Locations settings may be delivered to; nil means every
	// one. A Location taken off the list is withdrawn from, as one no longer
	// served.
	Locations map[string]bool
	// MaxKeyAge is how old an issuer's fetched keys may grow before its rules
	// stop counting; zero means workloadidentity.DefaultMaxKeyAge. It must be
	// longer than the issuer controller keeps keys it can't fetch.
	MaxKeyAge time.Duration
	Now       func() time.Time

	// unserved holds, by object name, when the sweep first found an object's
	// Location without an endpoint serving its network, and that object's
	// UID. Only Sweep uses it, and Sweep never runs alongside itself. A pass
	// that can't judge the object, another object under the name, and a
	// restart, since it lives in memory, each start the hold over: a
	// revocation can come up to WorkloadIdentityWithdrawAfter later, never
	// sooner.
	unserved map[string]unservedSince

	// reported holds, by what it concerns, what was last logged as left out
	// of networks' settings, so each change is logged once (reportLeftOut).
	reportedMu sync.Mutex
	reported   map[string]string
	// pendingSince is when each gateway that is waiting (recheckAfter) began to.
	pendingSince map[string]time.Time

	// queue is where the sweep queues a check of a gateway (wake).
	queueMu sync.Mutex
	queue   interface{ Add(mcreconcile.Request) }

	// strayRules is when each project's rules on networks no gateway serves were
	// last reported on in full (reportStrayRules).
	strayRulesMu sync.Mutex
	strayRules   map[string]time.Time
	// unwritten holds each network, by project, namespace and name, whose rules
	// one pass had more to write about than it may (maxRuleWrites).
	unwritten map[string]bool
	// unrecorded holds, by network as unwritten does, the rules found in a
	// conflict that wasn't on record when the last pass began, by UID, with the
	// generation judged. There may have been too many to write, or a write may
	// have failed, so each pass takes them as recorded, and none gets in because
	// its rivals went first. It lives in memory: a restart goes by what is on
	// record.
	unrecorded map[string]map[types.UID]int64

	// strays are the stray address claims found, by project and network
	// (releaseStrays). They live in memory, as unserved does.
	straysMu sync.Mutex
	strays   map[string]strayAddresses
}

// SetupWithManager registers the renderer for every project's gateways, and
// a sweep every WorkloadIdentityResync that revokes what is no longer served.
func (r *WorkloadIdentityRenderer) SetupWithManager(mgr mcmanager.Manager) error {
	if r.Root == nil {
		return errors.New("the workload identity renderer needs Milo's root client: without it a suspended " +
			"project's settings stay, and a deleted project's are never revoked")
	}
	r.mgr = mgr
	if r.ProjectClient == nil {
		r.ProjectClient = func(ctx context.Context, project string) (client.Client, error) {
			cluster, err := mgr.GetCluster(ctx, multicluster.ClusterName(project))
			if err != nil {
				return nil, err
			}
			return cluster.GetClient(), nil
		}
	}
	if err := mgr.GetLocalManager().Add(manager.RunnableFunc(func(ctx context.Context) error {
		ticker := time.NewTicker(WorkloadIdentityResync)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				if err := r.Sweep(ctx); err != nil {
					log.FromContext(ctx).Error(err, "workload identity sweep")
				}
			}
		}
	})); err != nil {
		return err
	}
	if r.HubNames != nil {
		if err := r.HubNames.addTo(mgr.GetLocalManager()); err != nil {
			return err
		}
		r.Writer.Names = r.HubNames.Names
	}
	built, err := mcbuilder.ControllerManagedBy(mgr).Named("workload-identity-renderer").
		For(&connectv1alpha1.ConnectGateway{}).
		WatchesRawSource(source.TypedFunc[mcreconcile.Request](func(_ context.Context,
			queue workqueue.TypedRateLimitingInterface[mcreconcile.Request]) error {
			r.queueMu.Lock()
			defer r.queueMu.Unlock()
			r.queue = queue
			return nil
		})).Build(r)
	if err != nil {
		return err
	}
	// A change to an issuer or a network rule reaches its project's gateways
	// at once. The watches are lenient: a project whose control plane doesn't
	// serve either kind is left to the resync.
	rules := networkRuleInputWatch()
	rules.changed = r.strayRulesChanged
	for _, watch := range []inputWatch{issuerInputWatch(), rules} {
		if err := built.MultiClusterWatch(watch.multicluster()); err != nil {
			return err
		}
	}
	return deletedNetworks{r}.setup(mgr)
}

// issuerInputWatch maps a change to any of a project's issuers to every
// gateway in that project: issuers are project-wide, and any network's rules
// may name one.
func issuerInputWatch() inputWatch {
	return inputWatch{name: "issuer", obj: unstructuredOf(workloadIdentityIssuerGVK), handler: projectGateways}
}

// networkRuleInputWatch maps a change to any of a project's network rules to
// every gateway in that project, as issuers are mapped. A change to a rule's
// status isn't one: only this renderer makes them.
func networkRuleInputWatch() inputWatch {
	return inputWatch{name: "network rule", obj: unstructuredOf(workloadidentity.NetworkRuleGVK),
		handler: projectGateways, predicates: []predicate.Predicate{predicate.GenerationChangedPredicate{}}}
}

// projectGateways returns a request for every gateway in the project reader
// reads.
func projectGateways(ctx context.Context, reader client.Reader, _ client.Object) []reconcile.Request {
	var gateways connectv1alpha1.ConnectGatewayList
	if err := reader.List(ctx, &gateways); err != nil {
		logMappingError(ctx, err, "gateways")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(gateways.Items))
	for i := range gateways.Items {
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{
			Namespace: gateways.Items[i].Namespace, Name: gateways.Items[i].Name}})
	}
	return requests
}

// Reconcile delivers the network of one gateway.
func (r *WorkloadIdentityRenderer) Reconcile(ctx context.Context, req mcreconcile.Request) (ctrl.Result, error) {
	cluster, err := r.mgr.GetCluster(ctx, req.ClusterName)
	if err != nil {
		return ctrl.Result{}, err
	}
	gateway := &connectv1alpha1.ConnectGateway{}
	key := string(req.ClusterName) + "/" + req.String()
	if err := cluster.GetClient().Get(ctx, req.NamespacedName, gateway); err != nil {
		if apierrors.IsNotFound(err) {
			r.recheckAfter(key, false) // it no longer waits for anything
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	pending, unwritten, err := r.serve(ctx, string(req.ClusterName), cluster.GetClient(), gateway)
	if err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: r.nextCheck(key, pending, unwritten)}, nil
}

// nextCheck is how long until key's gateway is checked again: as recheckAfter
// says, or soon each time while rules are left to report on, since every check gets
// further with those.
func (r *WorkloadIdentityRenderer) nextCheck(key string, pending, unwritten bool) time.Duration {
	after := r.recheckAfter(key, pending)
	if unwritten {
		return min(after, WorkloadIdentityPendingRecheck)
	}
	return after
}

// recheckAfter is how long until key's gateway is checked again: soon at first
// while it is pending, then less and less often, as it has waited that long.
func (r *WorkloadIdentityRenderer) recheckAfter(key string, pending bool) time.Duration {
	r.reportedMu.Lock()
	defer r.reportedMu.Unlock()
	if !pending {
		delete(r.pendingSince, key)
		return WorkloadIdentityResync
	}
	since, waiting := r.pendingSince[key]
	if !waiting {
		if r.pendingSince == nil {
			r.pendingSince = map[string]time.Time{}
		}
		since = r.Now()
		r.pendingSince[key] = since
	}
	return min(max(r.Now().Sub(since), WorkloadIdentityPendingRecheck), WorkloadIdentityResync)
}

// serve delivers gateway's network, and reports on the gateway's placements
// and on the project's rules, through c, the project's client. It returns
// whether a Location is about to change: its addresses are being bound, or it
// is applying the settings. It also returns whether rules are left to report on
// (maxRuleWrites).
func (r *WorkloadIdentityRenderer) serve(ctx context.Context, project string, c client.Client,
	gateway *connectv1alpha1.ConnectGateway) (pending, unwritten bool, _ error) {
	delivery := map[string]workloadDelivery{}
	var err error
	if gateway.Spec.NetworkRef != "" && servesWorkloads(gateway) {
		delivery, err = r.Deliver(ctx, project, c, gateway.Namespace, gateway.Spec.NetworkRef)
		unwritten = r.rulesUnwritten(networkKey(project, gateway.Namespace, gateway.Spec.NetworkRef))
	}
	if delivery != nil {
		var reportErr error
		pending, reportErr = r.reportPlacements(ctx, c, gateway, delivery)
		err = errors.Join(err, reportErr)
	}
	strays, strayErr := r.reportStrayRules(ctx, project, c)
	return pending, unwritten || strays, errors.Join(err, strayErr)
}

// networkKey names a project's network, for what is remembered by network.
func networkKey(project, namespace, network string) string {
	return project + "/" + namespace + "/" + network
}

// rulesUnwritten reports whether the last pass over a network, by networkKey,
// left rules to report on.
func (r *WorkloadIdentityRenderer) rulesUnwritten(key string) bool {
	r.strayRulesMu.Lock()
	defer r.strayRulesMu.Unlock()
	return r.unwritten[key]
}

// setRulesUnwritten records whether a pass over a network, by networkKey, left
// rules to report on.
func (r *WorkloadIdentityRenderer) setRulesUnwritten(key string, unwritten bool) {
	r.strayRulesMu.Lock()
	defer r.strayRulesMu.Unlock()
	if !unwritten {
		delete(r.unwritten, key)
		return
	}
	if r.unwritten == nil {
		r.unwritten = map[string]bool{}
	}
	r.unwritten[key] = true
}

// unrecordedConflicts returns a copy of the conflicts of a network, by
// networkKey, that may not be on record.
func (r *WorkloadIdentityRenderer) unrecordedConflicts(key string) map[types.UID]int64 {
	r.strayRulesMu.Lock()
	defer r.strayRulesMu.Unlock()
	if conflicts := r.unrecorded[key]; conflicts != nil {
		return maps.Clone(conflicts)
	}
	return map[types.UID]int64{}
}

// setUnrecordedConflicts replaces what unrecordedConflicts returns.
func (r *WorkloadIdentityRenderer) setUnrecordedConflicts(key string, conflicts map[types.UID]int64) {
	r.strayRulesMu.Lock()
	defer r.strayRulesMu.Unlock()
	if len(conflicts) == 0 {
		delete(r.unrecorded, key)
		return
	}
	if r.unrecorded == nil {
		r.unrecorded = map[string]map[types.UID]int64{}
	}
	r.unrecorded[key] = conflicts
}

// servesWorkloads reports whether gateway's network can admit workloads: only a
// managed gateway that isn't being deleted has endpoints on Galactic's cells.
func servesWorkloads(gateway *connectv1alpha1.ConnectGateway) bool {
	return gateway.UID != "" && gateway.DeletionTimestamp.IsZero() &&
		effectiveGatewayContract(gateway.Spec) == managedGatewayContract
}

// workloadDelivery is what became of a network's settings at one Location.
type workloadDelivery struct {
	target workloadidentity.Target
	// programmed says the Location applies the settings; reason and detail say
	// why not.
	programmed     bool
	reason, detail string
	// held says that isn't known: the network's addresses couldn't be read, so
	// what the Location has was only reduced.
	held bool
}

// Why a placement's WorkloadIdentityProgrammed condition has its status.
const (
	workloadsProgrammed       = "Programmed"
	workloadsNoAcceptedRule   = "NoAcceptedRule"
	workloadsAddressesPending = "AddressesPending"
	workloadsNotApplied       = "NotApplied"
)

// Deliver writes one network's settings to the hub, through c, the project's
// client: one object per Location where it admits anyone. A Location where the
// network's addresses aren't claimed yet is left undelivered. It then reports
// on each of the network's rules, and returns what became of the settings at
// each Location a gateway serves, or nil when that isn't known.
//
// Where the settings can't be delivered in full, because something they come
// from can't be read or no ready placement is at the Location, what is
// delivered is only reduced, by whatever can be read, and stays otherwise.
func (r *WorkloadIdentityRenderer) Deliver(ctx context.Context, project string, c client.Client,
	namespace, network string) (map[string]workloadDelivery, error) {
	logger, key := log.FromContext(ctx).WithValues("network", network), "network/"+project+"/"+namespace+"/"+network
	r.setRulesUnwritten(networkKey(project, namespace, network), false)
	plan, err := r.plan(ctx, project, c, namespace, network)
	var unread unreadError
	if errors.As(err, &unread) {
		r.reportHeld(logger, key, unread.Error())
		return nil, r.reduce(ctx, project, c, namespace, network)
	}
	if plan == nil {
		if err != nil {
			return nil, err
		}
		// The network is gone, and its rules name it by UID.
		r.setUnrecordedConflicts(networkKey(project, namespace, network), nil)
		return map[string]workloadDelivery{}, nil
	}
	r.reportHeld(logger, key, "")
	verdicts, errs := plan.verdicts, []error{err}
	delivery, written := map[string]workloadDelivery{}, map[string]bool{}
	if plan.reduceOnly {
		delivery = nil
	}
	for _, target := range plan.targets {
		result, err := r.Writer.Write(ctx, target)
		if err == nil {
			written[result.Name] = !result.Held
			delivery[target.Network.Location], err = r.delivered(ctx, target, result)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if result.Revoking {
			log.FromContext(ctx).Info("finishing the withdrawal of earlier settings first", "object", result.Name,
				"network", network, "location", target.Network.Location)
			continue
		}
		if result.Waiting {
			continue
		}
		if result.Written {
			log.FromContext(ctx).Info("workload identity settings delivered", "object", result.Name,
				"revision", result.Revision, "network", network, "location", target.Network.Location)
		}
		for i := range verdicts {
			if slices.Contains(result.LeftOut, workloadidentity.GatewayRuleName(verdicts[i].Name, verdicts[i].UID)) {
				verdicts[i].Compiled, verdicts[i].Reason = false, workloadidentity.RuleTooLarge
				verdicts[i].Detail = "the network's settings can't hold its issuer at " + target.Network.Location
			}
		}
	}
	// A withdrawal never waits for reports, which are slow to write.
	errs = append(errs, r.reduceTo(ctx, project, namespace, network, plan.allowed, written))
	unwritten, reportErr := r.reportRules(ctx, c, networkKey(project, namespace, network), verdicts, plan.rules)
	r.setRulesUnwritten(networkKey(project, namespace, network), unwritten)
	errs = append(errs, reportErr)
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return delivery, nil
}

// delivered says what became of target, which Write wrote with result.
func (r *WorkloadIdentityRenderer) delivered(ctx context.Context, target workloadidentity.Target,
	result workloadidentity.Result) (workloadDelivery, error) {
	delivery := workloadDelivery{target: target, held: result.Held}
	switch {
	case result.Held:
	case result.Revoking:
		delivery.reason = workloadsNotApplied
		delivery.detail = "earlier settings for a network of this name are being withdrawn first"
	case len(target.Issuers) == len(result.LeftOut):
		delivery.reason, delivery.detail = workloadsNoAcceptedRule, "no accepted rule lets a workload join the network"
	case result.Waiting || target.Unconfirmed:
		delivery.reason, delivery.detail = workloadsAddressesPending, "waiting for the network's workload addresses at the Location"
	default:
		applied, why, err := r.Writer.Applied(ctx, result.Name, result.Revision)
		if err != nil {
			return delivery, err
		}
		delivery.programmed, delivery.reason, delivery.detail = applied, workloadsNotApplied, why
	}
	if delivery.programmed {
		delivery.reason, delivery.detail = workloadsProgrammed, "workloads an accepted rule admits can join the network here"
	}
	return delivery, nil
}

// reportPlacements says on each of gateway's placements what a workload uses
// to join the network there, and whether it can. A placement with nothing
// delivered at its Location, one the gateway doesn't serve from or outside the
// renderer's Locations, says neither. It returns whether one is waiting, for
// addresses or for the Location.
func (r *WorkloadIdentityRenderer) reportPlacements(ctx context.Context, c client.Client,
	gateway *connectv1alpha1.ConnectGateway, delivery map[string]workloadDelivery) (bool, error) {
	var placements connectv1alpha1.ConnectGatewayPlacementList
	if err := c.List(ctx, &placements, client.InNamespace(gateway.Namespace),
		client.MatchingLabels{"connect.datum.net/gateway": gateway.Name}); err != nil {
		return false, err
	}
	pending := false
	var errs []error
	for i := range placements.Items {
		placement := &placements.Items[i]
		if !connectv1alpha1.OwnsPlacement(gateway, placement) || !placement.DeletionTimestamp.IsZero() {
			continue
		}
		before := placement.DeepCopy()
		at, served := delivery[placement.Status.Metro]
		if at.held {
			// It goes on saying what was last known.
			pending = true
			continue
		}
		if served && slices.Contains(at.target.Network.Hosts, placement.Status.Hostname) {
			placement.Status.WorkloadJoin = &connectv1alpha1.ConnectWorkloadJoin{
				Audience:    workloadidentity.Audience(placement.Status.Hostname, at.target.Network.ProjectUID),
				VPCSelector: endpoints.VPCRef{Namespace: at.target.VPCNamespace, Name: at.target.VPCName}.Selector(),
			}
			status := metav1.ConditionFalse
			if at.programmed {
				status = metav1.ConditionTrue
			}
			meta.SetStatusCondition(&placement.Status.Conditions, metav1.Condition{
				Type: connectv1alpha1.ConditionWorkloadIdentityProgrammed, Status: status, Reason: at.reason,
				Message: at.detail, ObservedGeneration: placement.Generation, LastTransitionTime: metav1.NewTime(r.Now())})
			pending = pending || at.reason == workloadsAddressesPending || at.reason == workloadsNotApplied
		} else {
			placement.Status.WorkloadJoin = nil
			meta.RemoveStatusCondition(&placement.Status.Conditions, connectv1alpha1.ConditionWorkloadIdentityProgrammed)
		}
		if equality.Semantic.DeepEqual(before.Status, placement.Status) {
			continue
		}
		err := c.Status().Patch(ctx, placement, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
		if !apierrors.IsConflict(err) && !apierrors.IsNotFound(err) {
			// A conflict is another writer of the status: the next pass reports again.
			errs = append(errs, err)
		}
	}
	return pending, errors.Join(errs...)
}

// freshness is how old an issuer's fetched keys may be now.
func (r *WorkloadIdentityRenderer) freshness() workloadidentity.Freshness {
	return workloadidentity.Freshness{Now: r.Now(), MaxAge: cmp.Or(r.MaxKeyAge, workloadidentity.DefaultMaxKeyAge)}
}

// unreadError is a failure to read a network or its rules, which says nothing
// about either.
type unreadError struct{ error }

// reduce withdraws from the network's delivered settings what its rules, its
// project's issuers, or its suspension, no longer allow, for a pass that couldn't
// read the network or its rules. Each is read on its own: one that can't be read
// withdraws nothing, and holds back nothing. Nothing about the network is held
// against a rule.
func (r *WorkloadIdentityRenderer) reduce(ctx context.Context, project string, c client.Client, namespace,
	network string) error {
	suspended, suspendedErr := r.suspended(ctx, project)
	if suspended {
		// Whatever its issuers say, which then needn't be readable.
		return r.reduceTo(ctx, project, namespace, network, workloadidentity.Allowed{}, nil)
	}
	var allowed workloadidentity.Allowed
	var issuers, rules unstructured.UnstructuredList
	issuers.SetGroupVersionKind(workloadIdentityIssuerListGVK)
	issuersErr := c.List(ctx, &issuers)
	if issuersErr != nil {
		allowed.IssuersUnread = true
	} else {
		allowed.Issuers, _ = workloadidentity.Select(issuers.Items, false, r.freshness())
	}
	rules.SetGroupVersionKind(networkRuleListGVK)
	if err := c.List(ctx, &rules, client.InNamespace(namespace)); err != nil {
		// Deliver has reported that the network or its rules can't be read.
		allowed.RulesUnread = true
	} else {
		held := workloadidentity.HoldRules(rules.Items, r.unrecordedConflicts(networkKey(project, namespace, network)))
		allowed.Rules = workloadidentity.AdmittingRules(held,
			workloadidentity.NetworkIdentity{Namespace: namespace, Name: network}, false)
	}
	return errors.Join(suspendedErr, issuersErr, r.reduceTo(ctx, project, namespace, network, allowed, nil))
}

// reduceTo withdraws from the network's delivered settings, but for the
// objects just written, all that allowed doesn't allow, and adds nothing.
func (r *WorkloadIdentityRenderer) reduceTo(ctx context.Context, project, namespace, network string,
	allowed workloadidentity.Allowed, written map[string]bool) error {
	reduced, err := r.Writer.Reduce(ctx, project, namespace, network, allowed, written)
	if len(reduced) > 0 {
		log.FromContext(ctx).Info("withdrew what the project no longer allows, where the network can't be delivered in full",
			"network", network, "objects", reduced)
	}
	return err
}

// maxRuleWrites is how many rules' statuses one pass writes. The project's
// client is slow, and every project waits for a pass to end, so a project with
// many new rules is reported on over several.
const maxRuleWrites = 20

// reportRules writes each verdict on the rules of network, by networkKey, as its
// rule's Accepted condition, for the generation judged, when that changes it.
// listed are the rules as the pass read them: one that changed since is read
// again only when the write finds out. It returns whether verdicts are left for
// the next pass. A conflict not on record would let the rule in once its rivals
// are gone, so those are written first, and remembered until a pass finds them on
// record.
func (r *WorkloadIdentityRenderer) reportRules(ctx context.Context, c client.Client, network string,
	verdicts []workloadidentity.RuleVerdict, listed []unstructured.Unstructured) (unwritten bool, _ error) {
	rules := make(map[types.UID]*unstructured.Unstructured, len(listed))
	for i := range listed {
		rules[listed[i].GetUID()] = &listed[i]
	}
	unrecorded := r.unrecordedConflicts(network)
	for _, v := range verdicts {
		if v.Reason == workloadidentity.RuleConflicting {
			unrecorded[v.UID] = v.Generation
		}
	}
	maps.DeleteFunc(unrecorded, func(uid types.UID, generation int64) bool {
		rule := rules[uid]
		return rule == nil || rule.GetGeneration() != generation || workloadidentity.Held(rule)
	})
	defer func() { r.setUnrecordedConflicts(network, unrecorded) }()
	verdicts = slices.Clone(verdicts)
	slices.SortStableFunc(verdicts, func(a, b workloadidentity.RuleVerdict) int {
		_, first := unrecorded[a.UID]
		_, second := unrecorded[b.UID]
		switch {
		case first == second:
			return 0
		case first:
			return -1
		}
		return 1
	})
	var errs []error
	writes := 0
	for _, v := range verdicts {
		rule := rules[v.UID]
		if v.Reason == workloadidentity.RuleDeleting || v.Reason == workloadidentity.RuleChangedDuringRead ||
			rule == nil || rule.GetGeneration() != v.Generation {
			continue
		}
		if writes == maxRuleWrites {
			return true, errors.Join(errs...)
		}
		wrote, err := r.reportRule(ctx, c, rule, v)
		if wrote {
			writes++
		}
		errs = append(errs, err)
	}
	return false, errors.Join(errs...)
}

// maxStatusWrites is how often one pass tries to write a rule's status while
// others change the rule's metadata.
const maxStatusWrites = 4

// reportRule writes v as rule's Accepted condition, when that changes it. A
// write another change got ahead of is tried again on the rule as it is now,
// unless that is another rule or generation, which the next pass judges. One
// that never gets through is an error, so the pass is: a conflict not on
// record would let the rule in once its rival is gone. It returns whether it
// tried to write at all.
func (r *WorkloadIdentityRenderer) reportRule(ctx context.Context, c client.Client, rule *unstructured.Unstructured,
	v workloadidentity.RuleVerdict) (wrote bool, _ error) {
	uid, generation := rule.GetUID(), rule.GetGeneration()
	for range maxStatusWrites {
		if workloadidentity.Held(rule) && v.Reason != workloadidentity.RuleConflicting {
			// Another writer, as while a new leader takes over, recorded a conflict
			// this pass didn't see: v is older, and would forget it.
			return wrote, nil
		}
		tried, err := r.writeAccepted(ctx, c, rule, v)
		wrote = wrote || tried
		if !apierrors.IsConflict(err) {
			return wrote, client.IgnoreNotFound(err)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(rule), rule); err != nil {
			return wrote, client.IgnoreNotFound(err)
		}
		if rule.GetUID() != uid || rule.GetGeneration() != generation {
			return wrote, nil
		}
	}
	return wrote, fmt.Errorf("rule %s: its status couldn't be written: the rule kept changing", rule.GetName())
}

// writeAccepted writes v as rule's Accepted condition, and returns whether that
// changes it, so that a write was tried.
func (r *WorkloadIdentityRenderer) writeAccepted(ctx context.Context, c client.Client, rule *unstructured.Unstructured,
	v workloadidentity.RuleVerdict) (bool, error) {
	var status struct {
		Conditions []metav1.Condition `json:"conditions,omitempty"`
	}
	if raw, found := rule.Object["status"].(map[string]any); found {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &status); err != nil {
			return false, fmt.Errorf("rule %s: its status: %w", rule.GetName(), err)
		}
	}
	accepted := metav1.Condition{Type: workloadidentity.RuleAccepted, Status: metav1.ConditionFalse, Reason: v.Reason,
		Message: v.Detail, ObservedGeneration: rule.GetGeneration(), LastTransitionTime: metav1.NewTime(r.Now())}
	if v.Compiled {
		accepted.Status = metav1.ConditionTrue
		accepted.Message = "workloads that match the rule may join the network"
	}
	if !meta.SetStatusCondition(&status.Conditions, accepted) {
		return false, nil
	}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&status)
	if err != nil {
		return false, err
	}
	base := rule.DeepCopy()
	rule.Object["status"] = raw
	return true, c.Status().Patch(ctx, rule, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}

// strayRulesChanged makes the next check of any of project's gateways report on
// its stray rules, for a rule that changed.
func (r *WorkloadIdentityRenderer) strayRulesChanged(project string) {
	r.strayRulesMu.Lock()
	defer r.strayRulesMu.Unlock()
	delete(r.strayRules, project)
}

// strayRulesDue reports whether project's stray rules are to be reported on now:
// a rule changed, the last report wasn't finished, or a round has passed. The
// caller then does.
func (r *WorkloadIdentityRenderer) strayRulesDue(project string) bool {
	r.strayRulesMu.Lock()
	defer r.strayRulesMu.Unlock()
	now := r.Now()
	if last, reported := r.strayRules[project]; reported && now.Sub(last) < WorkloadIdentityResync {
		return false
	}
	if r.strayRules == nil {
		r.strayRules = map[string]time.Time{}
	}
	r.strayRules[project] = now
	return true
}

// reportStrayRules reports on the project's rules that name a network that
// doesn't exist or that no managed gateway is on, which Deliver never judges.
// Every gateway's check calls it, and one a round does the work (strayRulesDue),
// with one listing of the project's networks, so a project's checks don't cost
// more for each network it has. It returns whether rules are left to report on
// (maxRuleWrites). Rules or networks that can't be read are left as they are.
func (r *WorkloadIdentityRenderer) reportStrayRules(ctx context.Context, project string, c client.Client) (unwritten bool,
	err error) {
	if !r.strayRulesDue(project) {
		return false, nil
	}
	defer func() {
		if unwritten || err != nil {
			// The next check goes on, whichever gateway's it is.
			r.strayRulesChanged(project)
		}
	}()
	var gateways connectv1alpha1.ConnectGatewayList
	if err := c.List(ctx, &gateways); err != nil {
		return false, err
	}
	served := map[client.ObjectKey]bool{}
	for i := range gateways.Items {
		if g := &gateways.Items[i]; servesWorkloads(g) {
			served[client.ObjectKey{Namespace: g.Namespace, Name: g.Spec.NetworkRef}] = true
		}
	}
	var rules unstructured.UnstructuredList
	rules.SetGroupVersionKind(networkRuleListGVK)
	if err := c.List(ctx, &rules); err != nil {
		return false, nil
	}
	if len(rules.Items) == 0 {
		return false, nil
	}
	// A listing proves which networks are missing: it fails when the kind isn't
	// served, where reading each would find none.
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(networkGVK.GroupVersion().WithKind(networkGVK.Kind + "List"))
	if err := c.List(ctx, &list); err != nil {
		return false, nil
	}
	networks := make(map[client.ObjectKey]*unstructured.Unstructured, len(list.Items))
	for i := range list.Items {
		networks[client.ObjectKeyFromObject(&list.Items[i])] = &list.Items[i]
	}
	var errs []error
	writes := 0
	for i := range rules.Items {
		rule := &rules.Items[i]
		name, _, _ := unstructured.NestedString(rule.Object, "spec", "networkRef", "name")
		key := client.ObjectKey{Namespace: rule.GetNamespace(), Name: name}
		network, exists := networks[key]
		if exists && served[key] {
			continue
		}
		identity := workloadidentity.NetworkIdentity{Namespace: key.Namespace, Name: name}
		if exists {
			identity.UID, identity.Deleting = string(network.GetUID()), network.GetDeletionTimestamp() != nil
		}
		reason, detail := workloadidentity.JudgeReference(rule, identity, exists)
		switch reason {
		case workloadidentity.RuleDeleting:
			continue
		case "":
			reason, detail = workloadidentity.RuleNoGateway, "no managed gateway in the project is on the network"
		}
		if writes == maxRuleWrites {
			return true, errors.Join(errs...)
		}
		wrote, err := r.reportRule(ctx, c, rule, workloadidentity.RuleVerdict{Reason: reason, Detail: detail})
		if wrote {
			writes++
		}
		errs = append(errs, err)
	}
	return false, errors.Join(errs...)
}

// networkPlan is what one pass delivers for one network.
type networkPlan struct {
	// allowed is what the network's rules and the project's issuers allow, as
	// far as they can be read, and verdicts what each rule came to, whether or
	// not a gateway serves the network yet.
	allowed  workloadidentity.Allowed
	verdicts []workloadidentity.RuleVerdict
	// rules are the network's rules as verdicts judged them.
	rules []unstructured.Unstructured
	// targets are what to deliver, at each Location a gateway serves.
	targets []workloadidentity.Target
	// reduceOnly says that what to deliver can't be told: the network has no
	// prefix or is being deleted, or its endpoints, the project's issuers or its
	// suspension can't be read. What is delivered then only loses what isn't
	// allowed, at every Location.
	reduceOnly bool
}

// plan gathers what one network delivers: the hosts of the active endpoints of
// its managed gateways' ready placements, its prefix and UID, its network
// rules compiled with the project's usable issuers, and each cell's VPC. The
// plan is nil when the network is gone or can't be judged. A failure to read
// the network or its rules is an unreadError: it is never taken for a network
// that is gone, or one with no rule.
func (r *WorkloadIdentityRenderer) plan(ctx context.Context, project string, c client.Client,
	namespace, network string) (*networkPlan, error) {
	logger := log.FromContext(ctx).WithValues("network", network)
	key := client.ObjectKey{Namespace: namespace, Name: network}
	plan := &networkPlan{}
	prefix, err := networkPrefix(ctx, c, namespace, network)
	var state networkStateError
	switch {
	case apierrors.IsNotFound(err):
		// A kind no longer served answers a read as a missing object does.
		if gone, listErr := confirmedGone(ctx, c, networkGVK, key); listErr != nil {
			return nil, unreadError{listErr}
		} else if !gone {
			return nil, unreadError{fmt.Errorf("network %s: read as missing, yet listed", key)}
		}
		logger.V(1).Info("the network isn't ready for workload identity", "reason", err.Error())
		return nil, nil
	case errors.As(err, &state):
		logger.V(1).Info("the network isn't ready for workload identity", "reason", err.Error())
		plan.reduceOnly = true
	case err != nil:
		return nil, unreadError{err}
	}
	networkObject := &unstructured.Unstructured{}
	networkObject.SetGroupVersionKind(networkGVK)
	if err := c.Get(ctx, key, networkObject); err != nil {
		return nil, unreadError{err}
	}
	suspended, suspendedErr := r.suspended(ctx, project)
	delivered, err := r.Writer.Delivered(ctx, project, namespace, network)
	if err != nil {
		return nil, err
	}
	identity := workloadidentity.NetworkIdentity{Namespace: namespace, Name: network,
		UID: string(networkObject.GetUID()), Deleting: networkObject.GetDeletionTimestamp() != nil}
	// Rules are read before and after the issuers, and only rules unchanged
	// across the issuer read are compiled, so none is paired with an issuer
	// status from after the rule changed. A pass that finds a change reads
	// everything once more; a rule still changing is then left out, with any
	// other for its issuer.
	var issuers []workloadidentity.Issuer
	var verdicts []workloadidentity.Verdict
	var ruleVerdicts []workloadidentity.RuleVerdict
	unrecorded := r.unrecordedConflicts(networkKey(project, namespace, network))
	for range 2 {
		var before, after, issuerList unstructured.UnstructuredList
		before.SetGroupVersionKind(networkRuleListGVK)
		after.SetGroupVersionKind(networkRuleListGVK)
		issuerList.SetGroupVersionKind(workloadIdentityIssuerListGVK)
		if err := c.List(ctx, &before, client.InNamespace(namespace)); err != nil {
			return nil, unreadError{err}
		}
		if err := c.List(ctx, &issuerList); err != nil {
			// A rule disabled or deleted still ends what it let in, and a
			// suspended project's rules admit no one.
			plan.reduceOnly, plan.rules = true, before.Items
			if !suspended {
				plan.allowed = workloadidentity.Allowed{IssuersUnread: true,
					Rules: workloadidentity.AdmittingRules(workloadidentity.HoldRules(before.Items, unrecorded), identity, true)}
			}
			return plan, err
		}
		if err := c.List(ctx, &after, client.InNamespace(namespace)); err != nil {
			return nil, unreadError{err}
		}
		plan.rules = after.Items
		stable, changed := workloadidentity.StableRules(before.Items,
			workloadidentity.HoldRules(after.Items, unrecorded), identity)
		var usable []workloadidentity.Issuer
		usable, verdicts = workloadidentity.Select(issuerList.Items, suspended, r.freshness())
		if workloadidentity.ReliesOnDelivered(stable, usable, identity) {
			if delivered, err = r.Writer.DeliveredInFull(ctx, project, namespace, network); err != nil {
				return nil, err
			}
		}
		issuers, ruleVerdicts = workloadidentity.CompileRules(stable, usable, verdicts, identity, delivered)
		if len(changed) == 0 {
			break
		}
		ruleVerdicts = append(ruleVerdicts, changed...)
	}
	var refused []string
	for _, v := range verdicts {
		if v.Use {
			continue
		}
		logger.V(1).Info("issuer left out", "issuer", v.Name, "reason", v.Reason, "detail", v.Detail)
		// Galactic's check and a duplicate address are judged here, not on
		// the issuer's status.
		if v.Reason == workloadidentity.ReasonRefused || v.Reason == workloadidentity.ReasonDuplicateIssuer {
			refused = append(refused, "issuer "+v.Name+": "+v.Reason+leftOutDetail(v.Detail))
		}
	}
	r.reportLeftOut(log.FromContext(ctx).WithValues("project", project), "issuers/"+project, refused)
	for _, v := range ruleVerdicts {
		if !v.Compiled {
			logger.V(1).Info("network rule left out", "rule", v.Name, "reason", v.Reason, "detail", v.Detail)
		}
	}
	plan.allowed = workloadidentity.AllowedBy(issuers)
	if suspendedErr != nil {
		// Not knowing whether the project is suspended is a reason to add
		// nothing, and to say nothing new of its rules, never one to keep what
		// its issuers or rules no longer allow.
		plan.reduceOnly = true
		return plan, suspendedErr
	}
	plan.verdicts = ruleVerdicts
	if plan.reduceOnly {
		return plan, nil
	}
	hosts, projectUID, err := r.hosts(ctx, c, namespace, network)
	if err != nil {
		plan.reduceOnly = true
		return plan, err
	}
	for metro := range hosts {
		if r.Locations != nil && !r.Locations[metro] {
			delete(hosts, metro)
		}
	}
	if len(hosts) == 0 {
		return plan, nil
	}
	vpcNamespace, err := downstreamclient.NewMappedNamespaceResourceStrategy(project, c, r.Hub).
		GetDownstreamNamespaceNameForUpstreamNamespace(ctx, namespace)
	if err != nil {
		plan.reduceOnly = true
		return plan, err
	}
	metros := make([]string, 0, len(hosts))
	for metro := range hosts {
		metros = append(metros, metro)
	}
	sort.Strings(metros)
	for _, metro := range metros {
		var pool workloadidentity.Pool
		unconfirmed, unread := false, false
		// Without a pool, a network not delivered yet waits, and one that is keeps
		// the pool it has. A claim that was read and isn't usable may be someone
		// else's, its block with it, so the settings then aren't stamped as fresh.
		// Claims that can't be read say nothing, so the settings are only reduced.
		// Neither holds back a withdrawal. Nothing is claimed for a network that
		// admits no one.
		if len(issuers) > 0 {
			var reason string
			var err error
			pool, reason, err = workloadAddresses(ctx, c, workloadNetwork{Namespace: namespace, Name: network,
				UID: networkObject.GetUID(), Prefix: netip.MustParsePrefix(prefix)}, metro)
			unconfirmed = reason != ""
			if err != nil {
				reason, unread = err.Error(), true
			}
			r.reportAddresses(logger.WithValues("location", metro), "addresses/"+project+"/"+key.String()+"/"+metro, reason)
		}
		plan.targets = append(plan.targets, workloadidentity.Target{
			Project: project,
			Network: workloadidentity.Network{Namespace: namespace, Name: network, Location: metro,
				ProjectUID: projectUID, Hosts: hosts[metro], Prefix: prefix},
			VPCNamespace: vpcNamespace, VPCName: network + "-" + metro,
			NetworkUID: string(networkObject.GetUID()), Pool: pool, Unread: unread, Unconfirmed: unconfirmed, Issuers: issuers,
		})
	}
	return plan, nil
}

// reportHeld logs at the default level when key's network can no longer be
// read, or can again, and not on the passes between.
func (r *WorkloadIdentityRenderer) reportHeld(logger logr.Logger, key, reason string) {
	r.reportedMu.Lock()
	defer r.reportedMu.Unlock()
	if _, was := r.reported[key]; was == (reason != "") {
		return
	}
	if reason == "" {
		delete(r.reported, key)
		logger.Info("the network and its rules can be read again")
		return
	}
	if r.reported == nil {
		r.reported = map[string]string{}
	}
	r.reported[key] = reason
	logger.Info("the network or its rules can't be read; until they can, only withdrawals are delivered", "reason", reason)
}

// reportAddresses logs at the default level, once each time it changes, why
// key's network has no usable addresses at a Location, or that it has again.
func (r *WorkloadIdentityRenderer) reportAddresses(logger logr.Logger, key, reason string) {
	r.reportedMu.Lock()
	defer r.reportedMu.Unlock()
	if r.reported[key] == reason {
		return
	}
	if r.reported == nil {
		r.reported = map[string]string{}
	}
	r.reported[key] = reason
	if reason == "" {
		logger.Info("the network's workload addresses are ready")
		return
	}
	logger.Info("the network's workload addresses aren't ready; settings already delivered keep theirs", "reason", reason)
}

// reportLeftOut logs at the default level, once each time it changes, what
// key's settings leave out that nothing in the project shows: an issuer that is
// Ready on its status but that the renderer doesn't deliver, and why. Every pass
// logs each at V(1) as well. It reports whether it logged.
func (r *WorkloadIdentityRenderer) reportLeftOut(logger logr.Logger, key string, leftOut []string) bool {
	leftOut = append([]string(nil), leftOut...)
	sort.Strings(leftOut)
	summary := strings.Join(leftOut, "\n")
	r.reportedMu.Lock()
	defer r.reportedMu.Unlock()
	if r.reported == nil {
		r.reported = map[string]string{}
	}
	if r.reported[key] == summary {
		return false
	}
	r.reported[key] = summary
	if len(leftOut) == 0 {
		logger.Info("the workload identity settings no longer leave out an issuer")
	} else {
		logger.Info("the workload identity settings leave out issuers", "leftOut", leftOut)
	}
	return true
}

// leftOutDetail is detail, when there is one, for reportLeftOut.
func leftOutDetail(detail string) string {
	if detail == "" {
		return ""
	}
	return " (" + detail + ")"
}

// hosts returns, by metro, the hostnames of the active endpoints of the
// network's managed gateways at their ready placements, and the project's UID.
func (r *WorkloadIdentityRenderer) hosts(ctx context.Context, c client.Client, namespace, network string) (
	map[string][]string, string, error) {
	var gateways connectv1alpha1.ConnectGatewayList
	if err := c.List(ctx, &gateways, client.InNamespace(namespace)); err != nil {
		return nil, "", err
	}
	hosts, projectUID := map[string][]string{}, ""
	for i := range gateways.Items {
		gateway := &gateways.Items[i]
		if gateway.Spec.NetworkRef != network || !servesWorkloads(gateway) {
			continue
		}
		metros, err := readyMetros(ctx, c, gateway)
		if err != nil {
			return nil, "", err
		}
		if len(metros) == 0 {
			continue
		}
		reservations, err := r.reservations(ctx, gateway)
		if err != nil {
			return nil, "", err
		}
		for _, metro := range metros {
			endpoint, err := activeEndpoint(reservations, gateway, metro)
			if err != nil {
				return nil, "", err
			}
			if endpoint == nil {
				continue
			}
			hosts[metro] = append(hosts[metro], endpoint.Spec.Hostname)
			projectUID = endpoint.Spec.CustomerProjectUID
		}
	}
	return hosts, projectUID, nil
}

// reservations returns gateway's endpoint reservations, and perhaps others'. A
// cached copy may be behind. One that isn't there yet delivers nothing new, and
// the sweep withdraws from a Location only once it has had none for
// WorkloadIdentityWithdrawAfter.
func (r *WorkloadIdentityRenderer) reservations(ctx context.Context, gateway *connectv1alpha1.ConnectGateway) (
	[]connectv1alpha1.ConnectEndpoint, error) {
	if r.Reservations != nil {
		if cached, ready := r.Reservations(ctx, string(gateway.UID)); ready {
			return cached, nil
		}
	}
	var list connectv1alpha1.ConnectEndpointList
	err := r.Service.Reconciler.Project.List(ctx, &list, client.InNamespace(r.Service.Namespace))
	return list.Items, err
}

// readyMetros returns the metros of gateway's ready placements.
func readyMetros(ctx context.Context, c client.Client, gateway *connectv1alpha1.ConnectGateway) ([]string, error) {
	var placements connectv1alpha1.ConnectGatewayPlacementList
	if err := c.List(ctx, &placements, client.InNamespace(gateway.Namespace),
		client.MatchingLabels{"connect.datum.net/gateway": gateway.Name}); err != nil {
		return nil, err
	}
	var metros []string
	for i := range placements.Items {
		placement := &placements.Items[i]
		if !connectv1alpha1.OwnsPlacement(gateway, placement) || !placement.DeletionTimestamp.IsZero() ||
			placement.Status.Metro == "" || !meta.IsStatusConditionTrue(placement.Status.Conditions, "Ready") {
			continue
		}
		metros = append(metros, placement.Status.Metro)
	}
	return metros, nil
}

// suspended reports whether project is suspended, by its Project in Milo's
// root. A Project confirmed gone counts as suspended; one a read says is
// missing but a listing doesn't confirm fails the pass, so the settings last
// delivered stay.
func (r *WorkloadIdentityRenderer) suspended(ctx context.Context, project string) (bool, error) {
	if r.Root == nil {
		return false, nil
	}
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(projectGVK)
	key := client.ObjectKey{Name: project}
	switch err := r.Root.Get(ctx, key, object); {
	case apierrors.IsNotFound(err):
		switch gone, err := confirmedGone(ctx, r.Root, projectGVK, key); {
		case err != nil:
			return false, err
		case !gone:
			return false, fmt.Errorf("project %s: read as missing, yet listed", project)
		}
		return true, nil
	case err != nil:
		return false, err
	}
	return workloadidentity.ProjectSuspended(object), nil
}

// confirmedGone reports whether the object of kind gvk under key is gone:
// listing its kind, filtered to its name, succeeds and finds nothing. A read's
// NotFound alone never revokes or suspends at once, since a kind no longer
// served, read through a stale REST mapping, answers as a missing object does.
// c must read from the API server, as the renderer's project clients do for
// unstructured objects and its root client always does: a cached list would
// confirm a cached NotFound from the same store, and would need a field
// index besides.
func confirmedGone(ctx context.Context, c client.Reader, gvk schema.GroupVersionKind, key client.ObjectKey) (bool,
	error) {
	var list unstructured.UnstructuredList
	list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
	options := []client.ListOption{client.MatchingFields{"metadata.name": key.Name}}
	if key.Namespace != "" {
		options = append(options, client.InNamespace(key.Namespace))
	}
	if err := c.List(ctx, &list, options...); err != nil {
		return false, err
	}
	return len(list.Items) == 0, nil
}

// Sweep revokes each delivered network whose network or project is gone, as a
// listing confirms (confirmedGone), is being deleted, or was re-created, at
// once, and each one whose Location has had no managed gateway with an active
// endpoint for WorkloadIdentityWithdrawAfter. A network whose prefix or pool
// is missing for now keeps its object, since revoking it would end live
// sessions; so does one whose project's control plane can't be read while the
// project still exists, and one whose absence a listing doesn't confirm. A cell
// that never answers holds an object, but its addresses only until no session can
// be left on them.
func (r *WorkloadIdentityRenderer) Sweep(ctx context.Context) error {
	var objects unstructured.UnstructuredList
	objects.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK.GroupVersion().
		WithKind(workloadidentity.NetworkWorkloadIdentityGVK.Kind + "List"))
	now := r.Now()
	if err := r.Hub.List(ctx, &objects, client.InNamespace(r.Writer.Namespace)); err != nil {
		// Nothing was observed, so every hold starts over.
		r.unserved = nil
		return err
	}
	if r.unserved == nil {
		r.unserved = map[string]unservedSince{}
	}
	listed := map[string]bool{}
	for i := range objects.Items {
		listed[objects.Items[i].GetName()] = true
	}
	var errs []error
	for _, network := range r.Writer.Observe(ctx, now, objects.Items) {
		errs = append(errs, r.wake(ctx, network))
	}
	for i := range objects.Items {
		object := &objects.Items[i]
		name := object.GetName()
		parts := strings.Split(object.GetAnnotations()[workloadidentity.AnnotationNetwork], "/")
		if len(parts) != 4 {
			continue
		}
		decision, err := r.serving(ctx, parts[0], parts[1], parts[2], parts[3], object)
		if err != nil {
			delete(r.unserved, name)
			errs = append(errs, err)
			continue
		}
		switch decision {
		case keepDelivering:
			delete(r.unserved, name)
			continue
		case revokeAfterHold:
			held, ok := r.unserved[name]
			if !ok || held.uid != object.GetUID() {
				held = unservedSince{uid: object.GetUID(), since: now}
				r.unserved[name] = held
			}
			if now.Sub(held.since) < WorkloadIdentityWithdrawAfter {
				continue
			}
		}
		release := func(ctx context.Context) error {
			c, err := r.ProjectClient(ctx, parts[0])
			if err != nil {
				if decision, err := r.unreadable(ctx, parts[0], err); err != nil || decision != revokeAtOnce {
					return fmt.Errorf("project %s: its addresses can't be given back: %w", parts[0], err)
				}
				// The project is gone, and its claims with it.
				return nil
			}
			return releaseAddresses(ctx, c, object, parts[1], parts[2], parts[3])
		}
		done, err := r.Writer.Revoke(ctx, name, release)
		if err == nil && !done && workloadidentity.Settled(object, now) {
			// A listed cell that never answers holds the object, for it to follow
			// once it is back, but not the addresses: no session is left on them.
			err = release(ctx)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if done {
			delete(r.unserved, name)
		}
		log.FromContext(ctx).Info("revoking workload identity settings no longer served", "object", name, "network", parts[2], "location", parts[3], "removed", done)
	}
	for name := range r.unserved {
		if !listed[name] {
			delete(r.unserved, name)
		}
	}
	return errors.Join(errs...)
}

// wake queues a check of each gateway on network.
func (r *WorkloadIdentityRenderer) wake(ctx context.Context, network workloadidentity.NetworkRef) error {
	r.queueMu.Lock()
	queue := r.queue
	r.queueMu.Unlock()
	c, err := r.ProjectClient(ctx, network.Project)
	if err != nil || queue == nil {
		// No gateway of a project that isn't engaged is checked.
		return nil
	}
	var gateways connectv1alpha1.ConnectGatewayList
	if err := c.List(ctx, &gateways, client.InNamespace(network.Namespace)); err != nil {
		return err
	}
	for i := range gateways.Items {
		if gateways.Items[i].Spec.NetworkRef == network.Name {
			queue.Add(mcreconcile.Request{ClusterName: multicluster.ClusterName(network.Project),
				Request: reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&gateways.Items[i])}})
		}
	}
	return nil
}

// releaseAddresses gives back, through c, the project's client, the addresses
// claimed for a network's sessions at location, once none can be using them.
func releaseAddresses(ctx context.Context, c client.Client, object *unstructured.Unstructured, namespace, network,
	location string) error {
	uid, _, _ := unstructured.NestedString(object.Object, "spec", "networkUID")
	return releaseWorkloadAddresses(ctx, c, namespace, network, uid, location)
}

// TeardownConsumer withdraws the settings of every network of a project that
// stopped using Connect, and gives its addresses back through c, the project's
// client. The sweep can't: it no longer reads such a project, and keeps what
// belongs to one it can't read. It fails until every cell has removed the
// networks' settings and their sessions have ended, so the provider calls it
// again, and keeps the project's ServiceConsumer, until then. Claims nothing on
// the hub names go too (releaseStrays), since nothing of Connect's follows the
// project's networks afterwards. A cell that never answers holds the project
// only until no session can be left (workloadidentity.Settled): its disabled
// object then stays on the hub, for the cell to follow once it is back.
func (r *WorkloadIdentityRenderer) TeardownConsumer(ctx context.Context, project string, c client.Client,
	_ []string) error {
	var objects unstructured.UnstructuredList
	objects.SetGroupVersionKind(workloadidentity.NetworkWorkloadIdentityGVK.GroupVersion().
		WithKind(workloadidentity.NetworkWorkloadIdentityGVK.Kind + "List"))
	if err := r.Hub.List(ctx, &objects, client.InNamespace(r.Writer.Namespace)); err != nil {
		return err
	}
	var errs []error
	for i := range objects.Items {
		object := &objects.Items[i]
		parts := strings.Split(object.GetAnnotations()[workloadidentity.AnnotationNetwork], "/")
		if len(parts) != 4 || parts[0] != project {
			continue
		}
		done, err := r.Writer.Revoke(ctx, object.GetName(), func(ctx context.Context) error {
			return releaseAddresses(ctx, c, object, parts[1], parts[2], parts[3])
		})
		switch {
		case err != nil || done:
		case workloadidentity.Settled(object, r.Now()):
			err = releaseAddresses(ctx, c, object, parts[1], parts[2], parts[3])
		default:
			err = fmt.Errorf("network %s/%s: its workload identity settings at %s are still being withdrawn", parts[1],
				parts[2], parts[3])
		}
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	left, err := r.releaseStrays(ctx, project, c, "", "")
	if err == nil && left > 0 {
		err = fmt.Errorf("%d address claims are still being given back", left)
	}
	return err
}

// unservedSince is when the sweep first found an object's Location unserved,
// and the object's UID then.
type unservedSince struct {
	uid   types.UID
	since time.Time
}

// sweepDecision is what the sweep does with one delivered object.
type sweepDecision int

const (
	// keepDelivering: the network is still served at the Location, or that
	// can't be judged now.
	keepDelivering sweepDecision = iota
	// revokeAtOnce: the network or its project is gone, or the network was
	// re-created.
	revokeAtOnce
	// revokeAfterHold: no endpoint serves the network at the Location, which
	// revokes it once that has lasted WorkloadIdentityWithdrawAfter.
	revokeAfterHold
)

// serving decides whether object still delivers a network its project serves
// at location: the same network, by UID, with an active endpoint there.
func (r *WorkloadIdentityRenderer) serving(ctx context.Context, project, namespace, network, location string,
	object *unstructured.Unstructured) (sweepDecision, error) {
	c, err := r.ProjectClient(ctx, project)
	if err != nil {
		return r.unreadable(ctx, project, nil)
	}
	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(networkGVK)
	key := client.ObjectKey{Namespace: namespace, Name: network}
	switch err := c.Get(ctx, key, current); {
	case apierrors.IsNotFound(err):
		if gone, err := confirmedGone(ctx, c, networkGVK, key); err != nil || !gone {
			return keepDelivering, err
		}
		return revokeAtOnce, nil
	case err != nil:
		return r.unreadable(ctx, project, err)
	}
	// A network being deleted counts as gone, as it does for its rules, so a
	// finalizer that holds it never keeps its sessions.
	if uid, _, _ := unstructured.NestedString(object.Object, "spec", "networkUID"); uid != string(current.GetUID()) ||
		current.GetDeletionTimestamp() != nil {
		return revokeAtOnce, nil
	}
	hosts, _, err := r.hosts(ctx, c, namespace, network)
	switch {
	case err != nil:
		return keepDelivering, err
	case len(hosts[location]) == 0 || r.Locations != nil && !r.Locations[location]:
		return revokeAfterHold, nil
	}
	return keepDelivering, nil
}

// unreadable decides for an object whose project's control plane couldn't be
// read, with err when a read failed rather than the project's client: it is
// kept through an outage, but revoked at once when the project is gone from
// Milo's root.
func (r *WorkloadIdentityRenderer) unreadable(ctx context.Context, project string, err error) (sweepDecision,
	error) {
	if r.Root == nil {
		return keepDelivering, err
	}
	object := &unstructured.Unstructured{}
	object.SetGroupVersionKind(projectGVK)
	key := client.ObjectKey{Name: project}
	switch rootErr := r.Root.Get(ctx, key, object); {
	case apierrors.IsNotFound(rootErr):
		gone, listErr := confirmedGone(ctx, r.Root, projectGVK, key)
		if listErr != nil || !gone {
			return keepDelivering, errors.Join(err, listErr)
		}
		return revokeAtOnce, nil
	case rootErr != nil:
		return keepDelivering, errors.Join(err, rootErr)
	}
	return keepDelivering, err
}
