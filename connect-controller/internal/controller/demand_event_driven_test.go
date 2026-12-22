package controller

import (
	"testing"
	"time"

	bindingapi "github.com/karmada-io/api/work/v1alpha2"
	connectv1alpha1 "go.datum.net/connect-controller/api/v1alpha1"
	"go.datum.net/connect-controller/internal/endpoints"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// A new endpoint's records name the addresses its cell reports as soon as it
// has them, before the member reports Serving.
func TestDemandPublishesRecordsBeforeServing(t *testing.T) {
	world := newDemandWorld(t)
	world.gatewayReady()
	world.sweep(4)
	world.hostname = world.endpoint().Spec.Hostname
	if records := world.records(); records["route-a"] != "" {
		t.Fatalf("records published before the cell reported: %v", records)
	}
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.sweep(1)
	if endpoint := world.endpoint(); endpoint.Spec.Assignment != world.assignment {
		t.Fatalf("assignment not persisted from the capacity report: %+v", endpoint.Spec.Assignment)
	}
	if records := world.records(); records["route-a"] != "A 192.0.2.10" || records["route-aaaa"] != "AAAA 2001:db8::10" {
		t.Fatalf("records before Serving: %v", records)
	}
	world.issue()
	world.sweep(2)
	world.requireReady(false, "published but not serving")
	world.observe("Serving", "", nil)
	world.requireReady(true, "serving")
}

// An endpoint that already served does not have its records switched to new
// addresses until the member serves them: the old records are withdrawn when
// the addresses change, and the new ones wait for Serving.
func TestDemandDoesNotMoveRecordsBeforeServing(t *testing.T) {
	world, _ := servedWorld(t)
	world.requireRoutes("before the move")
	world.assignment.ListenerRef.UID = "listener-replacement"
	world.assignment.Addresses.IPv4 = "192.0.2.20"
	world.assignment.Addresses.IPv6 = "2001:db8::20"
	for range 4 {
		world.observe("CapacityVerified", "ProviderPending", nil)
		world.sweep(1)
		if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
			t.Fatalf("records follow the new addresses before the member serves them: %v", records)
		}
	}
	world.requireReady(false, "moved but not serving")
	world.observe("Serving", "", nil)
	world.sweep(1)
	if records := world.records(); records["route-a"] != "A 192.0.2.20" || records["route-aaaa"] != "AAAA 2001:db8::20" {
		t.Fatalf("records after the new addresses served: %v", records)
	}
	world.requireReady(true, "serving the new addresses")
}

// VerifiedAt marks when the endpoint began to serve. A pass over an endpoint
// that keeps serving leaves it, and the whole status, alone.
func TestDemandVerifiedAtIsNotRefreshed(t *testing.T) {
	world, _ := servedWorld(t)
	before := world.endpoint()
	if before.Status.VerifiedAt == nil {
		t.Fatal("Serving did not set VerifiedAt")
	}
	for range 5 {
		world.clock = world.clock.Add(time.Minute)
		world.report("Serving", "", nil)
		world.sweep(1)
	}
	after := world.endpoint()
	if !after.Status.VerifiedAt.Equal(before.Status.VerifiedAt) {
		t.Fatalf("VerifiedAt moved from %v to %v on unchanged serving passes", before.Status.VerifiedAt, after.Status.VerifiedAt)
	}
	if after.ResourceVersion != before.ResourceVersion {
		t.Fatalf("serving passes wrote the endpoint: resourceVersion %s to %s", before.ResourceVersion, after.ResourceVersion)
	}
	if !meta.IsStatusConditionTrue(after.Status.Conditions, "Ready") {
		t.Fatalf("endpoint not Ready: %+v", after.Status.Conditions)
	}
}

// Persisting the assignment raises the reservation's generation. The report
// that carried the assignment still counts as evidence for it, so the endpoint
// is Ready from that one report, with no later report, and a report naming
// other addresses is still stale.
func TestDemandReadyFromTheReportThatCarriedTheAssignment(t *testing.T) {
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.place()
	world.sweep(1)
	world.clock = world.clock.Add(time.Second)
	world.report("Serving", "", nil)
	world.sweep(1)
	endpoint := world.endpoint()
	if endpoint.Spec.Assignment != world.assignment || endpoint.Generation == 0 {
		t.Fatalf("assignment %+v at generation %d, want it persisted with a generation bump", endpoint.Spec.Assignment, endpoint.Generation)
	}
	world.requireReady(true, "the one Serving report, no report after the assignment write")
}

// The same when the pass that persisted the assignment could not publish the
// records: the retry has the new generation and no new report, and still
// counts the report that carried the assignment. The certificate is ordered
// first, so that the Serving report is the one that carries the assignment.
func TestDemandRetryAfterTheAssignmentNeedsNoNewReport(t *testing.T) {
	world := newDemandWorld(t)
	world.orderedBeforeAnyReport()
	world.serve()
	world.sweep(2)
	world.place()
	world.sweep(1)
	world.clock = world.clock.Add(time.Second)
	world.report("Serving", "", nil)
	world.failRoutes = true
	world.sweep(1)
	if world.endpoint().Spec.Assignment != world.assignment {
		t.Fatal("assignment not persisted")
	}
	world.requireReady(false, "records could not be published")
	world.failRoutes = false
	world.sweep(1)
	world.requireReady(true, "retry with no new report")
}

// Inside the certificate's expiry margin the endpoint is not Ready, but the
// member's reports still decide its records: a changed listener is reassigned
// and sustained not-serving reports withdraw them.
func TestDemandExpiringCertificateStillFollowsTheMember(t *testing.T) {
	t.Run("reassignment", func(t *testing.T) {
		world, _ := servedWorld(t)
		world.clock = world.endpoint().Status.NotAfter.Add(-5 * time.Minute).Add(time.Second)
		world.assignment.ListenerRef.UID = "listener-replacement"
		world.assignment.Addresses.IPv4 = "192.0.2.20"
		world.observe("CapacityVerified", "ProviderPending", nil)
		world.sweep(2)
		if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
			t.Fatalf("records kept the old addresses inside the expiry margin: %v", records)
		}
		if endpoint := world.endpoint(); endpoint.Status.Revision < 2 {
			t.Fatalf("stale assignment not reassigned inside the expiry margin: revision %d", endpoint.Status.Revision)
		}
	})
	t.Run("withdrawal", func(t *testing.T) {
		world, _ := servedWorld(t)
		world.clock = world.endpoint().Status.NotAfter.Add(-5 * time.Minute).Add(time.Second)
		world.observe("CapacityVerified", "ProviderPending", nil)
		for range 130 {
			world.clock = world.clock.Add(time.Second)
			world.report("CapacityVerified", "ProviderPending", nil)
			world.sweep(1)
		}
		if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
			t.Fatalf("records kept after sustained not-serving reports inside the expiry margin: %v", records)
		}
	})
}

// A report is judged by identity, not age: one that is ten minutes old and
// names the request, binding and assignment still counts, and a cell that
// writes status only when it changes is never aged out.
func TestDemandOldReportWithMatchingIdentityCounts(t *testing.T) {
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.place()
	world.sweep(1)
	world.clock = world.clock.Add(time.Second)
	world.report("Serving", "", nil)
	world.clock = world.clock.Add(10 * time.Minute)
	world.sweep(3)
	world.requireReady(true, "a ten minute old report")
	world.restart()
	world.clock = world.clock.Add(time.Hour)
	world.sweep(3)
	world.requireReady(true, "an hour old report after a restart")
}

// A report stamped ahead of the controller's clock, because the cell's clock
// runs fast, counts at once. Nothing re-evaluates it later, so rejecting it
// would leave a new endpoint waiting for a report that never comes.
func TestDemandFutureStampedReportCounts(t *testing.T) {
	world := newDemandWorld(t)
	world.serve()
	world.sweep(2)
	world.place()
	world.sweep(1)
	world.clock = world.clock.Add(time.Second)
	world.report("Serving", "", func(evidence map[string]any) { evidence["observedAt"] = world.clock.Add(30 * time.Second) })
	world.sweep(1)
	world.requireReady(true, "a report stamped 30s ahead")
}

// Records published again clear the withdrawal even when the certificate is
// inside its expiry margin and the endpoint is not Ready.
func TestDemandRepublishClearsWithdrawalWhileExpiring(t *testing.T) {
	world := withdrawnWorld(t)
	world.clock = world.endpoint().Status.NotAfter.Add(-5 * time.Minute).Add(time.Second)
	world.observe("Serving", "", nil)
	world.sweep(1)
	world.requireRoutes("republished")
	endpoint := world.endpoint()
	if meta.IsStatusConditionTrue(endpoint.Status.Conditions, "DNSWithdrawn") {
		t.Fatalf("withdrawal kept with the records published: %+v", endpoint.Status.Conditions)
	}
	if condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready"); condition == nil || condition.Reason != "CertificateExpiring" {
		t.Fatalf("Ready condition %+v, want CertificateExpiring", condition)
	}
}

// DNS does not wait for the certificate: the A and AAAA records name the
// addresses the cell's authenticated report carries as soon as it has them,
// while the certificate is still pending. The gateway is Ready only once the
// certificate is delivered and the member serves, and revoking the gateway
// withdraws the records.
func TestDemandPublishesRecordsWhileCertificatePending(t *testing.T) {
	world := newDemandWorld(t)
	world.gatewayReady()
	world.sweep(4)
	world.hostname = world.endpoint().Spec.Hostname

	// Nothing but the challenge exists before the cell reports.
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records published before any cell report: %v", records)
	}
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.sweep(1)
	endpoint := world.endpoint()
	if endpoint.Status.CertificateRevision != "" {
		t.Fatalf("the certificate was delivered: %q", endpoint.Status.CertificateRevision)
	}
	if records := world.records(); records["route-a"] != "A 192.0.2.10" || records["route-aaaa"] != "AAAA 2001:db8::10" {
		t.Fatalf("records while the certificate is pending: %v", records)
	}
	world.requireReady(false, "records published, certificate pending")
	if condition := meta.FindStatusCondition(endpoint.Status.Conditions, "Ready"); condition == nil || condition.Reason != "CertificatePending" {
		t.Fatalf("endpoint condition %+v, want CertificatePending", endpoint.Status.Conditions)
	}

	// The certificate alone does not make it Ready; Serving does.
	world.issue()
	world.sweep(3)
	world.requireReady(false, "certificate issued, member not serving")
	if records := world.records(); records["route-a"] == "" {
		t.Fatalf("records lost when the certificate arrived: %v", records)
	}
	world.observe("Serving", "", nil)
	world.sweep(1)
	world.requireReady(true, "certificate and Serving")

	// Revocation withdraws the records.
	if err := world.customer.Delete(world.ctx, world.gateway); err != nil {
		t.Fatal(err)
	}
	world.sweep(3)
	world.observe("CapacityVerified", "", nil)
	world.sweep(12)
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records survived revocation: %v", records)
	}
}

// Without an authenticated capacity report no address is published, whether
// or not the certificate is pending.
func TestDemandPublishesNothingWithoutACapacityReportWhileCertificatePending(t *testing.T) {
	world := newDemandWorld(t)
	world.gatewayReady()
	world.sweep(4)
	// The reservation already names addresses, so a path that published from
	// the assignment instead of from a cell's report would publish them.
	endpoint := world.endpoint()
	endpoint.Spec.Assignment = world.assignment
	if err := world.service.Reconciler.Project.Update(world.ctx, endpoint); err != nil {
		t.Fatal(err)
	}
	world.place()
	world.sweep(1)
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		t.Fatalf("records published without a capacity report: %v", records)
	}
}

// pendingWithRecords returns a world whose records are published from a
// capacity report while the certificate is still pending.
func pendingWithRecords(t *testing.T) *demandWorld {
	t.Helper()
	world := newDemandWorld(t)
	world.gatewayReady()
	world.sweep(4)
	world.hostname = world.endpoint().Spec.Hostname
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.sweep(1)
	if records := world.records(); records["route-a"] == "" || records["route-aaaa"] == "" {
		t.Fatalf("records not published while the certificate is pending: %v", records)
	}
	return world
}

func (world *demandWorld) requireNoRoutes(context string) {
	world.t.Helper()
	if records := world.records(); records["route-a"] != "" || records["route-aaaa"] != "" {
		world.t.Fatalf("%s: records remain: %v", context, records)
	}
}

// Records published before the certificate exists go when the endpoint is
// deleted, disabled or loses its Location, as they do once it serves.
func TestDemandWithdrawsPendingRecordsWhenTheEndpointEnds(t *testing.T) {
	for name, end := range map[string]func(*demandWorld){
		"gateway deleted": func(world *demandWorld) {
			if err := world.customer.Delete(world.ctx, world.gateway); err != nil {
				t.Fatal(err)
			}
		},
		"disabled": func(world *demandWorld) {
			endpoint := world.endpoint()
			endpoint.Spec.Lifecycle = "Deleting"
			if err := world.service.Reconciler.Project.Update(world.ctx, endpoint); err != nil {
				t.Fatal(err)
			}
		},
		"location lost": func(world *demandWorld) {
			gateway := &connectv1alpha1.ConnectGateway{}
			if err := world.customer.Get(world.ctx, client.ObjectKeyFromObject(world.gateway), gateway); err != nil {
				t.Fatal(err)
			}
			// The endpoint outlives a vanished Location for the hold.
			for range 2 {
				if err := world.service.Sync(world.ctx, world.customer, "customer", gateway, map[string]string{}); err != nil {
					t.Fatal(err)
				}
				world.clock = world.clock.Add(endpoints.LocationHold + time.Minute)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := pendingWithRecords(t)
			end(world)
			world.sweep(12)
			world.requireNoRoutes(name)
		})
	}
}

// A request Karmada places on no cell has nothing behind the records an
// earlier pass published from a cell's report.
func TestDemandWithdrawsPendingRecordsWhenUnscheduled(t *testing.T) {
	world := pendingWithRecords(t)
	binding := &bindingapi.ResourceBinding{ObjectMeta: metav1.ObjectMeta{Namespace: endpoints.CellNamespace, Name: world.name + "-binding"}}
	if err := world.hubGet(binding); err != nil {
		t.Fatal(err)
	}
	world.noCell = true
	binding.Generation++
	binding.Spec.Clusters = nil
	binding.Status.SchedulerObservedGeneration = binding.Generation
	binding.Status.Conditions = []metav1.Condition{{Type: bindingapi.Scheduled, Status: metav1.ConditionFalse, Reason: bindingapi.BindingReasonNoClusterFit}}
	if err := world.hubRaw.Update(world.ctx, binding); err != nil {
		t.Fatal(err)
	}
	world.sweep(2)
	if ready := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready"); ready == nil || ready.Reason != endpoints.ReasonLocationNotServed {
		t.Fatalf("endpoint is not reported unscheduled: %+v", world.endpoint().Status.Conditions)
	}
	world.requireNoRoutes("unscheduled")
}

// Records that were withdrawn stay withdrawn, and an endpoint that served
// keeps the records it has, until the member serves.
func TestDemandPendingPublishGuards(t *testing.T) {
	t.Run("withdrawn records are not published again", func(t *testing.T) {
		world := newDemandWorld(t)
		world.gatewayReady()
		world.sweep(4)
		world.hostname = world.endpoint().Spec.Hostname
		endpoint := world.endpoint()
		meta.SetStatusCondition(&endpoint.Status.Conditions, metav1.Condition{Type: endpoints.ConditionDNSWithdrawn, Status: metav1.ConditionTrue, Reason: "NotServing", ObservedGeneration: endpoint.Generation})
		if err := world.service.Reconciler.Project.Status().Update(world.ctx, endpoint); err != nil {
			t.Fatal(err)
		}
		world.observe("CapacityVerified", "ProviderPending", nil)
		world.sweep(2)
		world.requireNoRoutes("withdrawn endpoint")
	})
	t.Run("an endpoint that served is not moved", func(t *testing.T) {
		world := newDemandWorld(t)
		world.gatewayReady()
		world.sweep(4)
		world.hostname = world.endpoint().Spec.Hostname
		endpoint := world.endpoint()
		endpoint.Status.PreviousServing = &connectv1alpha1.ServingCertificate{Revision: 1}
		if err := world.service.Reconciler.Project.Status().Update(world.ctx, endpoint); err != nil {
			t.Fatal(err)
		}
		world.observe("CapacityVerified", "ProviderPending", nil)
		world.sweep(2)
		world.requireNoRoutes("endpoint that served")
	})
}

// An assignment the cell no longer reports is released before anything is
// published, and records follow the cell's report, never the old assignment.
func TestDemandPendingPublishFollowsTheCellReport(t *testing.T) {
	world := pendingWithRecords(t)
	old := world.assignment
	world.assignment.ListenerRef.UID = "listener-replacement"
	world.assignment.Addresses.IPv4 = "192.0.2.20"
	world.assignment.Addresses.IPv6 = "2001:db8::20"
	world.observe("CapacityVerified", "ProviderPending", nil)
	world.sweep(4)
	records := world.records()
	if records["route-a"] == "A "+old.Addresses.IPv4 || records["route-aaaa"] == "AAAA "+old.Addresses.IPv6 {
		t.Fatalf("records still name the released assignment: %v", records)
	}
	if got := world.endpoint().Spec.Assignment; got != world.assignment {
		t.Fatalf("assignment %+v, want the reported %+v", got, world.assignment)
	}
	if records["route-a"] != "A 192.0.2.20" {
		t.Fatalf("records after the listener changed: %v", records)
	}
}

// A report without capacity names no address, so nothing is assigned or
// published from it.
func TestDemandPendingPublishNeedsCapacityInTheReport(t *testing.T) {
	world := newDemandWorld(t)
	world.gatewayReady()
	world.sweep(4)
	world.hostname = world.endpoint().Spec.Hostname
	world.observe("ProviderPending", "", func(evidence map[string]any) { delete(evidence, "capacity") })
	world.sweep(2)
	world.requireNoRoutes("report without capacity")
	if assignment := world.endpoint().Spec.Assignment; assignment.Cell != "" {
		t.Fatalf("assignment taken from a report without capacity: %+v", assignment)
	}
}

// acceptance writes the certificate request's Accepted condition, as the
// certificates controller does.
func (world *demandWorld) acceptance(status, reason string) {
	world.t.Helper()
	world.certificateConditions(map[string]any{"type": "Accepted", "status": status, "reason": reason, "message": "from the certificates controller"})
}

func (world *demandWorld) certificateConditions(conditions ...map[string]any) {
	world.t.Helper()
	certificate := unstructuredObject(demandCertificateGVK, "service", world.name)
	if err := world.store.Get(world.ctx, client.ObjectKeyFromObject(certificate), certificate); err != nil {
		world.t.Fatal(err)
	}
	items := make([]any, 0, len(conditions))
	for _, condition := range conditions {
		if _, set := condition["observedGeneration"]; !set {
			condition["observedGeneration"] = certificate.GetGeneration()
		}
		items = append(items, condition)
	}
	certificate.Object["status"] = map[string]any{"conditions": items}
	if err := world.store.Update(world.ctx, certificate); err != nil {
		world.t.Fatal(err)
	}
}

func (world *demandWorld) requirePublished(want bool, context string) {
	world.t.Helper()
	records := world.records()
	if published := records["route-a"] != "" && records["route-aaaa"] != ""; published != want {
		world.t.Fatalf("%s: records published = %v, want %v (%v)", context, published, want, records)
	}
}

// The certificates controller declining to issue leaves the records published
// ahead of the certificate pointing at a gateway that will not get one. A
// lasting refusal withdraws them, a transient one or a failing issuance does
// not, and the request being accepted again publishes them again.
func TestDemandWithdrawsPendingRecordsWhenTheCertificateIsRefused(t *testing.T) {
	for _, test := range []struct {
		name, reason string
		withdrawn    bool
	}{
		{"invalid spec", "InvalidSpec", true},
		{"denied authorization", "ManagedAuthorizationDenied", true},
		{"conflict", "CertificateConflict", true},
		{"issuer mode", "IssuanceModeUnavailable", true},
		{"authorization unavailable", "ManagedAuthorizationUnavailable", false},
		{"authorization evaluation failed", "ManagedAuthorizationEvaluationFailed", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			world := pendingWithRecords(t)
			world.acceptance("False", test.reason)
			world.sweep(2)
			world.requirePublished(!test.withdrawn, test.reason)
			if test.withdrawn {
				world.acceptance("True", "Accepted")
				world.sweep(2)
				world.requirePublished(true, "accepted again")
			}
		})
	}
	t.Run("issuance failed", func(t *testing.T) {
		world := pendingWithRecords(t)
		world.certificateConditions(
			map[string]any{"type": "Accepted", "status": "True", "reason": "Accepted"},
			map[string]any{"type": "Issuing", "status": "False", "reason": "IssuanceFailed"},
		)
		world.sweep(2)
		world.requirePublished(true, "issuance failed")
	})
	t.Run("a refusal of an older generation is ignored", func(t *testing.T) {
		world := pendingWithRecords(t)
		certificate := unstructuredObject(demandCertificateGVK, "service", world.name)
		if err := world.store.Get(world.ctx, client.ObjectKeyFromObject(certificate), certificate); err != nil {
			t.Fatal(err)
		}
		world.certificateConditions(map[string]any{"type": "Accepted", "status": "False", "reason": "InvalidSpec", "observedGeneration": certificate.GetGeneration() - 1})
		world.sweep(2)
		world.requirePublished(true, "older generation")
	})
}

// A refusal is a wait on a watched object: it is not a sync failure, and it
// does not ask for a timer. The certificate request being accepted again
// wakes the endpoint.
func TestDemandCertificateRefusalIsAWaitNotAFailure(t *testing.T) {
	world := pendingWithRecords(t)
	world.acceptance("False", "InvalidSpec")
	// The pass that withdraws the records waits for their deletion, which is
	// the withdrawal's own backoff and not the refusal's.
	world.reconcileEndpoint()
	before := syncFailures(t)
	for range 3 {
		if result := world.reconcileEndpoint(); result.RequeueAfter != 0 || result.Requeue {
			t.Fatalf("a refused certificate requeued: %+v", result)
		}
	}
	if got := syncFailures(t) - before; got != 0 {
		t.Fatalf("a refused certificate counted %v sync failures", got)
	}
	world.requirePublished(false, "refused")
	if ready := meta.FindStatusCondition(world.endpoint().Status.Conditions, "Ready"); ready == nil || ready.Reason != "CertificateRefused" {
		t.Fatalf("endpoint Ready %+v, want CertificateRefused", ready)
	}
}
