package endpoints

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	// requestsUnscheduled counts the gateway requests Karmada found no cluster
	// for at their current generation. Each sweep sets it; a sweep that
	// cannot read the bindings leaves the previous value.
	requestsUnscheduled = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "connect_gateway_requests_unscheduled",
		Help: "Gateway provisioning requests that Karmada scheduled to no cluster (NoClusterFit) at their current generation.",
	})
	// requestScheduleRetries counts the times the controller asked Karmada to
	// schedule an unscheduled request again.
	requestScheduleRetries = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "connect_gateway_request_schedule_retries_total",
		Help: "Times the controller changed an unscheduled gateway provisioning request so Karmada schedules it again.",
	})
)

// endpointSyncFailures counts reconcile steps that failed for a reason other
// than a known wait, by step. The reconciler retries them with backoff and
// does not return them, so this is how an alert sees them.
var endpointSyncFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "connect_endpoint_sync_failures_total",
	Help: "Endpoint reconcile steps that failed, by step; known waits are not counted.",
}, []string{"step"})

// endpointSourcesUnsynced counts the endpoint controller's watches that have
// started but not yet synced. The controller does not wait for them, so a
// watch whose RBAC or CRD is missing shows here; above zero for long means
// endpoints are not woken by what that watch reports.
var endpointSourcesUnsynced = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "connect_endpoint_sources_unsynced",
	Help: "Endpoint controller watches that have started but not synced.",
})

// Why a cell agent round started. The set is fixed so the label stays small.
const (
	// roundCauseEvent is a watched change, or the startup round.
	roundCauseEvent = "event"
	// roundCauseWake is the one-shot wake at a deadline a round computed.
	roundCauseWake = "wake"
	// roundCauseRetry is the backoff after a failed round.
	roundCauseRetry = "retry"
)

// cellAgentRounds counts the rounds the cell agent started, by what started
// them. Heartbeats and lease renewals pass the watch while a round runs, so a
// high event rate with long rounds shows rounds chaining into each other.
var cellAgentRounds = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "connect_cell_agent_rounds_total",
	Help: "Cell agent rounds started, by cause: event (a watched change or startup), wake (a planned deadline) or retry (after a failed round).",
}, []string{"cause"})

// Why an endpoint reconcile started. The set is fixed so the label stays small.
const (
	// reconcileCauseEvent is a watched change or the startup pass.
	reconcileCauseEvent = "event"
	// reconcileCauseKick is a wake from a project reconcile, which does not
	// watch the customer project's objects itself.
	reconcileCauseKick = "kick"
	// reconcileCauseWake is the one-shot wake at a deadline a reconcile
	// computed, such as a lease or the end of a hold.
	reconcileCauseWake = "wake"
	// reconcileCauseRetry is the backoff after a failed reconcile or a wait on
	// something no watch covers.
	reconcileCauseRetry = "retry"
)

// endpointReconciles counts the endpoint reconciles started, by what started
// them. With no change anywhere it should not move; a steady rate of any cause
// is work nothing asked for.
var endpointReconciles = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "connect_endpoint_reconciles_total",
	Help: "Endpoint reconciles started, by cause: event (a watched change or startup), kick (a project reconcile woke it), wake (a planned deadline) or retry (backoff after a failure or an unwatched wait).",
}, []string{"cause"})

func init() {
	metrics.Registry.MustRegister(requestsUnscheduled, requestScheduleRetries, endpointSyncFailures, endpointSourcesUnsynced, cellAgentRounds, endpointReconciles)
	for _, cause := range []string{reconcileCauseEvent, reconcileCauseKick, reconcileCauseWake, reconcileCauseRetry} {
		endpointReconciles.WithLabelValues(cause)
	}
	for _, cause := range []string{roundCauseEvent, roundCauseWake, roundCauseRetry} {
		cellAgentRounds.WithLabelValues(cause)
	}
}
