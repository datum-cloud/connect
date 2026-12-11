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

func init() {
	metrics.Registry.MustRegister(requestsUnscheduled, requestScheduleRetries)
}
