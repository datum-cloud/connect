# Observability

Connect exposes layered diagnostics so operators can distinguish a local API,
control-plane convergence, transport, native adapter, gateway, and VPC failure.
Sensitive credentials and packet contents are intentionally excluded.

## Correlation Identifiers

| Identifier | Scope | Use |
| --- | --- | --- |
| `request_id` | One loopback API request | Correlate CLI failure with daemon request log |
| `session_id` | One CONNECT-IP session at the gateway | Correlate gateway health and close events |
| Connector public key | Device identity | Match policy and gateway admission |
| project, network | User intent | Locate desired and observed state |

## CLI Diagnostics

Verbose client output records method, redacted loopback URL, elapsed time, HTTP
status, and request ID. It never logs authorization headers or request/response
bodies. Transport errors distinguish timeout or reachability failure from a
daemon HTTP rejection.

`datumctl connect status --output json` is the primary joined view. It includes
desired and running state, each network's state, last error and failure stage,
interface names, packet counters, and current network intent. `doctor` checks
installation and helper readiness without opening an interface.

## Structured Logs

The daemon writes structured logs of requests, enrollment, and each
attachment's lifecycle to standard error or its `--log-file`; `--debug` adds
detail. Logs carry no secret, token or endpoint answer. The gateway emits
`connect_ip_session_closed` and periodic health events per session.

## Metrics

The Connect Gateway service exposes operator-only Prometheus metrics. They are
not exposed on a project VPC interface, regardless of whether gateway capacity
is shared or dedicated. Metrics include:

- active and opened CONNECT-IP sessions;
- transport errors and policy drops;
- datagrams, packets, and bytes by direction;
- effective MTU capacity;
- gateway injection and return-path activity.

The controller exposes its own internal metrics on port 8080 and liveness and
readiness probes on 8081. These are cluster operational endpoints, not project
data-plane interfaces.

## Tracing

The device daemon does not export traces. The Rust daemon of earlier releases
propagated W3C trace context in CONNECT-IP setup; gateway tracing is
configured on the gateway.

## Diagnosing the Packet Path

Compare counters in this order:

| Observation | Likely segment |
| --- | --- |
| Client interface count does not advance | Local route, application, or native interface |
| Client send advances; gateway receive does not | Network path, admission, or MTU |
| Gateway receive advances; TUN injection does not | Gateway grant or packet policy |
| Injection advances; NAT/forwarding does not | Gateway OS forwarding, routes, or nftables |
| NAT advances; return does not | VPC route, firewall, destination, or service |
| Gateway return advances; client receive does not | Return path or local interface |

Counters identify a segment, not a specific external firewall rule. Combine
them with VPC and gateway-service telemetry for final diagnosis.

## Alerting Guidance

The preview does not ship a complete alert set. Useful production signals are:

- Connector configuration rejection or gateway session failure (distinct signals);
- repeated project reconciliation failures;
- assigned gateway capacity unavailable or applied-config lag;
- persistent transport errors or MTU capacity below approval;
- growing policy-drop rates;
- desired managed attachment not running;
- absence of expected packet progress while a session is active.

## Related Documentation

- [CONNECT-IP Data Plane](./connect-ip-data-plane.md)
- [Daemon Architecture](../components/daemon-architecture.md)
- [Connect API and controller](../../connect-controller/README.md)
- [Headless preview validation](../headless-preview.md)
