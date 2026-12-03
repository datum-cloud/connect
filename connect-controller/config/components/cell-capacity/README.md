# Member capacity observation (opt-in)

The Connect `/cell-capacity` command runs in a selected member, not on the
project or Karmada API server. It observes requests in `masque-system` for the
configured Location. The `connect-cell-capacity` ConfigMap key `capacity.json`
is **one** `endpoints.Capacity` object (`metro`, `assignment`): use that cell's
operator-verified shared provider, service and listener UIDs, frontend, VIPs,
and backend ports. No customer, Network, endpoint list, kubeconfig or key
material belongs here. Recreating shared capacity requires requalification
and replacing the pins; restart the observer after changing configuration.

## Trust before activation

1. On the source, restrict **all** writes to requests and selection policies to
   the authorized Connect controller. Restrict direct Karmada Work/binding
   creation and override policies. A member cannot distinguish a forged Work
   from a genuine one by its labels, hostname or opaque name.
2. Install the member admission policy/binding with the observer stopped. Verify
   enforcement (including status) under the actual service accounts. These rules
   assume pull-mode `karmada-agent` and do not authenticate other deployments.
   Restrict token issuance, pod creation and impersonation for both identities;
   only trusted operators may edit policy, deployments, RBAC or capacity config.
3. Install the producer's GPR CRD **with the status subresource**. Before enabling
   delivery, verify the member starts with no requests created before enforcement;
   drain/recreate any untrusted inventory rather than adopting it. Do not
   propagate the observer, status, or these member policies from customer APIs.
4. Pin the built controller image by digest, mount the per-cell config, and
   scale the opt-in Deployment to one replica. Nothing enables it by default.

## Status contract

Each observation replaces `/status` using the member object's resourceVersion.
Status carries `observedRequestUID` (member UID), `observedGeneration` (integer),
`observedAt` (UTC RFC3339) and `phase` (`Pending` or `CapacityVerified`). Only
`CapacityVerified` includes `capacity.assignment` (the existing EndpointAssignment
JSON), `capacity.listenerGeneration` (integer) and `capacity.listenerResourceVersion`
(opaque string). It means the pinned listener was programmed with at least one
serving backend backed by a fresh instance lease, **not** that the requested
hostname works. On failed local evidence `Pending` drops the entire capacity
record. On API/observer outage, consumers must expire it. A deleted request
leaves no child, finalizer, registration, certificate, DNS record or grant.

Before using a positive observation the hub must authenticate the selected
member independently, match the current source delivery receipt, bind the member
incarnation and its spec to that exact source incarnation, match generation,
and reject future, pre-incarnation or >=60-second-old observations. Never use
reflected status by name alone. This component implements no status reflection.
Without a verified binding/transport the hub must leave provisioning pending.
Private-key sourcing and immutable delivery remain with the separate selected-cell
writer. Provider acknowledgements, external TLS/protocol probes, DNS readiness
and teardown are separate checks; capacity is not authorization or retirement.
