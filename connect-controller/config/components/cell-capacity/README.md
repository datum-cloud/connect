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

## Authorized inventory drain

Keep the observer stopped. Withdraw delivery at the trusted source first and let
the Karmada agent remove its member requests. For an orphan in an active
namespace, an authorized member administrator may use the site's audited,
time-limited break-glass procedure to act as the delivery service account.
Verify the member, namespace, name and UID; delete that request with a UID
precondition, confirm absence, and revoke temporary access before resuming
delivery. Do not disable admission, distribute agent tokens, or grant an
operator standing impersonation rights. The namespace-controller service
account may delete requests only during termination of `masque-system`; do
not delete the namespace to drain a request.

## Serving requests

For a request with `certificateRef` the agent also needs `get`, `list` and `watch` on Secrets and
create/update/delete on `MASQUEEndpoint`s in `masque-system`. It refuses a
Secret that is missing, not `kubernetes.io/tls`, lacks the revision annotation,
or whose leaf digest or single DNS name differs from the request. It never
adopts an endpoint it does not control. Its endpoints carry the
`connect.datumapis.com/cell-agent-disable` finalizer: withdrawal first sets
`enabled: false` at a higher revision and the finalizer is released only once
every live instance reports `Disabled` with forwarding stopped. If the provider
never acknowledges, the endpoint stays until an operator intervenes.
`Serving` follows the managed path's acknowledgement rules: state `Applied`
at the request revision and certificate revision, a provider lease with a holder,
and programmed listener backends. The agent trusts its cell's control plane, so
it never judges how old a provider heartbeat is: only the reported state counts.
A provider lease past its duration (renewal time plus `leaseDurationSeconds`)
is the exception: the provider is not serving.

## Rounds and API rate limit

A round starts when a request, a `MASQUEEndpoint`, an `EdgeInstance` or a certificate Secret in `masque-system` changes, about 200 milliseconds after the first change of a burst, and has 45 seconds to finish. Rounds never overlap, and changes that arrive during a round start one more after it. A `MASQUEEndpoint` update that only moves a provider heartbeat time does not start a round, and neither do the agent's own status writes. Provider `Lease`s are watched too: one created, deleted, released, taken by another holder or reacquired starts a round, and so does one that becomes valid (its first renewal or sequence number). Later renewals, which only move times, do not, except the renewal that ends a lease the last round found expired. Nothing repeats on a timer. A round runs again by itself in two cases. It retries after a failure (an API error, a failed write, a lost race or a panic), after 1 second, then 2, 4 and so on up to 5 minutes while failures continue, starting over after a clean round. It also wakes once at the next known deadline: a serving lease's renewal time plus its duration, a certificate's `NotBefore` or `NotAfter`, or an object dated ahead of the clock. That wake reads only the cache and writes status only if the answer changed. A request that is not serving waits for the object it needs to change: its Secret, its `MASQUEEndpoint`, the provider instances or their leases.

The counter `connect_cell_agent_rounds_total{cause}` counts the rounds the agent started, on the controller-runtime metrics endpoint. `cause` is `event` for a watched change or the startup round, `wake` for the one-shot deadline wake, and `retry` for the backoff after a failed round. The agent tells a wake or retry from an event by the timer its last round asked for: a round that starts once that time has passed counts as the timer's cause, and any earlier round counts as an event. A change that runs a round before the timer is due does not cancel it. The agent keeps the earliest pending deadline, as the work queue does, so the round at that time still counts as the wake or retry. A change that lands in the same moment as the timer is counted as the timer. The count relies on rounds never overlapping. A high `event` rate while rounds run long means heartbeats and renewals are starting rounds that chain into each other, and a steady `retry` rate means rounds keep failing. The count adds no timer; it is read when a round starts.

Certificate Secrets are watched, through a cache that holds only the Secrets in `masque-system` that carry the `work.karmada.io/permanent-id` label. Karmada puts that label on every object it applies to a member, so the delivered certificate Secrets have it and no other Secret is listed or cached. Only a Secret named `<request>-<certificate revision>` can start a round, and so can a change of its revision annotation. The label selector limits only what the agent caches. RBAC cannot restrict list and watch by label, so the Role grants `list` and `watch` on all Secrets in `masque-system`, not only the delivered ones. This is accepted: the namespace holds the delivered certificates and the agent's own credentials. A Secret that is not in the cache is read live once before the request is reported `CertificateMissing`.

The `EdgeAttachment`s in `masque-system` and the pinned `EdgeProvider`, `EdgeService` and `EdgeListener` are watched too, and start a round when their spec or status changes; a heartbeat or probe time that only moves does not. The cache selects the three pinned objects by `metadata.name`, in the namespaces `capacity.json` names, so the Role can grant them by `resourceNames`. Every object a round reads is watched, so a request that is not serving always waits on an object whose change announces itself. A heartbeat or renewal is let through in two cases. The agent rejects an acknowledgment or renewal that is not newer than the instance, its lease or a backend attachment (it belongs to an earlier incarnation), and then only a newer heartbeat can change the answer. It also rejects a lease that has expired, and then only a newer renewal can change the answer. The round records the time it needs one after, and the first heartbeat or renewal past it starts a round. A round also retries after a failure, with backoff.

Five checks compare an object's time with the clock and nothing changes when the time passes: a certificate that is not valid yet, a certificate that expires, a request stamped a little ahead of the agent's clock, a provider lease acquired a little ahead of it, and a provider lease that reaches the end of its duration (a provider that hangs or loses its node stops renewing and writes nothing). The last two waits come from the lease's own times: the round plans one wake at the renewal time plus the lease duration (plus the skew), and the wake only re-reads the cache. A renewal that landed meanwhile just moves the next wake and writes no status. The clock-ahead checks accept up to 2 seconds early (the provider clock skew), and a round that still finds one waiting plans a single wake for the moment it will pass. That wake is not a repeating timer and not a retry; it is planned again only if the next round still needs it. A Secret that cannot be read (a timeout, a server error, a refusal) is a failure and retries with backoff; one that is not there waits for its watch.

## Readiness

The agent is a controller-runtime manager. Its cache holds `masque-system` (of the Secrets only the delivered ones, see above) and the three pinned objects. Everything a round reads comes from the cache: requests, `MASQUEEndpoint`s, `EdgeInstance`s, provider leases, certificate Secrets, attachments and the pinned provider, service and listener. `/readyz` does not depend on holding the Lease. Every replica, leader or standby, is ready only when its cache has synced every watched kind and SelfSubjectAccessReviews confirm it holds every permission a round or the election uses:

- in `masque-system`: list and watch `gatewayprovisioningrequests`, `masqueendpoints`, `edgeinstances`, `secrets` and `leases` (the cache); update `gatewayprovisioningrequests/status`; get `secrets`; create, update and delete `masqueendpoints`; get `leases` (leader election), and list and watch `edgeattachments`;
- cluster-wide: list and watch the `EdgeProvider` named in `capacity.json`;
- in the namespace `capacity.json` names for them: list and watch that `EdgeService` and that `EdgeListener`;
- with `--leader-elect`: create `leases` and update the election Lease in `masque-system`.

The list is built from `capacity.json`, and a test checks it against every call a round makes. The Role also grants `get` on `masqueendpoints` and `create` and `patch` on events; no round needs them (reads come from the cache, and the election's event recorder is best effort), so readiness does not ask. The confirmation runs in the background on every replica, once at start; it runs again only when a round fails with Forbidden or Unauthorized, and, with 1 second doubling to 5 minutes, while something is refused. A confirmed answer is never re-confirmed on a timer. The probe only reads the latest answer and never calls the API server. Creating a SelfSubjectAccessReview needs no grant (the `system:basic-user` ClusterRole gives it to every authenticated identity). The leader must also have completed a round, and its latest round must not have failed authentication, panicked or hit a missing CRD, so an image that panics on every round stops its own rollout. How long ago the last round ran does not count: rounds start when something changes, so a quiet cell has long gaps between them. A Forbidden round error does not count either, beyond triggering a new permission check: missing permissions are the access check's job, and admission refusing one request must not take the agent out of service. A missing CRD or a missing permission keeps the controller's sources retrying and logging, and the replica not ready. With `maxUnavailable: 0`, a rollout on missing RBAC or CRDs therefore stops at the new replica and the working one keeps running. If the working replica is already gone, for example after a node loss, the new one waits not ready and the cell has no agent: no rounds run, so no request is served or acknowledged. Install the RBAC and CRDs first, and the replica recovers on its own, within a probe period of the fix.

In a round, the agent reads the pinned provider, service, listener, provider instances, their leases and the listener's backend attachments once (all from the cache). Every request then reuses those reads for up to 5 seconds. Each request still reads its own Secret and `MASQUEEndpoint` from the cache, and writes its status; the cached read can lag, and a write made from a stale read is refused by its resourceVersion and redone in the next round.

Serving gets two thirds of the round. Retirement always runs in the last third, so withdrawn endpoints are disabled and removed even when serving runs out of time. Requests that serving did not reach keep their endpoints and are served in the next round.

The agent supports up to **50 serving requests per cell**. Such a round makes about 220 API calls. The default client rate limit, `--kube-api-qps=20` and `--kube-api-burst=40`, finishes those calls in about 11 seconds. To serve more requests, raise both flags in the Deployment's `args` and confirm the cell API server can take the load.

## Deploy order

The agent no longer rewrites an unchanged status. For gateway demand (identity-only placements), the hub controller does not treat a report as expired by age: it judges a report by identity alone. Managed (legacy) endpoints keep their freshness rules, and they never read this agent's reports. An older controller expires a demand report 60 seconds after its `observedAt`, so it would withdraw every serving request from an agent that no longer refreshes. That controller change is merged and the controller image follows main, so the order is already met; the agent image is pinned, so bump it only to a build that includes the controller change.

## Status contract

The observer rechecks local evidence every round. Changed evidence replaces
`/status` immediately using the member object's resourceVersion. Identical
status is never written again: the status is not a heartbeat, and `observedAt`
records when its content was produced.
Status carries `observedRequestUID` (member UID), `observedGeneration` (integer),
`observedAt` (UTC RFC3339) and `phase` (`Pending` or `CapacityVerified`). Only
`CapacityVerified` includes `capacity.assignment` (the existing EndpointAssignment
JSON), `capacity.listenerGeneration` (integer) and `capacity.listenerResourceVersion`
(opaque string). It means the pinned listener was programmed with at least one
serving backend backed by an instance whose lease has a holder, **not** that the requested
hostname works. On failed local evidence `Pending` drops the entire capacity
record. In gateway demand, the hub does not expire a report by age; the cell's control plane is
trusted to be running, and a report that says the cell cannot serve withdraws
it. A deleted
capacity-only request leaves no child; a served request leaves only its
endpoint until the provider confirms it is disabled.

Before using a positive observation the hub must authenticate the selected
member independently, match the current source delivery receipt, bind the member
incarnation and its spec to that exact source incarnation, match generation,
and, for managed endpoints, reject future or stale observations; gateway demand judges identity alone. Never use
reflected status by name alone. This component implements no status reflection.
Without a verified binding/transport the hub must leave provisioning pending.
Private-key sourcing and Secret delivery remain with the hub controller.
`Serving` covers in-cell provider acknowledgements only; external TLS/protocol
probes and DNS readiness are separate checks, and capacity is not authorization.

## Reading certificate Secrets from another namespace (opt-in)

`--serving-certificate-namespace=<name>` makes the agent read the request's certificate Secret, and cache and watch Secrets, in that namespace instead of `masque-system`. The default (empty) is unchanged. It must be a namespace name other than `masque-system`, and must match the hub controller's flag of the same name: the controller writes the Secrets on the hub in that namespace and Karmada delivers them to the same namespace on the member. Requests, `MASQUEEndpoint`s and leases stay in `masque-system`. The agent only reads Secrets and creates none. Start it with the flag only after the hub controller has copied every served endpoint's Secret to the new namespace (the controller logs when each copy is made; see the gateway demand README), or an endpoint that has no copy reports `CertificateMissing` until its next certificate arrives.

Today's Secret RBAC, from `observer.yaml`, is `get`, `list` and `watch` on Secrets in `masque-system` only. With the flag, install the `serving-namespace` component (`kustomize build config/components/cell-capacity/serving-namespace`) on the member: a Role and RoleBinding granting the same three verbs in the new namespace (rename the namespace in it to match the flag). `get` serves a Secret the cache does not hold; `list` and `watch` feed the cache, which keeps only Secrets carrying the Karmada permanent-id label. Then drop the Secret rule from `observer.yaml`'s Role, since the agent no longer reads in `masque-system`.

`/readyz` depends on that grant. At start and after a refused round the agent asks the API server whether it holds every permission it uses, and with the flag set that list names the new namespace. Without the Role and RoleBinding every replica stays not ready and no round runs, so install them before starting the agent with the flag. The namespace must exist on the member before Karmada can deliver into it; create it there rather than letting it propagate from the hub (see the gateway demand README).
