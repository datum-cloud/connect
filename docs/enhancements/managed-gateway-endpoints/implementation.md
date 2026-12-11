# Managed endpoints implementation

> [!NOTE]
>
> This is a record of the implementation as it stood. The Rust client it
> describes, and its tests and packet qualification runner, have since been
> removed; the Go daemon in `connect-daemon` replaced it and does not use the
> credential broker or a shared transport pool. The exception is
> [Hostname ownership, DNS challenge and accepted risks](#hostname-ownership-dns-challenge-and-accepted-risks),
> which describes current demand mode.

It builds on the managed-network gateway prototype described in
[managed-network-galactic-prototype.md](../../managed-network-galactic-prototype.md).
The deployment owns all cluster configuration.

## Hostname ownership, DNS challenge and accepted risks

This section describes current behavior with `--gateway-demand`. It carries
over the parts of the shared managed gateway design ([#73](https://github.com/datum-cloud/connect/pull/73)) that still hold. The
[gateway-demand README](../../../connect-controller/config/components/gateway-demand/README.md)
covers serving, cleanup and hub admission.

### Hostname ownership

- Connect owns every gateway hostname. It reserves one `ConnectEndpoint` per
  gateway and Location in the service-provider Project. The reservation name is
  a hash of the customer Project UID, gateway UID and Location, so a retry or
  another controller replica reaches the same reservation
  ([`lifecycle.go`](../../../connect-controller/internal/endpoints/lifecycle.go)).
- The hostname is `gw-` and 20 random bytes in hex, directly under
  `--endpoint-domain`. Connect picks it once, when it creates the reservation,
  and stores it there. It does not derive from resource UIDs, which stay
  internal.
- A create that finds the reservation already present reuses it only when its
  Project UID, gateway UID, Location, allocation scope and domain all match.
  Anything else fails as an identity collision. Connect never allocates a second
  hostname for the same gateway and Location, and never reuses a reservation
  that is draining or retired.
- Hub admission accepts a request hostname only as `gw-<40 hex>` directly under
  the domain, and keeps it immutable.
- A gateway recreated under the same name has a new UID, so it gets a new
  hostname.
- Pod replacement, certificate rotation and reassignment to another cell keep
  the hostname. A Location that is deleted or stops matching keeps it through a
  10-minute hold. A deleted gateway or Project drains at once.
- A hostname that ever had a certificate is never reused. Demand mode has no
  authoritative evidence that DNS answers are gone, so the reservation stays as
  a `Retired` tombstone. Selecting that Location again for the same gateway
  reports `HostnameRetired`; recreate the gateway to serve it
  ([`service.go`](../../../connect-controller/internal/endpoints/service.go)).
- The reservation has no owner reference to the customer Project and records
  the Project and gateway UIDs, so cleanup continues after the customer Project
  is deleted. The service Project must outlive its endpoints.

### DNS challenge safeguards

These checks live in
[`resources.go`](../../../connect-controller/internal/endpoints/resources.go).

- The `TLSCertificate` request names only the hostname and sets
  `issuance: DNS01`. `Auto` would pick HTTP-01 for a non-wildcard name and need
  a challenge listener. Demand mode requires `--endpoint-ordinary-dns01`, so the
  request carries no `managedWriterUID`.
- Connect publishes a challenge record only when
  `status.requiredDNSRecords` holds exactly one record: a CNAME named
  `_acme-challenge.<hostname>` with a non-empty target. Anything else waits or
  fails.
- Connect writes records only in the configured `DNSZone`, after checking that
  the zone's domain equals `--endpoint-domain`, and refuses names outside it.
- Every record carries the endpoint's owner label. Connect refuses to update or
  delete a record without that label and deletes with UID and resourceVersion
  preconditions, so it never adopts or deletes a foreign record.
- The challenge CNAME stays in place for renewal. Cleanup removes it last,
  after it deletes the certificate request and confirms the stored certificate
  Secret is gone.
- Connect pins the certificate request UID when it first sees it and fails if
  the UID or the requested spec changes. Before delivery it requires a Ready
  condition for the current generation, a stored Secret whose upstream UID
  label matches, and a leaf that is currently valid, names only the hostname,
  and whose DER SHA-256 equals `status.certificateRevision`.
- Neither the challenge CNAME nor the A/AAAA records grant access to a VPC.
  Access comes from the `MASQUEAuthorizedKey` for each Connector.

### Accepted risks

- **Writer name scope.** The service Project writer can create
  `TLSCertificate`s and write `DNSRecordSet`s in the shared zone, so it can get
  a certificate for any name in the zone that ordinary certificate policy
  allows, not only allocated hostnames. DNS01 proves control of the zone to the
  CA, not allocation to a gateway, and Certificates does not read reservations.
  Demand mode has no writer binding to narrow this. Restrict who can obtain
  that identity.
- **Key custody.** Private keys pass through Certificates storage, the Karmada
  hub (as `masque-system` Secrets and inside the Works that embed them) and the
  serving cell. The hub controller, the Karmada agent and cell administrators
  are trusted with them. Keys never enter a customer Project or a connection
  descriptor.
- **DNS withdrawal does not stop traffic.** Removing the A/AAAA records does not
  end open sessions or flush cached answers. Cleanup first withdraws the
  certificate under a higher revision so the member disables the endpoint, and
  waits for the member's report on that revision, or ten minutes, before it
  removes the records
  ([`demand_serving.go`](../../../connect-controller/internal/endpoints/demand_serving.go)).
  If the member never reports, the records go after ten minutes without proof
  that forwarding stopped.
- **Admission limits.** Hub admission cannot read other objects, so the
  controller holds the checks that span objects. The
  [gateway-demand README](../../../connect-controller/config/components/gateway-demand/README.md#hub-admission-and-identity)
  lists them.
- **Tombstones accumulate.** Retired hostnames are never released, so retired
  reservations stay in the service Project.

## Revised shared transport contract

Agreed with Galactic, Certificates and Infrastructure: gateways and endpoints
are independent of networks. Customer bindings explicitly name gateway,
connector and network. Policies must explicitly list allowed `networkRefs`;
an old policy without this list grants no managed network access. Gateway
permission alone never authorizes a stream.

The latest name-based contract removes all identity UID fields and customer
project information from `MASQUEEndpoint`. Galactic's public CreateRequest takes
`EndpointRef:{namespace,name}` and `VPC:{namespace,name}`, with no Network or
Binding fields. Galactic resolves its own VPC incarnation internally. Connect
retains private ConnectGrant network/binding/VPC pins and checks the local VPC
before and after minting; recreation retires the credential rather than returning
it. Source-project authorization stays in the authenticated Connect broker.
The certificate revision and runtime delivery identity pins are unchanged.
The new Galactic dependency is published and pinned below; final-head GitHub CI
must be verified separately from local tests.

Operator JSON separates `capacity:[{metro,assignment:{cell,provider,providerUID,frontend,listenerRef,addresses}}]`
from `reachability:[{networkUID,cell,vpcRef:{namespace,name,uid}}]`.
`cells` and `probeURL` retain their existing shape. A binding requires an exact
reachability mapping in the already selected cell; no roaming is allowed.
Endpoint probe fields include `kind:ListenerReachability`, `endpointUID`, the exact
trusted `assignment`, `listener:{uid,generation,resourceVersion}`, and
`addressChecks:[{address,family,h3,h2}]`, plus `endpointRef:{namespace,name}`,
`hostname`, `revision`, `certificateRevision`, `cell`, `checkedAt`, `h3`, `h2`, `dns`.
Each configured IPv4/IPv6 address must appear exactly once with the correct family
and both protocols true. Aggregate booleans alone never establish readiness.
Network forwarding qualification is separate, per binding.

Public hostname labels are allocated randomly once and stored in the reservation.
UIDs remain internal recreation fences, never user inputs or public host labels.
The client shares one physical transport per endpoint and security context,
with separately authenticated streams, refresh and cancellation per binding.
Local overlapping routes remain unsupported. Server fake-backend tests, actual
Rust client pooling tests, and deployed packet qualification are separate gates.

The controller and Rust client implement this contract. It depends on the
Certificates service's generic Project/writer/suffix authorization (no Connect
reservation reader). Qualify deployed Milo isolation
and grant withdrawal, and inventory legacy requests before changing the schema.

## Lifecycle contracts

Managed CRD definitions are installed globally in core Milo, with Project-local
instances. The opt-in native admission guard and separately scoped IAM grants
are required; Project discovery is not an access boundary. Follow the
[ordered bootstrap and live authorization gates](../../../connect-controller/config/components/managed-endpoints/admission/README.md).
The guard defaults to denial and requires observed writer username/UID and
trusted singleton service Project context. It never substitutes for GET/LIST/WATCH
authorization. The credential mechanism must support renewal.

Connect owns namespaced `connect.datumapis.com/v1alpha1 ConnectEndpoint`
(`connectendpoints`) in an explicitly configured service-provider Project.
It has no customer owner reference. Immutable identity is
`spec.customerProjectUID`, `gatewayUID`, `metro`, `hostname`. `spec.lifecycle`
is `Active`, `Deleting`, or `Retired`. Assignment pins one existing cell, independent of VPCs.
Customer placements share the endpoint when Locations resolve to the same metro.
Gateway availability counts distinct metros, not duplicate Location placements.

Connect allocates and retires names. It requests one explicit DNS01 name through
the service Project writer. With `--endpoint-ordinary-dns01`, the request uses
only `dnsNames` and `issuance`; ordinary certificate policy applies. With
`--certificate-writer-uid`, Connect also sets `TLSCertificate.spec.managedWriterUID`.
Exactly one mode must be configured. A denied request is not retried in the other mode.
In writer-bound mode,
Certificates checks the writer, service Project, namespace and DNS suffix;
it does not read the reservation. The controller can request **any** name
inside that boundary. Its local certificate UID pin still prevents delivery
of material from a replacement request. Certificates rechecks writer access
before issuance and renewal; loss of access suspends renewal, not existing TLS.
`TLSCertificate.status.certificateRevision` is lowercase SHA256 of leaf DER.
Publish the exact `status.requiredDNSRecords` CNAME. Keys never enter Projects.

Galactic agreed: namespaced `galactic.datumapis.com/v1alpha1 MASQUEEndpoint`
spec contains `provider`, `hostname`,
positive monotonic `revision`, `certificateRef:{name,revision}`, and `enabled`.
Identity is immutable. Revision increases for certificate changes and disable.
Certificate revision is leaf DER SHA256, never ordered by expiry.
`status.instances[]` keys on actual `instanceName`, with
`observedRevision`, `appliedRevision`, `appliedCertificateRevision`,
`state` (Applied/Disabled/Error), `forwardingStopped`, `lastHeartbeatTime`,
and `message`. Provider durable fences use namespace plus canonical hostname,
pin the registration name/provider and retain revision/revocation tombstones.
Neither metadata nor wire fields substitute hidden identity UID annotations.

Each cell/metro has a separate control plane. Placement stays in the service
Project assignment, not in the local registration or its fence. Exact single-cell
distribution, scoped credentials and the configured selected API client enforce
placement. Missing selected clients never fall back to another API. Identically
named registrations and instances in another control plane cannot supply apply,
stop or cleanup evidence. Grant authority selection, CreateRequest.Cell and
VPC/cell allocation ledgers remain scoped to the saved assignment.

Provider remains explicit: multiple named EdgeProviders may coexist in the same
API/namespace, with separate ServiceAccounts/approval. Runtime `--provider`,
membership providerRef and authority provider checks select that local provider.
Galactic removes the redundant provider `--cell` flag, not authority `--cell`.
Probe cell is independently trusted operator evidence, never copied from the
registration. No controller configuration flags or certificate contracts change.

Coordinate CRDs, provider arguments and binaries on the original control plane.
Never reset delivery receipts or hostname fences for this schema change. Connect
accepts an unchanged resource incarnation with the exact new desired spec; if
legacy placement fields still make that spec differ at the same revision, it
fails closed instead of mutating the revision in place. A subsequent real config
change must still increase the revision. Placement-requiring provider rollback
is unsupported once new-format fences are written.

Relevant instances come from provider-matching EdgeInstances and their
same-name, owner-UID-bound Leases, never the acknowledgment list. Check Lease
renewal/duration/released state and acknowledgments no older than ten seconds.
Each acknowledgment must be strictly after both instance creation and Lease
acquireTime. Missing incarnation timestamps fail closed; no UID is copied into
the acknowledgment. Existing internal Edge membership fields remain unchanged.
Readiness requires all relevant instances, exact revisions, and fresh external
DNS/TLS/H3/H2 probes. A Karmada delivery acknowledgment alone is insufficient.

The shared EdgeListener is independently pinned by namespace/name/UID, approved
EdgeProvider UID, EdgeService namespace/name/UID, explicit TCP/UDP backend ports,
and canonical public VIPs. It must have current-generation Accepted and Programmed
conditions and status.observedGeneration, and TCP+UDP public port 443. Galactic
lists every attachment in `status.backends`, including draining and unallocated
ones, so enabling and capacity checks consider only backends with
`serving: true`. A disable checks every reported backend. A checked backend is
correlated by attachment UID, service/provider, instance, pod, node, private
ingress address and host link. Serving attachments additionally need current
Ready and Programmed conditions; their acknowledgment must be newer than
attachment creation as well as instance creation and Lease acquireTime. Lease
provider labels, annotations, owner UID, holder and expiry must be valid. Every
live provider instance still requires an acknowledgment, including draining and
nonserving instances. An EdgeInstance being deleted is not live when enabling;
a disable still requires it to stop forwarding. Provider heartbeat and Lease
timestamps may run up to two seconds ahead of the controller's clock.

Infrastructure agreed: per-endpoint Karmada PropagationPolicy exact resource
selectors for registration and Secret, `propagateDeps:false`, one clusterNames
entry, no failover. Direct read-only cell clients inspect membership and applied
status. Shared zone and capacity are operator-owned and never endpoint-owned.

## Durable lifecycle

`ConnectEndpoint` also records customer Project/name and gateway namespace/name.
Assignment contains only `cell`, `provider` and `frontend`. Identity and an established assignment are
immutable. Reservation creation is deterministic and retry-safe. No endpoint
owns a Project, shared zone, VPC or provider deployment.

`status.revision` fences registration changes. `status.certificateRevision`
tracks the desired leaf, `status.deliveryReceipts` records every versioned
Secret before delivery, and `status.verifiedAt` expires readiness after ten
seconds for endpoints that are not demand endpoints. A demand endpoint stays
ready while it is programmed at its current revision on its assigned cell, so a
slow sweep or a missing cell report does not withdraw it. Secret names are `<endpoint-name>-<leaf-DER-sha256>`. Each carries only
the `masque.galactic.datumapis.com/certificate-revision` annotation. Distributed
Secret, registration and policy objects have no endpoint UID label. Private
`status.deliveryReceipts[]` stores `{apiVersion,kind,namespace,name,uid,contentDigest,state}`
for cleanup preconditions. A content digest is saved before creation, with an
empty UID until the returned incarnation is bound. Cleanup can recover a crash
between those writes only if content still matches. The digest contains no key
bytes. After an uncertain create, adoption requires
exact desired registration/policy spec or versioned Secret bytes and revision;
a recorded incarnation can never be replaced or silently adopted. Legacy
identity-bearing deliveries require explicit migration, not automatic relabeling.
Karmada policy
selects the registration and all retained versions in exactly one cell. Previous
versions are removed only after the replacement is applied and externally
verified; actual hub and selected-cell absence is required before marking receipts
Removed. Their names, digests and incarnation receipts remain durable.

The consumer requires current-generation TLSCertificate Ready, pinned request
UID and source Secret UID label, matching key/certificate, exact hostname,
validity and leaf revision. Shorter-lived rekeys are accepted. Five minutes
before expiry, DNS is withdrawn even if issuance is failing.

Readiness reads the selected cell directly, including exact registration scope,
certificate name/revision and enable state. It does not rely on reflected
Karmada ResourceBinding status. Stale or unavailable membership blocks readiness
and cleanup conservatively. Galactic's runtime lease gate remains authoritative;
`forwardingStopped` is not a claim of verified kernel route withdrawal.

Cleanup is persisted in `status.cleanupStep`: disable at a new revision, await
a fresh acknowledgment of that revision with `forwardingStopped` (state Disabled,
or Error when the provider rejects the fence or spec) from every live provider
instance, without requiring a Programmed listener, withdraw DNS, drain cached
DNS for two minutes, remove registration and all keys, delete the certificate
request, await central stored-key removal, remove challenge, retire grants, retain
the reservation. A customer Project deletion cannot garbage-collect this state.
API failures are not interpreted as deletion or allowed to stop independent
certificate renewal and expiry handling. Endpoint DELETE is not granted to
the runtime identity; service Project retention is an infrastructure prerequisite.

Re-adding a metro for the same live Project/gateway UIDs may reactivate
only after complete retirement. Hostname, endpoint UID and cell stay unchanged.
`status.activationRevision` starts a new credential epoch above the disable
revision. Old grant receipts and allocation tombstones remain retired. Draining
reservations cannot reactivate. Recreated gateways get different reservations.

`ConnectGrant` (`connect.datumapis.com/v1alpha1`, plural `connectgrants`) stores
immutable endpointName/UID, bindingName/UID, networkName/UID, vpcRef,
policyRevision, connectorID and cell,
plus `status.state` (`Active`, `Retiring`, `Retired`). It never stores a credential. The broker uses
Galactic's public `pkg/masquegrant` facade, not a new authority HTTP API. Retries
rotate the same deterministic connector, preserving its /96; revocation retains
the allocation tombstone. No broker call initializes a missing ledger.

## API simplification and upgrade

This follow-up implements the simplification; previous published CI evidence does
not qualify its final head. Deploy the generic Certificates policy and schema before enabling the new Connect
writer. Requalify Project isolation and writer withdrawal before issuing any name.
Inventory and explicitly replace any legacy reservation-bound requests.

Managed customer placements publish hostname, metro and conditions, not the
service Project reservation name or certificate expiry. `assignmentRef` remains
legacy-only and managed writers clear it. Internal lookup uses resolved gateway
identity and metro. Internal expiry remains part of readiness and renewal.

Endpoint `spec.lifecycle` is desired state; `status.cleanupStep` is durable
progress. Standard `Ready` conditions require current observedGeneration plus
the existing fresh verification and expiry checks. Old phase/ready/reason fields
are retained temporarily in the schema for read compatibility, ignored for
authorization/readiness, and cleared by reconciliation. No legacy Ready boolean
is promoted to a successful condition.

The sole delivery inventory is `deliveryReceipts`. Planned records precede
creation; Created records bind returned UID; Removed records retain history.
Legacy deliveredSecrets names are converted before delivery or cleanup without
dropping existing receipts. A name without a UID/digest becomes Planned but
cannot adopt a preexisting object. After confirming absence a new desired digest
can be persisted before creation. Lost-response recovery requires the exact
persisted digest. Selectors use nonRemoved Secret records; stable Ready requires
every active receipt Created and UID-bound. Cleanup checks historical names too.
Reactivation retains receipt history and starts a new activation revision.
Changing the configured runtime namespace while receipts remain is rejected,
not treated as proof that their original objects disappeared.

Grant migration gives legacy retired precedence over retiring and Active.
Retiring is persisted before contacting the selected authority, even when it is
unavailable. Mint/refresh refuse nonActive receipts; successful retirement writes
Retired and clears the deprecated booleans. State transitions never resurrect a
tombstone. Retain compatibility fields until stored objects have been migrated;
do not prune them before conversion or roll back to legacy writers afterward.

Galactic's agreed facade is `New(client, namespace, cell)`; CreateRequest has no
Cell. The configured service injects cell scope and rejects foreign-cell records
on mutation. Administrative ledger Init keeps its explicit cell; Connect receipt
`spec.cell` remains essential for revocation after customer resources disappear.

## Runtime configuration

The existing Connect controller/ServiceAccount owns reconciliation. Required
flags when enabled:

Opt-in component `connect-controller/config/components/managed-endpoints/runtime`
provides only static read-only mounts/volumes, including the projected Karmada
token. From `config/base/manager`, select
`../../components/managed-endpoints/runtime`. It does not enable the feature,
create credentials, change RBAC or add flags; the deployment supplies those separately.

```text
--managed-endpoints
--endpoint-project-kubeconfig=/etc/connect/endpoint-project/kubeconfig.yaml
--endpoint-namespace=<service-project-namespace>
--endpoint-domain=<shared-zone-domain>
--endpoint-zone=<existing-DNSZone-name>
--karmada-kubeconfig=<delivery-kubeconfig>
--certificate-kubeconfig=/etc/connect/certificates/kubeconfig.yaml
--certificate-namespace=<central-certificate-secret-namespace>
--endpoint-runtime-namespace=masque-system
--endpoint-config=<operator-config.json>
```

`--endpoint-provisioning=false` stops new reservation creation/reactivation,
not renewal or cleanup. Configuration shape (all values operator supplied):

```json
{
  "capacity": [{
    "metro": "metro-id",
    "assignment": {
      "cell": "existing-cell", "provider": "existing-provider",
      "providerUID": "operator-pinned-provider-uid",
      "frontend": "existing-cell-frontend.example.test",
      "listenerRef": {
        "namespace": "galactic-system", "name": "masque-public",
        "uid": "operator-pinned-listener-uid",
        "serviceRef": {"namespace": "galactic-system", "name": "masque-ingress", "uid": "operator-pinned-service-uid"},
        "tcpBackendPort": 8443, "udpBackendPort": 8443
      },
      "addresses": {"ipv4": "192.0.2.10", "ipv6": "2001:db8::10"}
    }
  }],
  "reachability": [{
    "networkUID": "customer-network-uid", "cell": "existing-cell",
    "vpcRef": {"namespace": "vpc-namespace", "name": "vpc", "uid": "vpc-uid"}
  }],
  "cells": {"existing-cell": {
    "kubeconfig": "/etc/connect/cells/reader.yaml",
    "grantKubeconfig": "/etc/connect/cells/grants.yaml"
  }},
  "probeURL": "https://trusted-probe.example.test/endpoints"
}
```

The probe GET path appends the URL-encoded runtime namespace and registration
name as separate path segments. Its JSON report must contain exact
`endpointRef:{namespace,name}` for the selected-cell MASQUEEndpoint, `hostname`,
`revision`, `certificateRevision`, `cell`, a `checkedAt` timestamp
no older than ten seconds, and `h3`, `h2`, `dns` all true. HTTPS trust comes
from the controller's configured trust store. The image supplies `/endpoint-probe`,
but an operator must deploy and qualify its mTLS route and selected API credentials;
no synthetic success is permitted, and omission fails closed.

Listener and service namespaces are independently operator-pinned; they need not
equal `--endpoint-runtime-namespace`. Backend attachments, instances, Leases and
MASQUEEndpoint registrations remain fenced to the runtime namespace in the selected
cell. Service admission and traffic-policy conditions must match its current
generation. Both service and approved provider must retain SocketAccess and
PublicListener capabilities (provider versions `v1`), even while listener status
remains unchanged.

The example addresses are documentation-only, never allocated capacity. Supply
one or both actual public address families, at most one canonical literal each.
After verifying the selected listener, publish an A and/or AAAA record directly
at the allocated hostname, one DNSRecordSet per configured family. No regional
frontend DNS record is required. Before publication, wait for deletion of the
endpoint-owned legacy routing CNAME and any obsolete family. Foreign records
are never adopted or deleted. The separate `_acme-challenge` CNAME remains in
place for certificate renewal. Migration can briefly interrupt DNS resolution.
If trusted listener verification fails, withdraw owned routing records using
UID/resourceVersion deletion preconditions and clear Ready; retry incomplete
withdrawals. External probe propagation failures alone do not withdraw correctly
targeted records. DNS withdrawal cannot terminate
cached DNS or existing sessions; endpoint disable and authorization fences remain
separate obligations.

Retirement and reactivation require a fresh observation from a trusted DNS
provider covering every serving authority for the exact hostname. The provider
must attest that no routing answer remains (including aliases or wildcard
synthesis), supply a conservative historical maximum TTL for all previously
served routing answers, and identify a continuous absence epoch that changes
on any republication, including while the controller was offline. Uncertain
coverage, history or continuity must return an error. Kubernetes NotFound,
recursive lookups and a configured drain duration are not this evidence.
Cleanup persists the deadline, never shortens it within an epoch, and checks
again before destructive cleanup, retirement and reuse. There is currently no
production provider for this contract: deletion remains pending, not qualified.
Probe connections dial each pinned IP directly (no DNS redial or proxy) with
the endpoint hostname as TLS ServerName and HTTP authority. Every family must
pass fresh H3 and H2 checks. This is a reachability check, not a fallback test or
an authorized CONNECT-IP exchange. Normal clients retain H3-first and H2 fallback
only for connectivity failure, never authorization or TLS identity failure.

Assignment is immutable after selecting a cell. Existing managed reservations
without listener identity fail closed and are not silently upgraded, repinned or
rerouted. Reconcile their drain/removal explicitly before allocating replacement
reservations. The separate legacy gateway path is unchanged. Shared listener,
service, provider and VIPs are never endpoint-owned or removed by endpoint cleanup.

The probe echoes exact listener resourceVersion as well as UID/generation. Both
producer and consumer compare before/after observations, including current
backend mappings and acknowledgments. Concurrent status updates cause a retry,
even if generation is unchanged; this deliberately trades availability for
fail-closed evidence. Multi-object Kubernetes reads are not an atomic snapshot.
Acknowledgments, probe timestamps and published readiness have a ten-second
freshness limit. Lease duration is additionally enforced; the controller sweeps
every two seconds, with API/probe time added. These checks do not promise
instantaneous withdrawal. Missing shared-listener evidence also blocks cleanup
confirmation rather than assuming old sessions stopped; independent disable
delivery still runs first and no shared listener is deleted as a shortcut.

The optional broker requires `--credential-listen-address`,
`--credential-tls-cert` and `--credential-tls-key`. Its POST route is:

```text
/apis/resourcemanager.miloapis.com/v1alpha1/projects/{project}/control-plane/apis/connect.datumapis.com/v1alpha1/namespaces/{namespace}/connectnetworkbindings/{binding}/connection-credentials
```

It uses only the caller's bearer token for a named binding `create`
`connectnetworkbindings/connection-credentials` SelfSubjectAccessReview and GET.
Fresh privileged reads then enforce Connector readiness, policy, Project,
gateway, Network and endpoint UIDs. A final read rejects revocation during mint.
Responses are no-store, errors never return credentials. Frontend routing to this
listener is a separate release gate and remains disabled by default.

The service-project writer is an authenticated Milo IAM ServiceAccount, not a
synthetic mTLS group or system:masters. Configure the guard from observed username
and UID in the target service Project; do not derive either from a naming convention.
Certificates uses its separate pinned Project access reviewer and must configure the
same observed writer username and UID for its exact writer/Project admission checks.
The image supplies a [renewable exec credential helper](../../../connect-controller/cmd/service-account-credential/README.md)
for these kubeconfigs. Its five-minute local cache is not a five-minute bearer
revocation guarantee and does not terminate already-open watches.
Cell observer clients read registration, EdgeInstance, Lease, EdgeListener,
EdgeAttachment, EdgeService and cluster-scoped EdgeProvider objects;
Secret GET is also needed to verify cleanup. Central source Secret GET currently
has namespace scope. Both key-read residual privileges are explicit; they must
not be granted to customer identities. Grant clients are separate and may update
only operator-provisioned named ledgers, never endpoint fences.

## Validation and release gates

Keep `--endpoint-provisioning=false` until the deployment qualifies all three cleanup and
delivery gates:

- Wire the controller's `ObserveWithdrawal` to authoritative DNS evidence. It is
  currently unset: cleanup fails closed at DNS drain and cannot release the key
  or hostname. A successful reachability probe is not proof of withdrawal.
- Use a key-free deletion receipt or limit the cell reader's Secret GET to the
  exact inventoried names. The current cleanup reads the Secret; this repo does
  not establish the deployed reader's RBAC scope.
- Check that no other Karmada policy, including namespace-wide or fleet policies,
  can select delivery Secrets in the runtime namespace. Keep checking for policy
  drift after activation; a single-cell policy alone does not prove exclusivity.

Simplification validation passes locally: full controller race suite with real
Kubernetes 1.37 envtest, vet, macOS/Linux builds and both Kustomize exports.
New tests cover migration field preservation by the API server, irreversible
grant state transitions (including attempted field removal), unavailable-authority
revocation, denied mint/refresh while Retiring, no legacy readiness fallback,
condition generation fencing, lost-response inventory recovery, unproven legacy
adoption denial, retained cleanup history across reactivation, namespace drift
and managed placement redaction. Rust 1.98 H3/H2 pooling rerun passes 2 tests with
zero ignored. Final-head GitHub checks remain a separate pending publication gate.

Local tests cover real Galactic facade mint/rotate/retire and retained /96,
missing ledger/fence denial, source key/UID/revision checks, exact DNS challenge,
single-cell policy, shorter rekey, expiry withdrawal, partial membership and
stale acknowledgments, durable deletion, retry-safe metro collapse, reactivation
epochs and real Kubernetes CRD immutability validation. Fake clients do not
establish DNS propagation, ACME issuance, Karmada behavior or packet forwarding.

Placement regressions use separate API clients with identical registration and
instance names. Only the selected API can satisfy apply, forwarding-stop and
cleanup checks; missing selected clients fail closed. Grant tests separately
require the selected authority and VPC reader, preserving cell-scoped receipts
and allocation retries. Provider filtering and all-replica stop checks remain.

Passed locally: the full controller race suite (including Kubernetes 1.37
envtest), native macOS build, Linux/amd64 cross-build, and stock Kustomize renders
of both opt-in managed and default customer exports. The resource fixture drives
central certificate consumption through generated delivery, instance/Lease
acknowledgments, DNS and readiness, with an explicitly simulated probe. The
separate broker fixture calls the published Galactic grant/ledger implementation.

Commands used:

```sh
make manifests CONTROLLER_GEN='go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.21.0'
KUBEBUILDER_ASSETS=<Kubernetes-1.37-envtest> go test -race ./...
go build -o /tmp/connect-managed-controller ./cmd/controller
GOOS=linux GOARCH=amd64 go build -o /tmp/connect-managed-controller-linux ./cmd/controller
kubectl kustomize config/components/managed-endpoints/crd
```

Dependencies:

- Certificates: immutable managedWriterUID, exact authenticated Project/writer
  scope, managed suffix enforcement and fresh namespaced writer-access reviews
  replace the reservation handshake. DNS01 and protected-domain checks remain
  mandatory.
- Deployment: owns exact dependency pins and readiness qualification against
  independently configured writer identity.
- Galactic: a revision that preserves MASQUEEndpoint and the grant facade and
  includes public EdgeListener delivery. Endpoint synchronization precedes
  attachment readiness; Applied acknowledgments are gated on running
  transports and the current provider Lease. Independent disable processing
  remains active when listener preparation is unavailable. The configured-cell
  facade removes request-supplied cell and rejects foreign cell mutations.
  Administrative ledger scoping is unchanged. Registration placement and the
  provider `--cell` flag are gone; the name-only facade, local provider
  selection, instance acknowledgments and authority wire contract remain.
  Providers require the get-only tenant service/VPC reader role before
  upgrade. Previous experimental managed records fail closed; drain them with
  the old version before upgrading rather than reinterpreting them as legacy
  grants.

The Galactic dependency requires Go 1.26.4 and Kubernetes Go modules 0.37.2;
the controller module follows those minimum versions. Controller generation
remains pinned to 0.21.0 for consistent existing manifests.

Release remains blocked on qualified image/OCI digests, real trusted probe
service, authenticated credential frontend routing and live ACME/DNS/Karmada/
Galactic H3/H2/VPC qualification. Deployment wrappers are opt-in.
This document claims none of those live results.

## Shared-transport validation and migration

The Rust client's `pool_tests`, since removed, used real loopback TLS/TCP and QUIC peers,
count physical connections and compare distinct stream IDs. They cover two VPC
streams, denied third/replayed selectors, one-stream revocation, credential expiry,
refresh and reconnect after a physical connection failure. No OS adapter is
created. Separate project/security-context pools open separate connections.
The privileged helper continues to reject overlapping active routes.
The daemon owns a pool per enrolled project/security context; each request has
its own bearer. A single H3 datagram reader dispatches by stream ID. Cancel/reset
never closes a sibling's connection. Credential refresh terminates only the
expiring stream; the durable network reconciler remints each attachment separately.

Controller tests cover shared endpoints, named network policy, missing reachability,
Network deletion/recreation, durable UID pins and unchanged sibling availability.
Real envtest validates the regenerated schemas. Galactic's separate
`TestManagedEndpointMultiplexedAuthority` uses its real authority and a fake packet
backend. Neither suite qualifies live DNS/ACME/Karmada or operating-system routing.

`legacy-v1` retains required gateway networkRef and its old transport. Managed
bindings require explicit networkRef; unscoped policies deny access until an
administrator adds networkRefs. Never infer a wildcard during migration. Drain
experimental old managed endpoints before upgrading their internal schemas;
there is no live migration claim. Old operator JSON with endpoint Network/VPC
fields is rejected rather than silently reinterpreted. Recreate bindings to approve
replacement Network/VPC identities; old durable receipts continue fencing reuse.

Final local Rust validation: daemon library 41 passed/1 ignored; successor client
39 passed/1 ignored (serial); both H3/H2 pooling tests and the helper's live-route
overlap rejection test passed. The ignored tests are existing opt-in cases, not
same-connection coverage. No live credentials, interfaces or deployments were used.

## Legacy coexistence and the endpoint probe

Galactic can run explicit, default-off legacy coexistence on the existing named
provider. Only the configured legacy authority/SNI uses its file certificate and
unscoped legacy grants; managed names still require registry and fence
validation. Unknown/disabled managed names never fall back. A deployment must
preserve the existing legacy mount/authority and qualify both protocols before
enabling this option.

The controller image includes a read-only mTLS endpoint probe executable, with
explicit probe client trust flags. It performs real public DNS, fresh H2/H3 TLS,
exact leaf digest and selected-control-plane replica verification, with before/
after race checks. Local tests use real TLS/QUIC sockets but are not deployment
evidence.

`tests/e2e/managed-gateways` held the Rust client packet qualification runner,
since removed, and still holds the coordination runbook. It has no
cluster-write capability and requires real credential APIs and IPv6
responders. Public frontend, Project/DNS allocation, deployed probe/broker
routes, artifact provenance and observed lifecycle runs are deployment
qualification steps outside this repository.
