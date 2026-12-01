---
status: provisional
stage: alpha
---

# Managed gateway hostnames and certificates

[Documentation overview](../../README.md) · [Acceptance tests](acceptance-tests.md) · [Source review](source-review.md)

## Summary

Give each logical `ConnectGateway` one stable hostname per metro and a publicly
trusted certificate for each hostname. Existing Galactic MASQUE infrastructure
serves these endpoints. Creating a gateway does not create a Workload or a
separate provider deployment.

Connect owns endpoint provisioning in a dedicated service-provider Project
control plane and coordinates DNS, certificate issuance, and cell registration. Galactic owns per-stream admission and the packet paths into the selected VPCs.
The certificate service owns issuance and renewal; infra supplies the deployment
and distribution wiring.

This is the design for the draft implementation in Connect PR #74 and its
Galactic, Certificates and Infrastructure dependencies. No live deployment is
claimed. The [source review](source-review.md) separates tested code from release
gates. This documentation branch remains based on main; the implementation
retains the required gateway prototype base.

## Motivation

Users name a gateway, its metros, and the networks they want to attach. They should
not need to manage DNS records, upload certificates, or deploy gateway processes.
A hostname should remain stable when provider pods change or certificates renew.

The first version uses platform-managed names and one active serving cell per
metro endpoint. Customer domains, wildcard certificates, and transparent roaming
between cells are outside this proposal.

## Proposal

### Architecture and ownership

![Control planes and ownership for a managed gateway endpoint](diagrams/control-planes.svg)

The **customer Project control plane** holds the user's gateway, connection
policy, and bindings. It exposes endpoint status to the customer.

The **Connect service-provider Project control plane** holds Connect's internal
resources: endpoint assignments, hostname reservations, `TLSCertificate` requests,
the managed `DNSZone` and its `DNSRecordSet` resources, desired cell registrations,
and distribution progress.
It also holds readiness, pending operations, and cleanup records. Connect resolves
customer Locations into metros and keeps one endpoint per gateway and metro;
several Locations in one metro share that endpoint.

This service project is the durable home for Connect's lifecycle state. `ConnectEndpoint` owns the durable reservation and selected cell;
`ConnectGrant` pins each binding to resolved Network and VPC identities. Customer
placements report the shared hostname without exposing the internal endpoint reference. DNS and certificate requests use the
existing project APIs. Records
retain the customer project and gateway UIDs so cleanup can continue after the
customer project disappears. Customer credentials cannot modify them. The service
project must remain available until its endpoints and cleanup work are released.

**DNS and Certificates** reconcile resources in the service-provider project.
Their controllers and serving infrastructure run outside that project. DNS
publishes the zone and records; Certificates reconciles `TLSCertificate` requests
and reports issuance status. Creating these resources in the project does not mean
running the dependent systems there.

Certificates keeps its underlying issuance resources and private keys in its own
infrastructure. Karmada holds downstream distribution resources and delivers the
issued Secret to the selected cell. The project holds desired state and status,
not a copy of the certificate's private key.

Each cell/metro has a **separate control plane**. Connect selects that destination
and retains the metro and cell assignment in its service-provider Project. The
destination control plane holds delivered TLS Secrets, Galactic endpoint
registrations, and runtime networking resources. Karmada delivers configuration
to that control plane and returns status. Galactic reports when the configuration
is applied; delivery alone does not make an endpoint ready.

Connect owns placement across control planes. Galactic applies and serves the
endpoint within its local control plane. Distribution targeting and credentials
must enforce that boundary; the registration does not repeat the destination as
`cell` or `metro` fields.

### Customer APIs and shared transport

A managed `ConnectGateway` selects placement, not one Network. A
`ConnectNetworkBinding` names `gatewayRef`, `connectorRef` and `networkRef`.
`ConnectConnectionPolicy.networkRefs` explicitly lists the allowed networks in
addition to its gateway and connector scope. An existing policy with no network
list grants no managed access; migration is explicit, never an implicit wildcard.
Legacy single-network gateways retain their separate `legacy-v1` contract.

The client pools one HTTP/3 QUIC or HTTP/2 TLS/TCP connection per gateway endpoint
and client security context. Each binding opens its own authenticated CONNECT-IP
stream with an independently issued credential and network plan. A shared TLS
connection is not shared authorization. The provider checks the named endpoint,
grant and VPC selector on every request and refresh. The authority privately pins
the resolved VPC and service incarnations; its public API takes names, not UIDs.

Users never provide UIDs, cell IDs or VPC identifiers. The broker resolves names
and sends internal routing selectors only in the sensitive protocol descriptor.
Per-binding grants retain separate routes, revocation and VPC/cell `/96` ledgers.
Stream cancellation and credential refresh leave sibling streams running. After
a transport failure, each desired attachment reauthorizes and reconnects through
the same context-specific pool. Device-local overlapping routes remain rejected;
server stream isolation is not a device network-routing context.

### Stable names

Reserve the hostname in the service project against the customer project UID,
gateway UID, and metro ID. Keep it
through temporary capacity failures and pod replacements. A gateway recreated
under the same resource name receives a new hostname.

Keep the platform-owned Connect `DNSZone` in the service-provider project and
allocate an opaque random hostname label, independent of resource UIDs. Provision the zone and its parent delegation
once; individual gateway endpoints share it. The domain is operator-configured; each label is random and stored once.
Resource UIDs are internal recreation fences, not user inputs or public labels. Reserve names with a uniqueness check that works
across controller replicas. Retries must continue the same reservation rather
than allocate another name.

## Design details

### Provisioning flow

![Provisioning from hostname reservation through certificate issuance and listener readiness](diagrams/provisioning-sequence.svg)

1. **Resolve the request.** Check project permissions and metro membership.
   The gateway is independent of any network. Select existing Galactic capacity in one cell and save the endpoint
   record in the service-provider project before changing other control planes.
2. **Request the certificate.** Create a `TLSCertificate` in the service-provider
   project for Certificates to reconcile, with explicit
   `issuance: DNS01`. Its `Auto` mode chooses HTTP-01 for non-wildcard names, which
   would introduce an unnecessary HTTP challenge listener.
3. **Publish validation DNS.** Read the exact CNAME from
   `TLSCertificate.status.requiredDNSRecords` and create a `DNSRecordSet` in the
   same service-provider project, referencing its managed zone. DNS publishes it.
   The certificate service manages the validation TXT record at the delegated
   target and completes issuance through central cert-manager.
4. **Deliver and apply.** Validate the issued key pair and send it with the endpoint
   registration to the selected cell. Wait for Galactic to report the applied
   endpoint and certificate versions.
5. **Publish routing DNS.** Create or update the service project's routing
   `DNSRecordSet` to point at the selected cell's public frontend. Verify TLS and the advertised transports from outside the cell, and
   validate DNS convergence. Per-network packet checks are separate from endpoint
   readiness.
6. **Enable client connections.** Mark the endpoint ready and allow the credential
   broker to return it to authorized connectors.

The challenge CNAME and traffic-routing record have different jobs. Keep the
challenge CNAME for renewal. Neither record grants access to the VPC.

### Certificate issuance and delivery

Connect owns hostname allocation, reservations and endpoint lifecycle. Certificates
does not read Connect resources. Its generic managed issuance contract accepts one
non-wildcard hostname below the configured suffix, explicit DNS01, and an immutable
`managedWriterUID`. Admission checks the dedicated writer's authenticated username
and UID, namespace, and authoritative Milo Project context. Ordinary callers retain
protected-domain restrictions; the suffix apex and ACME delegation zone are denied.

The trusted controller may request any eligible hostname in that suffix, not just
allocated gateway names. This is the accepted controller-level trust boundary;
DNS01 proves domain control to the CA, not allocation to this gateway: Connect's
DNS controller writes the challenge CNAME in the same zone. It is not an
independent constraint on a compromised or misconfigured Connect writer.
Certificates rechecks the same Project,
namespace, UID and suffix during reconciliation and uses a fresh namespaced access
review to confirm the writer's current certificate-create permission. Denial or
review failure suspends issuance and renewal without revoking issued certificates.
Milo IAM grants API access; it does not constrain `dnsNames`. Keep provisioning off
until actual Project isolation and review behavior, including grant withdrawal,
are qualified on the deployed Milo API. Hosting a request in the service Project
alone grants no exception.

Reuse the service's stored-certificate contract. Wait for `TLSCertificate`
readiness, derive the Secret name with `StoredSecretName(uid)`, and check its
upstream UID label. Validate the certificate's name, validity, and matching key
before delivery. Use the stored Secret, not the temporary issuance Secret.

Private keys pass through Certificates storage, the Karmada delivery namespace,
and the selected serving cell. In the runtime namespace, create a fresh TLS
Secret named `<endpoint>-<leaf-digest>`; copy only the key pair, not source
labels. The namespaced `PropagationPolicy` named `<endpoint>` selects only
the named registration and that endpoint's inventoried Secret revisions, with
`clusterAffinity.clusterNames` set to exactly the assigned cell and
`propagateDeps: false`. No other policy (including `nso-resources`) may select
those Secrets, even during creation, rotation or policy deletion.

In the cell, the selected Galactic provider is the application reader for its
own endpoint keys. The Karmada delivery identity is a trusted reconciler;
cluster administrators are privileged operators. A cleanup observer must use
a key-free deletion receipt or be explicitly authorized for `get` on the exact
inventoried names only. Grant writers, unrelated providers, tenants and generic
observers must not read the keys, including by listing Secrets or mounting them
in pods. Isolate key custody or narrow those grants before enabling delivery.
They never enter either Project control plane or connection descriptors. Cells receive the
resulting Secret, not ACME accounts, issuance resources, or DNS-writing credentials.
The private CA used between Galactic providers and their grant authority remains
separate from the public endpoint certificate.

Certificate delivery needs an explicit version. Expiry alone is insufficient:
an emergency replacement can expire sooner or have the same expiry. Watch the
stored Secret and certificate status, reject obsolete delivery attempts, and
track which certificate each serving instance has applied.

### Galactic listener integration

`MASQUEEndpoint` associates each hostname with its certificate, not a customer
Project, gateway UID, Network or VPC. Its spec contains `hostname`, `provider`,
`revision`, `certificateRef` and `enabled`. The destination control plane supplies
the cell and metro context, so `spec.cell` and `spec.metro` are omitted.
`provider` selects a named EdgeProvider within that control plane. Galactic supports
separate providers with distinct ServiceAccounts and approval; runtime provider
selection, instance membership and authority checks use that name.

The endpoint revision increases with configuration changes; the certificate
revision is the leaf-DER SHA256 digest. Per-instance applied status must match
both revisions. Use the key custody and placement rules above for every revision.

The grant API takes a namespaced endpoint reference and a name-only VPC reference.
Connect authorizes customer Project access and retains private binding/network
recreation pins. Galactic resolves the live VPC itself. Authorization receipts
privately bind service and VPC incarnations; public authorization and refresh
messages carry name-only references, never copied UIDs. A shared connection never
broadens that per-stream authorization.

`status.instances[].instanceName` references a local `EdgeInstance`; it does not
select a destination or a VPC. One control plane can have multiple serving
replicas. Each reports the endpoint and certificate revisions it applied, or
confirms that forwarding stopped. A single successful replica must not hide a
stale or missing acknowledgment from another replica that may receive traffic.

Connect queries the selected control plane, checks authoritative `EdgeInstance`
and Lease membership, and requires fresh acknowledgments after instance creation
and Lease acquisition. Instance references must not introduce copied UID fields;
the current `ei-<podUID>` naming is an implementation detail to resolve before
claiming that status names conceal internal UIDs.

The durable hostname fence is local to the destination control plane and binds
the registration name and applicable provider. It retains monotonic/revoked
revisions through recreation; it does not need copied cell or metro fields. Distributed registrations,
Secrets and policies carry no endpoint identity UID labels or annotations.
Connect keeps cleanup incarnation receipts privately in its service Project.

The listener must select the certificate by TLS SNI and check the HTTP authority
on every CONNECT request, for both HTTP/3 and HTTP/2. The requested hostname and
the credential's grant must authorize the same endpoint scope. A valid certificate
or a valid grant for another gateway is not sufficient.

Apply registration updates atomically and acknowledge their versions. Unknown or
disabled hostnames must be rejected. A bad certificate or registration for one
gateway must not interrupt other gateways sharing the listener.

### Client connections and cell selection

The broker checks the current binding and policy, selects a ready endpoint, and
obtains a grant from Galactic for its actual serving cell. Bind cell identity when
configuring the grant service, rather than accepting it on each create request.
Keep cell scoping in the allocation ledger and the durable Connect grant receipt
so revocation still reaches the right authority after source resources disappear.
The existing descriptor
carries the hostname, credential, expiry, VPC selector, transports, and network
plan. The client verifies WebPKI and checks the granted prefix and routes before
activating its interface.

Galactic serves HTTP/3 over UDP/443 and HTTP/2 over TCP/443. Clients may fall back
to HTTP/2 for an HTTP/3 connectivity failure, not for a TLS or authorization error.

Grants and retained `/96` allocations are cell-scoped. DNS must therefore send an
endpoint's traffic to its selected cell, not randomly spread it across cells.
The selected cell must support every attached VPC. Operator capacity selects a
metro/cell/provider/frontend; a separate reachability map pins each Network UID
and selected cell to its VPC UID. An unsupported binding stays unready without
moving the endpoint. This design does not add cross-cell forwarding or roaming.

### Readiness and recovery

An endpoint is ready only when its current configuration is authorized, its
certificate is valid and applied, DNS points to the selected frontend, and fresh
external checks pass for DNS, TLS and both transports. These checks do not
establish access to every network. Each binding separately needs explicit policy,
current Network/VPC identity and selected-cell reachability. Real packet checks
remain a per-binding release gate. A ready pod or Secret delivery is insufficient.

Customer placement status exposes hostname, resolved metro and conditions that
explain readiness. Binding status separately explains network access. Certificate
expiry and the service project's endpoint reference remain internal.

The internal endpoint keeps desired lifecycle in spec and a durable cleanup stage
in status. Use standard conditions for readiness and errors instead of separate
ready/reason fields and a redundant phase field. Ready must refer to the current
generation and also requires fresh verification and sufficient certificate lifetime.
Keep one delivery inventory for Secrets, registrations and policies. Receipts move
through Planned, Created and Removed, retaining names, digests and resource UIDs.
Build distribution selectors from active receipts. Retained history supports
recovery after a lost response and cleanup without a second list of Secret names.

A grant has one state: Active, Retiring or Retired. Persist Retiring before calling
the authority, and refuse credential issuance or refresh from that point onward.
Keep activation revisions separate from configuration revisions: certificate
renewal must not act like endpoint reactivation. Retain certificate digests,
per-instance observed/applied revisions and forwarding-stop evidence, private UID
pins, Connect reservation ownership and receipt digests. These protect different
lifecycle and authorization boundaries.

During upgrade, retain deprecated fields in the schema only long enough to convert
saved records without loss. They never provide a readiness fallback. Legacy
retiring or retired grant state takes precedence over Active; converted writes
clear the old fields. Inventory legacy reservation-bound certificate requests before
the managed issuance schema upgrade and replace them explicitly; never adopt by
name. Configure and qualify Project-scoped writer authorization before enabling the
generic contract. Connect still verifies the exact certificate request UID and
leaf revision before delivery; Certificates no longer depends on endpoint phase,
readiness or reservation fields.

Controllers save object UIDs, desired versions, and pending work so they can
resume after a restart or a lost response. Old workers must not overwrite a newer
registration or restore a deleted endpoint. An unavailable project API is not
evidence that the project was deleted.

### Renewal, revocation, and deletion

The certificate service renews centrally. Deliver the new Secret, let Galactic
reload it, and verify the applied version before retiring the old copy. A failed
renewal should raise an alert while a valid certificate continues serving. Stop
advertising an endpoint before its serving certificate expires.

Deleting or recreating a Network revokes only its affected bindings. Recreate the
binding to approve a replacement identity; old grants never bind to a same-name
replacement. Shared DNS, certificate and listener resources remain intact.
Revoking one binding closes only its streams. Disabling the endpoint drains all
of its streams. Revoking access must disable affected grants through Galactic;
changing DNS does not stop existing connections. A certificate compromise also
requires replacing or disabling the key and defining how existing sessions end.

When the gateway is deleted or its last desired placement leaves a metro:

1. Stop issuing descriptors and disable the endpoint's admission and grants.
2. Verify forwarding has stopped and withdraw routing DNS. Keep the reservation
   non-allocatable. A delete request or `DNSRecordSet` NotFound does not prove
   withdrawal. Confirm the old routing RRset is absent on every authoritative
   server for the zone, then persist the confirmation time and a drain deadline
   at least one maximum previously served positive TTL later. A timeout or
   disagreement is not absence. If the record reappears, invalidate the prior
   confirmation and start a full window after absence is confirmed again.
3. Remove registrations and delivered keys from every recorded target cell.
4. Delete the issuance request, verify certificate cleanup, and remove the owned
   challenge CNAME record. Preserve the shared `DNSZone` and other endpoints'
   records. Leave certificate-service delegation anchors to their owner.
5. Finish release only after cleanup is confirmed and the drain deadline has
   passed with authoritative absence rechecked. Retain a hostname tombstone so
   another gateway cannot acquire it.

Activation requires an authenticated DNS observer for the managed zone. It must
cover every serving authority and effective answers from aliases or wildcards,
bound the longest previously served positive TTL, and persist an absence epoch
that changes on republication even while Connect is offline. A point-in-time
query or record-object deletion cannot establish this history. Without this
source the controller must keep the hostname reserved; that must not delay
disablement in another metro.

A temporary placement failure does not release the hostname. Removing one of
several same-metro placements does not delete their shared endpoint. The same
live gateway may reactivate a removed metro under a new configuration version;
a deleted gateway's name stays retired. Galactic retains ownership of allocation
tombstones and shared serving infrastructure throughout cleanup.

### Remaining release decisions

Supply qualified image/OCI digests, credential frontend routing, the trusted
external probe, quotas and permanent-cell-loss recovery. Validate the whole
DNS/ACME/Karmada/cell path before enabling the suspended deployment wrappers.

## Production readiness

Start with one gateway in one metro, then add another tenant on the same listener
and a second metro. The [acceptance tests](acceptance-tests.md) cover isolation,
renewal, controller restarts, cell failures, and cleanup. These are proposed tests,
not evidence of a working deployment.

Before rollout, agree on probe freshness, certificate expiry margins, revocation
and drain deadlines, quotas, and recovery for a permanently lost cell. Monitor
issuance failures, certificate lifetime, unapplied versions, failed probes, and
blocked cleanup. Keep credentials out of logs.

Enable the feature gradually. Disabling provisioning must leave existing renewal
and cleanup running. A rollback to a single-authority listener requires draining
multi-host endpoints or preserving a compatible serving version.

## Alternatives and tradeoffs

Per-host certificates add issuance and distribution load, but limit key sharing.
A wildcard reduces that load at the cost of a broader compromise scope.

Restricted central cert-manager `Certificate` resources could provide an initial
issuance path. That would require Connect to define more of the authorization,
Secret-consumption, and cleanup contract itself. Prefer extending the existing
certificate service where practical.

DNS aliases alone do not supply hostname admission or certificate selection.
Dedicated gateway deployments would add a compute lifecycle that this design does
not need. Issuing in every cell would duplicate ACME state and credentials.

## Infrastructure needed

Provision the Connect service-provider project and scoped service identities.
Reuse DNS, Certificates, Karmada, and existing Galactic MASQUE capacity. Add
managed-domain issuance, endpoint registration, certificate delivery, and probes.
Connect owns the end-to-end contract; each service owns its implementation.

## Implementation history

2026-11-18: proposed the lifecycle and reviewed source capabilities. Simplified the
design and added SVG diagrams in the style of Fleet's machine-lifecycle enhancement.
No runtime implementation, deployment, or live validation accompanies this document.

2026-11-19: chose a Connect service-provider Project control plane for internal
lifecycle resources and separated it from customer projects and cell runtime state.

The service-provider project also owns DNS zone/record resources and certificate
requests; DNS and Certificates reconcile them from outside the project.

2026-11-20: revised gateways to be VPC-independent, with one pooled transport and
independent authenticated streams. Named binding/policy network scope is explicit.
Implementation and test evidence are tracked separately from live qualification.
