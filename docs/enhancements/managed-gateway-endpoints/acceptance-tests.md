# Acceptance tests

These are release checks for the [design](README.md). Local implementation tests
cover parts of the contract; they do not replace deployed packet qualification.

## Setup

Use two customer projects, a separate Connect service-provider project, two
Locations in the same metro, another metro, and two cells with separate control
planes. Include multiple serving replicas in at least one control plane.
Exercise the real DNS, certificate, distribution, and Galactic integrations.
Keep another tenant connected to the same listeners during failure tests.

Record component versions, object UIDs, applied configuration versions, public
certificate fingerprints, DNS answers, and packet results. Never record keys or
bearer credentials. A TLS handshake alone does not prove VPC connectivity.

## Names and authorization

- Managed registration specs and public grant/authority messages contain named
  references, no authored UID fields or customer Project field. Check distributed
  registration, Secret and policy metadata for identity UID labels/annotations;
  none may replace the removed fields. Kubernetes metadata.uid remains internal.
- Recreate a VPC or service with the same name. Old authorization receipts must
  fail, including refresh and retire against a replacement service. Recreate an
  instance or reacquire its Lease: an acknowledgment preceding either incarnation
  must not make the endpoint ready. Missing acquisition timestamps fail closed.
- Recreate a delivered object with identical content and a new metadata UID.
  Private cleanup receipts must reject its adoption/deletion. An uncertain initial
  create may be adopted only after exact desired-content verification.
- Internal endpoint and cleanup records, the managed `DNSZone`, routing and
  challenge `DNSRecordSet` resources, and `TLSCertificate` requests live in the
  Connect service-provider project. Customer credentials cannot modify them. Private keys
  remain outside both customer and service-provider Project control planes.
- Customer project deletion leaves service-project cleanup records available.
  Service-project retirement waits for its endpoints and cleanup work to finish.

- Two Locations in one metro produce one endpoint and certificate. Controller
  retries and restarts do not create duplicates.
- Identical gateway names in different projects receive separate endpoints.
  Deleting and recreating a gateway does not recover its old hostname.
- Unknown metro membership blocks provisioning. A temporary Location failure
  preserves the reservation; removing one same-metro placement preserves access.
- Ordinary tenants cannot request certificates for the managed domain or modify
  service-owned reservations, registrations, or delivery targets.
- A valid credential cannot access another gateway by changing SNI, HTTP authority,
  or the VPC selector. Test each transport, including multiple HTTP/2 requests
  sharing a connection.

## Placement and local acknowledgments

- Keep metro and cell assignments in Connect's service-provider Project. Delivered
  `MASQUEEndpoint` specs have no `cell` or `metro` fields. Galactic does not require
  those fields to accept an otherwise valid local registration.
- Verify distribution targeting and credentials reach only the selected control
  plane. A misplaced registration must be prevented by that boundary, not by a
  redundant field check inside Galactic. Read readiness from the selected API.
- With separate named EdgeProviders in one control plane, verify `provider`
  selects only the intended provider for serving, membership and authority checks.
- With multiple serving replicas, delay one replica's apply acknowledgment. The
  endpoint stays unready even if another replica reports success. On removal,
  require forwarding-stop confirmation from every relevant replica.
- Resolve each `instanceName` locally against current membership and its Lease.
  A same-named instance in another control plane cannot satisfy readiness.

## Multiple networks on one connection

- Create a gateway without `networkRef`. Bind two differently named Networks with
  explicit `gatewayRef`, `connectorRef` and `networkRef`. Authorize both through
  `ConnectConnectionPolicy.networkRefs`. Users supply no UIDs, cell IDs or VPC IDs.
- For each H3 and H2 case, record one actual accepted QUIC/TLS connection identity
  and two distinct CONNECT-IP stream IDs. Exchange packets on both simultaneously.
  Merely opening two clients or sharing a pool object is not sufficient evidence.
- A third network and a credential replay with a changed VPC selector are denied.
  A gateway-only policy with no network list remains denied after migration.
- Revoke one binding while the other transfers packets on the same connection.
  Recreate the revoked binding and obtain a fresh independently scoped grant.
- Delete and recreate one Network or VPC under the same name. Old grants and
  bindings must not follow the replacement UID. Reapprove the replacement through
  a new binding; shared DNS, certificate, listener and sibling remain unchanged.
- Expire/refresh one stream credential without closing its sibling. Fail the
  physical connection; both desired attachments independently reauthorize and
  reconnect onto one replacement transport within the same security context.
- Rotate the shared certificate, including a shorter-lived replacement. A new
  TLS connection is needed to observe the new fingerprint; a preexisting TLS
  session is not evidence of the replacement. Disable the endpoint and verify
  all of its streams stop while another tenant remains usable.
- Reject overlapping device-local routes. Separate server-side VPC streams do
  not establish overlapping-network support on the client operating system.

## Certificates and listeners

- DNS-01 uses the exact returned challenge CNAME and completes without an HTTP
  challenge listener. Missing or incorrect delegation reports a useful error.
- Wrong Secret ownership, mismatched keys, incorrect names, and expired
  certificates prevent activation. Private keys never reach project APIs.
- With two cells and two endpoints, inspect the effective Karmada bindings at
  creation, rotation and deletion. Each revision must select exactly one named
  cell via its endpoint policy; no fleet policy may match. Confirm key absence
  in the other cell without logging its contents. Check the selected provider's
  authorized read and deny unrelated providers, grant writers and tenants key
  access (including list/watch and pod mounts). A cleanup observer cannot get a
  sibling's key. Readiness waits for every instance that
  may receive traffic to apply the expected registration and certificate.
- Renewal works without a process restart. Same-expiry replacements and emergency
  rekeys with shorter validity also reach the listener.
- An invalid update or failed renewal for one endpoint does not break another
  tenant. A valid existing certificate may keep serving while renewal retries.
- External clients verify WebPKI and exchange packets with the VPC over both
  HTTP/3 and HTTP/2. Block UDP to test fallback; TLS and authorization errors
  must not trigger fallback.

## Failure, recovery, and release

- Stop controllers after writes but before responses. Retry without duplicate
  names or grants; reject delayed updates from an older configuration.
- Customer placement status includes hostname, metro and readiness conditions,
  without certificate expiry or a service-project endpoint reference.
- Recover planned and confirmed deliveries from one inventory after a restart,
  including a successful create whose response was lost. Preserve resource
  incarnation checks and cleanup of old certificate Secrets.
- Persist grant Retiring before revocation. Interrupt the authority call and
  restart; mint and refresh remain denied until retirement completes.
- Bind the grant service to its configured cell. Requests cannot select another
  cell, and saved receipts still direct revocation after the endpoint disappears.
- Upgrade lifecycle/status representations without losing pending cleanup,
  retirement state, delivery receipts, authorization checks or tombstones.
  Legacy retiring/retired grants never become Active during conversion; new writes
  clear deprecated fields and readiness never falls back to them.
- Request a managed certificate without any Connect resource. Require the exact
  authenticated writer username and UID, service Project and namespace, one
  non-wildcard hostname below the allowed suffix, and DNS01 ownership proof.
  Reject other Projects, spoofed or ambiguous context, recreated writers, suffix
  lookalikes, the apex, wildcards and the ACME delegation zone. Ordinary callers
  cannot obtain protected names or use the managed writer's exception.
  The authorized writer can request an unallocated eligible name and Connect
  can publish its challenge CNAME; do not credit DNS01 with rejecting that case.
- Reject DNS-name, issuance-mode and writer-UID mutation through create/update/patch
  and deny managed-writer status forgery. Check real cross-Project GET/LIST/WATCH
  and writes separately; admission is not read authorization.
- Withdraw the writer's certificate-create grant. A fresh namespaced access review
  must agree with direct API denial, and reconciliation must stop issuance and
  renewal without deleting stored keys. Review outages and inconclusive decisions
  fail closed. Restoring the grant can resume issuance. Record propagation latency;
  suspension is not certificate revocation or termination of existing TLS sessions.
- Reject stale-generation Ready conditions, stale verification and certificates
  inside the expiry margin, even when deprecated ready fields say true.
- Interrupt project API access, DNS, issuance, distribution, and cell access.
  Report the failing dependency and do not mistake an outage for deletion.
- Remove selected-cell reachability for one network. That binding becomes
  unavailable without moving the endpoint or interrupting other bindings. Do not
  claim transparent roaming or preserved allocations.
- Revoke a binding or gateway while traffic is active. Measure admission denial,
  forwarding cutoff, and route withdrawal separately from DNS removal.
- Delete a gateway, namespace, or project. Confirm removal of routing records,
  registrations, delivered keys, and issuance requests. Leave shared providers,
  the shared DNS zone, unrelated records/endpoints, certificate-service anchors,
  and Galactic allocation
  tombstones intact.
- Lose a cell during deletion. Keep cleanup pending until removal is confirmed or
  the agreed permanent-loss recovery procedure completes.
- Fail routing-record removal, then simulate API NotFound while one authority
  still serves the old CNAME or times out. Advance beyond its old TTL and restart
  the controller: no drain deadline starts, no descriptor is issued, and a second
  gateway cannot reserve the name. After all authorities confirm absence, check
  the persisted deadline just before and at the maximum old TTL (including a TTL
  lowered before deletion). Reappearance resets the window; an inconclusive
  final check blocks release. After a full window and confirmed cleanup, only
  the original gateway may reactivate a removed metro; a deleted gateway's
  tombstone still rejects a replacement, including one with the same name.
- Restore backed-up records while old callbacks replay. A revoked endpoint must
  stay revoked. Cached DNS must not give access to a replacement gateway.
- Roll out and roll back with active connections. Keep renewal and cleanup running
  when new provisioning is disabled; drain before using incompatible listeners.

## Operational checks

Measure certificate lifetime margins, registration size, issuance throughput,
probe load, renewal delay, and cleanup time at expected scale. Agree on alerting,
revocation deadlines, and recovery ownership before production.

Connect, Galactic, certificates, and infra owners should record results for their
boundaries, including skipped checks and environment limits. Unit tests and
manifest rendering do not replace the end-to-end packet and cleanup checks.

Keep three evidence sets separate: Rust client loopback tests with actual H3/H2
connections, Galactic real-authority tests with a fake packet backend, and live
DNS/ACME/Karmada/cell/operating-system packet tests. Record skipped checks and
artifact digests. The first two do not qualify the last.
