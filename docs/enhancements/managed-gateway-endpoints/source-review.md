# Source review

Evidence for the [managed gateway endpoint enhancement](README.md), reviewed
2026-11-18. This is a source/configuration review, not live verification of DNS,
issuance, Karmada placement, certificate propagation or production listeners.
Statements about historical deployment inside infra documentation are that
document's evidence, not observations made during this review.

## Current certificate boundary (2026-11-30)

Certificates `04be06e3c22d3e2a18dd14c049d51ae1126c9b9b` removes the Connect
reservation reader and `managedAuthorization` handshake. Connect
`22212d1f267e63e9286d428d8ece0fea0e994233` sends the generic immutable writer UID
and pins the UID of the certificate object it actually validated. Infra
`195607945388afd6ccfc16c34b561b6060b6844b` supplies the configured writer identity
to both services. Galactic remains `ac27e20e247792060eb9a7505b4f9e4ede2b1339`.

The contract and acceptance tests now describe controller trust within one service
Project, namespace and DNS suffix, independent of Connect reservations. Source
inspection of Milo's Project request filter confirms server-derived Project extras;
API roles do not restrict DNS-name fields. Certificates enforces those fields and
performs a namespaced LocalSubjectAccessReview during reconciliation. Unit and
transport tests do not establish the deployed Milo authorizer's behavior.

Follow-up qualification fixes replace Infra's stale reservation-based readiness
fixture with independently configured writer UID evidence, reject missing/wrong
identity and legacy authorization, and validate the exact clean source pins.
Only four new feature directories were renamed for the retired-name policy;
new prose comments were removed without bypassing the comment check.
Certificates adds real HTTPS client coverage for fresh Project-scoped reviews,
withdrawal/recovery and malformed/unavailable/inconclusive responses.

Local full Certificates/Connect race-envtest suites pass. Certificates build and
matching-toolchain lint pass. Infra readiness (100 negatives), disable (21),
session (36), cleanup (13), render/mutation and clean-source qualification pass;
these are synthetic checks, not live datapath evidence. The current upstream
comment checker passes. The environment checker fails identically on unmodified
upstream locally while parsing the activity-system path; no unrelated cleanup
was attempted. New heads require their own CI. Galactic's unchanged head had
25 successful and 2 skipped checks but now conflicts with main; no rebase was
attempted. No current human approval or live activation is established.

November 30 read-only staging verification still shows old Connect/Certificates
images without managed flags and authoritative NS NXDOMAIN for
connect.datum-staging.net. The historical evidence below describes superseded
revisions, not a completed end-to-end rollout.

Remaining gates: qualify actual writer Project isolation and grant withdrawal,
inventory legacy requests, qualify matching immutable artifacts, and obtain the
outstanding IAM/DNS rollout decisions before activation. No end-to-end hostname,
certificate, public listener and VPC traffic success has been demonstrated.

## Published API simplification (2026-11-20)

Connect `637daae4a1728a0ab7b3ddd5ac95d6a48689d5e3` implements the simplified
contract and pins Galactic `5a930d741cdc413f869d62f84a44a04ebe4ea457`.
The coordinated Certificates reader is
`61c89782b9f45f1430a5a1bfd861a93f2024bab3`; deploy that reader before Connect
stops writing the old phase. These revisions supersede the placement-era pins below.

Managed customer placement status hides certificate expiry and internal assignment
references. Endpoint readiness uses a Ready condition for the current generation,
fresh verification and certificate lifetime. One delivery inventory retains
Planned/Created/Removed receipts, including names, digests and resource UIDs;
active receipts determine distribution selectors. Grant state is
Active/Retiring/Retired, with Retiring persisted before contacting the authority.

Deprecated schema fields remain only for lossless conversion, never readiness
fallback. Legacy retirement takes precedence and converted writes clear the old
fields. Certificates requires Active lifecycle and exact reservation/certificate
pins without phase or Ready gates. Galactic binds cell in
`New(client, namespace, cell)` instead of `CreateRequest.Cell`; durable Connect
receipts still retain cell for revocation.

Connect's endpoint and credential `state_migration_test.go` suites cover recovery,
state conversion, field erasure and readiness. `endpoint_schema_test.go` covers
the API schema. The implementation owner reports the full controller race suite
with real Kubernetes 1.37 envtest, vet, native macOS/Linux builds and restricted
exports passing against the published dependency. Actual Rust 1.98 H3/H2 pooling
tests report two passed, none ignored. These remain loopback tests, not live
OS/datapath qualification.

Connect GitHub CI is successful on this exact revision: 14 check runs plus CLA,
with testing runs `44803093927` / `44803078632` and publishing run `44803079166`
successful. Galactic's pinned revision has 26 successful checks and two skipped,
with none pending or failing. The Certificates owner reports exact-head CI success.

Infra `59a903eda8f9a307e2a680ff9684d813ba5ac6e8` pins these three revisions and
reports clean-source validation passing. Final GitHub CI on that exact head has
49 successful checks, five expected skips and none pending or failing. The earlier
chart-download failure is resolved. All four implementation repositories have
reported final-head CI success. Qualified artifacts, frontend routing, trusted
probes, live ACME/DNS and OS/datapath checks remain release gates. No deployment
or live qualification is established.

## Control-plane placement clarification (2026-11-20)

Connect `07b0023245cad1ad467463b9f61bc6f76373ddaf` pins Galactic
`01462607e4f7d0e7471f21dbbd35a6479d284b34` without a local replacement.
These supersede `ef4be503` / `87aaa953` only for an upstream CI package-mirror
correction and its dependency pin; runtime and API behavior are unchanged.
The published local `MASQUEEndpoint` spec has five fields: `hostname`, `provider`,
`revision`, `certificateRef`, and `enabled`. Cell and metro remain in Connect's
service-provider Project assignment. Distribution targets that cell, and
readiness and cleanup read only its configured control-plane API.

Provider remains explicit because separate named EdgeProviders can share a control
plane, with distinct ServiceAccounts and approval. Runtime `--provider`, membership
`providerRef` and authority checks select the provider. Only the provider's
redundant `--cell` flag is removed; authority cell and grant-ledger scoping remain.
Per-instance acknowledgments still require current membership and fresh Leases.
The current `ei-<podUID>` instance naming remains an internal-identity concern.

Connect's `TestAcknowledgmentsStayInSelectedControlPlane` and
`TestCleanupStaysInSelectedControlPlane` cover identical names in separate control
planes, missing selected clients, apply/stop evidence and cleanup isolation.
`TestManagedGrantRetryRetainsCellScopeAndPrefix` checks that missing selected
authority, reader or VPC never falls back elsewhere.
`TestReadinessUsesMembershipNotAckCount` covers provider isolation and stop
acknowledgments from every live replica.
`TestPlacementRemovalPreservesDeliveryReceiptAndRevision` covers receipt and
revision preservation across the schema change.

The Connect implementation thread reports the full controller race suite with
Kubernetes 1.37 envtest, vet, native/Linux builds and restricted Kustomize renders
passing against the published Galactic dependency. Actual Rust client H3/H2
pooling tests report two passed, none ignored; these use loopback servers, not a
live OS/datapath. GitHub CI on this Connect revision was pending when this evidence
was recorded. Infra validation and final-head CI remain separate gates.
Certificates remains at `4cec00395b3647737685addd697e40f2e94d3214`.

Upgrade CRDs, provider arguments and binaries together on the original control
plane, preserving delivery receipts and hostname fences. Legacy placement fields
that leave a different spec at the same revision fail closed; configuration
changes still require a greater revision. Rolling back to a provider that requires
placement fields is unsupported after new-format fences are written. These
changes do not establish live DNS, ACME, Karmada or datapath qualification.

## Structural reference

### November 20 shared-transport revision

The later name-based revision is published in Connect
`e560567b5ad9bed7f7ad4508951b3c85adce7089` and Galactic
`de6b48f549dc1e10977e8046d029521d835be323`. It removes
customer Project and identity UID fields from the Galactic managed registration,
public grant facade and authority wire messages. Endpoint/VPC/service references
are namespaced names; private incarnation pins and receipt validation remain.
Status carries instance names, with acknowledgments required after authoritative
instance creation and Lease acquisition. Distributed UID labels/annotations are
removed; Connect holds private cleanup receipts. Its pending create receipts
store a content digest before creation and bind the returned object incarnation,
allowing exact-content recovery after a lost response. VPC checks before and after
minting retire a raced credential without returning it. Controller race/envtest,
vet, native/Linux builds, restricted Kustomize exports and actual Rust H3/H2 pooling
tests pass against the published dependency without local replacements.
Final-head GitHub CI remains a separate required check. The older published
revisions below describe previous evidence, not CI for this new work.

The updated design separates gateway endpoints from network bindings. The
implementation remains in draft Connect PR #74, based on required prototype
`73adbc35d08a3599bcd7075ec9e04e2144f8a750`, not main. Design PR #73 remains
documentation-only on main. The historical November 18 evidence below does not
describe the newer implementation.

Published Connect implementation `82a2b6a520bde8edfa24c227c11f33396665e768`
records the frozen contracts in `implementation.md` on its feature branch.
Its opt-in runtime component exports static managed mounts, without enabling
flags or permissions; Infrastructure selects it instead of a large inline patch.
Controller race tests with Kubernetes 1.37 envtest, native/Linux builds and both
Kustomize exports pass. Rust daemon tests report 41 passed/1 opt-in ignored;
successor tests report 39 passed/1 opt-in ignored. Run the physical-connection
fixtures with `cd connect-lib && cargo test -p datum-connect-daemon pool_tests --lib`
using Rust 1.98. Both protocols and separate security-context pools pass.

Infrastructure `a6fac696422c407f5e146c95d41020b59d8a2af8` (PR #9647) qualified
the previous Connect/Galactic revisions; its next source-pin update tracks the
CI-only dependency correction below. Clean-source validation passed four
CRD fixtures, 24 native workload resources and the opt-in mounts/token checks.
Its patch-size guard passes without exceptions. Independently rerun Rust pooling
and Galactic authority tests pass; these remain separate from live qualification.

Published Galactic dependency `df3279afb62d05c82e964fcc7345cfeacf6fd3a8`
(PR #1465) removes Network/VPC fields from endpoint registrations. Managed grant
creation instead requires Network UID, binding UID and a UID-pinned VPC reference.
`TestManagedEndpointMultiplexedAuthority` tests both protocols with one physical
dial, independent revocation and VPC recreation, using the real authority and a
fake packet backend. It is not operating-system datapath qualification.
The final dependency correction changes API comments and the load-safe generated
CRD export, not schemas or runtime contracts. Connect's race tests and build pass
with that pin; GitHub CI must succeed on the updated heads before handoff.

Certificates dependency `4cec00395b3647737685addd697e40f2e94d3214` (PR #83)
preserves reservation-bound authorization and adds a binding-lifecycle regression.
Its reservation check uses project/gateway/metro/hostname and request name/UID,
not network identity. It proves certificate-service stability across binding
changes, not a complete Connect integration.

Connect's `galactic_masque::pool_tests` run its actual Rust client against TLS
loopback servers. They count physical connections, open separately credentialed
streams, deny selector/credential replay, revoke one stream, refresh credentials,
and reconnect after transport failure. They use a test packet responder, not a
live Galactic VPC. Controller tests separately pin per-binding identities and
preserve the endpoint through Network deletion/recreation. Exact final Connect
and Infra commits are recorded in the implementation PR and its contract log.

Live DNS/ACME issuance, Karmada delivery, operating-system packet paths, credential
frontend routing, external probes and qualified image/OCI digests remain release
gates. No deployment is established by these local source tests.

The structure and SVG style follow [Fleet’s machine-lifecycle enhancement](https://github.com/datum-cloud/fleet/blob/927035de2ea4ff9d1143ded85ece683cffd70200/docs/enhancements/machine-lifecycle/README.md).
Its diagrams use white backgrounds, pale blue and green control-plane boundaries,
rounded boxes, Arial text, and solid request / dashed response arrows. The two
editable SVGs in this enhancement use the same conventions.

The main proposal keeps the lifecycle, readiness, alternatives, and infrastructure
sections. Acceptance checks and source evidence live separately. Endpoint APIs
are still undecided, so this proposal does not include apply-ready manifests.

## Inspected revisions

Local checkout paths below are provenance, not requirements for readers. Commit
links identify source snapshots; local prototype commits were read on disk and
their availability on the remote was not independently established.

| Repository/checkouts | Revision | Interpretation |
| --- | --- | --- |
| `connect` | `5f7a378b512336f66125b00fc059f4c56fcc183f` | Original review checkout; older Workload architecture |
| `connect-wt-gateway-create-loop` | `73adbc35d08a3599bcd7075ec9e04e2144f8a750` | New logical gateway/placement and broker prototype |
| `connect-wt-managed-network-masque` | `61bb05dea9ecfe5af26f1d6e77cd9d1ccfcbedff` | Related native managed-network prototype documentation |
| `galactic` | `710d643bec2d7ad7388edc717575ce0dde800936` | Existing native service/adapter/authority source |
| `infra-connect-production` | `afdb79fff0f727bf4014bdca93af9fa7c6dab6d6` | Deployment configuration, not confirmation it is running |
| GitHub `milo-os/certificates` | `362000237f2cdbcab439be63d09401274db1918d` | Current GitHub HEAD resolved during review; README, API and validation source inspected |

All named Connect/Galactic/infra checkouts are under
`/Users/scotwells/repos/connect-analysis/`. Prototype, Galactic and infra snapshots
were clean at inspection. The proposal is published on `main`; implementation references remain pinned to
the reviewed development snapshots. It does not bring their code onto `main`.

## Capability and evidence matrix

| Evidence | Built/source behavior | Proposed or unverified gap |
| --- | --- | --- |
| [Connect prototype guide][connect-guide], [placement controller][connect-controller], [API types][connect-types] | Logical native contract; Location selector creates per-Location placements; assignment reference/status | Metro deduplication, managed reservation, cell/endpoint revision and lifecycle implementation |
| [Credential broker][connect-broker] | Sensitive POST boundary, `no-store`, provider Issuer interface, `masque.connect.datum.net/v1` descriptor | Production-ready endpoint/cell resolver, gateway-bound grant admission and issuance adapter |
| [Galactic service guide][masque-service], [service implementation][masque-service-code], [provider command][masque-command] | Native H3/H2, single authority, certificate reload hook/file-backed implementation | Dynamic multi-host registry, per-host SNI/scope selection, applied revision acknowledgment |
| [CONNECT-IP server][connectip-server], [H2 handler][connectip-h2] | Authority required at construction; H2 checks request host against single configured authority | Consistent registration-aware request admission on both transports |
| [MASQUE provider][masque-provider], [authority][masque-authority] | Edge/Lease/route admission; cell-scoped grants and retained `/96`; bounded refresh/revocation and retry rules | Endpoint-to-gateway scope binding and coordinated metro failover; no transparent cross-cell roaming |
| [Certificates README][cert-readme], [API][cert-api], [StoredSecretName][cert-secret], [validation][cert-validation] | DNS01, exact required delegation records, central stored key pair, UID consumer contract, protected-domain denial | Authorized internal managed-domain issuance and agreed rekey/revision signaling |
| [Certificate operator config][infra-cert-config], [issuers][infra-issuers], [Milo RBAC][infra-rbac] | Karmada cert-manager connection; Let's Encrypt DNS01 with externaldns-webhook and CNAME Follow; DNSRecordSet permissions | Connect service identity, zone ownership and reservation-bound authorization wiring |
| [Infra certificate guide][infra-cert-guide] | Documents central Karmada issuance and resulting Secret delivery to edge | New Connect selected-cell propagation and verified current deployment |
| [Cell MASQUE wiring][infra-masque], [cell certificates][infra-masque-certs] | Existing provider/authority component and internal service-name certificates | Public managed hostname, WebPKI delivery and shared-listener registration |

The requested `galactic/internal/connectip` path resolves in this snapshot to
`galactic/internal/edge/connectip`; source links use the actual path.

## Design decision after source review

On 2026-11-19, the design chose a Connect service-provider Project control plane
for internal lifecycle resources, managed DNS zone/record resources, and
certificate requests. DNS and Certificates reconcile those project resources.
This is an architectural decision, not an
implemented capability established by the pinned source snapshots. Dependent
systems retain their own issuance, distribution, and cell runtime resources.

## Important boundaries established by the sources

- The newer Connect guide explicitly distinguishes `managed-network-v1` from
  `legacy-v1`. Its placement type is per Location and its descriptor does not
  contain the proposed endpoint/certificate revision fields. Do not describe
  those additions as implemented or infer a metro from placement cardinality.
- Galactic's service has a `GetCertificate` hook, but the command supplies one
  certificate-file reloader and one `--authority`. A CNAME does not change that
  admission contract. Its readiness endpoint checks listeners and Lease, not
  public DNS convergence or per-host applied-certificate revision.
- Galactic attachment readiness can fail with `HostVRFMissing`; source states
  the provider joins an existing VPC host VRF. This proposal neither removes
  that prerequisite nor allocates a workload to satisfy it.
- Authority ledgers are VPC/cell-scoped; retired `/96` allocations are tombstones.
  A grant-create retry without the retained connector ID can allocate again.
  Existing revocation timing is documented in the authority guide and must be
  qualified with new integration paths, not assumed to cover hostname removal.
- The certificate service requires `issuance: DNS01` to avoid Auto's nonwildcard
  HTTP01 behavior. Random delegation targets in `requiredDNSRecords` are
  authoritative. Its immutable name set, UID-labelled stored Secret, and key
  custody remain the consumer contract, not project Secrets or status key bytes.
- `status.notAfter` signals renewal, but the README permits later-issued,
  shorter-lived emergency rekeys. The proposed delivery revision must not treat
  increasing expiry as the only permitted update.
- Protected platform-domain validation is independent of writer authorization.
  No inspected source establishes an already-working managed Connect domain
  exception. Direct restricted cert-manager issuance remains an alternative.

[connect-guide]: https://github.com/datum-cloud/connect/blob/73adbc35d08a3599bcd7075ec9e04e2144f8a750/docs/managed-network-galactic-prototype.md
[connect-controller]: https://github.com/datum-cloud/connect/blob/73adbc35d08a3599bcd7075ec9e04e2144f8a750/connect-controller/internal/controller/managed_network.go
[connect-types]: https://github.com/datum-cloud/connect/blob/73adbc35d08a3599bcd7075ec9e04e2144f8a750/connect-controller/api/v1alpha1/types.go
[connect-broker]: https://github.com/datum-cloud/connect/blob/73adbc35d08a3599bcd7075ec9e04e2144f8a750/connect-controller/internal/credentials/broker.go
[masque-service]: https://github.com/datum-cloud/galactic/blob/710d643bec2d7ad7388edc717575ce0dde800936/docs/edge/masque-service.md
[masque-service-code]: https://github.com/datum-cloud/galactic/blob/710d643bec2d7ad7388edc717575ce0dde800936/internal/edge/masque/service/service.go
[masque-command]: https://github.com/datum-cloud/galactic/blob/710d643bec2d7ad7388edc717575ce0dde800936/cmd/masque-provider/main.go
[connectip-server]: https://github.com/datum-cloud/galactic/blob/710d643bec2d7ad7388edc717575ce0dde800936/internal/edge/connectip/server.go
[connectip-h2]: https://github.com/datum-cloud/galactic/blob/710d643bec2d7ad7388edc717575ce0dde800936/internal/edge/connectip/h2.go
[masque-provider]: https://github.com/datum-cloud/galactic/blob/710d643bec2d7ad7388edc717575ce0dde800936/docs/edge/masque-provider.md
[masque-authority]: https://github.com/datum-cloud/galactic/blob/710d643bec2d7ad7388edc717575ce0dde800936/docs/edge/masque-authority.md
[cert-readme]: https://github.com/milo-os/certificates/blob/362000237f2cdbcab439be63d09401274db1918d/README.md
[cert-api]: https://github.com/milo-os/certificates/blob/362000237f2cdbcab439be63d09401274db1918d/api/v1alpha1/tlscertificate_types.go
[cert-secret]: https://github.com/milo-os/certificates/blob/362000237f2cdbcab439be63d09401274db1918d/api/v1alpha1/stored_secret.go
[cert-validation]: https://github.com/milo-os/certificates/blob/362000237f2cdbcab439be63d09401274db1918d/internal/validation/tlscertificate.go
[infra-cert-config]: https://github.com/datum-cloud/infra/blob/afdb79fff0f727bf4014bdca93af9fa7c6dab6d6/apps/certificates-system/base/config.yaml
[infra-issuers]: https://github.com/datum-cloud/infra/blob/afdb79fff0f727bf4014bdca93af9fa7c6dab6d6/apps/certificates-system/base/cluster-issuers.yaml
[infra-rbac]: https://github.com/datum-cloud/infra/blob/afdb79fff0f727bf4014bdca93af9fa7c6dab6d6/apps/certificates-system/base/milo-rbac/rbac.yaml
[infra-cert-guide]: https://github.com/datum-cloud/infra/blob/afdb79fff0f727bf4014bdca93af9fa7c6dab6d6/docs/platform/certificates/README.md
[infra-masque]: https://github.com/datum-cloud/infra/blob/afdb79fff0f727bf4014bdca93af9fa7c6dab6d6/apps/galactic-system/cell/components/masque/resources/galactic-masque.yaml
[infra-masque-certs]: https://github.com/datum-cloud/infra/blob/afdb79fff0f727bf4014bdca93af9fa7c6dab6d6/apps/galactic-system/cell/components/masque/resources/certificates/certificates.yaml
