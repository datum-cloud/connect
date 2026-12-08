# Staging managed gateway qualification

## Installed Linux client lifecycle (separate from transport qualification)

Run `bash tests/e2e/managed-gateways/installed-join.sh` only on a disposable,
dedicated Linux guest after the fixture owner releases a ready backend. It
stops and starts the guest's **normal user daemon service**. Do not use a
production project, shared guest, existing binding, or foreground daemon.

1. Install the trusted plugin and matching daemon/helper candidate. Record
   `command -v datumctl`, `datumctl plugin list`, `datumctl connect version`,
   and the actual plugin executable (`strace -f -e execve datumctl connect
   --version` on the guest; do not trace enrollment or bearer arguments).
   Record SHA-256 of that plugin, datumctl, and the running daemon/helper via
   `/proc/<service-pid>/exe`. A binary in PATH is not proof of dispatch:
   the managed plugin directory takes precedence. Keep version evidence
   with results. A validated source revision does not identify guest binaries.
2. Use normal `datumctl login` and `datumctl connect up --project "$PROJECT"`
   for the guest's enrolled identity. Provision the administrator-approved
   managed helper policy and [per-attachment DNS rule](../../../docs/managed-network-galactic-prototype.md#linux-guest-dns-opt-in).
   The script assumes existing scoped **local** daemon authorization for
   noninteractive calls. Do not load a setup token, change tenant permissions,
   or give an enrollment credential to the data plane. The admin rule, not
   ordinary route approval, opts this guest into private DNS.
3. The fixture owner must confirm no pre-existing binding, Ready transport,
   tenant DNS opt-in, policy reflection, working DNS and TCP backend, and one
   public-upstream witness that observes **all** ordinary DNS egress. Use an
   uncached guest and fixture-owned public DNS sink; no alternate resolvers.
   Export `PROJECT NETWORK FQDN SUFFIX AAAA PORT RESOLVER PUBLIC_LOG
   PUBLIC_CANARY_ZONE FIXTURE_READY`. Names are bare (no trailing dot),
   `RESOLVER` is the bare IPv6 resolver, and `FIXTURE_READY` must equal
   `NETWORK`. `PUBLIC_LOG` must be append-only, unrotated query logs of the
   public sink, not logs of the local forwarding dnsmasq. The unique public
   canary must reach that sink. Requires bash, GNU timeout/stat/tail, jq,
   getent, iproute2 and Python 3.
4. Require successful join, live verified managed session, exact OS AAAA and
   TCP by hostname before and after daemon restart, withdrawal while stopped
   and after leave, and a witnessed public query with no private suffix on
   that upstream. The fixture owner independently verifies binding deletion
   by its recorded UID. A 403 is a failed run: correlate the daemon's
   `control_plane_request_rejected` or `managed_credential_mint` stage with
   upstream audit records; do not retry using stronger credentials.

This runner uses the production Rust transport pool, the real credential API,
normal public TLS trust, and ICMPv6 echo traffic inside CONNECT-IP. It creates no
Kubernetes resources, routes, interfaces, certificates, or policy. Infra is the
sole staging configuration writer. Never use production credentials or endpoints.

There are two modes. The [Connector key round trip](#connector-key-round-trip)
signs with the daemon's device key and reads the binding status. The original
qualification uses the credential broker and is described everywhere else.

## Prerequisites

Use the exact published Connect image/source and record the Galactic, Certificates
and Infra source/image digests. Infra must first establish the public TCP/UDP 443
frontend, DNS delegation, real certificate issuance, verified broker backend TLS,
and the authenticated probe below. Do not enable provisioning with a fake probe.

Coordinate two nonoverlapping allocator-assigned VPCs, two explicitly permitted
bindings and a third existing binding excluded by policy. Each permitted VPC needs
a real ICMPv6 responder and return routing to its delegated /96. Network/VPC
recreation must use the allocator again; never fabricate allocation identifiers.
The signed-in client security context must be authorized for its bindings and for
`create connectnetworkbindings/connection-credentials`. Use a short-lived bearer
file, mode 0600, outside the repository. Do not record tokens or descriptors.

Create a private JSON file with these keys (all are required):

```json
{
  "credentialUrls": ["https://API/…/connectnetworkbindings/managed-e2e-a/connection-credentials", "https://API/…/connectnetworkbindings/managed-e2e-b/connection-credentials"],
  "deniedCredentialUrl": "https://API/…/connectnetworkbindings/managed-e2e-denied/connection-credentials",
  "tokenFile": "/secure/staging-bearer",
  "targets": ["ALLOCATED_IPV6_RESPONDER_A", "ALLOCATED_IPV6_RESPONDER_B"],
  "protocol": "h3"
}
```

Replace the illustrative URLs with the full path documented below. Targets must
fall inside the descriptors' authorized routes. Run from the repository:

```sh
cd connect-lib
cargo run -p datum-connect-daemon --example managed-gateway-e2e -- /secure/config.json
```

## Connector key round trip

Use this mode against a control plane that authorizes the Connector's device
key on the gateway and publishes the connection details in the binding status.
It needs no credential broker URL and no gateway secret. It reads one binding
and its Connector through the project API, then connects with a token signed
by the Connector key.

```sh
cd connect-lib
DATUM_ACCESS_TOKEN="$(datumctl auth get-token)" \
  cargo run -p datum-connect-daemon --example managed-gateway-e2e -- \
  --key-auth https://API_ORIGIN PROJECT BINDING /path/to/connector.key TARGET_IPV6 h3
```

`DATUM_ACCESS_TOKEN` is a project API bearer allowed to read the binding and
its Connector; it is never sent to the gateway. The key file is the daemon's
own 32-byte Connector key, stored as
`daemon/projects/PROJECT/connector.key` in the daemon's repository. Keep it
private and never copy it into the source tree. `TARGET_IPV6` is a responder
inside the binding's published routes. The last argument is `h3`, `h2`,
`auto-h3` or `auto-h2`, with the meanings described below.

The runner waits up to two minutes for `Ready=True` and reports the Ready
reason if the binding does not get there. It stops if the status publishes no
transport, or if the key file does not match the Connector's published public
key. It then attaches twice in turn, each time with a newly signed token, and
requires a valid ICMPv6 echo reply both times. The second attachment shows
that a reconnect is accepted without any renewal. A 401 or 403 from the
gateway is reported as the key not being authorized for the VPC.

This mode proves the device-key path end to end for one binding. The broker
qualification below remains available for control planes that still mint
credentials, and remains the only mode that exercises two VPCs on one
transport and the revocation checkpoints.

## Credential broker qualification

The remaining sections describe the original mode, which reads descriptors
from the credential broker using the JSON configuration above.

Run separately with `protocol` set to `h3` and `h2`, restoring the isolated fixtures
between runs. The runner first proves two distinct stream IDs share one actual
transport object, checks exact provider route/prefix capsules, and validates
nonce-bearing ICMPv6 replies including pseudoheader checksum. It then tests
cross-VPC credential replay and explicit third-binding Forbidden, checking both
permitted siblings still forward. No mocks run in this executable.

Run `auto-h3` with UDP available to exercise production transport selection and
require actual H3 sessions. Run `auto-h2` in an operator-prepared isolated client
network where UDP to the selected VIPs is blocked but TCP443 remains available;
this calls the real H3-first selector and requires actual H2 sessions. The runner
never changes firewall rules. Do not confuse forced `h2` with fallback evidence.
Repeat qualification from IPv4-only and IPv6-only client networks to establish
outer-family coverage; ICMPv6 payloads alone do not establish the outer family.
Keep independent listener/VIP/DNS/probe evidence for each run.

At each prompt, Infra performs the named operation and observes reconciliation;
type the exact checkpoint only afterward:

- `binding-a-revoked`: revoke only A, wait for authority refresh; runner checks old
  stream/reconnect denial and B's continued packets on its original stream.
- `binding-a-restored`: restore authorization using a new activation/connector as
  required; runner remints A and checks transport reuse with the surviving B.
- `network-a-recreated`: replace A's Network/VPC incarnation, leaving its old
  binding. Old packets/reconnect and credential mint must fail; B must survive.
- `binding-a-rebound`: explicitly recreate A's binding for the new network. If its
  allocated responder changed, update `targets` in the JSON before confirming.
- `certificate-rotated`: rotate through the real issuance pipeline, wait for the
  trusted probe's exact new digest and all-replica acknowledgments. Runner opens a
  fresh pool/PKIX TLS connection and proves both VPCs again. Its output alone does
  not prove the leaf changed; retain the independent authenticated probe report.
- `endpoint-disabled`: disable the gateway, wait for every relevant instance's
  stopped acknowledgment. Runner checks packet/reconnect denial. Retain the
  authoritative stop evidence separately; timeout alone is not that evidence.

Negative stream assertions require an actual HTTP 401/403 from the peer; TLS,
connectivity, plan, and 5xx failures are inconclusive, not authorization denial.
The third binding must return HTTP 403, not merely fail to mint. Both legitimate
streams are reprobed afterward. This is a broker response, not a CONNECT on C.
The pool's failed CONNECT result also lacks connection and stream IDs. Neither
can qualify a same-connection denial. The runner cannot independently qualify:
it exits nonzero even when it finishes collecting client observations.

For Infra's session report, retain a trusted provider CONNECT response (401/403)
for C on the original A/B connection in the denied-third phase. For revoked A,
deleted A, and disabled A **and** B, retain the provider's policy-stop event for
each original stream during that action, before its `client-cancel-start` marker.
Correlate clocks and client/provider connection identities independently; if
ordering or identity is ambiguous, leave the phase unqualified. A failed echo,
EOF, idle stream, 404, broker Forbidden or operator checkpoint is not proof.

JSON lines retain actual nonce-bearing request/reply packet hex, stream IDs and
process-local client transport IDs, never credentials. These transport IDs identify
the live Rust transport object, not a server-issued identifier or a portable ID
across process restarts. Correlate timestamps/stream IDs with provider-side
connection evidence when collecting the staging report; do not label client IDs
as independently observed server accepts. A nonzero exit
is a failed/incomplete run, even if earlier phases passed. Keep stderr and source
SHAs alongside stdout. Stream Drop cancels attachments on every error path; the
failure message requires Infra's disable/cleanup rather than silently leaving
fixtures active. The runner never removes control-plane resources itself. After
success **or failure**, use Infra's `check-managed-endpoint cleaned` with the
operator-bound selected-cell kubeconfig and retained receipt inventory. Runner
completion is not proof of cleanup. Do not delete ledgers, fences or tombstones.

This is real tunneled traffic, not OS adapter qualification: no TUN/device route
is installed by this runner. OS integration and overlapping device route contexts
remain separate gates. Local `cargo test --example managed-gateway-e2e` only checks
packet construction; local pooling/server fixtures are not staging evidence.

## Passive handoff from an existing operator-run scenario

Use this path only if a trusted lab scenario **already captured** the C attempt
on the original A/B connection, on both protocols. This repository's runner
does not issue it. Missing upstream pieces for a runner-only capture are a
supported lab fixture recording that actual attempted C stream, a mapping from
client attempts (including failed CONNECTs) to provider connection/stream IDs,
and an authoritative per-stream provider response/stop export. A provider log
from another connection or a broker 403 cannot supply the missing attempt.
If these are unavailable, stop at **unqualified**; do not reconstruct C from
the expected result, replay credentials, or run a new probe to fill the gap.

1. **Infra operator** retains the actual `initial-ready.json`, phase action and
   check times, endpoint identity, resource UIDs and revisions. **Lab/client
   operator** retains real attempted stream IDs, per-interval packet evidence,
   the broker's C decision, HTTP results and cancellation starts. Normalize
   those captures to `lab.json`: `{"runID":"…","report":{…}}`. `report` uses
   Infra's `tests/managed-endpoints/sessions.jq` fields, including `streams`,
   `rejectedGrant`, `rejectedOldGrant` and `rejectedNewStream`, **without** any
   `observation` objects. A C row means a recorded client attempt, not intent.
   Use provider connection IDs only after verifying the independent client to
   provider connection mapping. Preserve the mapping and the clock offset/error
   bounds; if they do not establish event order, do not submit a report.
2. **Provider operator** exports only matching denial/stop records from that
   scenario to `provider.json`: `{"runID":"…","events":[…]}`. Each event has
   `source` (`provider`), `protocol` (`h2`/`h3`), `stage`, `bindingName`,
   `connectionID`, `streamID` (strings), UTC epoch `atMs`, and `kind`
   (`connect-response` with numeric `httpStatus`, or `policy-stop` without it).
   Use a unique shared run identifier covering the two protocol captures. Keep
   original records, who captured them, exact commands, times and build SHAs
   alongside the normalized files in private storage; exclude credentials.
3. **Handoff reviewer** runs the following offline with a trusted Infra checkout,
   Python 3 and jq. Use a new output path. The assembler joins records exactly
   once, checks the session evidence against selected fields in the initial
   snapshot, and writes the report only on success. It does not rerun readiness
   validation. Run the check within an hour of each transport's first checkpoint;
   older captures fail the freshness check. Check provenance separately: a matching
   ID or a passing JSON check is not authentication or proof of live traffic.

   ```sh
   python3 tests/e2e/managed-gateways/assemble_sessions.py "$INFRA" \
     /secure/lab.json /secure/provider.json /secure/initial-ready.json /secure/session-report.json
   "$INFRA/bin/check-managed-endpoint-sessions" /secure/session-report.json /secure/initial-ready.json
   ```

Offline contract examples (synthetic, temporary, never use as qualification):
`bash tests/e2e/managed-gateways/test-assemble.sh "$INFRA"`.

## Trusted endpoint probe

The controller image also includes `/endpoint-probe`. Run a separate Deployment
at a vantage that can reach the actual public frontend, with:

```text
--listen-address=:8443
--tls-cert=/tls/tls.crt
--tls-key=/tls/tls.key
--client-ca=/tls/client-ca.crt
--endpoint-project-kubeconfig=/readers/project.yaml
--endpoint-namespace=default
--endpoint-runtime-namespace=masque-system
--endpoint-domain=connect.example.test
--endpoint-config=/config/config.json
```

Replace `connect.example.test` with the managed DNS suffix configured for the controller.
Use a dedicated client CA issuing only the controller's probe client identity.
Serving certificates must have the probe Service DNS SAN. Configure the controller
with `--endpoint-probe-ca`, `--endpoint-probe-client-cert`, and
`--endpoint-probe-client-key`; all three are mandatory when `probeURL` is set.
Set `probeURL` to `https://SERVICE:8443/endpoints`. Do not expose this service
through the public credential route. NetworkPolicy should limit callers and allow
the probe's DNS, selected API and public TCP/UDP 443 egress.

Reuse the frozen capacity/cells JSON, but mount **only read credentials**. The
probe reads ConnectEndpoint from the explicit service Project, MASQUEEndpoint and
Lease by name, EdgeInstances in the runtime namespace, the pinned EdgeListener,
its EdgeAttachments, the cross-namespace EdgeService and cluster-scoped
EdgeProvider. No Secret access,
grant writes, Karmada writes or customer Project permissions are needed. The
probe does not use any grantKubeconfig paths in that JSON.

`GET /endpoints/{runtimeNamespace}/{reservationName}` requires mTLS. It checks
Active/not deleting, bounded domain, exact configured capacity, and every current
instance/Lease through the selected API. It resolves public CNAME/address records,
opens fresh normal-PKIX H2 and H3 connections, checks the exact leaf DER digest,
and requests `/.well-known/masque/ip/*/*/` without credentials. Galactic resolves
the live endpoint before rejecting this non-CONNECT request: expected H2 400 and
H3 405; disabled/unknown 421 fails. It then rereads reservation identity/revision
and all instance acknowledgments before returning the existing ProbeReport.

Reports also require `kind:ListenerReachability`, exact `endpointUID` and trusted
`assignment`, `listener:{uid,generation,resourceVersion}`, and one
`addressChecks:[{address,family,h3,h2}]` entry for each configured VIP. Families are
`IPv4`/`IPv6`; both transport booleans must be true for every entry. The aggregate
booleans remain required. Frontend and endpoint DNS must each equal the exact VIP
set. Probes dial pinned VIPs, retaining hostname WebPKI/SNI, and reject concurrent
listener resourceVersion changes. This intentionally retries on status churn.

Provider/Lease replacement, attachment replacement, stale generation, wrong-cell
identity, certificate rotation, deletion, and draining fences have local
controller tests; those fake API observations are not fabric qualification.
For live drain qualification, keep existing sessions active while Infra drains
an attachment, rotates/disables the endpoint, and captures every instance's
fresh certificate/stopped acknowledgment. Never exclude a draining or nonserving
instance solely from status flags. Unknown eligibility remains fail-closed.

This checks public TLS/protocol endpoint reachability, not authorized packets.
No circular grant mint is needed to establish endpoint readiness. The packet
runner independently qualifies per-binding authorization and forwarding.

## Credential frontend route

Forward POST without rewriting this complete path or stripping Authorization:

```text
/apis/resourcemanager.miloapis.com/v1alpha1/projects/{project}/control-plane/apis/connect.datumapis.com/v1alpha1/namespaces/{namespace}/connectnetworkbindings/{binding}/connection-credentials
```

Anchored HTTPRoute RegularExpression (POST method match also required):

```text
^/apis/resourcemanager\.miloapis\.com/v1alpha1/projects/[a-z0-9][a-z0-9.-]*/control-plane/apis/connect\.datumapis\.com/v1alpha1/namespaces/[a-z0-9][a-z0-9-]*/connectnetworkbindings/[a-z0-9][a-z0-9.-]*/connection-credentials$
```

The broker independently applies strict Kubernetes name validation, caller bearer
SSAR, and fresh policy/binding checks. Route only this suffix to the broker Service;
preserve Milo's catch-all. Require BackendTLSPolicy with the broker serving SAN and
trusted CA, and a narrow ReferenceGrant for cross-namespace routing. Never trust
forwarded identity headers or enable plaintext backend fallback. Verify an
unauthenticated POST is Forbidden, unrelated API paths still reach Milo, and
valid credentials remain no-store. Public route installation belongs to Infra.

## Joined Linux client: private DNS acceptance

Run from the joined guest, not from another workload inside the VPC. Record
the target instance's published private FQDN and assigned IPv6 address from
the project API. Use a fresh name and first connect by numeric address as a
control. A successful control is not a DNS pass.

1. Verify the permanent per-interface dnsmasq split rule described in the
   [guest setup](../../../docs/managed-network-galactic-prototype.md#linux-guest-dns-opt-in),
   the guest's loopback-only nameserver, and `ip -6 route get "$resolver"`. The private
   suffix and resolver must belong to the joined interface and the resolver
   route must select that interface. Stop before querying if the private name
   could be sent to an unrelated resolver. Do not add routes or DNS by hand.
2. Exclude a hosts-file entry and flush the disposable guest's resolver cache.
   Run `getent ahostsv6 "$fqdn"` using the absolute name (including the final
   dot). Compare the returned address to the recorded IPv6 address, then
   connect by name to the same service used for the numeric control. A query
   sent directly to a chosen nameserver does not exercise OS resolver routing.
3. Restart the user daemon and repeat after reconnect, checking the Connector
   UID is unchanged. On leave, confirm the attachment's listener and resolver
   host route are gone, but the permanent split rule and unrelated resolver
   settings remain. The split rule prevents public fallback while disconnected.
   Do not test withdrawal by sending the private name to public DNS.
