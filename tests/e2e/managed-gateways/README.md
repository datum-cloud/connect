# Managed gateway qualification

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
   getent, iproute2 and Python 3. The guest's `datumctl` login must be able
   to list `connectnetworkbindings` in the project's `default` namespace.
   The script fails before joining if this Connector already has a binding
   for `NETWORK`.
4. Require successful join, live verified managed session, exact OS AAAA and
   TCP by hostname before and after daemon restart, withdrawal while stopped
   and after leave, and a witnessed public query with no private suffix on
   that upstream. The script records the binding's name and UID after the
   join and prints them. It then requires:
   1. the same UID after the daemon restart;
   2. plain `leave` to report the binding kept, with the same UID still in
      the project;
   3. a second `join` to reuse that binding name and UID;
   4. `leave --remove-binding` to report the binding removed, and no binding
      with that UID afterward.

   If the run stops early, the exit trap leaves the network. It removes the
   binding only when it is the fixture's: the recorded UID or, before
   recording, this Connector's binding for `NETWORK`, which the pre-check
   showed did not exist. Otherwise it keeps the binding and prints its UID
   for the fixture owner. Keep the printed UID with the results. A 403 is a
   failed run: correlate the daemon's
   `control_plane_request_rejected` or `managed_credential_mint` stage with
   upstream audit records; do not retry using stronger credentials.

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
For live drain qualification, keep existing sessions active while the operator drains
an attachment, rotates/disables the endpoint, and captures every instance's
fresh certificate/stopped acknowledgment. Never exclude a draining or nonserving
instance solely from status flags. Unknown eligibility remains fail-closed.

This checks public TLS/protocol endpoint reachability, not authorized packets.
No circular grant mint is needed to establish endpoint readiness. Per-binding
authorization and forwarding are qualified separately, for example with the
installed client lifecycle above.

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
valid credentials remain no-store. Public route installation belongs to the deployment.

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
