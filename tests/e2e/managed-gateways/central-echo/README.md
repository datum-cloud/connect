# Central staging single-binding check

Only for `connect-managed-e2e-staging/default`. Wait for serving activation, public DNS and PKIX TLS, a working authenticated broker, and an authorized enrolled `edge-unattended-echo` connector. The trusted fixture label in `policy.yaml` must come from the identity operator; never self-assert a trusted label. Confirm exactly that connector matches. Recheck the Network UID (`4d05e966-28d3-4cf0-ab59-bd3a1d19d91c`), responder Workload UID (`b507a8bb-7c68-41e2-8288-00c17077078b`), corresponding central pod label, its assigned IP `fd20:0:4c::1:0:0`, and VPC `ns-bee041c3-253b-4203-a305-d72939151d33/default-us-central-1` (UID `f6f0400d-4028-4ace-b3ec-e36d93577ccb`). Do not use the identically named responder in `ns-efdf8ca1…`.

Create the authorized gateway and these two objects using create-only project API calls; capture each created UID. Do not adopt existing objects. Once the binding is authorized and the activation owner confirms readiness, run from `connect-lib`:

```sh
cargo run --locked -p datum-connect-daemon --example managed-gateway-e2e -- --central-echo "$PUBLIC_AUTHORITY" "$PRIVATE_BEARER_FILE" h3
```

Use the independently verified public hostname and a mode-0600, short-lived staging user bearer outside the checkout. `h2` runs a distinct HTTP/2 check, not a UDP fallback test. A successful exit requires two nonce-bearing ICMPv6 echo replies through the actual CONNECT-IP stream, with matching addresses and checksums; an anonymous call to the same credential endpoint between pings must return 401 or 403. That denial is **broker-only**, not proof of provider-side denial. Do not substitute a port-forward, direct pod ping, insecure TLS or local tunnel. Delete only owned fixture binding, policy, gateway and temporary connector by UID; confirm grant withdrawal and endpoint cleanup with the serving owner. Leave shared Network and responder intact.
