#!/usr/bin/env bash
# Synthetic compatibility examples only. Never submit these as capture evidence.
set -eu
infra=${1:?provide the trusted Infra checkout}
script=$(dirname "$0")/assemble_sessions.py
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
jq -n --argjson now "$(date +%s)" -f "$infra/tests/managed-endpoints/sessions-fixture.jq" > "$tmp/fixture"
jq '{runID:"offline-example",report:walk(if type=="object" then del(.observation) else . end)}' "$tmp/fixture" > "$tmp/lab"
jq '{runID:"offline-example",events:[.transports[] | .protocol as $p | .. | objects | .observation? // empty | . + {protocol:$p}]}' "$tmp/fixture" > "$tmp/provider"
jq '.transports[0].phases[0] | {registration:{metadata:.endpointRef,spec:{revision:.registrationRevision}},endpoint:{spec:{hostname,assignment:{cell}}},certificate:{status:{certificateRevision},metadata:{uid:.tlsCertificateUID}},dnsRecords:{items:[.dnsRecordUIDs[] | {metadata:{uid:.}}]}}' "$tmp/fixture" > "$tmp/ready"
run() { python3 "$script" "$infra" "$1" "$2" "$tmp/ready" "$tmp/out"; }
run "$tmp/lab" "$tmp/provider"
jq -en --slurpfile expected "$tmp/fixture" --slurpfile actual "$tmp/out" '$expected==$actual' >/dev/null
rm "$tmp/out"
reject() {
  if run "$1" "$2"; then echo 'unexpected acceptance' >&2; exit 1; fi
  test ! -e "$tmp/out"
}
jq 'del(.report.transports[0].phases[1].streams[2])' "$tmp/lab" > "$tmp/broker-only"
reject "$tmp/broker-only" "$tmp/provider"
jq 'del(.events[0])' "$tmp/provider" > "$tmp/missing-response"
reject "$tmp/lab" "$tmp/missing-response"
jq '.events[0].connectionID="another-connection"' "$tmp/provider" > "$tmp/wrong-connection"
reject "$tmp/lab" "$tmp/wrong-connection"
jq '.events[0].httpStatus=401' "$tmp/provider" > "$tmp/wrong-status"
reject "$tmp/lab" "$tmp/wrong-status"
