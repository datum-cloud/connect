#!/usr/bin/env bash
# Run as the enrolled non-root user on a disposable, dedicated Linux guest.
set -euo pipefail
: "${FIXTURE_READY:?set to the dedicated network name after the backend and fixture owner sign off}"
: "${PROJECT:?}" "${NETWORK:?}" "${FQDN:?}" "${SUFFIX:?}" "${AAAA:?}" "${PORT:?}" "${RESOLVER:?}" "${PUBLIC_LOG:?}" "${PUBLIC_CANARY_ZONE:?}"
[[ $(uname -s) == Linux && $EUID != 0 && $FIXTURE_READY == "$NETWORK" && $FQDN == *."$SUFFIX" && -r $PUBLIC_LOG ]]
ctl=$(type -P datumctl)
connect() { timeout 310 "$ctl" connect --project "$PROJECT" "$@" </dev/null; }
status() { connect status -o json; }
wait_for() { local end=$((SECONDS+90)); until "$@"; do (( SECONDS < end )) || return 1; sleep 1; done; }
attached() {
  status | jq -e --arg p "$PROJECT" --arg n "$NETWORK" --arg suffix "$SUFFIX" --arg host "$RESOLVER/128" '
    .project == $p and any(.networks[]?; .network == $n and .running and .connected and .managed_gateway and .attachment_resolver.host == $host and .attachment_resolver.suffix == $suffix)' >/dev/null
}
detached() { status | jq -e --arg n "$NETWORK" 'all(.networks[]?; .network != $n)' >/dev/null; }
no_route() { local routes; routes=$(ip -6 route show exact "$RESOLVER/128") && [[ -z $routes ]]; }
negative() {
  python3 - "$FQDN" <<'PY'
import socket, sys
try:
    socket.getaddrinfo(sys.argv[1] + '.', None)
except socket.gaierror:
    sys.exit(0)
sys.exit('private name unexpectedly resolved')
PY
}
positive() {
  python3 - "$FQDN" "$AAAA" "$PORT" <<'PY'
import ipaddress, socket, sys
host, expected, port = sys.argv[1:]
host += '.'
addresses = {ipaddress.ip_address(entry[4][0]) for entry in socket.getaddrinfo(host, port, socket.AF_INET6, socket.SOCK_STREAM)}
if addresses != {ipaddress.IPv6Address(expected)}:
    sys.exit(f'unexpected OS AAAA: {addresses}')
with socket.create_connection((host, int(port)), timeout=5) as connection:
    if ipaddress.ip_address(connection.getpeername()[0]) not in addresses:
        sys.exit('wrong TCP destination')
PY
}
connect version
status | jq -e --arg p "$PROJECT" '.project == $p and .enrolled and .running and ([.networks[]?]|length==0)' >/dev/null
offset=$(stat -c %s "$PUBLIC_LOG")
identity=$(stat -c '%d:%i' "$PUBLIC_LOG")
negative; no_route
cleanup() { connect leave "$NETWORK" >/dev/null || echo 'Check fixture binding cleanup before reuse' >&2; }
trap cleanup EXIT
connect join "$NETWORK"
wait_for attached; wait_for positive
connect daemon stop
trap 'connect daemon start; cleanup' EXIT
wait_for no_route; negative
connect daemon start
trap cleanup EXIT
wait_for attached; wait_for positive
connect leave "$NETWORK"
trap - EXIT
wait_for detached; wait_for no_route; negative
canary="probe-$(date +%s)-$$.$PUBLIC_CANARY_ZONE"
getent hosts "$canary." >/dev/null || true
new_log() { tail -c "+$((offset+1))" "$PUBLIC_LOG"; }
seen_canary() { new_log | grep -Fi -- "$canary" >/dev/null; }
wait_for seen_canary
[[ $(stat -c '%d:%i' "$PUBLIC_LOG") == "$identity" && $(stat -c %s "$PUBLIC_LOG") -gt $offset ]]
log_window=$(new_log)
if [[ ${log_window,,} == *"${SUFFIX,,}"* ]]; then echo 'Private suffix reached public DNS' >&2; exit 1; fi
echo 'PASS: installed join, managed session, OS AAAA, TCP, daemon reconnect, leave, and public-upstream witness'
