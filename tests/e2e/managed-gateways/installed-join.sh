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
# Bindings live in namespace default and name their Connector and network.
bindings() { "$ctl" get connectnetworkbindings --project "$PROJECT" --namespace default -o json </dev/null; }
# own_bindings prints the UIDs of this Connector's live bindings for NETWORK.
own_bindings() {
  bindings | jq -r --arg c "$connector" --arg n "$NETWORK" '
    .items[]? | select(.spec.connectorRef == $c and .spec.networkRef == $n and .metadata.deletionTimestamp == null) | .metadata.uid'
}
# binding_present requires the recorded binding, by name and UID, with its refs.
binding_present() {
  bindings | jq -e --arg name "$binding" --arg uid "$binding_uid" --arg c "$connector" --arg n "$NETWORK" '
    any(.items[]?; .metadata.name == $name and .metadata.uid == $uid and .metadata.deletionTimestamp == null
      and .spec.connectorRef == $c and .spec.networkRef == $n)' >/dev/null
}
binding_gone() { bindings | jq -e --arg uid "$binding_uid" 'all(.items[]?; .metadata.uid != $uid)' >/dev/null; }
status_binding() { status | jq -r --arg n "$NETWORK" 'first(.networks[]? | select(.network == $n) | .binding_name) // empty'; }
leave() { connect leave "$NETWORK" "$@" -o json; }
connect version
status | jq -e --arg p "$PROJECT" '.project == $p and .enrolled and .running and ([.networks[]?]|length==0)' >/dev/null
connector=$(status | jq -r '.connector.name // empty')
[[ -n $connector ]]
# The fixture must start with no binding for this Connector and network, so
# any binding cleanup finds for them was created by this run.
[[ -z $(own_bindings) ]] || { echo 'A binding for this Connector and network already exists; the fixture is not clean' >&2; exit 1; }
binding='' binding_uid=''
offset=$(stat -c %s "$PUBLIC_LOG")
identity=$(stat -c '%d:%i' "$PUBLIC_LOG")
negative; no_route
# cleanup removes only the fixture-owned binding: the UID this run recorded
# or, before recording, this Connector's binding for NETWORK, which the
# pre-check showed did not exist. Anything else is left in place and named.
cleanup() {
  local uids
  uids=$(own_bindings) || uids='?'
  if [[ -z $uids ]]; then
    connect leave "$NETWORK" >/dev/null || echo 'Check the fixture attachment before reuse' >&2
  elif [[ $uids != *$'\n'* && $uids != '?' && ( -z $binding_uid || $uids == "$binding_uid" ) ]]; then
    connect leave "$NETWORK" --remove-binding >/dev/null || echo "Remove fixture binding UID $uids before reuse" >&2
  else
    connect leave "$NETWORK" >/dev/null || true
    echo "Not removing binding(s) for $NETWORK (UIDs: ${uids//$'\n'/ }; recorded: ${binding_uid:-none}); the fixture owner must check them" >&2
  fi
}
trap cleanup EXIT
connect join "$NETWORK"
wait_for attached; wait_for positive
binding=$(status_binding)
[[ -n $binding ]]
binding_uid=$(bindings | jq -r --arg name "$binding" 'first(.items[]? | select(.metadata.name == $name) | .metadata.uid) // empty')
[[ -n $binding_uid ]]
binding_present
echo "Binding $binding UID $binding_uid"
connect daemon stop
trap 'connect daemon start; cleanup' EXIT
wait_for no_route; negative
connect daemon start
trap cleanup EXIT
wait_for attached; wait_for positive
[[ $(status_binding) == "$binding" ]]; binding_present
# A plain leave detaches and keeps the binding.
leave | jq -e '.left and .control_plane_binding_kept and (.control_plane_binding_removed | not)' >/dev/null
wait_for detached; wait_for no_route; negative
binding_present
# Joining again reuses the same binding.
connect join "$NETWORK"
wait_for attached; wait_for positive
[[ $(status_binding) == "$binding" ]]; binding_present
# leave --remove-binding deletes it.
leave --remove-binding | jq -e '.left and .control_plane_binding_removed' >/dev/null
wait_for detached; wait_for no_route; negative
wait_for binding_gone
trap - EXIT
canary="probe-$(date +%s)-$$.$PUBLIC_CANARY_ZONE"
getent hosts "$canary." >/dev/null || true
new_log() { tail -c "+$((offset+1))" "$PUBLIC_LOG"; }
seen_canary() { new_log | grep -Fi -- "$canary" >/dev/null; }
wait_for seen_canary
[[ $(stat -c '%d:%i' "$PUBLIC_LOG") == "$identity" && $(stat -c %s "$PUBLIC_LOG") -gt $offset ]]
log_window=$(new_log)
if [[ ${log_window,,} == *"${SUFFIX,,}"* ]]; then echo 'Private suffix reached public DNS' >&2; exit 1; fi
echo "PASS: installed join, managed session, OS AAAA, TCP, daemon reconnect, leave keeping binding UID $binding_uid, rejoin reusing it, leave --remove-binding deleting it, and public-upstream witness"
