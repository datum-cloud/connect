#!/usr/bin/env bash
# List the devices that lose gateway access when gateway-demand keys become
# binding-scoped.
#
#   bash scripts/demand-unbound-connectors.sh --project PROJECT [--project PROJECT ...]
#   bash scripts/demand-unbound-connectors.sh --from-dir DIR [--from-dir DIR ...]
#
# Today a demand gateway gives a key to every Ready Connector in its project.
# Once keys are binding-scoped, a gateway keys a Connector only when a
# ConnectNetworkBinding names both of them, and the first sweep after the new
# controller starts revokes every other key. This script prints one line for
# each gateway and Connector that would lose its key, with what restores it.
#
# The rules copy the controller's, in connect-controller/internal/controller:
#   - a gateway counts when its contractVersion is managed-network-v1, it
#     names a Network and it is not being deleted (demandGatewayNetwork);
#   - a Connector holds a key today when it is Ready, not being deleted and
#     has a 32-byte hex publicKey (connectorKey);
#   - a binding grants a key when it is in the gateway's namespace, names the
#     gateway and a Connector in that namespace, is not being deleted, and its
#     networkRef is empty or the gateway's own (matchesDNSBinding and
#     managedBindingNetwork). If those rules change, change this script too.
#
# It does not read Networks or endpoints: a gateway whose Network is not ready,
# or that serves no demand endpoint, gives no key before or after the change,
# so its lines can be ignored.
#
# With --project it reads ConnectGateways, ConnectNetworkBindings and
# Connectors with datumctl, read only. With --from-dir it reads them from
# gateways.json, bindings.json and connectors.json in DIR instead, each the
# output of `datumctl get ... --all-namespaces -o json`; the directory's name
# stands in for the project.
#
# Exit status: 0 when no Connector loses access, 1 when at least one does,
# 2 on a usage error or a failed read.
set -euo pipefail

usage() {
  echo "Usage: bash scripts/demand-unbound-connectors.sh (--project PROJECT | --from-dir DIR)..." >&2
  exit 2
}

sources=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --project | --from-dir)
      [[ $# -ge 2 && -n "$2" ]] || usage
      sources+=("$1" "$2")
      shift 2
      ;;
    *) usage ;;
  esac
done
[[ ${#sources[@]} -gt 0 ]] || usage
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# fetch SOURCE-KIND SOURCE KIND writes the list of KIND to $work/KIND.json.
fetch() {
  local how=$1 from=$2 kind=$3 resource
  if [[ $how == --from-dir ]]; then
    if [[ ! -f "$from/$kind.json" ]]; then
      echo "$from/$kind.json: no such file" >&2
      return 2
    fi
    cp "$from/$kind.json" "$work/$kind.json"
    return
  fi
  # Qualified names, because other API groups also define connectors.
  case $kind in
    gateways) resource=connectgateways.connect.datumapis.com ;;
    bindings) resource=connectnetworkbindings.connect.datumapis.com ;;
    connectors) resource=connectors.connect.datumapis.com ;;
  esac
  if ! datumctl get "$resource" --project "$from" --all-namespaces -o json >"$work/$kind.json"; then
    echo "$from: could not list $resource" >&2
    return 2
  fi
}

# The jq program prints one line per gateway and Connector that loses its key.
read -r -d '' program <<'JQ' || true
def deleting: (.metadata.deletionTimestamp // "") != "";
def ready: any(.status.conditions[]?; .type == "Ready" and .status == "True");
def keyed: ((.spec.publicKey // "") | ascii_downcase | test("^[0-9a-f]{64}$"));
def network(gateway):
  if (.spec.networkRef // "") == "" then gateway.spec.networkRef
  elif (gateway.spec.networkRef // "") != "" and gateway.spec.networkRef != .spec.networkRef then ""
  else .spec.networkRef end;
def grants(gateway):
  (deleting | not) and .metadata.namespace == gateway.metadata.namespace
  and .spec.gatewayRef == gateway.metadata.name and (.spec.connectorRef // "") != ""
  and network(gateway) == gateway.spec.networkRef;

($gateways[0].items // []) as $gws
| ($bindings[0].items // []) as $bs
| [($connectors[0].items // [])[] | select((deleting | not) and ready and keyed)] as $keyed
| $gws[]
| select(.spec.contractVersion == "managed-network-v1" and (.spec.networkRef // "") != "" and (deleting | not))
| . as $gw
| [$bs[] | select(grants($gw)) | .spec.connectorRef] as $bound
| $keyed[]
| select(.metadata.namespace != $gw.metadata.namespace or (.metadata.name as $c | any($bound[]; . == $c) | not))
| . as $c
| [$bs[] | select((deleting | not) and .metadata.namespace == $c.metadata.namespace
    and .spec.connectorRef == $c.metadata.name and .spec.gatewayRef != $gw.metadata.name
    and (.spec.networkRef // "") == $gw.spec.networkRef) | .spec.gatewayRef] as $other
| "project \($project) gateway \($gw.metadata.namespace)/\($gw.metadata.name) network \($gw.spec.networkRef): Connector \($c.metadata.namespace)/\($c.metadata.name) "
  + if $c.metadata.namespace != $gw.metadata.namespace then
      "is in another namespace and no binding can name it; it loses access through this gateway"
    elif ($other | length) > 0 then
      "is bound to this network through gateway \($other | join(", ")) instead; it keeps access there and loses it through this gateway"
    elif $gw.metadata.namespace == "default" then
      "has no binding; on the device run: datumctl connect join \($gw.spec.networkRef) --gateway \($gw.metadata.name) --project \($project)"
    else
      "has no binding; datumctl connect join binds only in namespace default, so create a ConnectNetworkBinding in \($gw.metadata.namespace) naming this gateway and Connector"
    end
JQ

found=0
set -- "${sources[@]}"
while [[ $# -gt 0 ]]; do
  how=$1 from=$2
  shift 2
  project=$from
  [[ $how == --from-dir ]] && project=$(basename "$from")
  for kind in gateways bindings connectors; do
    fetch "$how" "$from" "$kind" || exit 2
  done
  if ! jq -rn --arg project "$project" \
    --slurpfile gateways "$work/gateways.json" \
    --slurpfile bindings "$work/bindings.json" \
    --slurpfile connectors "$work/connectors.json" \
    "$program" >"$work/lines"; then
    echo "$project: could not read the lists" >&2
    exit 2
  fi
  if [[ -s "$work/lines" ]]; then
    cat "$work/lines"
    found=1
  fi
done

if [[ $found == 0 ]]; then
  echo "No Connector loses gateway access."
fi
exit "$found"
