#!/usr/bin/env bash
# Tests for demand-unbound-connectors.sh. Each case writes the three lists to
# a directory and runs the script on it with --from-dir.
#
#   bash scripts/demand-unbound-connectors_test.sh
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
check="$repo/scripts/demand-unbound-connectors.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

key=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
ready='{"conditions":[{"type":"Ready","status":"True"}]}'

list() { # items...
  local IFS=,
  printf '{"apiVersion":"v1","kind":"List","items":[%s]}\n' "$*"
}
gateway() { # namespace name network [contract] [deleting]
  local contract=${4-managed-network-v1} deleted=""
  [[ -n "${5:-}" ]] && deleted=',"deletionTimestamp":"2026-01-01T00:00:00Z"'
  printf '{"metadata":{"namespace":"%s","name":"%s"%s},"spec":{"contractVersion":"%s","networkRef":"%s"}}' \
    "$1" "$2" "$deleted" "$contract" "$3"
}
connector() { # namespace name [publicKey] [status]
  printf '{"metadata":{"namespace":"%s","name":"%s"},"spec":{"publicKey":"%s"},"status":%s}' \
    "$1" "$2" "${3-$key}" "${4-$ready}"
}
binding() { # namespace gateway connector [network] [deleting]
  local deleted=""
  [[ -n "${5:-}" ]] && deleted=',"deletionTimestamp":"2026-01-01T00:00:00Z"'
  printf '{"metadata":{"namespace":"%s","name":"%s-%s"%s},"spec":{"gatewayRef":"%s","connectorRef":"%s","networkRef":"%s"}}' \
    "$1" "$2" "$3" "$deleted" "$2" "$3" "${4:-}"
}

failures=0
# expect DESCRIPTION WANT-EXIT WANT-LINES GATEWAYS BINDINGS CONNECTORS [GREP]
# WANT-LINES counts the Connector lines printed; GREP, when given, must match
# the output.
expect() {
  local desc=$1 want=$2 lines=$3 dir="$work/case" got=0 count
  rm -rf "$dir" && mkdir -p "$dir"
  printf '%s\n' "$4" >"$dir/gateways.json"
  printf '%s\n' "$5" >"$dir/bindings.json"
  printf '%s\n' "$6" >"$dir/connectors.json"
  bash "$check" --from-dir "$dir" >"$work/out" 2>&1 || got=$?
  count=$(grep -c '^project ' "$work/out" || true)
  if [[ "$got" != "$want" || "$count" != "$lines" ]] || { [[ -n "${7:-}" ]] && ! grep -q -- "$7" "$work/out"; }; then
    echo "FAIL $desc: exit $got want $want, $count lines want $lines${7:+, want output matching '$7'}" >&2
    cat "$work/out" >&2
    failures=$((failures + 1))
  else
    echo "ok   $desc"
  fi
}

gw=$(list "$(gateway default gw net-a)")
laptop=$(connector default laptop)

expect "a bound Connector is not listed" 0 0 \
  "$gw" "$(list "$(binding default gw laptop net-a)")" "$(list "$laptop")" \
  "No Connector loses gateway access."

expect "an unbound Connector is listed with the join that restores it" 1 1 \
  "$gw" "$(list)" "$(list "$laptop")" \
  "Connector default/laptop has no binding; on the device run: datumctl connect join net-a --gateway gw --project case"

expect "a binding with an empty networkRef counts" 0 0 \
  "$gw" "$(list "$(binding default gw laptop)")" "$(list "$laptop")"

expect "a binding to another gateway is listed as bound elsewhere" 1 1 \
  "$(list "$(gateway default gw net-a)" "$(gateway default other net-a)")" \
  "$(list "$(binding default other laptop net-a)")" "$(list "$laptop")" \
  "gateway default/gw network net-a: Connector default/laptop is bound to this network through gateway other instead"

expect "a binding naming another network does not count" 1 1 \
  "$gw" "$(list "$(binding default gw laptop net-b)")" "$(list "$laptop")" \
  "Connector default/laptop has no binding"

expect "a binding being deleted does not count" 1 1 \
  "$gw" "$(list "$(binding default gw laptop net-a yes)")" "$(list "$laptop")"

expect "a binding naming another Connector does not count" 1 1 \
  "$gw" "$(list "$(binding default gw phone net-a)")" "$(list "$laptop")"

expect "a Connector in another namespace is listed as unbindable" 1 1 \
  "$gw" "$(list "$(binding default gw laptop net-a)")" "$(list "$(connector team laptop)")" \
  "Connector team/laptop is in another namespace and no binding can name it"

expect "a gateway outside default points at a hand-made binding" 1 1 \
  "$(list "$(gateway team gw net-a)")" "$(list)" "$(list "$(connector team laptop)")" \
  "create a ConnectNetworkBinding in team naming this gateway and Connector"

expect "a Connector that is not Ready is not listed" 0 0 \
  "$gw" "$(list)" "$(list "$(connector default laptop "$key" '{"conditions":[{"type":"Ready","status":"False"}]}')")"

expect "a Connector without status is not listed" 0 0 \
  "$gw" "$(list)" "$(list "$(connector default laptop "$key" '{}')")"

expect "a Connector with a short key is not listed" 0 0 \
  "$gw" "$(list)" "$(list "$(connector default laptop 0011)")"

expect "an upper-case key counts as valid" 1 1 \
  "$gw" "$(list)" "$(list "$(connector default laptop "${key^^}")")"

expect "a legacy gateway is skipped" 0 0 \
  "$(list "$(gateway default gw net-a legacy-v1)")" "$(list)" "$(list "$laptop")"

expect "a gateway without a contract is skipped" 0 0 \
  "$(list "$(gateway default gw net-a "")")" "$(list)" "$(list "$laptop")"

expect "a gateway without a network is skipped" 0 0 \
  "$(list "$(gateway default gw "")")" "$(list)" "$(list "$laptop")"

expect "a gateway being deleted is skipped" 0 0 \
  "$(list "$(gateway default gw net-a managed-network-v1 yes)")" "$(list)" "$(list "$laptop")"

expect "each gateway lists its own unbound Connectors" 1 3 \
  "$(list "$(gateway default gw net-a)" "$(gateway default gw2 net-b)")" \
  "$(list "$(binding default gw laptop net-a)")" \
  "$(list "$laptop" "$(connector default phone)")"

# Usage and read errors.
got=0
bash "$check" >/dev/null 2>&1 || got=$?
if [[ $got == 2 ]]; then echo "ok   no arguments is a usage error"; else echo "FAIL no arguments: exit $got, want 2" >&2; failures=$((failures + 1)); fi
got=0
bash "$check" --from-dir "$work/absent" >/dev/null 2>&1 || got=$?
if [[ $got == 2 ]]; then echo "ok   a missing list is an error"; else echo "FAIL missing list: exit $got, want 2" >&2; failures=$((failures + 1)); fi
mkdir -p "$work/bad" && echo '{' >"$work/bad/gateways.json" && cp "$work/bad/gateways.json" "$work/bad/bindings.json" && cp "$work/bad/gateways.json" "$work/bad/connectors.json"
got=0
bash "$check" --from-dir "$work/bad" >/dev/null 2>&1 || got=$?
if [[ $got == 2 ]]; then echo "ok   malformed JSON is an error"; else echo "FAIL malformed JSON: exit $got, want 2" >&2; failures=$((failures + 1)); fi

if [[ $failures -gt 0 ]]; then
  echo "$failures failed" >&2
  exit 1
fi
