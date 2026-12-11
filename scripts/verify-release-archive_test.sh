#!/usr/bin/env bash
# Tests for verify-release-archive.sh. Builds small archives for a platform
# that is never the host, so only the build-information checks run, and one
# archive for the host, so the exact --version comparison runs too.
#
#   bash scripts/verify-release-archive_test.sh
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
verify="$repo/scripts/verify-release-archive.sh"
tag=v1.2.3-preview.4
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() { # out-dir version goos goarch
  local out=$1 version=$2 goos=$3 goarch=$4
  mkdir -p "$out"
  (cd "$repo/connect-plugin" && CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -trimpath \
    -ldflags "-X main.version=$version" -o "$out/datumctl-connect" .)
  (cd "$repo/connect-daemon" && CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -trimpath \
    -ldflags "-s -w -X main.version=$version" -o "$out/datum-connectd" ./cmd/connectd)
  (cd "$repo/connect-daemon" && CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -trimpath \
    -ldflags "-s -w -X main.version=$version" -o "$out/datum-connect-network-helper" ./cmd/connect-network-helper)
}

pack() { # dir archive-name
  tar -czf "$work/$2" -C "$1" .
  echo "$work/$2"
}

failures=0
expect() { # want-exit description archive [--run]
  local want=$1 desc=$2 archive=$3 got=0
  bash "$verify" ${4:+"$4"} "$archive" "$tag" >"$work/out" 2>&1 || got=$?
  if [[ "$got" != "$want" ]]; then
    echo "FAIL $desc: exit $got, want $want" >&2
    cat "$work/out" >&2
    failures=$((failures + 1))
  else
    echo "ok   $desc"
  fi
}

# A platform the host is not, so no binary runs.
foreign_os=linux foreign_arch=arm64 foreign_name=Linux_arm64
if [[ "$(uname -s)" == Linux && "$(uname -m)" =~ ^(aarch64|arm64)$ ]]; then
  foreign_os=darwin foreign_arch=amd64 foreign_name=Darwin_x86_64
fi

build "$work/good" "$tag" "$foreign_os" "$foreign_arch"
expect 0 "accepts the Go plugin, daemon and helper" "$(pack "$work/good" "datumctl-connect_${foreign_name}.tar.gz")"

cp -R "$work/good" "$work/missing"
rm "$work/missing/datum-connect-network-helper"
expect 1 "rejects an archive without the helper" "$(pack "$work/missing" missing.tar.gz)"

cp -R "$work/good" "$work/notgo"
printf '\177ELF not a Go program datum-connectd %s\n' "$tag" >"$work/notgo/datum-connectd"
expect 1 "rejects a daemon that is not a Go executable" "$(pack "$work/notgo" notgo.tar.gz)"

cp -R "$work/good" "$work/swapped"
cp "$work/good/datum-connect-network-helper" "$work/swapped/datum-connectd"
expect 1 "rejects a daemon built from another package" "$(pack "$work/swapped" swapped.tar.gz)"

build "$work/oldtag" v1.2.3-preview.1 "$foreign_os" "$foreign_arch"
expect 1 "rejects binaries built for another tag" "$(pack "$work/oldtag" oldtag.tar.gz)"

build "$work/longtag" "${tag}0" "$foreign_os" "$foreign_arch"
expect 1 "rejects binaries built for a longer tag" "$(pack "$work/longtag" longtag.tar.gz)"

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) host_name=Linux_x86_64 ;;
  Linux/aarch64 | Linux/arm64) host_name=Linux_arm64 ;;
  Darwin/x86_64) host_name=Darwin_x86_64 ;;
  Darwin/arm64) host_name=Darwin_arm64 ;;
  *) host_name= ;;
esac
if [[ -n "$host_name" ]]; then
  build "$work/native" "$tag" "$(go env GOHOSTOS)" "$(go env GOHOSTARCH)"
  native=$(pack "$work/native" "datumctl-connect_${host_name}.tar.gz")
  expect 0 "accepts host binaries whose --version matches" "$native" --run
  # A daemon whose --version line is wrong passes the build checks, so only
  # running it catches the difference.
  cp -R "$work/native" "$work/wrongline"
  (cd "$repo/connect-daemon" && CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=${tag}-other" -o "$work/wrongline/datum-connectd" ./cmd/connectd)
  wrongline=$(pack "$work/wrongline" "datumctl-connect_${host_name}.tar.gz")
  expect 1 "with --run, rejects a daemon whose --version line differs" "$wrongline" --run
fi

if [[ $failures != 0 ]]; then
  exit 1
fi
