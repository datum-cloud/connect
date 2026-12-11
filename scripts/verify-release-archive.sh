#!/usr/bin/env bash
# Check that a macOS or Linux release archive ships the Go plugin, the Go
# daemon and the Go network helper built for TAG.
#
#   bash scripts/verify-release-archive.sh [--run] ARCHIVE TAG
#
# The daemon's --version output cannot tell the Go daemon from the earlier
# Rust daemon: both print "datum-connectd TAG". This script reads Go build
# information instead, so it identifies the binaries without running them and
# checks archives for every platform from one machine.
#
# With --run, when the archive matches the host, it also runs the plugin and
# daemon with --version and compares their output with TAG exactly. Use --run
# only on archives you built or already trust: it executes their binaries.
#
# It needs go on PATH. It never installs, trusts or starts a service.
set -euo pipefail

run=no
if [[ "${1:-}" == --run ]]; then
  run=yes
  shift
fi
if [[ $# != 2 ]]; then
  echo "Usage: bash scripts/verify-release-archive.sh [--run] ARCHIVE TAG" >&2
  exit 2
fi
archive=$1
tag=$2
if [[ ! -f "$archive" ]]; then
  echo "$archive: no such archive" >&2
  exit 2
fi
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "$tag: not a release tag such as v1.0.0-preview.1" >&2
  exit 2
fi
# The tag as an extended regular expression, for an exact match below.
tag_re=${tag//./\\.}
command -v go >/dev/null || { echo "go is required to read build information" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -xzf "$archive" -C "$work"

failures=0
fail() {
  echo "FAIL $(basename "$archive"): $*" >&2
  failures=$((failures + 1))
}

# binary, expected Go package, whether the binary embeds the release tag
check() {
  local name=$1 package=$2 embeds_tag=$3 bin="$work/$1" info path
  if [[ ! -f "$bin" ]]; then
    fail "$name is missing"
    return
  fi
  if ! info=$(go version -m "$bin" 2>&1); then
    fail "$name is not a Go executable; it is not the binary built from $package"
    return
  fi
  path=$(awk '$1 == "path" { print $2; exit }' <<<"$info")
  if [[ "$path" != "$package" ]]; then
    fail "$name was built from ${path:-an unknown package}, want $package"
    return
  fi
  # A tag followed by a digit belongs to a longer tag: v1.0.0-preview.3
  # inside v1.0.0-preview.34.
  if [[ "$embeds_tag" == yes ]] && ! grep -aqE -- "${tag_re}([^0-9]|\$)" "$bin"; then
    fail "$name does not embed version $tag"
    return
  fi
  echo "ok   $(basename "$archive"): $name from $package"
}

check datumctl-connect go.datum.net/datumctl-plugins/connect yes
check datum-connectd go.datum.net/connect-daemon/cmd/connectd yes
# The helper reports a protocol version, not the release tag.
check datum-connect-network-helper go.datum.net/connect-daemon/cmd/connect-network-helper no

# Build information cannot show the version line itself. With --run, run the
# binaries when they suit this host and compare it exactly.
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64 | Linux/amd64) host=Linux_x86_64 ;;
  Linux/aarch64 | Linux/arm64) host=Linux_arm64 ;;
  Darwin/x86_64) host=Darwin_x86_64 ;;
  Darwin/arm64) host=Darwin_arm64 ;;
  *) host= ;;
esac
if [[ $run == yes && -n "$host" && "$(basename "$archive")" == *"_${host}.tar.gz" && $failures == 0 ]]; then
  for pair in "datumctl-connect:connect version $tag" "datum-connectd:datum-connectd $tag"; do
    name=${pair%%:*}
    want=${pair#*:}
    if command -v timeout >/dev/null; then
      got=$(timeout 10 "$work/$name" --version 2>&1 || true)
    else
      got=$("$work/$name" --version 2>&1 || true)
    fi
    if [[ "$got" != "$want" ]]; then
      fail "$name --version printed \"$got\", want \"$want\""
    else
      echo "ok   $(basename "$archive"): $name --version is \"$got\""
    fi
  done
fi

if [[ $failures != 0 ]]; then
  exit 1
fi
