#!/usr/bin/env bash
# scripts/install-nextest.sh <version> <sha256> <dir>: puts cargo-nextest <version> into <dir>, from
# the project's own release archive for x86-64 Linux, for the CI jobs that would build it for three
# minutes otherwise (.github/workflows/ci.yml).
#
# The archive is opened only once its SHA-256 is the given one, and only the one binary is taken out
# of it. A wrong sum fails: there is no fallback. The download runs under a cleared environment (no
# proxy variable, no curlrc), https only, also where it is redirected (GitHub serves release files
# from another host), within a size limit and 5 minutes for each try. An error that may pass is tried
# again, but no try begins later than 5 minutes after the first.
#
# INSTALL_NEXTEST_CURL names the curl command (tests).
set -euo pipefail

MAX_BYTES=33554432 # 32 MiB; the archive of 0.9.151 has 12 MiB
MAX_SECONDS=300
curl_cmd="${INSTALL_NEXTEST_CURL:-/usr/bin/curl}"

die() {
  echo "install-nextest: $2" >&2
  exit "$1"
}

[ "$#" -eq 3 ] || die 2 "usage: install-nextest.sh <version> <sha256> <dir>"
version="$1" want="$2" dir="$3"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 2 "bad version"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || die 2 "bad sha256"
[ -d "$dir" ] || die 2 "no folder $dir"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

release="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$version"
env -i PATH=/usr/bin:/bin HOME=/nonexistent "$curl_cmd" -q --proto =https --proto-redir =https \
  --tlsv1.2 --fail --silent --show-error --location --max-redirs 3 --max-filesize "$MAX_BYTES" \
  --max-time "$MAX_SECONDS" --retry 3 --retry-max-time "$MAX_SECONDS" --output "$tmp/archive" -- \
  "$release/cargo-nextest-$version-x86_64-unknown-linux-gnu.tar.gz" || die 1 "the download failed"

read -r got _ < <(sha256sum "$tmp/archive")
[ "$got" = "$want" ] || die 1 "the archive's SHA-256 is not the pinned one: $got"

mkdir "$tmp/out"
tar -xzf "$tmp/archive" -C "$tmp/out" --no-same-owner -- cargo-nextest
[ -f "$tmp/out/cargo-nextest" ] && [ ! -L "$tmp/out/cargo-nextest" ] ||
  die 1 "cargo-nextest is no regular file in the archive"
install -T -m 0755 "$tmp/out/cargo-nextest" "$dir/cargo-nextest"
echo "install-nextest: installed cargo-nextest $version into $dir"
