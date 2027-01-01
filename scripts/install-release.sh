#!/usr/bin/env bash
# scripts/install-release.sh <tool> <version> <sha256> <dir>: puts <tool> <version> into <dir>, from
# the project's own release archive for x86-64 Linux, for the CI jobs that would build it from source
# otherwise (ci.yml and images.yml in .github/workflows). It knows two tools, cargo-nextest and
# cargo-fuzz; any other is refused before anything is fetched.
#
# The archive is opened only once its SHA-256 is the given one, and only the one binary is taken out
# of it. A wrong sum fails: there is no fallback. The download runs under a cleared environment (no
# proxy variable, no curlrc), https only, also where it is redirected (GitHub serves release files
# from another host), within a size limit and 5 minutes for each try. An error that may pass is tried
# again, but no try begins later than 5 minutes after the first.
#
# INSTALL_RELEASE_CURL names the curl command (tests).
set -euo pipefail

MAX_BYTES=33554432 # 32 MiB; the largest, that of cargo-nextest 0.9.151, has 12 MiB
MAX_SECONDS=300
curl_cmd="${INSTALL_RELEASE_CURL:-/usr/bin/curl}"

die() {
  echo "install-release: $2" >&2
  exit "$1"
}

[ "$#" -eq 4 ] || die 2 "usage: install-release.sh <tool> <version> <sha256> <dir>"
tool="$1" version="$2" want="$3" dir="$4"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 2 "bad version"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || die 2 "bad sha256"
[ -d "$dir" ] || die 2 "no folder $dir"
# Each archive holds its binary at the top, under the tool's own name.
case "$tool" in
  cargo-nextest)
    url="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$version/cargo-nextest-$version-x86_64-unknown-linux-gnu.tar.gz"
    ;;
  # The project has no other for Linux. Being built for musl, it builds for musl too unless it is
  # told a target: whoever calls it names one.
  cargo-fuzz)
    url="https://github.com/rust-fuzz/cargo-fuzz/releases/download/$version/cargo-fuzz-$version-x86_64-unknown-linux-musl.tar.gz"
    ;;
  *) die 2 "unknown tool" ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

env -i PATH=/usr/bin:/bin HOME=/nonexistent "$curl_cmd" -q --proto =https --proto-redir =https \
  --tlsv1.2 --fail --silent --show-error --location --max-redirs 3 --max-filesize "$MAX_BYTES" \
  --max-time "$MAX_SECONDS" --retry 3 --retry-max-time "$MAX_SECONDS" --output "$tmp/archive" -- \
  "$url" || die 1 "the download failed"

read -r got _ < <(sha256sum "$tmp/archive")
[ "$got" = "$want" ] || die 1 "the archive's SHA-256 is not the pinned one: $got"

mkdir "$tmp/out"
tar -xzf "$tmp/archive" -C "$tmp/out" --no-same-owner -- "$tool"
[ -f "$tmp/out/$tool" ] && [ ! -L "$tmp/out/$tool" ] ||
  die 1 "$tool is no regular file in the archive"
install -T -m 0755 "$tmp/out/$tool" "$dir/$tool"
echo "install-release: installed $tool $version into $dir"
