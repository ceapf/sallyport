#!/usr/bin/env bash
# tests/scripts/image_fetch_test.sh — the image build's fetcher (images/fetch.sh) against a
# stand-in curl that records its argv and environment and writes chosen bytes. A matching file
# is renamed into place; a wrong hash, a wrong size or a failed download leaves no file and names
# the input; a non-https URL and a size over the bound run no download at all. Runs via
# `make test-scripts`; nothing leaves the machine.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
fetch="$root/images/fetch.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
mkdir "$tmp/out"
# The stand-in: records argv (one per line) and env, writes $tmp/body to --output, exits with
# $tmp/exit if present. Paths are baked in: the fetcher clears the environment.
cat >"$tmp/curl" <<EOF
#!/bin/sh
printf '%s\n' "\$@" > '$tmp/argv'
env | sort > '$tmp/env'
out=''
prev=''
for a in "\$@"; do
  if [ "\$prev" = --output ]; then out="\$a"; fi
  prev="\$a"
done
cat '$tmp/body' > "\$out"
if [ -f '$tmp/exit' ]; then exit "\$(cat '$tmp/exit')"; fi
exit 0
EOF
chmod 755 "$tmp/curl"

body() { printf '%s' "$1" >"$tmp/body"; }
sha_of() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }

# run <want exit> <label> <name> <url> <sha> <bytes>: fetch with the stand-in; stderr in $last.
run() {
  local want="$1" label="$2" rc=0
  shift 2
  rm -f "$tmp/argv" "$tmp/env"
  last="$(CURL="$tmp/curl" FETCH_TIMEOUT=7 https_proxy=http://hostile.invalid:1 \
    bash "$fetch" "$@" "$tmp/out" 2>&1)" || rc=$?
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $label: exit $rc, want $want: $last" >&2
    fail=1
  fi
}
check() {
  if ! eval "$2"; then
    echo "FAIL: $1" >&2
    fail=1
  fi
}
no_part() {
  check "$1: a partial file is left" '[ -z "$(find "$tmp/out" -name ".*part*")" ]'
}

hello_sha="$(sha_of hello)"
url=https://files.example/pkg.whl

# Allow: the file lands under its name; curl ran with the bounds, https only, in a cleared env.
body hello
run 0 "a matching file" good "$url" "$hello_sha" 5
check "the file is in place" '[ "$(cat "$tmp/out/good")" = hello ]'
no_part "a matching file"
for want in -q "--proto" "=https" "--proto-redir" "--max-filesize" "--max-time" "7" "$url"; do
  check "curl argv holds $want" 'grep -Fxq -- "$want" "$tmp/argv"'
done
check "curl's size bound is the pinned size" 'grep -A1 -Fx -- --max-filesize "$tmp/argv" | tail -1 | grep -Fxq 5'
check "curl's environment is exactly PATH and HOME" \
  '[ "$(cut -d= -f1 "$tmp/env" | grep -v "^PWD$" | tr "\n" " ")" = "HOME PATH " ]'

# Deny: a wrong hash, a wrong size, a failed download: no file, the input named.
body hellO
run 1 "a wrong hash" badsha "$url" "$hello_sha" 5
check "no file after a wrong hash" '[ ! -e "$tmp/out/badsha" ]'
check "a wrong hash names the input" 'grep -q "badsha" <<<"$last"'
no_part "a wrong hash"
body "hello!"
run 1 "a wrong size" badsize "$url" "$hello_sha" 5
check "no file after a wrong size" '[ ! -e "$tmp/out/badsize" ]'
no_part "a wrong size"
body hello
echo 22 >"$tmp/exit"
run 1 "a failed download" failed "$url" "$hello_sha" 5
rm -f "$tmp/exit"
check "no file after a failed download" '[ ! -e "$tmp/out/failed" ]'
no_part "a failed download"

# Deny before any download: not https, over the bound.
run 1 "an http URL" plain http://files.example/pkg.whl "$hello_sha" 5
check "no download for an http URL" '[ ! -e "$tmp/argv" ]'
rc=0
last="$(CURL="$tmp/curl" FETCH_MAX_BYTES=4 bash "$fetch" big "$url" "$hello_sha" 5 "$tmp/out" 2>&1)" ||
  rc=$?
check "a size over the bound is refused" '[ "$rc" -eq 1 ]'
check "no download over the bound" '[ ! -e "$tmp/argv" ]'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_fetch_test: ok"
