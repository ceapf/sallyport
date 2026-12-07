#!/usr/bin/env bash
# tests/scripts/image_fetch_test.sh — the image build's fetcher (fetch_file, images/fetch.sh)
# against a stand-in curl that records its argv and environment and writes chosen bytes. A
# matching file is renamed into place, and curl ran with exactly the expected argv and
# environment; a wrong hash, a wrong size or a failed download leaves no file and names the
# input; a non-https URL and a size over the bound run no download at all. Runs via
# `make test-scripts`; nothing leaves the machine.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=images/fetch.sh
source "$root/images/fetch.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
mkdir "$tmp/out"
# The stand-in: records argv (one per line) and its environment as the kernel gave it, writes
# $tmp/body to --output, exits with $tmp/exit if present. Paths are baked in: the fetcher clears
# the environment.
cat >"$tmp/curl" <<EOF
#!/bin/sh
printf '%s\n' "\$@" > '$tmp/argv'
tr '\0' '\n' < /proc/\$\$/environ | sort > '$tmp/env'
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

# run <want status> <label> <max bytes> <name> <url> <sha> <bytes>: fetch_file with the
# stand-in and a 7 s limit, a hostile proxy variable in the caller's environment; stderr in $last.
run() {
  local want="$1" label="$2" max="$3" rc=0
  shift 3
  rm -f "$tmp/argv" "$tmp/env"
  last="$(https_proxy=http://hostile.invalid:1 fetch_file "$tmp/curl" "$max" 7 "$@" "$tmp/out" 2>&1)" ||
    rc=$?
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $label: status $rc, want $want: $last" >&2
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
big=1000

# Allow: the file lands under its name; curl ran with exactly this argv and environment.
body hello
run 0 "a matching file" "$big" good "$url" "$hello_sha" 5
check "the file is in place" '[ "$(cat "$tmp/out/good")" = hello ]'
no_part "a matching file"
want_argv="-q
--proto
=https
--tlsv1.2
--fail
--silent
--show-error
--max-filesize
5
--max-time
7
--output
$(find "$tmp/out" -maxdepth 0)/.good.part.@
--
$url"
got_argv="$(sed -E 's/\.part\.[A-Za-z0-9]{6}$/.part.@/' "$tmp/argv")"
check "curl's argv is exactly the expected one: $got_argv" '[ "$got_argv" = "$want_argv" ]'
check "curl's environment is exactly PATH and HOME: $(cat "$tmp/env")" \
  '[ "$(cat "$tmp/env")" = "$(printf "HOME=/nonexistent\nPATH=/usr/bin:/bin")" ]'

# Deny: a wrong hash, a wrong size, a failed download: no file, the input named.
body hellO
run 1 "a wrong hash" "$big" badsha "$url" "$hello_sha" 5
check "no file after a wrong hash" '[ ! -e "$tmp/out/badsha" ]'
check "a wrong hash names the input" 'grep -q "badsha" <<<"$last"'
no_part "a wrong hash"
body "hello!"
run 1 "a wrong size" "$big" badsize "$url" "$hello_sha" 5
check "no file after a wrong size" '[ ! -e "$tmp/out/badsize" ]'
no_part "a wrong size"
body hello
echo 22 >"$tmp/exit"
run 1 "a failed download" "$big" failed "$url" "$hello_sha" 5
rm -f "$tmp/exit"
check "no file after a failed download" '[ ! -e "$tmp/out/failed" ]'
no_part "a failed download"

# Deny before any download: not https, over the bound.
run 1 "an http URL" "$big" plain http://files.example/pkg.whl "$hello_sha" 5
check "no download for an http URL" '[ ! -e "$tmp/argv" ]'
run 1 "a size over the bound" 4 large "$url" "$hello_sha" 5
check "no download over the bound" '[ ! -e "$tmp/argv" ]'

# The real curl, with the fetcher's own flags, refuses a URL that is not https before connecting
# (curl exit 1, "Protocol ... not supported or disabled"): the check above is not the only one.
if [ -x /usr/bin/curl ]; then
  for u in http://files.example/pkg.whl file:///etc/hostname; do
    rc=0
    err="$(fetch_curl /usr/bin/curl 5 7 "$tmp/real" "$u" 2>&1)" || rc=$?
    check "real curl refuses $u: exit $rc: $err" \
      '[ "$rc" -eq 1 ] && grep -q "not supported or disabled" <<<"$err" && [ ! -e "$tmp/real" ]'
  done
else
  echo "FAIL: /usr/bin/curl is missing" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_fetch_test: ok"
