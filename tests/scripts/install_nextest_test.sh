#!/usr/bin/env bash
# tests/scripts/install_nextest_test.sh — scripts/install-nextest.sh installs the one binary of an
# archive with the given sum; with any other sum, a failed download or a link or a folder in the
# binary's place it installs nothing, and with a wrong sum it never opens the archive. The download
# is https only, also after a redirect, with a size and a time limit and no proxy of the caller's.
# No network: curl is a stand-in. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/work" "$tmp/files" "$tmp/linked"
mkdir -p "$tmp/folder/cargo-nextest"

# The archives: the binary beside a file that nobody asked for, a link in the binary's place, and a
# folder there that holds the binary.
printf '#!/bin/sh\necho "cargo-nextest 1.2.3"\n' >"$tmp/files/cargo-nextest"
echo other >"$tmp/files/other"
tar -czf "$tmp/good.tar.gz" -C "$tmp/files" cargo-nextest other
ln -s /bin/sh "$tmp/linked/cargo-nextest"
tar -czf "$tmp/link.tar.gz" -C "$tmp/linked" cargo-nextest
cp "$tmp/files/cargo-nextest" "$tmp/folder/cargo-nextest/"
tar -czf "$tmp/folder.tar.gz" -C "$tmp/folder" cargo-nextest

# The stand-ins: curl notes its arguments and environment and "downloads" $tmp/archive; tar notes
# its arguments and does its work.
cat >"$tmp/curl" <<EOF
#!/bin/bash
printf '%s\n' "\$@" >"$tmp/curl.args"
env >"$tmp/curl.env"
[ -e "$tmp/archive" ] || exit 22
while [ "\$#" -gt 0 ]; do
  if [ "\$1" = --output ]; then cp "$tmp/archive" "\$2"; fi
  shift
done
EOF
cat >"$tmp/bin/tar" <<EOF
#!/bin/bash
printf '%s\n' "\$@" >"$tmp/tar.args"
exec $(command -v tar) "\$@"
EOF
chmod +x "$tmp/curl" "$tmp/bin/tar"

fail=0
bad() {
  echo "FAIL: $*" >&2
  fail=1
}
# run <want exit> <label> <message fragment> <argument>...: the script, with a clean target folder.
run() {
  rm -rf "$tmp/to"
  mkdir "$tmp/to"
  run_as_it_is "$@"
}
# run_as_it_is <the same>: the script, with the target folder as the caller left it.
run_as_it_is() {
  local want="$1" label="$2" part="$3" rc=0 out
  shift 3
  rm -f "$tmp/tar.args" "$tmp/curl.args" "$tmp/curl.env"
  out="$(PATH="$tmp/bin:$PATH" TMPDIR="$tmp/work" INSTALL_NEXTEST_CURL="$tmp/curl" \
    https_proxy=http://proxy.invalid bash "$root/scripts/install-nextest.sh" "$@" 2>&1)" || rc=$?
  [ "$rc" -eq "$want" ] || bad "$label: exit $rc, want $want: $out"
  grep -qF -- "$part" <<<"$out" || bad "$label: output lacks '$part': $out"
  [ -z "$(ls -A "$tmp/work")" ] || bad "$label: left $(ls -A "$tmp/work") in the temporary folder"
}
# nothing <label>: no file was installed.
nothing() { [ -z "$(ls -A "$tmp/to")" ] || bad "$1: installed $(ls -A "$tmp/to")"; }

cp "$tmp/good.tar.gz" "$tmp/archive"
read -r sum _ < <(sha256sum "$tmp/good.tar.gz")

run 0 "the right sum" "installed" 1.2.3 "$sum" "$tmp/to"
[ "$(ls -A "$tmp/to")" = cargo-nextest ] || bad "the right sum: the folder has: $(ls -A "$tmp/to")"
[ "$("$tmp/to/cargo-nextest" 2>&1)" = "cargo-nextest 1.2.3" ] || bad "the right sum: does not run"
[ "$(tail -n 2 "$tmp/tar.args" | tr '\n' ' ')" = "-- cargo-nextest " ] ||
  bad "more than the one binary is taken out: $(tr '\n' ' ' <"$tmp/tar.args")"

name=cargo-nextest-1.2.3-x86_64-unknown-linux-gnu.tar.gz
url="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-1.2.3/$name"
[ "$(tail -n 1 "$tmp/curl.args")" = "$url" ] || bad "the address: $(tail -n 1 "$tmp/curl.args")"
[ "$(head -n 1 "$tmp/curl.args")" = -q ] || bad "curl reads a curlrc"
args=" $(tr '\n' ' ' <"$tmp/curl.args")"
for want in "--proto =https" "--proto-redir =https" "--tlsv1.2" "--fail" "--location" \
  "--max-redirs 3" "--max-filesize 33554432" "--max-time 300" "--retry 3" "--retry-max-time 300"; do
  grep -qF -- " $want " <<<"$args" || bad "curl runs without $want: $args"
done
! grep -qi proxy "$tmp/curl.env" || bad "curl sees the caller's proxy"

# What stands at the binary's place: a link is replaced and its file left alone, a folder refused.
rm -rf "$tmp/to"
mkdir "$tmp/to"
echo mine >"$tmp/mine"
ln -s "$tmp/mine" "$tmp/to/cargo-nextest"
run_as_it_is 0 "a link at the place" "installed" 1.2.3 "$sum" "$tmp/to"
[ ! -L "$tmp/to/cargo-nextest" ] && [ "$(cat "$tmp/mine")" = mine ] ||
  bad "a link at the place: written through"
rm -rf "$tmp/to"
mkdir -p "$tmp/to/cargo-nextest"
run_as_it_is 1 "a folder at the place" "" 1.2.3 "$sum" "$tmp/to"
[ -z "$(ls -A "$tmp/to/cargo-nextest")" ] || bad "a folder at the place: installed into it"

# One character of the sum changed.
last="${sum: -1}"
other=0
[ "$last" != 0 ] || other=1
run 1 "a changed sum" "is not the pinned one" 1.2.3 "${sum%?}$other" "$tmp/to"
nothing "a changed sum"
[ ! -e "$tmp/tar.args" ] || bad "a changed sum: the archive was opened"

read -r linked _ < <(sha256sum "$tmp/link.tar.gz")
cp "$tmp/link.tar.gz" "$tmp/archive"
run 1 "a link in the binary's place" "no regular file" 1.2.3 "$linked" "$tmp/to"
nothing "a link in the binary's place"

read -r folder _ < <(sha256sum "$tmp/folder.tar.gz")
cp "$tmp/folder.tar.gz" "$tmp/archive"
run 1 "a folder in the binary's place" "no regular file" 1.2.3 "$folder" "$tmp/to"
nothing "a folder in the binary's place"

rm "$tmp/archive"
run 1 "a failed download" "download failed" 1.2.3 "$sum" "$tmp/to"
nothing "a failed download"

# Arguments that are not what they should be: refused before anything is fetched.
refused() {
  run 2 "$1" "$2" "${@:3}"
  [ ! -e "$tmp/curl.args" ] || bad "$1: something was fetched"
}
refused "no argument" "usage"
refused "one argument too many" "usage" 1.2.3 "$sum" "$tmp/to" more
refused "a version with a path" "bad version" "1.2.3/../x" "$sum" "$tmp/to"
refused "a short sum" "bad sha256" 1.2.3 "${sum%?}" "$tmp/to"
refused "an empty sum" "bad sha256" 1.2.3 "" "$tmp/to"
refused "no such folder" "no folder" 1.2.3 "$sum" "$tmp/none"

[ "$fail" -eq 0 ] && echo "install_nextest_test: ok"
exit "$fail"
