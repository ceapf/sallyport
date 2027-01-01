#!/usr/bin/env bash
# tests/scripts/install_release_test.sh — scripts/install-release.sh installs the one binary of an
# archive with the given sum, for each tool it knows; with any other sum, a failed download or a link
# or a folder in the binary's place it installs nothing, and with a wrong sum it never opens the
# archive. The download is https only, also after a redirect, with a size and a time limit and no
# proxy of the caller's. A tool that it does not know is refused before anything is fetched. Also
# checks that ci.yml takes both tools from it, and images.yml and nightly.yml cargo-nextest with
# ci.yml's version and sum. No network: curl is a stand-in. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/work"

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
tool=none
bad() {
  echo "FAIL: $tool: $*" >&2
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
  out="$(PATH="$tmp/bin:$PATH" TMPDIR="$tmp/work" INSTALL_RELEASE_CURL="$tmp/curl" \
    https_proxy=http://proxy.invalid bash "$root/scripts/install-release.sh" "$@" 2>&1)" || rc=$?
  [ "$rc" -eq "$want" ] || bad "$label: exit $rc, want $want: $out"
  grep -qF -- "$part" <<<"$out" || bad "$label: output lacks '$part': $out"
  [ -z "$(ls -A "$tmp/work")" ] || bad "$label: left $(ls -A "$tmp/work") in the temporary folder"
}
# nothing <label>: no file was installed.
nothing() { [ -z "$(ls -A "$tmp/to")" ] || bad "$1: installed $(ls -A "$tmp/to")"; }
# refused <label> <message fragment> <argument>...: refused before anything is fetched.
refused() {
  run 2 "$1" "$2" "${@:3}"
  [ ! -e "$tmp/curl.args" ] || bad "$1: something was fetched"
  nothing "$1"
}

# every_case <tool> <address>: what holds for each tool, whose archive of 1.2.3 stands at <address>.
every_case() {
  local a url="$2" sum linked folder last other want args
  tool="$1"
  a="$tmp/$tool"
  # The archives: the binary beside a file that nobody asked for, a link in the binary's place, and a
  # folder there that holds the binary.
  mkdir -p "$a/files" "$a/linked" "$a/folder/$tool"
  printf '#!/bin/sh\necho "%s 1.2.3"\n' "$tool" >"$a/files/$tool"
  echo other >"$a/files/other"
  tar -czf "$a/good.tar.gz" -C "$a/files" "$tool" other
  ln -s /bin/sh "$a/linked/$tool"
  tar -czf "$a/link.tar.gz" -C "$a/linked" "$tool"
  cp "$a/files/$tool" "$a/folder/$tool/"
  tar -czf "$a/folder.tar.gz" -C "$a/folder" "$tool"

  cp "$a/good.tar.gz" "$tmp/archive"
  read -r sum _ < <(sha256sum "$a/good.tar.gz")

  run 0 "the right sum" "installed $tool 1.2.3" "$tool" 1.2.3 "$sum" "$tmp/to"
  [ "$(ls -A "$tmp/to")" = "$tool" ] || bad "the right sum: the folder has: $(ls -A "$tmp/to")"
  [ "$("$tmp/to/$tool" 2>&1)" = "$tool 1.2.3" ] || bad "the right sum: does not run"
  [ "$(tail -n 2 "$tmp/tar.args" | tr '\n' ' ')" = "-- $tool " ] ||
    bad "more than the one binary is taken out: $(tr '\n' ' ' <"$tmp/tar.args")"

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
  ln -s "$tmp/mine" "$tmp/to/$tool"
  run_as_it_is 0 "a link at the place" "installed" "$tool" 1.2.3 "$sum" "$tmp/to"
  [ ! -L "$tmp/to/$tool" ] && [ "$(cat "$tmp/mine")" = mine ] ||
    bad "a link at the place: written through"
  rm -rf "$tmp/to"
  mkdir -p "$tmp/to/$tool"
  run_as_it_is 1 "a folder at the place" "" "$tool" 1.2.3 "$sum" "$tmp/to"
  [ -z "$(ls -A "$tmp/to/$tool")" ] || bad "a folder at the place: installed into it"

  # One character of the sum changed.
  last="${sum: -1}"
  other=0
  [ "$last" != 0 ] || other=1
  run 1 "a changed sum" "is not the pinned one" "$tool" 1.2.3 "${sum%?}$other" "$tmp/to"
  nothing "a changed sum"
  [ ! -e "$tmp/tar.args" ] || bad "a changed sum: the archive was opened"

  read -r linked _ < <(sha256sum "$a/link.tar.gz")
  cp "$a/link.tar.gz" "$tmp/archive"
  run 1 "a link in the binary's place" "no regular file" "$tool" 1.2.3 "$linked" "$tmp/to"
  nothing "a link in the binary's place"

  read -r folder _ < <(sha256sum "$a/folder.tar.gz")
  cp "$a/folder.tar.gz" "$tmp/archive"
  run 1 "a folder in the binary's place" "no regular file" "$tool" 1.2.3 "$folder" "$tmp/to"
  nothing "a folder in the binary's place"

  rm "$tmp/archive"
  run 1 "a failed download" "download failed" "$tool" 1.2.3 "$sum" "$tmp/to"
  nothing "a failed download"

  # Arguments that are not what they should be.
  refused "a tool alone" "usage" "$tool"
  refused "one argument too many" "usage" "$tool" 1.2.3 "$sum" "$tmp/to" more
  refused "a version with a path" "bad version" "$tool" "1.2.3/../x" "$sum" "$tmp/to"
  refused "a short sum" "bad sha256" "$tool" 1.2.3 "${sum%?}" "$tmp/to"
  refused "an empty sum" "bad sha256" "$tool" 1.2.3 "" "$tmp/to"
  refused "no such folder" "no folder" "$tool" 1.2.3 "$sum" "$tmp/none"
  refused "another tool" "unknown tool" "${tool}x" 1.2.3 "$sum" "$tmp/to"
  refused "a tool with a path" "unknown tool" "../$tool" 1.2.3 "$sum" "$tmp/to"
}
every_case cargo-nextest "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-1.2.3/cargo-nextest-1.2.3-x86_64-unknown-linux-gnu.tar.gz"
every_case cargo-fuzz "https://github.com/rust-fuzz/cargo-fuzz/releases/download/1.2.3/cargo-fuzz-1.2.3-x86_64-unknown-linux-musl.tar.gz"
tool=none
refused "no argument" "usage"
refused "an empty tool" "unknown tool" "" 1.2.3 "$(printf '0%.0s' {1..64})" "$tmp/to"

# ci.yml, images.yml and nightly.yml: the six jobs that use a tool take it from the script, with the
# version and the sum above them, look at what they got, and build neither. A line is compared whole,
# but for its indentation.
workflows="$root/.github/workflows"
job() { awk -v j="  $1:" '/^  [a-z]/ { on = ($0 == j) } on' "$workflows/$file.yml"; }
# takes <job> <tool> <its variables' prefix> <the line that looks at the version>, in $file.yml
takes() {
  local line
  tool="$file.yml, job $1"
  # shellcheck disable=SC2016 # the expressions are the workflow's, not this script's
  for line in "run: bash scripts/install-release.sh $2 \"\$$3_VERSION\" \"\$$3_SHA256\" "'"${CARGO_HOME:-$HOME/.cargo}/bin"' \
    "$4"; do
    job "$1" | sed 's/^ *\(- \)\{0,1\}//' | grep -xF -- "$line" >/dev/null || bad "no line '$line'"
  done
  # Whatever stands between the words: such a line would put another binary in the pinned one's place.
  [ "$(job "$1" | grep -cE "cargo (install|binstall).*$2")" -eq 0 ] || bad "installs $2 another way too"
}
# shellcheck disable=SC2016
{
  nextest='run: cargo nextest --version | grep -Fw "$CARGO_NEXTEST_VERSION"'
  file=images
  takes images cargo-nextest CARGO_NEXTEST "$nextest"
  file=nightly
  takes mutants cargo-nextest CARGO_NEXTEST "$nextest"
  takes mutants-wide cargo-nextest CARGO_NEXTEST "$nextest"
  file=ci
  takes rust cargo-nextest CARGO_NEXTEST "$nextest"
  takes redteam-part cargo-nextest CARGO_NEXTEST "$nextest"
  takes fuzz-part cargo-fuzz CARGO_FUZZ \
    'run: cargo "+$FUZZ_NIGHTLY" fuzz --version | grep -Fw "$CARGO_FUZZ_VERSION"'
}
# One version and one sum in the three files: a sum that was looked at in one is the others' too.
pins() { grep -E '^  CARGO_NEXTEST_(VERSION|SHA256): ' "$workflows/$1.yml"; }
tool="ci.yml"
[ "$(pins ci | wc -l)" -eq 2 ] || bad "it has not one version and one sum of cargo-nextest"
for file in images nightly; do
  tool="ci.yml and $file.yml"
  [ "$(pins "$file")" = "$(pins ci)" ] || bad "they pin cargo-nextest differently"
done

[ "$fail" -eq 0 ] && echo "install_release_test: ok"
exit "$fail"
