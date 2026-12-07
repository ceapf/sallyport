#!/usr/bin/env bash
# tests/scripts/image_build_test.sh — the image build's podman-free parts (images/build.sh,
# sourced). A build context is used only when it holds exactly its named regular files with their
# modes and bytes (fetched files against the pins): an extra file, a changed byte, a changed
# mode, a link and a fetched file that differs from its pin each refuse the build before any
# podman call and write no lock. The install re-parses the lock, needs sallyd's state directory
# as a private directory of the user, and replaces the installed file by a renamed 0600 file;
# a refused install leaves the old file untouched. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=images/build.sh
source "$root/images/build.sh"
tmp="$(mktemp -d)"
trap 'chmod -R u+rwx "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT

fail=0
check() {
  if ! eval "$2"; then
    echo "FAIL: $1" >&2
    fail=1
  fi
}

# A source tree, a fetched file and its pin, and a helper that must never be called.
src="$tmp/src"
out="$tmp/out"
mkdir -p "$src/img" "$out/fetched"
printf 'FROM registry.example/b@sha256:%s\n' "$(printf 'a%.0s' {1..64})" >"$src/img/Containerfile"
printf '#!/bin/sh\nexec sleep 1\n' >"$src/img/entry"
printf 'shim' >"$tmp/shim"
printf 'wheel' >"$out/fetched/w"
pins="$tmp/pins"
printf 'base b registry.example/b@sha256:%s\nfile w https://x.example/w %s 5\n' \
  "$(printf 'a%.0s' {1..64})" "$(printf 'wheel' | sha256sum | cut -d' ' -f1)" >"$pins"
cat >"$tmp/helper" <<EOF
#!/bin/sh
touch '$tmp/helper-ran'
exit 99
EOF
chmod 755 "$tmp/helper"

# refused <label>: the build stops before any podman call and writes no lock.
refused() {
  local rc=0 err
  rm -f "$tmp/helper-ran"
  err="$(build_images "$pins" "$src" "$out" "$tmp/helper" "$tmp/mounts" "$tmp/shim" \
    'localhost/sallyport-test-{}' 'x-' img 2>&1)" || rc=$?
  check "$1: refused ($err)" '[ "$rc" -ne 0 ]'
  check "$1: no podman call" '[ ! -e "$tmp/helper-ran" ]'
  check "$1: no lock" '[ ! -e "$out/images.lock" ]'
}

# fresh: a newly assembled context, checked whole.
fresh() {
  local line
  line="$(assemble "$pins" "$src" img "$tmp/shim" "$out")"
  ctx="${line% *}"
  context_at_use "$pins" "$src" img "$tmp/shim" "$out" "$ctx"
}

fresh
check "the context holds the named files" \
  '[ "$(cd "$ctx" && ls | tr "\n" " ")" = "Containerfile entry sally-shim w " ]'
check "the entry is 0755" '[ "$(stat -c %a "$ctx/entry")" = 755 ]'
# The same inputs give the same directory, reused as it is.
again="$(assemble "$pins" "$src" img "$tmp/shim" "$out")"
check "the same inputs name the same context" '[ "${again% *}" = "$ctx" ]'

# Each change to the existing context refuses the build (the key is unchanged, so it is reused).
mv "$ctx" "$tmp/good"
cp -a "$tmp/good" "$ctx" && printf 'x' >"$ctx/extra"
refused "an extra file"
chmod -R u+rwx "$ctx" && mv "$ctx" "$tmp/bad1"
cp -a "$tmp/good" "$ctx" && printf 'X' >"$ctx/entry"
refused "a changed byte"
mv "$ctx" "$tmp/bad2"
cp -a "$tmp/good" "$ctx" && chmod 4755 "$ctx/entry"
refused "a changed mode"
mv "$ctx" "$tmp/bad3"
cp -a "$tmp/good" "$ctx" && rm "$ctx/sally-shim" && ln -s "$tmp/shim" "$ctx/sally-shim"
refused "a link"
mv "$ctx" "$tmp/bad4"
cp -a "$tmp/good" "$ctx"
# A fetched file that changed after the fetch: its pin no longer matches.
printf 'wheeL' >"$out/fetched/w"
refused "a fetched file that differs from its pin"
printf 'wheel' >"$out/fetched/w"

# state_dir: the data home (an absolute XDG_DATA_HOME, else HOME/.local/share) + sallyport.
check "state_dir with XDG_DATA_HOME" '[ "$(state_dir /d /h)" = /d/sallyport ]'
check "state_dir with XDG_DATA_HOME unset" '[ "$(state_dir "" /h)" = /h/.local/share/sallyport ]'
check "state_dir with XDG_DATA_HOME relative" '[ "$(state_dir rel /h)" = /h/.local/share/sallyport ]'
check "state_dir with HOME relative" '! state_dir "" rel 2>/dev/null'

# install_lock.
d="$tmp/state"
mkdir -m 700 "$d"
lock="$tmp/images.lock"
good="workspace=localhost/sallyport-workspace@sha256:$(printf 'b%.0s' {1..64})
engine_commit=$(printf 'c%.0s' {1..40})"
printf '%s\n' "$good" >"$lock"
install_lock "$lock" "$d" >/dev/null
check "the lock is installed" '[ "$(cat "$d/images.lock")" = "$good" ]'
check "the installed lock is 0600 with one link" '[ "$(stat -c "%a %h" "$d/images.lock")" = "600 1" ]'
check "no temporary file is left" '[ "$(ls -A "$d")" = images.lock ]'
bad() {
  printf '%s\n' "$2" >"$lock"
  check "a bad lock ($1) is refused" '! install_lock "$lock" "$d" 2>/dev/null'
  check "a bad lock ($1) leaves the old file" '[ "$(cat "$d/images.lock")" = "$good" ]'
}
bad "an unknown key" "other=localhost/sallyport-other@sha256:$(printf 'b%.0s' {1..64})"
bad "a key twice" "$good
$good"
bad "another image under a key" \
  "harness=localhost/sallyport-workspace@sha256:$(printf 'b%.0s' {1..64})"
bad "a tag" "workspace=localhost/sallyport-workspace:latest"
bad "a short commit" "engine_commit=$(printf 'c%.0s' {1..39})"
bad "empty" ""
printf '%s\n' "$good" >"$lock"
chmod 750 "$d"
check "a state directory with group access is refused" '! install_lock "$lock" "$d" 2>/dev/null'
chmod 700 "$d"
ln -s "$d" "$tmp/link"
check "a link to the state directory is refused" '! install_lock "$lock" "$tmp/link" 2>/dev/null'
check "a missing state directory is refused and not made" \
  '! install_lock "$lock" "$tmp/none" 2>/dev/null && [ ! -e "$tmp/none" ]'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_build_test: ok"
