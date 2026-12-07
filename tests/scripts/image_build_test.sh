#!/usr/bin/env bash
# tests/scripts/image_build_test.sh — the image build's podman-free parts (images/build.sh,
# sourced). A build context is used only when it holds exactly its named regular files with their
# modes and bytes (fetched files against the pins): an extra file, a changed byte, a changed
# mode, a link and a fetched file that differs from its pin each refuse the build before any
# podman call but the base check's and write no lock. The base check reads a pinned base's raw
# config (from a stand-in `save`) and refuses an ONBUILD key in any case or spelling, at any
# depth, whatever its value, and a config that is not one JSON object, is over the bound or does
# not hash to its image ID; a refused base stops the build before anything is assembled. The
# install re-parses the lock, needs sallyd's state directory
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
printf 'shim' >"$tmp/shim"
printf 'wheel' >"$out/fetched/w"
pins="$tmp/pins"
printf 'base b registry.example/b@sha256:%s\nfile w https://x.example/w %s 5\n' \
  "$(printf 'a%.0s' {1..64})" "$(printf 'wheel' | sha256sum | cut -d' ' -f1)" >"$pins"
# The helper answers the base check's two calls (the base's image ID, and `save` as a tar holding
# the config blob) from $tmp/base-id and $tmp/base.tar; any other call is recorded and fails.
cat >"$tmp/helper" <<EOF
#!/bin/sh
if [ "\$1 \$2 \$3 \$4" = "image inspect --format {{.Id}}" ]; then cat '$tmp/base-id'; exit 0; fi
if [ "\$1 \$2 \$3" = "save --format docker-archive" ]; then cat '$tmp/base.tar'; exit 0; fi
touch '$tmp/helper-ran'
exit 99
EOF
chmod 755 "$tmp/helper"

# set_base <config text> [<image ID>]: what the helper reports for the base: the ID (the
# config's sha256 unless given) and a tar holding <ID>.json with the config.
set_base() {
  local id
  mkdir -p "$tmp/blob"
  rm -f "$tmp/blob/"*
  printf '%s' "$1" >"$tmp/blob/cfg"
  id="${2:-$(sha256sum "$tmp/blob/cfg" | cut -d' ' -f1)}"
  mv "$tmp/blob/cfg" "$tmp/blob/$id.json"
  printf '%s\n' "$id" >"$tmp/base-id"
  tar -cf "$tmp/base.tar" -C "$tmp/blob" "$id.json"
}
clean_config='{"architecture":"amd64","config":{"Env":["PATH=/bin"],"Cmd":["sh"]},"rootfs":{}}'
set_base "$clean_config"

# refused <label>: the build stops before any podman call but the base check's and writes no
# lock.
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
  '[ "$(cd "$ctx" && ls | tr "\n" " ")" = "Containerfile sally-shim w " ]'
check "the entry is 0755" '[ "$(stat -c %a "$ctx/sally-shim")" = 755 ]'
# The harness image's context also holds its command, 0755.
mkdir -p "$src/harness"
cp "$src/img/Containerfile" "$src/harness/Containerfile"
printf '#!/bin/sh\nexec sleep 1\n' >"$src/harness/harness"
hline="$(assemble "$pins" "$src" harness "$tmp/shim" "$out")"
hctx="${hline% *}"
check "the harness context holds its command" \
  'context_at_use "$pins" "$src" harness "$tmp/shim" "$out" "$hctx" &&
   [ "$(cd "$hctx" && ls | tr "\n" " ")" = "Containerfile harness sally-shim w " ]'
check "the harness command is 0755" '[ "$(stat -c %a "$hctx/harness")" = 755 ]'
# The same inputs give the same directory, reused as it is.
again="$(assemble "$pins" "$src" img "$tmp/shim" "$out")"
check "the same inputs name the same context" '[ "${again% *}" = "$ctx" ]'

# Each change to the existing context refuses the build (the key is unchanged, so it is reused).
mv "$ctx" "$tmp/good"
cp -a "$tmp/good" "$ctx" && printf 'x' >"$ctx/extra"
refused "an extra file"
chmod -R u+rwx "$ctx" && mv "$ctx" "$tmp/bad1"
cp -a "$tmp/good" "$ctx" && printf 'X' >"$ctx/sally-shim"
refused "a changed byte"
mv "$ctx" "$tmp/bad2"
cp -a "$tmp/good" "$ctx" && chmod 4755 "$ctx/sally-shim"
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

# base_config_ok over config files, each named by its own hash unless a leg says otherwise.
cfg() {
  local want="$1" label="$2" id rc=0
  printf '%s' "$3" >"$tmp/config.json"
  id="${4:-$(sha256sum "$tmp/config.json" | cut -d' ' -f1)}"
  base_config_ok "$tmp/config.json" "$id" 2>/dev/null || rc=$?
  if [ "$want" = pass ]; then
    check "base config passes: $label" '[ "$rc" -eq 0 ]'
  else
    check "base config refused: $label" '[ "$rc" -ne 0 ]'
  fi
}
trigger='["RUN touch /tmp/onbuild-ran"]'
cfg pass "a plain config" "$clean_config"
cfg pass "a key onbuilds" '{"config":{"OnBuilds":["x"]}}'
cfg pass "a key xonbuild" '{"config":{"xonbuild":["x"]}}'
cfg pass "onbuild as a value" '{"config":{"Cmd":["onbuild"]}}'
cfg pass "an empty object" '{}'
cfg refuse "OnBuild under config" "{\"config\":{\"OnBuild\":$trigger}}"
cfg refuse "onbuild in lower case" "{\"config\":{\"onbuild\":$trigger}}"
cfg refuse "ONBUILD in upper case" "{\"config\":{\"ONBUILD\":$trigger}}"
cfg refuse "oNbUiLd in mixed case" "{\"config\":{\"oNbUiLd\":$trigger}}"
cfg refuse "an escaped key" "{\"config\":{\"\\u004fnBuild\":$trigger}}"
cfg refuse "under container_config" "{\"container_config\":{\"OnBuild\":$trigger}}"
cfg refuse "at the top level" "{\"OnBuild\":$trigger}"
cfg refuse "in an array" "{\"history\":[{\"OnBuild\":$trigger}]}"
cfg refuse "a null value" '{"config":{"OnBuild":null}}'
cfg refuse "an empty list" '{"config":{"OnBuild":[]}}'
cfg refuse "a duplicate config key, trigger second" \
  "{\"config\":{\"Env\":[]},\"config\":{\"OnBuild\":$trigger}}"
cfg refuse "a duplicate config key, trigger first" \
  "{\"config\":{\"OnBuild\":$trigger},\"config\":{\"Env\":[]}}"
cfg refuse "truncated" '{"config":{"Env":[]}'
cfg refuse "an array at the top level" '[{"config":{}}]'
cfg refuse "a second value" '{"config":{}} {"config":{}}'
cfg refuse "not JSON" 'onbuild'
cfg refuse "a changed byte" '{"config":{"Env":["PATH=/bin"]}}' \
  "$(printf '%s' '{"config":{"Env":["PATH=/sbin"]}}' | sha256sum | cut -d' ' -f1)"
pad="$(head -c "$((BASE_CONFIG_MAX_BYTES - 8))" /dev/zero | tr '\0' x)"
cfg pass "exactly the bound" "{\"a\":\"$pad\"}"
cfg refuse "one byte over the bound" "{\"a\":\"${pad}x\"}"

# check_base through the helper: the config is taken from save into base-config/<ID>.json.
base() {
  local want="$1" label="$2" rc=0
  rm -f "$tmp/helper-ran"
  base_err="$(check_base "$tmp/helper" "$tmp/bout" b "registry.example/b@sha256:x" 2>&1)" || rc=$?
  if [ "$want" = pass ]; then
    check "base check passes: $label" '[ "$rc" -eq 0 ]'
  else
    check "base check refused: $label" '[ "$rc" -ne 0 ]'
  fi
  check "base check: $label: no other podman call" '[ ! -e "$tmp/helper-ran" ]'
}
set_base "$clean_config"
base pass "a clean base"
id="$(cat "$tmp/base-id")"
check "the config is kept under its ID" \
  '[ "$(cat "$tmp/bout/base-config/$id.json")" = "$clean_config" ]'
set_base "{\"config\":{\"OnBuild\":$trigger}}"
base refuse "a base with a trigger"
set_base "$clean_config" "$(printf 'd%.0s' {1..64})"
base refuse "a config that does not hash to the ID"
# The ID names files: one that is not 64 hex writes nothing, inside base-config or outside it.
set_base "$clean_config"
printf '/../escaped\n' >"$tmp/base-id"
base refuse "an ID that is not 64 hex"
check "an ID that is not 64 hex writes nothing" \
  '[ -z "$(find "$tmp/bout" -name "*escaped*")" ] && [[ "$base_err" == *"image ID"* ]]'
set_base "$clean_config"
printf 'not a tar' >"$tmp/base.tar"
base refuse "a save that holds no config"
check "a save that holds no config says so" \
  '[[ "$base_err" == *"could not be read from save"* ]]'

# The base check runs for every pinned base before anything is assembled.
set_base "{\"config\":{\"OnBuild\":$trigger}}"
rm -f "$tmp/helper-ran"
# Inputs in place, so without the base check the build would assemble its context.
mkdir -p "$tmp/out2/fetched" && cp "$out/fetched/w" "$tmp/out2/fetched/w"
rc=0
err="$(build_images "$pins" "$src" "$tmp/out2" "$tmp/helper" "$tmp/mounts" "$tmp/shim" \
  'localhost/sallyport-test-{}' 'x-' img 2>&1)" || rc=$?
check "a base with a trigger refuses the build ($err)" \
  '[ "$rc" -ne 0 ] && [[ "$err" == *"base b"*"refused"* ]]'
check "a base with a trigger: nothing assembled" '[ ! -e "$tmp/out2/context" ]'
check "a base with a trigger: no other podman call, no lock" \
  '[ ! -e "$tmp/helper-ran" ] && [ ! -e "$tmp/out2/images.lock" ]'
set_base "$clean_config"

# state_dir: the data home (an absolute XDG_DATA_HOME, else HOME/.local/share) + sallyport.
check "state_dir with XDG_DATA_HOME" '[ "$(state_dir /d /h)" = /d/sallyport ]'
check "state_dir with XDG_DATA_HOME unset" '[ "$(state_dir "" /h)" = /h/.local/share/sallyport ]'
check "state_dir with XDG_DATA_HOME relative" '[ "$(state_dir rel /h)" = /h/.local/share/sallyport ]'
check "state_dir with HOME relative" '! state_dir "" rel 2>/dev/null'
# env_state_dir reads XDG_DATA_HOME, then HOME, in that order.
check "env_state_dir with XDG_DATA_HOME" \
  '[ "$(XDG_DATA_HOME=/d HOME=/h env_state_dir)" = /d/sallyport ]'
check "env_state_dir without XDG_DATA_HOME" \
  '[ "$(unset XDG_DATA_HOME; HOME=/h env_state_dir)" = /h/.local/share/sallyport ]'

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
