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

# A source tree (with its contract and environment list), the fetched-inputs folder (0700) with
# one fetched file (0600) and its pin, and a helper that must never be called.
src="$tmp/src"
out="$tmp/out"
inputs="$tmp/inputs"
mkdir -p "$src/img" "$out"
mkdir -m 700 "$inputs"
printf 'FROM registry.example/b@sha256:%s\n' "$(printf 'a%.0s' {1..64})" >"$src/img/Containerfile"
printf '1\n' >"$src/contract"
printf 'PATH=/bin\n' >"$src/env"
printf 'img b\n' >"$src/bases"
printf 'shim' >"$tmp/shim"
printf 'wheel' >"$inputs/w"
chmod 600 "$inputs/w"
pins="$tmp/pins"
printf 'base b registry.example/b@sha256:%s\nfile w https://x.example/w %s 5 img\n' \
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

# refused <label> [<text the error must hold>]: the build stops before any podman call but the
# base check's and writes no lock; its error is left in $err.
refused() {
  local rc=0
  rm -f "$tmp/helper-ran"
  err="$(build_images "$pins" "$src" "$out" "$inputs" "$tmp/helper" "$tmp/mounts" "$tmp/shim" \
    'localhost/sallyport-test-{}' 'x-' img 2>&1)" || rc=$?
  check "$1: refused ($err)" '[ "$rc" -ne 0 ]'
  check "$1: no podman call" '[ ! -e "$tmp/helper-ran" ]'
  check "$1: no lock" '[ ! -e "$out/images.lock" ]'
  names="${2:-}"
  if [ -n "$names" ]; then
    check "$1: the error names it ($err)" '[[ "$err" == *"$names"* ]]'
  fi
}

# fresh: a newly assembled context, checked whole.
fresh() {
  local line
  line="$(assemble "$pins" "$src" img "$tmp/shim" "$inputs" "$out")"
  ctx="${line% *}"
  held="$(context_at_use "$pins" "$src" img "$tmp/shim" "$inputs" "$ctx")"
}

fresh
check "the context holds the named files" \
  '[ "$(cd "$ctx" && ls | tr "\n" " ")" = "Containerfile sally-shim w " ]'
check "the context check names each file with the hash it compared" \
  '[ "$held" = "Containerfile $(_sha "$ctx/Containerfile")
sally-shim $(_sha "$ctx/sally-shim")
w $(_sha "$ctx/w")" ]'
check "the entry is 0755" '[ "$(stat -c %a "$ctx/sally-shim")" = 755 ]'
# The harness image's context also holds its command, 0755, and not the file pinned for img.
mkdir -p "$src/harness"
cp "$src/img/Containerfile" "$src/harness/Containerfile"
printf '#!/bin/sh\nexec sleep 1\n' >"$src/harness/harness"
hline="$(assemble "$pins" "$src" harness "$tmp/shim" "$inputs" "$out")"
hctx="${hline% *}"
check "the harness context holds its command and no other image's file" \
  'context_at_use "$pins" "$src" harness "$tmp/shim" "$inputs" "$hctx" >/dev/null &&
   [ "$(cd "$hctx" && ls | tr "\n" " ")" = "Containerfile harness sally-shim " ]'
check "the harness command is 0755" '[ "$(stat -c %a "$hctx/harness")" = 755 ]'
# The same inputs give the same directory, reused as it is.
again="$(assemble "$pins" "$src" img "$tmp/shim" "$inputs" "$out")"
check "the same inputs name the same context" '[ "${again% *}" = "$ctx" ]'
# The key also covers images/contract and build_context's own text (its flags): a change to
# either names another context, so an older tag is never reused.
printf '2\n' >"$src/contract"
other="$(assemble "$pins" "$src" img "$tmp/shim" "$inputs" "$out")"
check "another contract names another context" '[ "${other% *}" != "$ctx" ]'
printf '1\n' >"$src/contract"
other="$(build_context() { :; } && assemble "$pins" "$src" img "$tmp/shim" "$inputs" "$out")"
check "another build_context names another context" '[ "${other% *}" != "$ctx" ]'
check "the contract and build_context back as they were name the first context" \
  '[ "$(assemble "$pins" "$src" img "$tmp/shim" "$inputs" "$out")" = "$again" ]'
# A hash of build_context's text that fails refuses the context: a key without it would stop
# covering the build's flags. The stand-in sha256sum fails only on that text.
sha_but_build() {
  if [ $# -eq 0 ]; then
    local in
    in="$(cat; printf x)"
    [[ "$in" != "build_context ()"* ]] || return 1
    printf '%s' "${in%x}" | command sha256sum
  else
    command sha256sum "$@"
  fi
}
check "a failed hash of build_context's text refuses the context" \
  '! (sha256sum() { sha_but_build "$@"; } && assemble "$pins" "$src" img "$tmp/shim" "$inputs" \
     "$out" >/dev/null 2>&1)'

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
# A fetched file changed inside the reused context only (its source still matches the pin).
cp -a "$tmp/good" "$ctx" && printf 'wheeL' >"$ctx/w"
refused "a fetched file changed in the reused context" "w in $ctx differs from its source or pin"
mv "$ctx" "$tmp/bad5"
# The input and its copy changed to the same bytes, as a swap between assemble's hash and its
# copy would leave them: the copy is compared with its pin, not its source, so the context check
# still refuses, naming the file.
cp -a "$tmp/good" "$ctx" && printf 'wheeL' >"$ctx/w"
printf 'wheeL' >"$inputs/w"
rc=0
err="$(context_at_use "$pins" "$src" img "$tmp/shim" "$inputs" "$ctx" 2>&1)" || rc=$?
check "an input and its copy changed alike: refused ($err)" \
  '[ "$rc" -ne 0 ] && [[ "$err" == *"w in $ctx differs from its source or pin"* ]]'
printf 'wheel' >"$inputs/w"
mv "$ctx" "$tmp/bad6"
cp -a "$tmp/good" "$ctx"
# Hash at use: one byte of a fetched file changed after the fetch: the build refuses, names the
# input, and writes no lock.
printf 'wheeL' >"$inputs/w"
refused "a fetched file that differs from its pin" "w differs from images/pins"
printf 'wheel' >"$inputs/w"
# The fetched-inputs folder and each input are re-checked at use.
chmod 750 "$inputs"
refused "an inputs folder with group access" "$inputs: the fetched inputs"
chmod 700 "$inputs"
mv "$inputs" "$tmp/inputs-real"
ln -s "$tmp/inputs-real" "$inputs"
refused "an inputs folder that is a link" "$inputs: the fetched inputs"
rm "$inputs"
refused "a missing inputs folder" "$inputs: the fetched inputs"
# make images never creates sallyd's state directory: a build without it says to start sallyd.
check "a missing inputs folder: the error says to start sallyd once ($err)" \
  '[[ "$err" == *"start sallyd once"* ]]'
mv "$tmp/inputs-real" "$inputs"
chmod 644 "$inputs/w"
refused "an input readable by others" "w: $inputs/w must be"
chmod 600 "$inputs/w"
mv "$inputs/w" "$tmp/w-real"
ln -s "$tmp/w-real" "$inputs/w"
refused "an input that is a link" "w: $inputs/w must be"
rm "$inputs/w"
mv "$tmp/w-real" "$inputs/w"
# A pinned file of an image that has no Containerfile would be fetched and used by nothing.
cp "$pins" "$tmp/pins-good"
sed 's/ 5 img$/ 5 other/' "$tmp/pins-good" >"$pins"
refused "a file pinned for an image that is not there" "w is pinned for the image other"
cp "$tmp/pins-good" "$pins"
# Each image has its own base: a base set for another image is not this one's.
printf 'other b\n' >"$src/bases"
refused "an image with no base set" "no base is set for the image 'img'"
printf 'img b\n' >"$src/bases"
# The contract and the environment list are read before anything is built.
printf '01\n' >"$src/contract"
refused "a bad contract" "contract:"
printf '1\n' >"$src/contract"
printf 'HTTPS_PROXY=x\n' >"$src/env"
refused "a proxy variable in the list" "proxy, certificate or verification"
printf 'PATH=/bin\n' >"$src/env"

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
mkdir -p "$tmp/out2"
rc=0
err="$(build_images "$pins" "$src" "$tmp/out2" "$inputs" "$tmp/helper" "$tmp/mounts" "$tmp/shim" \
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
inference=localhost/sallyport-inference@sha256:$(printf 'b%.0s' {1..64})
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
rm "$lock"
rc=0
err="$(install_lock "$lock" "$d" 2>&1)" || rc=$?
check "no completed build: the install refuses ($err)" \
  '[ "$rc" -ne 0 ] && [[ "$err" == *"no build has completed"* ]]'
check "no completed build: the installed lock is untouched" \
  '[ "$(cat "$d/images.lock")" = "$good" ]'

# A fetch or a build that starts first moves an earlier lock to images.lock.previous, so a run
# that fails leaves no images.lock for the install.
printf 'workspace=planted-1\n' >"$tmp/planted-1"
cp "$tmp/planted-1" "$out/images.lock"
printf 'record planted-1\n' >"$tmp/record-1"
cp "$tmp/record-1" "$out/images.fetched"
printf '01\n' >"$src/contract"
refused "a refused build after an earlier one" "contract:"
check "the earlier lock is kept, byte for byte" \
  'cmp -s "$tmp/planted-1" "$out/images.lock.previous"'
# The record goes with its lock: none is left to read as the current build's.
check "a refused build leaves no record" '[ ! -e "$out/images.fetched" ]'
check "the earlier record is kept beside the earlier lock, byte for byte" \
  'cmp -s "$tmp/record-1" "$out/images.fetched.previous"'
printf 'workspace=planted-2\n' >"$tmp/planted-2"
cp "$tmp/planted-2" "$out/images.lock"
refused "a second refused build" "contract:"
check "a second retire replaces images.lock.previous" \
  'cmp -s "$tmp/planted-2" "$out/images.lock.previous"'
printf '1\n' >"$src/contract"
printf 'workspace=planted-3\n' >"$tmp/planted-3"
cp "$tmp/planted-3" "$out/images.lock"
rc=0
err="$(fetch_inputs "$pins" "$out" "$tmp/no-state" "$tmp/helper" /bin/false 10 1 2>&1)" || rc=$?
check "a refused fetch ($err)" '[ "$rc" -ne 0 ] && [[ "$err" == *"$tmp/no-state"* ]]'
check "a refused fetch leaves no lock" '[ ! -e "$out/images.lock" ]'
check "a refused fetch keeps the earlier lock, byte for byte" \
  'cmp -s "$tmp/planted-3" "$out/images.lock.previous"'

# read_contract: one decimal from 1 to 4294967295 without a leading zero, one newline, nothing
# else (sally-core's image_contract::parse holds the same form).
contract() {
  local want="$1" label="$2" got rc=0
  printf -- "$3" >"$tmp/contract"
  got="$(read_contract "$tmp/contract" 2>/dev/null)" || rc=$?
  if [ "$want" = refuse ]; then
    check "contract refused: $label" '[ "$rc" -ne 0 ] && [ -z "$got" ]'
  else
    check "contract read: $label ($got)" '[ "$rc" -eq 0 ] && [ "$got" = "$want" ]'
  fi
}
contract 1 "one" '1\n'
contract 42 "two digits" '42\n'
contract 4294967295 "the largest" '4294967295\n'
contract refuse "zero" '0\n'
contract refuse "a leading zero" '01\n'
contract refuse "a sign" '+1\n'
contract refuse "a minus" '-1\n'
contract refuse "blank" '\n'
contract refuse "empty" ''
contract refuse "two lines" '1\n2\n'
contract refuse "a blank line after" '1\n\n'
contract refuse "no newline" '1'
contract refuse "2^32" '4294967296\n'
contract refuse "eleven digits" '10000000000\n'
contract refuse "a space" '1 \n'
contract refuse "a NUL" '1\0\n'
contract refuse "a carriage return" '1\r\n'
contract refuse "a high byte" '1\302\240\n'
check "contract refused: a link" \
  'printf "1\n" >"$tmp/c-real" && ln -sf "$tmp/c-real" "$tmp/c-link" &&
   ! read_contract "$tmp/c-link" 2>/dev/null'
check "the committed contract reads" '[ -n "$(read_contract "$root/images/contract")" ]'

# read_env: NAME=value lines in order, comments skipped; no forbidden part in a name, either
# case; no name twice; printable ASCII; at least one entry.
envlist() {
  local want="$1" label="$2" rc=0
  printf -- "$3" >"$tmp/env"
  envout="$(read_env "$tmp/env" 2>/dev/null)" || rc=$?
  if [ "$want" = pass ]; then
    check "env list read: $label" '[ "$rc" -eq 0 ]'
  else
    check "env list refused: $label" '[ "$rc" -ne 0 ]'
  fi
}
envlist pass "the control" '# a comment\nPATH=/bin\nLANG=C.UTF-8\nA_B=x=y\n'
check "env list: the entries in order, the comment out" \
  '[ "$envout" = "PATH=/bin
LANG=C.UTF-8
A_B=x=y" ]'
for part in PROXY CERT CA_BUNDLE CAINFO CAPATH CAFILE TLS SSL VERIFY KEYLOG INSECURE TRUSTED; do
  envlist refuse "$part in a name" "PATH=/bin\nX_${part}_Y=1\n"
  envlist refuse "${part,,} in a name" "PATH=/bin\nx_${part,,}=1\n"
done
envlist refuse "no_proxy" 'no_proxy=*\n'
envlist refuse "SSL_CERT_FILE" 'SSL_CERT_FILE=/x\n'
envlist refuse "REQUESTS_CA_BUNDLE" 'REQUESTS_CA_BUNDLE=/x\n'
envlist refuse "NODE_TLS_REJECT_UNAUTHORIZED" 'NODE_TLS_REJECT_UNAUTHORIZED=0\n'
envlist refuse "PYTHONHTTPSVERIFY" 'PYTHONHTTPSVERIFY=0\n'
envlist refuse "GIT_SSL_NO_VERIFY" 'GIT_SSL_NO_VERIFY=1\n'
envlist refuse "SSLKEYLOGFILE" 'SSLKEYLOGFILE=/x\n'
envlist refuse "PIP_TRUSTED_HOST" 'PIP_TRUSTED_HOST=pypi.org\n'
envlist refuse "UV_INSECURE_HOST" 'UV_INSECURE_HOST=pypi.org\n'
envlist refuse "GOINSECURE" 'GOINSECURE=*\n'
envlist pass "the python base's five" \
  'PATH=/x\nLANG=C.UTF-8\nGPG_KEY=A\nPYTHON_VERSION=3\nPYTHON_SHA256=b\n'
envlist refuse "a name twice" 'PATH=/bin\nPATH=/bin\n'
envlist refuse "no equals" 'PATH\n'
envlist refuse "an empty name" '=x\n'
envlist refuse "a name with a dash" 'A-B=x\n'
envlist refuse "a name starting with a digit" '1A=x\n'
envlist refuse "a blank line" 'PATH=/bin\n\n'
envlist refuse "a tab" 'PATH=/bin\tx\n'
envlist refuse "a NUL" 'PATH=/b\0in\n'
envlist refuse "a high byte" 'PATH=/b\302\240in\n'
envlist refuse "no final newline" 'PATH=/bin'
envlist refuse "only comments" '# x\n'
envlist refuse "empty" ''
check "the committed environment list reads" 'read_env "$root/images/env" >/dev/null'

# IMAGE_CONFIG_PY: the image's decoded environment equals the list in order; its labels are
# exactly the contract's.
list=$'PATH=/bin\nLANG=C.UTF-8\n'
imgcfg() {
  local want="$1" label="$2" verdict
  verdict="$(env -i /usr/bin/python3 -I -c "$IMAGE_CONFIG_PY" "$3" "$4" "$list" 7 2>/dev/null)" ||
    verdict=""
  if [ "$want" = pass ]; then
    check "image config passes: $label" '[ "$verdict" = equal ]'
  else
    check "image config refused: $label" '[ -z "$verdict" ]'
  fi
}
lab='{"sallyport.contract":"7"}'
imgcfg pass "the control" '["PATH=/bin","LANG=C.UTF-8"]' "$lab"
imgcfg refuse "reordered" '["LANG=C.UTF-8","PATH=/bin"]' "$lab"
imgcfg refuse "an extra entry" '["PATH=/bin","LANG=C.UTF-8","X=1"]' "$lab"
imgcfg refuse "a missing entry" '["PATH=/bin"]' "$lab"
imgcfg refuse "a changed value" '["PATH=/sbin","LANG=C.UTF-8"]' "$lab"
imgcfg refuse "a newline forging two entries" '["PATH=/bin\nLANG=C.UTF-8"]' "$lab"
imgcfg refuse "no environment" 'null' "$lab"
imgcfg refuse "no labels" '["PATH=/bin","LANG=C.UTF-8"]' 'null'
imgcfg refuse "another contract" '["PATH=/bin","LANG=C.UTF-8"]' '{"sallyport.contract":"8"}'
imgcfg refuse "a number, not a string" '["PATH=/bin","LANG=C.UTF-8"]' '{"sallyport.contract":7}'
imgcfg refuse "an extra label" '["PATH=/bin","LANG=C.UTF-8"]' \
  '{"sallyport.contract":"7","io.buildah.version":"1.33.7"}'
imgcfg refuse "the label twice" '["PATH=/bin","LANG=C.UTF-8"]' \
  '{"sallyport.contract":"8","sallyport.contract":"7"}'

# build_context's argv, through a stand-in helper that records it: confined by its own flags.
# RT-SUP-07's network leg: no build ever runs without --network=none (the hard rule on podman
# networks), so this equality check is what fails when the flag leaves the builder.
cat >"$tmp/argv-helper" <<EOF
#!/bin/sh
printf '%s\n' "\$@" >'$tmp/build-argv'
EOF
chmod 755 "$tmp/argv-helper"
build_context "$tmp/argv-helper" /m /ctx localhost/sallyport-test:t 7
check "build argv: exactly the confined build" '[ "$(cat "$tmp/build-argv")" = "--default-mounts-file
/m
build
--pull=never
--network=none
--cap-drop=all
--http-proxy=false
--identity-label=false
--no-cache
--layers=false
--timestamp
0
--label
sallyport.contract=7
-q
-f
/ctx/Containerfile
-t
localhost/sallyport-test:t
/ctx" ]'
check "build argv: --cap-drop=all once, no capability, device or volume flag" \
  '[ "$(grep -c -x -- --cap-drop=all "$tmp/build-argv")" = 1 ] &&
   ! grep -q -e "^--cap-add" -e "^--device" -e "^--volume" -e "^-v$" -e "^--privileged" \
     "$tmp/build-argv"'

# tool_line over stand-in tools.
mkdir "$tmp/tools"
tool() {
  printf '#!/bin/sh\n%s\n' "$2" >"$tmp/tools/$1"
  chmod 755 "$tmp/tools/$1"
}
tool good 'printf "good 1.2\nmore\n"'
check "a tool's first version line is recorded" \
  '[ "$(tool_line "$tmp/tools/good")" = "tool $tmp/tools/good good 1.2" ]'
tool python3 '[ "$1 $2" = "-I --version" ] && echo "Python 3.0"'
check "python3 is asked with -I" \
  '[ "$(tool_line "$tmp/tools/python3")" = "tool $tmp/tools/python3 Python 3.0" ]'
tool getcap 'exit 9'
check "getcap is recorded by its sha256" \
  '[ "$(tool_line "$tmp/tools/getcap")" = "tool $tmp/tools/getcap sha256:$(_sha "$tmp/tools/getcap")" ]'
tool envtool 'env | sort | tr "\n" " "; echo'
check "a tool runs under a cleared environment" \
  'line="$(https_proxy=x tool_line "$tmp/tools/envtool")" && [[ "$line" != *proxy* ]]'
badtool() {
  check "a tool is refused: $1" '! tool_line "$2" 2>/dev/null'
}
tool failing 'echo "x 1"; exit 3'
badtool "it fails" "$tmp/tools/failing"
tool silent 'exit 0'
badtool "no version" "$tmp/tools/silent"
tool blankfirst 'printf "\nx 1\n"'
badtool "a blank first line" "$tmp/tools/blankfirst"
tool control "printf 'x\\001 1\\n'"
badtool "a control byte" "$tmp/tools/control"
tool long "printf '%0201d\\n' 0"
badtool "over the bound" "$tmp/tools/long"
tool longest "printf '%0200d\\n' 0"
check "a line at the bound is recorded" 'tool_line "$tmp/tools/longest" >/dev/null'
printf '#!/bin/sh\necho x 1\n' >"$tmp/tools/plain" && chmod 644 "$tmp/tools/plain"
badtool "not executable" "$tmp/tools/plain"
badtool "a relative path" "tools/good"
badtool "missing" "$tmp/tools/none"

# podman_tools over a stand-in helper with a private HOME, and a stand-in podman whose `info`
# writes into its HOME, as a package query podman runs may. The helper runs podman, and what
# `unshare` is given, in one cleared environment; it answers the path of the podman that ran it.
phome="$tmp/podman-home"
pinfo="$tmp/podman-info"
pformat='{{println .Host.BuildahVersion}}{{println .Host.OCIRuntime.Path}}{{.Host.OCIRuntime.Version}}'
mkdir -p "$tmp/pbin" "$phome"
# podman_helper <podman path> <version> <buildah> <runtime path> <runtime version> [<info status>]
podman_helper() {
  rm -f "$pinfo"
  cat >"$tmp/pbin/podman" <<EOF
#!/bin/sh
echo "\$HOME \$(find "\$HOME" -mindepth 1 | wc -l) \$CONTAINERS_CONF:\$XDG_CONFIG_HOME:\$XDG_DATA_HOME" >>'$pinfo'
[ "\$1 \$2 \$3" = "info --format $pformat" ] || exit 99
mkdir "\$HOME/.rpmdb" && echo x >"\$HOME/.rpmdb/x"
echo '$3'
echo '$4'
printf '$5'
exit ${6:-0}
EOF
  chmod 755 "$tmp/pbin/podman"
  cat >"$tmp/ph" <<EOF
#!/bin/sh
run() {
  env -i PATH='$tmp/pbin:/usr/bin:/bin' HOME='$phome' CONTAINERS_CONF=/conf XDG_CONFIG_HOME=/xc \\
    XDG_DATA_HOME=/xd "\$@"
}
case "\$1 \$2 \$3" in
  "unshare /bin/sh -c")
    case "\$4" in
      *PPID*) echo '$1' ;;
      *) shift && run "\$@" ;;
    esac
    ;;
  "version --format {{.Client.Version}}") echo '$2' ;;
  "info --format "*) run '$tmp/pbin/podman' "\$@" ;;
  *) exit 99 ;;
esac
EOF
  chmod 755 "$tmp/ph"
}
# info_home <field>: a field of the one `info` call's record (its HOME, the entries in it at the
# call, its configuration variables); nothing when there was not exactly one call.
info_home() {
  [ "$(wc -l <"$pinfo")" -eq 1 ] && cut -d' ' -f"$1" "$pinfo"
}
podman_helper "$tmp/pbin/podman" 4.9.3 1.33.7 /usr/bin/crun 'crun version 1.30\ncommit: x\n'
check "podman and the runtime from podman's report" '[ "$(podman_tools "$tmp/ph")" = "tool $tmp/pbin/podman podman 4.9.3 buildah 1.33.7
tool /usr/bin/crun crun version 1.30" ]'
check "podman's info leaves the private HOME empty" '[ -z "$(find "$phome" -mindepth 1)" ]'
check "podman's info runs once, in a fresh empty HOME, removed after" \
  'h="$(info_home 1)" && [ "$h" != "$phome" ] && [ "$(info_home 2)" = 0 ] && [ ! -e "$h" ]'
check "podman's info keeps the helper's configuration" '[ "$(info_home 3)" = /conf:/xc:/xd ]'
podman_helper "$tmp/pbin/podman" 4.9.3 1.33.7 /usr/bin/crun 'crun 1\n' 3
check "a failed podman info is refused" '! podman_tools "$tmp/ph" 2>/dev/null'
check "a failed podman info leaves no HOME behind" 'h="$(info_home 1)" && [ ! -e "$h" ]'
podman_helper podman 4.9.3 1.33.7 /usr/bin/crun 'crun 1\n'
check "a relative podman path is refused" '! podman_tools "$tmp/ph" 2>/dev/null'
check "a relative podman path is never run" '[ ! -e "$pinfo" ]'
podman_helper "$tmp/pbin/podman" 4.9.3 "" /usr/bin/crun 'crun 1\n'
check "an empty buildah version is refused" '! podman_tools "$tmp/ph" 2>/dev/null'
podman_helper "$tmp/pbin/podman" 4.9.3 1.33.7 crun 'crun 1\n'
check "a relative runtime path is refused" '! podman_tools "$tmp/ph" 2>/dev/null'
podman_helper "$tmp/pbin/podman" 4.9.3 1.33.7 /usr/bin/crun '\ncrun 1\n'
check "a runtime version with a blank first line is refused" '! podman_tools "$tmp/ph" 2>/dev/null'
podman_helper "$tmp/pbin/podman" 4.9.3 1.33.7 /usr/bin/crun ''
err="$(podman_tools "$tmp/ph" 2>&1)" && err="recorded: $err"
check "an empty runtime version is refused" '[[ "$err" == *"fewer than three lines"* ]]'

# fetch_inputs: sallyd's state directory must exist as the user's 0700 directory; fetch creates
# only the inputs folder in it (0700) and fetches nothing otherwise. The pins name one file and
# no base, so the stand-in curl is the only other call.
fpins="$tmp/fpins"
printf 'file w https://x.example/w %s 5 img\n' "$(printf 'wheel' | sha256sum | cut -d' ' -f1)" \
  >"$fpins"
cat >"$tmp/fcurl" <<EOF
#!/bin/sh
touch '$tmp/curl-ran'
prev=''
for a in "\$@"; do
  if [ "\$prev" = --output ]; then printf 'wheel' > "\$a"; fi
  prev="\$a"
done
EOF
chmod 755 "$tmp/fcurl"
fetch() {
  rm -f "$tmp/curl-ran"
  fetch_inputs "$fpins" "$tmp/fout" "$1" "$tmp/helper" "$tmp/fcurl" 100 5 2>/dev/null
}
st="$tmp/fstate"
check "fetch: a missing state directory is refused, not made, nothing fetched" \
  '! fetch "$st" && [ ! -e "$st" ] && [ ! -e "$tmp/curl-ran" ]'
err="$(fetch_inputs "$fpins" "$tmp/fout" "$st" "$tmp/helper" "$tmp/fcurl" 100 5 2>&1)" || true
check "fetch: a missing state directory: the error says to start sallyd once ($err)" \
  '[[ "$err" == *"start sallyd once"* ]]'
mkdir -m 750 "$st"
check "fetch: a state directory with group access is refused, nothing fetched" \
  '! fetch "$st" && [ ! -e "$st/$INPUTS_DIR" ] && [ ! -e "$tmp/curl-ran" ]'
chmod 700 "$st"
ln -s "$st" "$tmp/fstate-link"
check "fetch: a linked state directory is refused, nothing fetched" \
  '! fetch "$tmp/fstate-link" && [ ! -e "$st/$INPUTS_DIR" ] && [ ! -e "$tmp/curl-ran" ]'
check "fetch: the inputs folder is made 0700 and the file fetched 0600" \
  'fetch "$st" && [ "$(stat -c %a "$st/$INPUTS_DIR")" = 700 ] &&
   [ "$(stat -c %a "$st/$INPUTS_DIR/w")" = 600 ] && [ "$(cat "$st/$INPUTS_DIR/w")" = wheel ]'
chmod 755 "$st/$INPUTS_DIR"
check "fetch: an inputs folder with others' access is refused, nothing fetched" \
  '! fetch "$st" && [ ! -e "$tmp/curl-ran" ]'
chmod 700 "$st/$INPUTS_DIR"
mv "$st/$INPUTS_DIR" "$tmp/finputs-real"
ln -s "$tmp/finputs-real" "$st/$INPUTS_DIR"
check "fetch: an inputs folder that is a link is refused, nothing fetched" \
  '! fetch "$st" && [ ! -e "$tmp/curl-ran" ]'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_build_test: ok"
