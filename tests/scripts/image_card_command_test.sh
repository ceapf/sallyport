#!/usr/bin/env bash
# tests/scripts/image_card_command_test.sh — what images/build.sh does for each word it is given
# (main, sourced), with a line in a file in place of each step. `all` fetches and builds nothing of
# the graphics card's and says that its image is not in the lock. `gpu` looks for room first, then
# fetches the inputs of both, builds both engines and then all four images in one call, so one lock
# is written at the end; `gpu-build` does the same without the fetch. Too little room on the disk
# of either folder ends the run before anything is fetched, and a step that fails ends it there.
# Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=images/build.sh
source "$root/images/build.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
check() {
  if ! eval "$2"; then
    echo "FAIL: $1" >&2
    fail=1
  fi
}

# A checkout with a build helper that nothing here runs, and sallyd's state directory.
repo="$tmp/repo"
mkdir -p "$repo/images" "$repo/target/debug/examples" "$tmp/data"
mkdir -m 700 "$tmp/data/sallyport"
printf '#!/bin/sh\nexit 99\n' >"$repo/target/debug/examples/build_podman"
chmod 755 "$repo/target/debug/examples/build_podman"
IMAGES_SRC="$repo/images"
export XDG_DATA_HOME="$tmp/data"
CARD_ROOM_BYTES=1

# A step fails when its line is the one in $tmp/fails.
step() {
  echo "$*" >>"$tmp/steps"
  [ "$*" != "$(cat "$tmp/fails")" ]
}
# The images of a build and the pins it is told are what a step's line shows.
fetch_inputs() { step "fetch-inputs" "${1##*/}"; }
fetch_card() { step "fetch-card" "${1##*/}"; }
build_engine() { step "engine" "${1##*/}" "${10:-engine}"; }
build_images() { step "images" "${1##*/}" "${@:10}"; }
retire_lock() { step "retire" "${1#"$repo"/}" "${2:-}"; }
card_pins_agree() { step "agree" "${1##*/}" "${2##*/}"; }

# run <word>...: main in a shell of its own; what it said in $said, its status in $rc.
run() {
  : >"$tmp/steps"
  rc=0
  said="$(main "$@" 2>&1)" || rc=$?
  steps="$(cat "$tmp/steps")"
}
echo none >"$tmp/fails"

for word in all ""; do
  run ${word:+"$word"}
  check "'$word': the processor's steps alone: $steps" \
    '[ "$rc" -eq 0 ] && [ "$steps" = "fetch-inputs pins
engine pins engine
images pins workspace harness inference" ]'
  check "'$word' says what the lock does not name: $said" \
    '[[ "$said" == *"make images-gpu"* ]]'
done
run build
check "build: no fetch: $steps" '[ "$rc" -eq 0 ] && [[ "$steps" != *fetch* && "$steps" != *gpu* ]]'
run fetch
check "fetch: nothing of the card's: $steps" '[ "$rc" -eq 0 ] && [ "$steps" = "fetch-inputs pins" ]'

both="engine pins engine
engine pins engine-gpu
images pins workspace harness inference inference-gpu"
run gpu
check "gpu: everything, and the images in one call: $steps" \
  '[ "$rc" -eq 0 ] && [ "$steps" = "fetch-card pins
$both" ]'
check "gpu does not say that the card's image is missing: $said" \
  '[[ "$said" != *"make images-gpu"* ]]'
# Without the fetch the two files of pins are compared here, before an engine is compiled, and an
# earlier lock and both engines' records are gone before that.
first="retire target/images engine/record
retire target/images engine-gpu/record
agree pins pins-gpu"
run gpu-build
check "gpu-build: the pins compared, then the same without the fetch: $steps" \
  '[ "$rc" -eq 0 ] && [ "$steps" = "$first
$both" ]'

# Each of the two folders alone has too little room, by a df that knows one of them as full: the one
# that the build writes to, which may be on another disk than the checkout and is made first, and
# sallyd's. A df that gives no number is no answer, so it is not room enough either.
CARD_ROOM_BYTES=1000
low=999
df() {
  [ -d "${!#}" ] || return 1
  echo Avail
  if [ "${!#}" = "$(cat "$tmp/full")" ]; then echo "$low"; else echo 1000; fi
}
rm -rf "$repo/target/images"
for full in "$repo/target/images" "$tmp/data/sallyport"; do
  echo "$full" >"$tmp/full"
  for word in gpu gpu-build; do
    run "$word"
    check "$word with too little room at $full is refused before any step ($said)" \
      '[ "$rc" -ne 0 ] && [ -z "$steps" ] && [[ "$said" == *"free at $full,"* ]]'
  done
  run all
  check "the processor's build asks for no such room ($said)" '[ "$rc" -eq 0 ]'
done
low=-
run gpu
check "a df without a number is refused before any step ($said)" \
  '[ "$rc" -ne 0 ] && [ -z "$steps" ] && [[ "$said" == *"free at $full,"*"has - bytes"* ]]'
echo none >"$tmp/full"
run gpu
check "room enough at both is enough ($said)" '[ "$rc" -eq 0 ]'
unset -f df
CARD_ROOM_BYTES=1

# ends <word> <step>: the word's run ends at that step when it fails, with nothing after it.
ends() {
  echo "$2" >"$tmp/fails"
  run "$1"
  check "$1 ends at '$2' when that fails: $steps" \
    '[ "$rc" -ne 0 ] && [ "$(tail -1 "$tmp/steps")" = "'"$2"'" ]'
  echo none >"$tmp/fails"
}
while IFS= read -r line; do
  ends gpu "$line"
done <<<"fetch-card pins
$both"
while IFS= read -r line; do
  ends gpu-build "$line"
done <<<"$first
$both"

# No sallyd has made its state directory yet: said first, before the room is looked at.
for word in gpu gpu-build; do
  XDG_DATA_HOME="$tmp/none" run "$word"
  check "$word without the state directory says what to do ($said)" \
    '[ "$rc" -ne 0 ] && [ -z "$steps" ] && [[ "$said" == *"start sallyd once"* && "$said" != *df:* ]]'
done

run card
check "another word is refused ($said)" '[ "$rc" -eq 2 ] && [ -z "$steps" ]'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_command_test: ok"
