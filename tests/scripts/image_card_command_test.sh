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

step() {
  echo "$*" >>"$tmp/steps"
  [ "$1" != "$(cat "$tmp/fails")" ]
}
# The images of a build and the pins it is told are what a step's line shows.
fetch_inputs() { step "fetch-inputs" "${1##*/}"; }
fetch_card() { step "fetch-card" "${1##*/}"; }
build_engine() { step "engine" "${1##*/}" "${10:-engine}"; }
build_images() { step "images" "${1##*/}" "${@:10}"; }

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
run gpu-build
check "gpu-build: the same without the fetch: $steps" '[ "$rc" -eq 0 ] && [ "$steps" = "$both" ]'

CARD_ROOM_BYTES=9000000000000000000
for word in gpu gpu-build; do
  run "$word"
  check "$word with too little room is refused before any step ($said)" \
    '[ "$rc" -ne 0 ] && [ -z "$steps" ] && [[ "$said" == *"free"*"$tmp"* ]]'
done
run all
check "the processor's build asks for no such room ($said)" '[ "$rc" -eq 0 ]'
CARD_ROOM_BYTES=1

for first in fetch-card engine; do
  echo "$first" >"$tmp/fails"
  run gpu
  check "gpu ends at $first when that fails: $steps" \
    '[ "$rc" -ne 0 ] && [[ "$(tail -1 "$tmp/steps")" == "$first "* ]] && [[ "$steps" != *images* ]]'
done
echo none >"$tmp/fails"

run card
check "another word is refused ($said)" '[ "$rc" -eq 2 ] && [ -z "$steps" ]'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_command_test: ok"
