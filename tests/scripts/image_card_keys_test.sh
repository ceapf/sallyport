#!/usr/bin/env bash
# tests/scripts/image_card_keys_test.sh — the graphics card's files do not change what the other
# images are built from. A key covers all that goes into an image (assemble in images/build.sh), so
# the keys of workspace, harness, engine and inference are worked out twice over copies of images/:
# as it is, and with everything of the card's taken out (pins-gpu, engine-gpu, inference-gpu, their
# lines in bases, and any line of images/pins that is for them or comes from NVIDIA). The four keys
# are the same. The control: such a line in images/pins, or a changed byte in what the four are
# built from, gives another key. Every fetched file, the relay and the engine are stand-ins. Runs
# via `make test-scripts`.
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

inputs="$tmp/inputs"
mkdir -m 700 "$inputs"
printf 'the relay' >"$tmp/shim"
printf 'the engine' >"$tmp/llama-server"
sha="$(printf hello | sha256sum | cut -d' ' -f1)"

# stand_in <pins>: every pinned file of it is the five bytes `hello`: its hash and size say so, and
# the file lies in $inputs.
stand_in() {
  local kind name rest
  sed -E "s/^(file [^ ]+ [^ ]+) [0-9a-f]{64} [0-9]+ /\1 $sha 5 /" "$1" >"$tmp/new"
  mv "$tmp/new" "$1"
  while read -r kind name rest; do
    if [ "$kind" = file ]; then
      printf hello >"$inputs/$name"
      chmod 600 "$inputs/$name"
    fi
  done <"$1"
}

# with <dir>: images/ as it is, but for the card's pins file: one line stands in for it, as none of
# the four may read it.
with() {
  cp -r "$root/images" "$1"
  printf 'file cuda-nvcc https://files.example/cuda-nvcc %s 5 engine-gpu\n' "$sha" >"$1/pins-gpu"
}
# without <dir>: the same with nothing of the card's.
without() {
  cp -r "$root/images" "$1"
  rm -rf "$1/pins-gpu" "$1/engine-gpu" "$1/inference-gpu"
  sed -E '/^(engine|inference)-gpu /d' "$root/images/bases" >"$1/bases"
  sed -E '/^file .* (engine|inference)-gpu$/d; /^(base|file) .*nvidia/Id' "$root/images/pins" \
    >"$1/pins"
}

# keys <dir>: "<image> <key>" of the four, worked out as the build does. A refusal shows as itself.
keys() {
  local img entry line
  stand_in "$1/pins"
  for img in workspace harness engine inference; do
    entry="$tmp/shim"
    [ "$img" != inference ] || entry="$tmp/llama-server"
    line="$(assemble "$(pins_of "$1/pins" "$img")" "$1" "$img" "$entry" "$inputs" "$tmp/out" 2>&1)" ||
      line="refused: $line"
    printf '%s %s\n' "$img" "${line##* }"
  done
}

with "$tmp/with"
without "$tmp/without"
want="$(keys "$tmp/without")"
got="$(keys "$tmp/with")"
check "four images have a key: $want" \
  '[ "$(grep -Ec "^(workspace|harness|engine|inference) [0-9a-f]{16}\$" <<<"$want")" = 4 ]'
check "the four keys are the same with the card's files and without:
$want
-
$got" '[ "$got" = "$want" ]'

# changed <label> <images whose key must differ>: over $tmp/changed; every other key is the same.
changed() {
  local img now
  now="$(keys "$tmp/changed")"
  for img in workspace harness engine inference; do
    if [[ " $2 " == *" $img "* ]]; then
      check "$1: another key for $img" '! grep -Fxq "$(grep "^$img " <<<"$now")" <<<"$want"'
    else
      check "$1: the same key for $img" 'grep -Fxq "$(grep "^$img " <<<"$now")" <<<"$want"'
    fi
  done
  rm -rf "$tmp/changed"
}

with "$tmp/changed"
printf 'file cuda-cccl https://developer.download.nvidia.com/x %s 5 engine\n' "$sha" \
  >>"$tmp/changed/pins"
changed "a line of NVIDIA's in images/pins" "workspace harness engine inference"
with "$tmp/changed"
printf '# one more\n' >>"$tmp/changed/engine/compile.sh"
changed "another build step of the processor's engine" "engine"
with "$tmp/changed"
printf '# one more\n' >>"$tmp/changed/inference/Containerfile"
changed "another file for the inference image" "inference"
with "$tmp/changed"
printf '# one more\n' >>"$tmp/changed/engine-gpu/compile.sh"
printf '# one more\n' >>"$tmp/changed/inference-gpu/Containerfile"
changed "another build step of the card's" ""

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_keys_test: ok"
