#!/usr/bin/env bash
# tests/scripts/image_card_pins_test.sh — the graphics card's own pins (images/pins-gpu) beside
# images/pins (images/card.sh, sourced through images/build.sh). The two committed files agree: the
# three inputs that both builds use are in both, each with the same reference, or the same address,
# hash and size; every file of pins-gpu is for engine-gpu; nothing of images/pins is for the card or
# comes from NVIDIA. Each difference alone is refused, in copies: one of the three left out, one
# field of one of them changed, a file for another image, a line of the card's in images/pins. Runs
# via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=images/build.sh
source "$root/images/build.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
# agree <label>: the copies pass.
agree() {
  local err rc=0
  err="$(card_pins_agree "$tmp/pins" "$tmp/pins-gpu" 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "FAIL: $1: refused: $err" >&2
    fail=1
  fi
}
# refused <label> <text the error must hold>
refused() {
  local err rc=0
  err="$(card_pins_agree "$tmp/pins" "$tmp/pins-gpu" 2>&1)" || rc=$?
  if [ "$rc" -eq 0 ] || [[ "$err" != *"$2"* ]]; then
    echo "FAIL: $1: exit $rc, want a refusal with '$2': $err" >&2
    fail=1
  fi
}
reset() {
  cp "$root/images/pins" "$root/images/pins-gpu" "$tmp/"
}
# swap <file> <sed expression>: the one change, which must change something.
swap() {
  sed -E "$2" "$tmp/$1" >"$tmp/new"
  if cmp -s "$tmp/$1" "$tmp/new"; then
    echo "FAIL: the change '$2' changed nothing in $1" >&2
    fail=1
  fi
  mv "$tmp/new" "$tmp/$1"
}

reset
agree "the committed files"

for name in compiler engine-source cmake; do
  reset
  swap pins-gpu "/^(base|file) $name /d"
  refused "$name left out of pins-gpu" "$name"
done

# One field of a line that stands in both, one at a time.
reset
swap pins-gpu '/^base compiler /s/@sha256:9/@sha256:8/'
refused "another compiler" "compiler"
for name in engine-source cmake; do
  reset
  swap pins-gpu "/^file $name /s#https://#https://mirror.#"
  refused "$name from another address" "$name"
  reset
  swap pins-gpu "/^file $name /s/ ([0-9a-f]{63})[0-9a-f] / \10 /"
  refused "$name with another hash" "$name"
  reset
  swap pins-gpu "/^file $name /s/ ([0-9]+) engine-gpu/ 1\1 engine-gpu/"
  refused "$name with another size" "$name"
done

# A name of images/pins that is not one of the three is held to the same.
reset
printf 'base python registry.example/python@sha256:%064d\n' 0 >>"$tmp/pins-gpu"
refused "another python" "python"

for image in engine inference-gpu; do
  reset
  swap pins-gpu "/^file cuda-cccl /s/ engine-gpu\$/ $image/"
  refused "a file of pins-gpu for $image" "cuda-cccl"
done

# Nothing of the card's in images/pins: `make images` would fetch it.
for image in engine-gpu inference-gpu; do
  reset
  swap pins "/^file cmake /s/ engine\$/ $image/"
  refused "a file of images/pins for $image" "cmake"
done
reset
grep '^file cuda-cccl ' "$tmp/pins-gpu" | sed 's/ engine-gpu$/ engine/' >>"$tmp/pins"
refused "a line of NVIDIA's in images/pins, for the processor's engine" "cuda-cccl"

# A file that cannot be read as pins is refused, whichever it is.
for file in pins pins-gpu; do
  reset
  echo 'file x' >>"$tmp/$file"
  refused "a line of no form in $file" "want: file"
done

# What the build's record says of the card's inputs: a line for each that stands in pins-gpu alone,
# with its hash and address as pinned, and none for the shared ones. An input for an image that has
# no Containerfile is refused.
reset
want="$(awk '$1 == "file" && $2 ~ /^cuda-/ { print "file", $2, $4, $3 }' "$tmp/pins-gpu")"
got="$(card_inputs "$tmp/pins" "$root/images" 2>&1)" || got="refused: $got"
if [ "$got" != "$want" ] || [ "$(wc -l <<<"$got")" -ne 4 ]; then
  echo "FAIL: the record's lines for the card's inputs: $got" >&2
  fail=1
fi
mkdir "$tmp/src"
if got="$(card_inputs "$tmp/pins" "$tmp/src" 2>&1)" || [[ "$got" != *"no Containerfile"* ]]; then
  echo "FAIL: inputs for an image with no Containerfile: $got" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_pins_test: ok"
