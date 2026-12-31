#!/usr/bin/env bash
# tests/scripts/image_card_fetch_test.sh — the fetch for the graphics card's engine image
# (images/card.sh, sourced through images/build.sh), with a stand-in curl and helper. The plain
# fetch asks for the inputs of images/pins and for none of the card's. The card's fetch asks for
# both files' inputs, each one once, although three stand in both. Pins that disagree are refused
# before anything is asked for, and a card's fetch that fails leaves no lock and neither engine's
# record. Runs via `make test-scripts`.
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

out="$tmp/out"
state="$tmp/state"
pins="$tmp/pins"
mkdir -m 700 "$state"
mkdir -p "$out/engine" "$out/engine-gpu"
base="registry.example/compiler@sha256:$(printf 'a%.0s' {1..64})"
# Every download is the five bytes `hello`, so every file has one hash and one size.
sha="$(printf hello | sha256sum | cut -d' ' -f1)"
file_line() {
  printf 'file %s https://files.example/%s %s 5 %s\n' "$1" "$1" "$sha" "$2"
}
sources() {
  { printf 'base compiler %s\n' "$base" && file_line engine-source engine &&
    file_line cmake engine && file_line wheel harness; } >"$pins"
  { printf 'base compiler %s\n' "$base" && file_line engine-source engine-gpu &&
    file_line cmake engine-gpu && file_line cuda-nvcc engine-gpu; } >"$pins-gpu"
}

# The stand-ins: each call leaves a line in $tmp/calls. curl's last word is the address.
cat >"$tmp/curl" <<EOF
#!/bin/sh
for u in "\$@"; do
  [ "\$last" = --output ] && printf hello >"\$u"
  last="\$u"
done
echo "curl \$last" >>'$tmp/calls'
case "\$last" in *"\$(cat '$tmp/broken')") exit 22 ;; esac
EOF
cat >"$tmp/helper" <<EOF
#!/bin/sh
case "\$*" in
  "pull "*) echo "pull \$5" >>'$tmp/calls' ;;
  "image inspect --format {{.Digest}} $base") echo '${base##*@}' ;;
  *) exit 99 ;;
esac
EOF
chmod 755 "$tmp/curl" "$tmp/helper"

# fetched <function>: one fetch after an earlier run's lock and records; its error in $err, its
# status in $rc, what it asked for in $tmp/calls.
fetched() {
  : >"$tmp/calls"
  for f in images.lock engine/record engine-gpu/record; do
    echo earlier >"$out/$f"
    rm -f "$out/$f.previous"
  done
  rc=0
  err="$("$1" "$pins" "$out" "$state" "$tmp/helper" "$tmp/curl" 100 5 2>&1)" || rc=$?
}
echo none >"$tmp/broken"

sources
fetched fetch_inputs
check "the plain fetch passes ($err)" '[ "$rc" -eq 0 ]'
check "the plain fetch asks for nothing of the card's: $(cat "$tmp/calls")" \
  '[ "$(cat "$tmp/calls")" = "pull $base
curl https://files.example/engine-source
curl https://files.example/cmake
curl https://files.example/wheel" ]'
check "the plain fetch leaves the card's record where it is" '[ -e "$out/engine-gpu/record" ]'

fetched fetch_card
check "the card's fetch passes ($err)" '[ "$rc" -eq 0 ]'
check "the card's fetch asks for every input once: $(cat "$tmp/calls")" \
  '[ "$(grep -c . "$tmp/calls")" = 5 ] && [ -z "$(sort "$tmp/calls" | uniq -d)" ] &&
   grep -Fxq "curl https://files.example/cuda-nvcc" "$tmp/calls"'
check "each file is there, 0600" \
  '[ "$(cd "$state/image-inputs" && stat -c "%n %a" *)" = "cmake 600
cuda-nvcc 600
engine-source 600
wheel 600" ]'

echo cuda-nvcc >"$tmp/broken"
fetched fetch_card
check "a card's fetch that fails is one ($err)" '[ "$rc" -ne 0 ] && [[ "$err" == *cuda-nvcc* ]]'
for f in images.lock engine/record engine-gpu/record; do
  check "it leaves no $f" '[ ! -e "$out/$f" ] && [ -e "$out/$f.previous" ]'
done
# An input of images/pins that fails ends it too, before anything of the card's is asked for.
echo wheel >"$tmp/broken"
fetched fetch_card
check "a fetch that fails before the card's is one ($err)" \
  '[ "$rc" -ne 0 ] && [[ "$err" == *wheel* ]]'
check "and nothing of the card's was asked for: $(cat "$tmp/calls")" \
  '! grep -q cuda-nvcc "$tmp/calls"'
echo none >"$tmp/broken"

sed 's/^\(file cmake .*\) 5 /\1 6 /' "$pins-gpu" >"$tmp/changed"
mv "$tmp/changed" "$pins-gpu"
fetched fetch_card
check "pins that disagree are refused ($err)" '[ "$rc" -ne 0 ] && [[ "$err" == *"cmake differs"* ]]'
check "and nothing was asked for" '[ ! -s "$tmp/calls" ]'
for f in images.lock engine/record engine-gpu/record; do
  check "pins that disagree leave no $f" '[ ! -e "$out/$f" ] && [ -e "$out/$f.previous" ]'
done

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_fetch_test: ok"
