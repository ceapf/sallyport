#!/usr/bin/env bash
# tests/scripts/image_card_engine_test.sh — the build of the graphics card's engine (build_engine of
# images/engine.sh for the image engine-gpu, sourced through images/build.sh) without podman, as in
# image_engine_test.sh, which holds what the two engines share. Here is what differs: it goes by
# images/pins-gpu; the loader and the C libraries come out beside the engine and are recorded; its
# three tables are compared with the processor's own; what its help writes to stderr is compared
# with a committed file; its engine has a bound of its own; and its folder, its record and a failure
# of it leave the processor's engine and record alone. Runs via `make test-scripts`.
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

commit="$(printf 'c%.0s' {1..40})"
digest="sha256:$(printf 'b%.0s' {1..64})"
base="registry.example/compiler@sha256:$(printf 'a%.0s' {1..64})"
name=localhost/sallyport-test-engine-gpu
src="$tmp/src"
out="$tmp/out"
inputs="$tmp/inputs"
image="$tmp/image"
model="$tmp/model.rs"
pins="$tmp/pins"
o="$image/opt/out"

sha_of() {
  printf '%s' "$1" | sha256sum | cut -d' ' -f1
}

# reset: the committed side and the built image's folder as the control has them. images/pins names
# another source, so a build that went by it would not find its input as pinned.
reset() {
  mkdir -p "$src/engine" "$src/engine-gpu"
  printf '1\n' >"$src/contract"
  printf 'engine compiler\nengine-gpu compiler\n' >"$src/bases"
  printf 'FROM %s\nCOPY engine-source /opt/in/engine-source\nRUN true\n' "$base" \
    >"$src/engine-gpu/Containerfile"
  printf 'true\n' >"$src/engine-gpu/compile.sh"
  printf '/* header */\n' >"$src/engine-gpu/libc-header-start.h"
  printf 'a note\n' >"$src/engine-gpu/help-stderr"
  printf 'int main() {}\n' >"$src/engine/tables.cpp"
  printf '# engine commit %s\n--threads N (default: -1)\n' "$commit" >"$src/engine/flags"
  printf '# engine commit %s\ngeneral.name\n' "$commit" >"$src/engine/key-names"
  printf '# engine commit %s\ntensor 0 1 4 f32\n' "$commit" >"$src/engine/value-types"
  printf 'pub const ENGINE_COMMIT: &str = "%s";\n' "$commit" >"$model"
  local url="https://codeload.github.com/ggml-org/llama.cpp/tar.gz/$commit"
  printf 'base compiler %s\nfile engine-source %s %s 7 engine\n' "$base" "$url" \
    "$(sha_of another)" >"$pins"
  printf 'base compiler %s\nfile engine-source %s %s 7 engine-gpu\n' "$base" "$url" \
    "$(sha_of tarball)" >"$pins-gpu"
  chmod -R u+rwx "$image" 2>/dev/null || true
  rm -rf "$image"
  mkdir -p "$o"
  local f
  for f in llama-server "${CARD_LIBS[@]}"; do
    printf 'the bytes of %s' "$f" >"$o/$f"
  done
  cp "$src/engine/"{flags,key-names,value-types} "$src/engine-gpu/help-stderr" "$o/"
  : >"$tmp/mounted"
}

mkdir -m 700 "$inputs"
printf 'tarball' >"$inputs/engine-source"
chmod 600 "$inputs/engine-source"
mkdir "$tmp/blob" "$tmp/pbin"
printf '{"config":{"Env":["PATH=/bin"]}}' >"$tmp/blob/cfg"
id="$(sha256sum "$tmp/blob/cfg" | cut -d' ' -f1)"
mv "$tmp/blob/cfg" "$tmp/blob/$id.json"
tar -cf "$tmp/base.tar" -C "$tmp/blob" "$id.json"

cat >"$tmp/helper" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >>'$tmp/calls'
case "\$*" in
  "image inspect --format {{.Id}} $base") echo '$id' ;;
  "save --format docker-archive $base") cat '$tmp/base.tar' ;;
  "image exists "*) exit 1 ;;
  "--default-mounts-file /m build "*) ;;
  "image inspect --format {{.Digest}} $name:x-"*) echo '$digest' ;;
  "unshare "*) shift; PATH='$tmp/pbin:/usr/bin:/bin' exec "\$@" ;;
  *) exit 99 ;;
esac
EOF
cat >"$tmp/pbin/podman" <<EOF
#!/bin/sh
case "\$*" in
  "image mount $name@$digest") echo '$image' ;;
  "image umount $name@$digest") ;;
  "image mount") cat '$tmp/mounted' ;;
  *) exit 98 ;;
esac
EOF
chmod 755 "$tmp/helper" "$tmp/pbin/podman"

# engine: one build of the card's over the stand-ins, after a finished processor's; its error in $err.
engine() {
  : >"$tmp/calls"
  mkdir -p "$out/engine" "$out/engine-gpu"
  printf 'planted\n' | tee "$out/images.lock" "$out/engine/record" >"$out/engine-gpu/record"
  err="$(build_engine "$pins" "$src" "$out" "$inputs" "$tmp/helper" /m "$model" \
    'localhost/sallyport-test-{}' x- engine-gpu 2>&1)"
}
# refused <label> <text the error must hold>: no lock and no record of the card's; the processor's
# record is as it was.
refused() {
  local rc=0
  engine || rc=$?
  check "$1: refused" '[ "$rc" -ne 0 ]'
  check "$1: the error names it ($err)" '[[ "$err" == *"'"$2"'"* ]]'
  check "$1: no lock and no record of the card's" \
    '[ ! -e "$out/images.lock" ] && [ ! -e "$out/engine-gpu/record" ]'
  check "$1: the processor's record is left" '[ "$(cat "$out/engine/record")" = planted ]'
}

reset
rc=0
engine || rc=$?
check "the control builds ($err)" '[ "$rc" -eq 0 ]'
check "the processor's folder is as it was" \
  '[ "$(ls -A "$out/engine")" = record ] && [ "$(cat "$out/engine/record")" = planted ]'
check "the build writes no lock" '[ ! -e "$out/images.lock" ]'
check "the record names the commit and the image" \
  'grep -Fxq "engine $commit $name@$digest" "$out/engine-gpu/record"'
for f in llama-server "${CARD_LIBS[@]}" flags key-names value-types help-stderr; do
  check "$f is taken out and recorded" \
    'cmp -s "$o/$f" "$out/engine-gpu/$f" &&
     grep -Fxq "output $f $(_sha "$o/$f")" "$out/engine-gpu/record"'
done
check "the context holds the card's own files and the processor's table program" \
  '[ "$(cd "$out/context/engine-gpu-"* && LC_ALL=C ls | tr "\n" " ")" = \
     "Containerfile compile.sh engine-source libc-header-start.h tables.cpp " ]'

for f in "${CARD_LIBS[@]}"; do
  reset
  rm "$o/$f"
  refused "$f missing" "$f: not a regular file"
done
for t in flags key-names value-types; do
  reset
  echo 'x' >>"$o/$t"
  refused "$t that is not the processor's" "$t differs from images/engine/$t"
done
reset
echo 'another note' >"$o/help-stderr"
refused "another note of its help" "help-stderr differs from images/engine-gpu/help-stderr"

# The bound of the card's engine is its own, and holds for each file.
reset
truncate -s $((ENGINE_FILE_MAX_BYTES + 1)) "$o/llama-server"
check "an engine over the processor's bound is taken" 'engine'
truncate -s "$CARD_FILE_MAX_BYTES" "$o/llama-server"
check "an engine at the card's bound is taken" 'engine'
truncate -s $((CARD_FILE_MAX_BYTES + 1)) "$o/llama-server"
refused "an engine over the card's bound" "llama-server: $((CARD_FILE_MAX_BYTES + 1)) bytes"

reset
printf '%s %s\n' "$name" "$image" >"$tmp/mounted"
refused "a mount left behind" "an image mount remains"

# An input is compared with the card's own pins file, and the refusal names that one.
reset
printf 'tarbalL' >"$inputs/engine-source"
refused "an input that differs from its pin" "engine-source differs from images/pins-gpu"
printf 'tarball' >"$inputs/engine-source"

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_engine_test: ok"
