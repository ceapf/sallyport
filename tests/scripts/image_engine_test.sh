#!/usr/bin/env bash
# tests/scripts/image_engine_test.sh — the engine's build (images/engine.sh, through
# images/build.sh, sourced) without podman: a stand-in helper answers the calls and a folder
# stands in for the built image. The control passes and leaves the engine, its three tables and the
# record. Then each fault alone refuses the build and leaves no lock and no record: a copy of the
# engine's commit that names another one (the pinned address, the constant, each snapshot), before
# any podman call; a table that differs from its committed snapshot; an output that is a link, lies
# under a linked folder, is a named pipe, a folder, set-uid, set-gid, empty, missing or over the
# bound; a mount left behind; a refused base or Containerfile; a context changed since it was made;
# a build step that fails. A fetch that fails leaves no record either. Runs via `make test-scripts`.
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
moved="$(printf 'd%.0s' {1..40})"
digest="sha256:$(printf 'b%.0s' {1..64})"
base="registry.example/compiler@sha256:$(printf 'a%.0s' {1..64})"
src="$tmp/src"
out="$tmp/out"
inputs="$tmp/inputs"
image="$tmp/image"
model="$tmp/model.rs"
pins="$tmp/pins"

# sources: the committed side as the control has it.
sources() {
  mkdir -p "$src/engine"
  printf '1\n' >"$src/contract"
  printf 'engine compiler\nworkspace python\n' >"$src/bases"
  printf 'FROM %s\nCOPY engine-source /opt/in/engine-source\nRUN true\n' "$base" \
    >"$src/engine/Containerfile"
  printf 'true\n' >"$src/engine/compile.sh"
  printf 'int main() {}\n' >"$src/engine/tables.cpp"
  printf '# engine commit %s\n--threads N (default: -1)\n' "$commit" >"$src/engine/flags"
  printf '# engine commit %s\ngeneral.name\n' "$commit" >"$src/engine/key-names"
  printf '# engine commit %s\ntensor 0 1 4 f32\n' "$commit" >"$src/engine/value-types"
  printf 'pub const ENGINE_COMMIT: &str = "%s";\n' "$commit" >"$model"
  printf 'base compiler %s\nfile engine-source %s/%s %s 7 engine\n' "$base" \
    https://codeload.github.com/ggml-org/llama.cpp/tar.gz "$commit" \
    "$(printf 'tarball' | sha256sum | cut -d' ' -f1)" >"$pins"
}

# built: the image's folder as the control's build leaves it.
built() {
  chmod -R u+rwx "$image" 2>/dev/null || true
  rm -rf "$image"
  mkdir -p "$image/opt/out"
  printf 'engine' >"$image/opt/out/llama-server"
  chmod 755 "$image/opt/out/llama-server"
  cp "$src/engine/"{flags,key-names,value-types} "$image/opt/out/"
}

mkdir -m 700 "$inputs"
printf 'tarball' >"$inputs/engine-source"
chmod 600 "$inputs/engine-source"

# The base's config, as `save` gives it.
set_base() {
  local id
  mkdir -p "$tmp/blob"
  rm -f "$tmp/blob/"*
  printf '%s' "$1" >"$tmp/blob/cfg"
  id="$(sha256sum "$tmp/blob/cfg" | cut -d' ' -f1)"
  mv "$tmp/blob/cfg" "$tmp/blob/$id.json"
  printf '%s\n' "$id" >"$tmp/base-id"
  tar -cf "$tmp/base.tar" -C "$tmp/blob" "$id.json"
}

# The helper: records each call's words; `unshare` runs what it is given with the stand-in podman,
# whose `image mount <ref>` names the image's folder and, with no reference, lists $tmp/mounted.
mkdir "$tmp/pbin"
cat >"$tmp/helper" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >>'$tmp/calls'
case "\$*" in
  "image inspect --format {{.Id}} $base") cat '$tmp/base-id' ;;
  "save --format docker-archive $base") cat '$tmp/base.tar' ;;
  "image exists "*) test -e '$tmp/tag-there' ;;
  "--default-mounts-file /m build "*) test ! -e '$tmp/build-fails' ;;
  "image inspect --format {{.Digest}} localhost/sallyport-test-engine:x-"*) echo '$digest' ;;
  "unshare "*) shift; PATH='$tmp/pbin:/usr/bin:/bin' exec "\$@" ;;
  *) exit 99 ;;
esac
EOF
cat >"$tmp/pbin/podman" <<EOF
#!/bin/sh
case "\$*" in
  "image mount localhost/sallyport-test-engine@$digest") echo '$image' ;;
  "image umount localhost/sallyport-test-engine@$digest") ;;
  "image mount") cat '$tmp/mounted' ;;
  *) exit 98 ;;
esac
EOF
chmod 755 "$tmp/helper" "$tmp/pbin/podman"

# engine: one build over the stand-ins, after an earlier run's lock and record; its error in $err.
engine() {
  : >"$tmp/calls"
  mkdir -p "$out/engine"
  printf 'workspace=planted\n' >"$out/images.lock"
  printf 'planted\n' >"$out/engine/record"
  err="$(build_engine "$pins" "$src" "$out" "$inputs" "$tmp/helper" /m "$model" \
    'localhost/sallyport-test-{}' x- 2>&1)"
}

# refused <label> <text the error must hold>: the build fails and leaves no lock and no record.
refused() {
  local rc=0
  engine || rc=$?
  check "$1: refused" '[ "$rc" -ne 0 ]'
  check "$1: the error names it ($err)" '[[ "$err" == *"'"$2"'"* ]]'
  check "$1: no lock" '[ ! -e "$out/images.lock" ]'
  check "$1: no record" '[ ! -e "$out/engine/record" ]'
}

# reset: everything as the control has it.
reset() {
  sources
  built
  : >"$tmp/mounted"
  rm -f "$tmp/tag-there" "$tmp/build-fails"
  set_base '{"config":{"Env":["PATH=/bin"]}}'
}

# The control.
reset
rc=0
engine || rc=$?
check "the control builds ($err)" '[ "$rc" -eq 0 ]'
check "the engine is taken out" 'cmp -s "$image/opt/out/llama-server" "$out/engine/llama-server"'
for t in flags key-names value-types; do
  check "$t is taken out" 'cmp -s "$src/engine/$t" "$out/engine/$t"'
done
check "nothing else is taken out" \
  '[ "$(cd "$out/engine" && LC_ALL=C ls -A | tr "\n" " ")" = \
     "flags key-names llama-server record record.previous value-types " ]'
check "the engine's build writes no lock" '[ ! -e "$out/images.lock" ]'
check "the record names the commit, the image and the engine's hash" \
  'grep -Fxq "engine $commit localhost/sallyport-test-engine@$digest" "$out/engine/record" &&
   grep -Fxq "output llama-server $(_sha "$out/engine/llama-server")" "$out/engine/record" &&
   grep -Eq "^context engine compile.sh [0-9a-f]{64}$" "$out/engine/record"'
check "the build ran once, from the engine's context" \
  '[ "$(grep -c " build .*/context/engine-" "$tmp/calls")" = 1 ]'
ctx="$(echo "$out/context/engine-"*)"
check "the engine's context holds its own files and no relay" \
  '[ "$(cd "$ctx" && LC_ALL=C ls | tr "\n" " ")" = \
     "Containerfile compile.sh engine-source tables.cpp " ]'

# An image of the same key is used again, and its outputs are read and compared all the same.
touch "$tmp/tag-there"
rc=0
engine || rc=$?
check "an image of the same key is used again ($err)" \
  '[ "$rc" -eq 0 ] && ! grep -q " build " "$tmp/calls"'
printf 'x\n' >>"$image/opt/out/flags"
refused "a used image's table that differs" "flags differs"

# Each copy of the engine's commit moved alone: refused before any podman call.
unmoved() {
  refused "$1" "$2"
  check "$1: no podman call" '[ ! -s "$tmp/calls" ]'
}
reset
printf '%s\n' "$(sed "s/$commit/$moved/" "$pins")" >"$pins"
unmoved "the pinned address at another commit" "ENGINE_COMMIT"
reset
printf 'pub const ENGINE_COMMIT: &str = "%s";\n' "$moved" >"$model"
unmoved "the constant at another commit" "ENGINE_COMMIT"
for t in flags key-names value-types; do
  reset
  printf '%s\n' "$(sed "1s/$commit/$moved/" "$src/engine/$t")" >"$src/engine/$t"
  unmoved "$t stamped with another commit" "$t"
done
# The constant is read strictly: none, two, or one written another way.
reset
: >"$model"
unmoved "no constant" "ENGINE_COMMIT"
reset
printf 'pub const ENGINE_COMMIT: &str = "%s";\n' "$commit" >>"$model"
unmoved "the constant twice" "ENGINE_COMMIT"
reset
printf 'const ENGINE_COMMIT: &str = "%s";\n' "$commit" >"$model"
unmoved "the constant in another form" "ENGINE_COMMIT"
# The pinned address: a branch, another repository, no such pin.
reset
printf '%s\n' "$(sed "s/$commit/master/" "$pins")" >"$pins"
unmoved "an address that names a branch" "engine-source"
reset
printf '%s\n' "$(sed "s/ggml-org/someone/" "$pins")" >"$pins"
unmoved "an address of another repository" "engine-source"
reset
printf '%s\n' "$(sed "s/^file engine-source/file engine-other/" "$pins")" >"$pins"
unmoved "no pinned source" "engine-source"

# One changed default, one changed name, one changed size: what the engine says is not what is
# committed.
for t in flags key-names value-types; do
  reset
  printf '%s\n' "$(sed '2s/$/1/' "$src/engine/$t")" >"$image/opt/out/$t"
  refused "$t changed in one line" "$t differs"
done
# The first line is compared like the others: the build step writes the commit it read there.
reset
printf '%s\n' "$(sed "1s/$commit/$moved/" "$src/engine/flags")" >"$image/opt/out/flags"
refused "a table the build stamped with another commit" "flags differs"
# What a table holds is shown as printable text only.
reset
printf '\033[2J\n' >>"$image/opt/out/flags"
refused "a table with a control byte" "flags differs"
check "the control byte is not repeated" '[[ "$err" != *$'"'\\033'"'* ]]'

# Each output is a plain file of the image, of a bounded size.
output() {
  reset
  eval "$2"
  refused "$1" "$3"
}
o="$image/opt/out"
output "an output that is a link" 'rm "$o/llama-server" && ln -s /bin/sh "$o/llama-server"' \
  "llama-server: a link at /opt/out/llama-server"
output "an output under a linked folder" 'mv "$o" "$image/real" && ln -s "$image/real" "$o"' \
  "a link at /opt/out"
output "an output that is a named pipe" 'rm "$o/key-names" && mkfifo "$o/key-names"' \
  "key-names: not a regular file"
output "an output that is a folder" 'rm "$o/flags" && mkdir "$o/flags"' \
  "flags: not a regular file"
output "an output that is not there" 'rm "$o/llama-server"' "llama-server: not a regular file"
output "a set-uid engine" 'chmod 4755 "$o/llama-server"' "llama-server: a set-id bit"
output "a set-gid engine" 'chmod 2755 "$o/llama-server"' "llama-server: a set-id bit"
output "an empty engine" ': >"$o/llama-server"' "llama-server: 0 bytes"
output "an engine over the bound" 'truncate -s $((ENGINE_FILE_MAX_BYTES + 1)) "$o/llama-server"' \
  "llama-server: $((ENGINE_FILE_MAX_BYTES + 1)) bytes"
reset
truncate -s "$ENGINE_FILE_MAX_BYTES" "$o/llama-server"
check "an engine at the bound is taken" 'engine'

# The image's mount is gone at the end; another image's is not ours.
reset
printf 'other /elsewhere\n' >"$tmp/mounted"
check "another image's mount passes" 'engine'
printf 'localhost/sallyport-test-engine %s\n' "$image" >"$tmp/mounted"
refused "a mount left behind" "an image mount remains"

# The compiler's base is judged before the build, and the Containerfile names it.
reset
set_base '{"config":{"OnBuild":["RUN true"]}}'
refused "a base with a trigger" "its config is refused"
check "a base with a trigger: nothing is built" '! grep -q " build " "$tmp/calls"'
# unbuilt <label> <text the error must hold>: refused before the build step.
unbuilt() {
  refused "$1" "$2"
  check "$1: nothing is built" '! grep -q " build " "$tmp/calls"'
}
reset
printf 'FROM registry.example/other:latest\n' >"$src/engine/Containerfile"
unbuilt "a base that is not pinned" "FROM must name a pinned base reference exactly"
# Pinned, but set for another image: the list decides which base the engine's build may name.
reset
printf 'base python registry.example/python@sha256:%s\n' "$(printf 'e%.0s' {1..64})" >>"$pins"
printf 'engine python\nworkspace compiler\n' >"$src/bases"
unbuilt "a base of another image" "the one of this image: registry.example/python@"
reset
printf 'workspace compiler\n' >"$src/bases"
unbuilt "an engine with no base set" "no base is set for the image 'engine'"
# Only the Containerfile check refuses this one, and only the search for the base the next.
reset
printf 'FROM %s\nRUN --network=none true\n' "$base" >"$src/engine/Containerfile"
unbuilt "a flag on a build step" "a flag on RUN"
reset
printf 'from %s\nRUN true\n' "$base" >"$src/engine/Containerfile"
unbuilt "a base line in another form" "no line is FROM"

# The context of an earlier run, changed since: judged by its bytes at use, not by its name.
for f in compile.sh engine-source; do
  reset
  engine
  printf 'x' >>"$ctx/$f"
  unbuilt "$f changed in the context" "$f in $ctx differs from its source or pin"
  chmod -R u+rwx "$ctx" && rm -r "$ctx"
done

# The images' build comes after the engine's: it retires the lock, never the record just written.
reset
engine
build_images "$pins" "$src" "$out" "$inputs" "$tmp/helper" /m "$tmp/no-shim" \
  'localhost/sallyport-test-{}' x- none >/dev/null 2>&1 || true
check "the images' build keeps the engine's record" \
  '[ ! -e "$out/images.lock" ] && [ -e "$out/engine/record" ]'

# A fetch retires the engine's record as it does the lock, so one that fails leaves none.
reset
engine
rc=0
err="$(fetch_inputs "$pins" "$out" "$tmp/no-state" "$tmp/helper" /bin/false 10 1 2>&1)" || rc=$?
check "a refused fetch leaves no record of the engine ($err)" \
  '[ "$rc" -ne 0 ] && [ ! -e "$out/engine/record" ] && [ -e "$out/engine/record.previous" ]'

reset
touch "$tmp/build-fails"
rc=0
engine || rc=$?
check "a build step that fails leaves no lock and no record" \
  '[ "$rc" -ne 0 ] && [ ! -e "$out/images.lock" ] && [ ! -e "$out/engine/record" ]'

# The committed files: the five copies of the commit agree.
check "the repository's copies of the engine's commit agree" \
  'read_pins "$root/images/pins" &&
   engine_commit "$root/images" "$root/crates/sally-core/src/model/mod.rs" >/dev/null'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_engine_test: ok"
