#!/usr/bin/env bash
# tests/scripts/image_card_image_test.sh — the finished engine image for the graphics card
# (build_images of images/build.sh, sourced) without podman: a stand-in helper answers the calls and
# folders stand in for the two inference images. The control builds the processor's image and then
# the card's and writes one lock with both and the one commit. Then each difference alone refuses
# the build and leaves no lock, although the processor's image had passed: a file, folder or link
# more, among them a shell, a file of the driver, the loader's preload and cache files and a config
# file of the engine; the engine, the loader or a library exchanged for another of the same name,
# mode and owner; an engine or a library that would load something else (image_inference_test.sh has
# the search paths); a program in a library's place and the other way round; a variable more;
# the card's label missing, wrong or on the processor's image; another commit in the card's record;
# a library that is not its record's. The card's image is never built alone. Runs via
# `make test-scripts`.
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
plain_digest="sha256:$(printf 'a%.0s' {1..64})"
card_digest="sha256:$(printf 'b%.0s' {1..64})"
prefix=localhost/sallyport-test
src="$tmp/src"
out="$tmp/out"
pins="$tmp/pins"
plain="$tmp/plain"
card="$tmp/card"
path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
libdir=lib/x86_64-linux-gnu

# elf <flags, 4 bytes as printf escapes> <file>: the smallest file readelf reads as a dynamic one
# that needs nothing, as in image_inference_test.sh. With the flag PIE it is a program, without it a
# shared library.
z4='\x00\x00\x00\x00'
z8="$z4$z4"
elf() {
  {
    printf "\x7fELF\x02\x01\x01\x00$z8"
    printf "\x03\x00\x3e\x00\x01\x00\x00\x00$z8\x40\x00\x00\x00$z4$z8$z4"
    printf '\x40\x00\x38\x00\x01\x00\x40\x00\x00\x00\x00\x00'
    printf "\x02\x00\x00\x00\x06\x00\x00\x00\x78\x00\x00\x00$z4\x78\x00\x00\x00$z4\x78\x00\x00\x00$z4"
    printf "\x20\x00\x00\x00$z4\x20\x00\x00\x00$z4\x08\x00\x00\x00$z4"
    # shellcheck disable=SC2059 # the flags are escapes
    printf "\xfb\xff\xff\x6f$z4$1$z4$z8$z8"
  } >"$2"
}
elf '\x00\x00\x00\x08' "$tmp/program"
elf '\x00\x00\x00\x00' "$tmp/library"

mkdir -p "$src/inference" "$src/inference-gpu" "$out/engine" "$out/engine-gpu" "$tmp/pbin"
mkdir -m 700 "$tmp/inputs"
printf '1\n' >"$src/contract"
printf 'PATH=/bin\n' >"$src/env"
cp "$root/images/bases" "$src/bases"
cp "$root/images/inference/"{Containerfile,env,libs} "$src/inference/"
cp "$root/images/inference-gpu/"{Containerfile,env} "$src/inference-gpu/"
# The committed lists of paths, with this user in place of the images' root. What the stand-ins
# would load is nothing, so that list is made here.
for i in inference inference-gpu; do
  sed "s/ 0:0 / $(id -u):$(id -g) /" "$root/images/$i/files" >"$src/$i/files"
done
_launched inference-gpu | while read -r _ p; do
  printf '%s: none\n' "$p"
done >"$src/inference-gpu/libs"
# Two inputs, one of them in both files; neither goes into the images that are built here.
mkdir "$src/engine" "$src/engine-gpu"
: >"$src/engine/Containerfile"
some="$(printf 'd%.0s' {1..64})"
printf 'file cmake https://files.example/cmake %s 5 engine\n' "$some" >"$pins"
printf 'file cmake https://files.example/cmake %s 5 engine-gpu\nfile cuda-nvcc %s %s 5 engine-gpu\n' \
  "$some" https://files.example/cuda-nvcc "$some" >"$pins-gpu"
# The two files of pins are compared in tests of their own.
card_pins_agree() { [ ! -e "$tmp/pins-differ" ] || { echo "the pins disagree" >&2 && return 1; }; }

cat >"$tmp/helper" <<EOF
#!/bin/sh
case "\$*" in
  "image exists "*) exit 1 ;;
  "--default-mounts-file /m build "*) ;;
  "image inspect --format {{.Digest}} $prefix-inference:x-"*) echo '$plain_digest' ;;
  "image inspect --format {{.Digest}} $prefix-inference-gpu:x-"*) echo '$card_digest' ;;
  "image inspect --format entrypoint="*) echo "entrypoint=null health=null volumes=0 user=65534:65534" ;;
  "image inspect --format {{json .Config.Env}} $prefix-inference@$plain_digest") cat '$tmp/plain-env' ;;
  "image inspect --format {{json .Config.Env}} $prefix-inference-gpu@$card_digest") cat '$tmp/card-env' ;;
  "image inspect --format {{json .Config.Labels}} $prefix-inference@$plain_digest") cat '$tmp/plain-labels' ;;
  "image inspect --format {{json .Config.Labels}} $prefix-inference-gpu@$card_digest") cat '$tmp/card-labels' ;;
  "unshare /bin/sh -c readlink "*) echo /usr/bin/podman ;;
  "version --format "*) echo 4.9.3 ;;
  "unshare "*info*) printf '1.33.7\n/usr/bin/crun\ncrun version 1.30\n' ;;
  "unshare "*) shift; PATH='$tmp/pbin:/usr/bin:/bin' exec "\$@" ;;
  *) exit 99 ;;
esac
EOF
cat >"$tmp/pbin/podman" <<EOF
#!/bin/sh
case "\$*" in
  "image mount $prefix-inference@$plain_digest") echo '$plain' ;;
  "image mount $prefix-inference-gpu@$card_digest") echo '$card' ;;
  "image umount "*) ;;
  "image mount") ;;
  *) exit 98 ;;
esac
EOF
chmod 755 "$tmp/helper" "$tmp/pbin/podman"

# reset: both engines, their records and both images as the control has them.
reset() {
  chmod -R u+rwx "$plain" "$card" 2>/dev/null || true
  rm -rf "$plain" "$card" "$out/context" "$tmp/pins-differ"
  : >"$src/engine-gpu/Containerfile"
  cp "$tmp/program" "$out/engine/llama-server"
  cp "$tmp/program" "$out/engine-gpu/llama-server"
  # Bytes after the end of what readelf reads: each file of the card's has its own.
  printf 'card' >>"$out/engine-gpu/llama-server"
  local f p
  for f in "${CARD_LIBS[@]}"; do
    { cat "$tmp/library" && printf '%s' "$f"; } >"$out/engine-gpu/$f"
  done
  printf 'engine %s %s-engine@%s\noutput llama-server %s\n' "$commit" "$prefix" "$plain_digest" \
    "$(_sha "$out/engine/llama-server")" >"$out/engine/record"
  {
    printf 'engine %s %s-engine-gpu@%s\n' "$commit" "$prefix" "$card_digest"
    for f in llama-server "${CARD_LIBS[@]}"; do
      printf 'output %s %s\n' "$f" "$(_sha "$out/engine-gpu/$f")"
    done
  } >"$out/engine-gpu/record"
  mkdir -p "$plain/usr/local/bin" "$card"
  cp "$out/engine/llama-server" "$plain/usr/local/bin/"
  while read -r f p; do
    mkdir -p "$card${p%/*}"
    cp "$out/engine-gpu/$f" "$card$p"
  done < <(_launched inference-gpu)
  chmod -R 755 "$plain" "$card"
  chmod 555 "$plain" "$card"
  printf '["PATH=%s"]\n' "$path" >"$tmp/plain-env"
  printf '["PATH=%s","LD_LIBRARY_PATH=/usr/lib/wsl/lib"]\n' "$path" >"$tmp/card-env"
  labels plain
  labels card '"sallyport.engine-kind":"card"'
}
# labels <image> [<one more, as JSON>]: the contract's and the commit's, and that one.
labels() {
  printf '{"sallyport.contract":"1","sallyport.engine-commit":"%s"%s}\n' "$commit" \
    "${2:+,$2}" >"$tmp/$1-labels"
}
# images [<image>...]: one build; its error in $err.
images() {
  printf 'planted\n' >"$out/images.lock"
  err="$(build_images "$pins" "$src" "$out" "$tmp/inputs" "$tmp/helper" /m "$tmp/no-shim" \
    "$prefix-{}" x- "$@" 2>&1)"
}
# differs <label> <change> <text the error must hold>
differs() {
  local rc=0
  reset
  chmod 755 "$plain" "$card"
  eval "$2"
  chmod 555 "$plain" "$card"
  images inference inference-gpu || rc=$?
  check "$1: refused" '[ "$rc" -ne 0 ]'
  check "$1: the error names it ($err)" '[[ "$err" == *"'"$3"'"* ]]'
  check "$1: no lock" '[ ! -e "$out/images.lock" ]'
}

reset
rc=0
images inference inference-gpu || rc=$?
check "the control builds ($err)" '[ "$rc" -eq 0 ]'
check "one lock names both images and the one commit" \
  '[ "$(cat "$out/images.lock")" = "inference=$prefix-inference@$plain_digest
engine_commit=$commit
inference-gpu=$prefix-inference-gpu@$card_digest" ]'
check "the record holds the hash of the engine, the loader and every library" \
  '[ "$(grep -c "^context inference-gpu " "$out/images.fetched")" = $((2 + ${#CARD_LIBS[@]})) ] &&
   (for f in llama-server "${CARD_LIBS[@]}"; do
     grep -Fxq "output $f $(_sha "$out/engine-gpu/$f")" "$out/images.fetched" || exit 1
   done)'
check "the record names each input once, the card's too: $(grep '^file ' "$out/images.fetched")" \
  '[ "$(grep "^file " "$out/images.fetched")" = "file cmake $some https://files.example/cmake
file cuda-nvcc $some https://files.example/cuda-nvcc" ]'
rc=0
images inference || rc=$?
check "the processor's image alone builds, and neither lock nor record names the card's ($err)" \
  '[ "$rc" -eq 0 ] && ! grep -q "gpu\|cuda" "$out/images.lock" "$out/images.fetched"'
# Each image's key goes by its own file of pins. keys: the two contexts' folders after a build from
# nothing, the processor's first; a folder's name ends in the key.
keys() {
  reset
  images inference inference-gpu || return 1
  (cd "$out/context" && echo inference-*)
}
before="$(keys)" || true
check "two contexts, one for each image: $before" \
  '[[ "$before" =~ ^inference-[0-9a-f]+\ inference-gpu-[0-9a-f]+$ ]]'
for file in "$pins-gpu" "$pins"; do
  cp "$file" "$tmp/kept"
  printf '# another line\n' >>"$file"
  after="$(keys)" || true
  cp "$tmp/kept" "$file"
  if [ "$file" = "$pins" ]; then
    check "a line in images/pins changes the processor's key alone: $before, $after" \
      '[ "${after% *}" != "${before% *}" ] && [ "${after#* }" = "${before#* }" ]'
  else
    check "a line in images/pins-gpu changes the card's key alone: $before, $after" \
      '[ "${after% *}" = "${before% *}" ] && [ "${after#* }" != "${before#* }" ]'
  fi
done
reset
# The hashes that the context's own check gave are what is compared, not the files once more.
held="$(for f in llama-server "${CARD_LIBS[@]}"; do echo "$f $(_sha "$out/engine-gpu/$f")"; done)"
check "the control: the hashes of the record pass" \
  '[ "$(card_built "$out" "$held" "$commit")" = "$commit" ]'
for f in llama-server "${CARD_LIBS[@]}"; do
  check "another hash of $f is refused" \
    '! card_built "$out" "$(sed "s/^$f .*/$f $some/" <<<"$held")" "$commit" >/dev/null 2>&1'
  check "no hash of $f is refused" \
    '! card_built "$out" "$(grep -v "^$f " <<<"$held")" "$commit" >/dev/null 2>&1'
done
rc=0
images inference-gpu || rc=$?
check "the card's image alone is refused ($err)" \
  '[ "$rc" -ne 0 ] && [[ "$err" == *"beside the processor"* ]] && [ ! -e "$out/images.lock" ]'

# What the image may not hold.
for f in bin/sh usr/lib/wsl/lib/libcuda.so.1 etc/ld.so.preload etc/ld.so.cache etc/llama.ini \
  "$libdir/libcuda.so.1" "$libdir/libstdc++.so.6"; do
  differs "the file $f" 'mkdir -p "$card/${f%/*}" && : >"$card/$f"' "/$f"
done
differs "an empty folder for models" 'mkdir "$card/models"' "/models"
differs "a link beside the engine" 'ln -s llama-server "$card/usr/local/bin/sh"' "sh -> llama-server"
differs "the same in the processor's image" 'mkdir "$plain/bin" && : >"$plain/bin/sh"' "/bin/sh"

# Another file of the same name, mode and owner that readelf reads the same way.
_launched inference-gpu >"$tmp/launched"
while read -r f p; do
  differs "$f exchanged" 'printf x >>"$card$p"' "$p in the image is not the file built into it"
  # The one in the engine's folder is not what its build recorded.
  differs "$f that is not its record's" 'printf x >>"$out/engine-gpu/$f"' "with its record"
  differs "$f missing" 'rm "$card$p"' "$p"
done <"$tmp/launched"

# What a program would load: the host's shell needs a library and names a loader.
differs "an engine that would load something else" \
  'cp /bin/sh "$out/engine-gpu/llama-server" && cp /bin/sh "$card/usr/local/bin/llama-server" &&
   sed -i "s/^output llama-server .*/output llama-server $(_sha /bin/sh)/" "$out/engine-gpu/record"' \
  "libs differs"
differs "a library in the engine's place" \
  'cp "$tmp/library" "$out/engine-gpu/llama-server" &&
   cp "$tmp/library" "$card/usr/local/bin/llama-server" &&
   sed -i "s/^output llama-server .*/output llama-server $(_sha "$tmp/library")/" \
     "$out/engine-gpu/record"' "was not read as a position-independent program"
# The same for each library: the host's own maths library needs others, and a program is none.
as_library() {
  cp "$1" "$out/engine-gpu/$f" && cp "$1" "$card$p" &&
    sed -i "s/^output $f .*/output $f $(_sha "$1")/" "$out/engine-gpu/record"
}
while read -r f p; do
  [ "$f" != llama-server ] || continue
  differs "$f that would load something else" \
    'as_library "$(readlink -f /lib/x86_64-linux-gnu/libm.so.6)"' "libs differs"
  check "the difference names $p" '[[ "$err" == *"$p: "*"NEEDED"* ]]'
  differs "a program in the place of $f" 'as_library "$tmp/program"' "that was $p"
done <"$tmp/launched"
differs "an input for an image with no build step" 'rm "$src/engine-gpu/Containerfile"' \
  "which has no Containerfile"

# Variables and labels.
differs "one variable more" \
  'printf "[\"PATH=%s\",\"LD_LIBRARY_PATH=/usr/lib/wsl/lib\",\"LD_PRELOAD=/x\"]\n" "$path" \
     >"$tmp/card-env"' "environment"
differs "no library path" 'cp "$tmp/plain-env" "$tmp/card-env"' "environment"
differs "a library path on the processor's image" 'cp "$tmp/card-env" "$tmp/plain-env"' "environment"
differs "no label of the kind" 'labels card' "labels"
differs "another kind" 'labels card "\"sallyport.engine-kind\":\"cpu\""' "labels"
differs "the kind on the processor's image" 'labels plain "\"sallyport.engine-kind\":\"card\""' "labels"

# One commit for both engines.
differs "a card's engine of another commit" \
  'sed -i "s/^engine $commit /engine $moved /" "$out/engine-gpu/record" &&
   sed -i "s/$commit/$moved/" "$tmp/card-labels"' "one engine commit"
differs "no record of the card's engine" 'rm "$out/engine-gpu/record"' "with its record"
differs "pins that disagree" ': >"$tmp/pins-differ"' "the pins disagree"

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_image_test: ok"
