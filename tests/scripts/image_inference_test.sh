#!/usr/bin/env bash
# tests/scripts/image_inference_test.sh — the inference image's checks from outside
# (images/engine.sh, through build_images of images/build.sh, sourced) without podman: a stand-in
# helper answers the calls and a folder stands in for the built image. The control passes and
# writes a lock with the image and the engine's commit. Then each difference alone refuses the
# build and leaves no lock: one file, folder, link, mode or name more than images/inference/files
# lists; one variable more; one label more or the commit's missing or another; a program that
# needs a library or a loader, or that cannot be read; the engine at 0644; an engine that is not
# the one its record names, or was changed in the build context. The install refuses a lock that
# names the image without the commit, or the commit without the image. Runs via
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
digest="sha256:$(printf 'b%.0s' {1..64})"
name=localhost/sallyport-test-inference
src="$tmp/src"
out="$tmp/out"
image="$tmp/image"
pins="$tmp/pins"
path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# The smallest program readelf reads as static and position-independent, 152 bytes: an ELF header
# of type DYN, one program header for the dynamic section at 120, and that section: the flag that
# says position-independent (FLAGS_1, PIE) and the closing entry.
z4='\x00\x00\x00\x00'
z8="$z4$z4"
{
  printf "\x7fELF\x02\x01\x01\x00$z8"
  printf "\x03\x00\x3e\x00\x01\x00\x00\x00$z8\x40\x00\x00\x00$z4$z8$z4"
  printf '\x40\x00\x38\x00\x01\x00\x40\x00\x00\x00\x00\x00'
  printf "\x02\x00\x00\x00\x06\x00\x00\x00\x78\x00\x00\x00$z4\x78\x00\x00\x00$z4\x78\x00\x00\x00$z4"
  printf "\x20\x00\x00\x00$z4\x20\x00\x00\x00$z4\x08\x00\x00\x00$z4"
  printf "\xfb\xff\xff\x6f$z4\x00\x00\x00\x08$z4$z8$z8"
} >"$tmp/static"
check "the static program is whole" '[ "$(stat -c %s "$tmp/static")" = 152 ]'
nl=$'\n'

mkdir -p "$src/inference" "$out/engine" "$tmp/pbin"
mkdir -m 700 "$tmp/inputs"
printf '1\n' >"$src/contract"
printf 'PATH=/bin\n' >"$src/env"
cp "$root/images/bases" "$src/bases"
cp "$root/images/inference/"{Containerfile,env,libs} "$src/inference/"
# The committed list, with this user in place of the image's root.
sed "s/ 0:0 / $(id -u):$(id -g) /" "$root/images/inference/files" >"$src/inference/files"
: >"$pins"
: >"$tmp/mounted"

# The helper and the podman inside `unshare`, as in image_engine_test.sh. The image's environment
# and labels come from files; the build's arguments go to $tmp/build-argv.
cat >"$tmp/helper" <<EOF
#!/bin/sh
case "\$*" in
  "image exists "*) test -e '$tmp/tag-there' ;;
  "--default-mounts-file /m build "*) printf '%s\n' "\$@" >'$tmp/build-argv' ;;
  "image inspect --format {{.Digest}} $name:x-"*) echo '$digest' ;;
  "image inspect --format entrypoint="*) echo "entrypoint=null health=null volumes=0 user=65534:65534" ;;
  "image inspect --format {{json .Config.Env}} $name@$digest") cat '$tmp/env' ;;
  "image inspect --format {{json .Config.Labels}} $name@$digest") cat '$tmp/labels' ;;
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
  "image mount $name@$digest") echo '$image' ;;
  "image umount $name@$digest") ;;
  "image mount") cat '$tmp/mounted' ;;
  *) exit 98 ;;
esac
EOF
chmod 755 "$tmp/helper" "$tmp/pbin/podman"

# reset: the engine, its record and the image as the control has them.
reset() {
  chmod -R u+rwx "$image" 2>/dev/null || true
  rm -rf "$image" "$out/context"
  cp "$tmp/static" "$out/engine/llama-server"
  printf 'engine %s localhost/sallyport-engine@%s\noutput llama-server %s\n' "$commit" "$digest" \
    "$(_sha "$tmp/static")" >"$out/engine/record"
  mkdir -p "$image/usr/local/bin"
  cp "$tmp/static" "$image/usr/local/bin/llama-server"
  chmod 755 "$image/usr/local/bin/llama-server" "$image/usr/local/bin" "$image/usr/local" "$image/usr"
  chmod 555 "$image"
  printf '["PATH=%s"]\n' "$path" >"$tmp/env"
  printf '{"sallyport.contract":"1","sallyport.engine-commit":"%s"}\n' "$commit" >"$tmp/labels"
}
# inference: one build of the image over the stand-ins; its error in $err.
inference() {
  rm -f "$out/images.lock"
  err="$(build_images "$pins" "$src" "$out" "$tmp/inputs" "$tmp/helper" /m "$tmp/no-shim" \
    'localhost/sallyport-test-{}' x- inference 2>&1)"
}
# differs <label> <change> <text the error must hold>: the change alone refuses the build.
differs() {
  local rc=0
  reset
  chmod 755 "$image"
  eval "$2"
  chmod 555 "$image"
  inference || rc=$?
  check "$1: refused" '[ "$rc" -ne 0 ]'
  check "$1: the error names it ($err)" '[[ "$err" == *"'"$3"'"* ]]'
  check "$1: no lock" '[ ! -e "$out/images.lock" ]'
}

reset
rc=0
inference || rc=$?
check "the control builds ($err)" '[ "$rc" -eq 0 ]'
check "the lock names the image and the engine's commit" \
  '[ "$(cat "$out/images.lock")" = "inference=$name@$digest
engine_commit=$commit" ]'
check "the record holds the engine's own and the tool that read it" \
  'grep -Fxq "output llama-server $(_sha "$tmp/static")" "$out/images.fetched" &&
   grep -q "^tool /usr/bin/readelf " "$out/images.fetched"'
# With another sha256sum first on this shell's PATH, the record names both: the one that hashed the
# context, and the one that read the image.
mkdir "$tmp/first"
ln -s /usr/bin/sha256sum "$tmp/first/sha256sum"
rc=0
PATH="$tmp/first:$PATH" inference || rc=$?
check "the record names each sha256sum that ran ($err)" \
  '[ "$rc" -eq 0 ] && grep -q "^tool $tmp/first/sha256sum " "$out/images.fetched" &&
   grep -q "^tool /usr/bin/sha256sum " "$out/images.fetched"'
check "the build labels the image with the contract and the commit" \
  '[ "$(grep -A1 -x -e --label "$tmp/build-argv" | grep -v -x -e --label -e --)" = \
     "sallyport.contract=1
sallyport.engine-commit=$commit" ]'
ctx="$(echo "$out/context/inference-"*)"
check "the context holds the engine, 0755, and no relay" \
  '[ "$(cd "$ctx" && LC_ALL=C ls | tr "\n" " ")" = "Containerfile llama-server " ] &&
   [ "$(stat -c %a "$ctx/llama-server")" = 755 ]'
reset
check "the engine is 0755 in the context whatever the builder's umask" \
  '(umask 077 && inference) && [ "$(stat -c %a "$out/context/inference-"*/llama-server)" = 755 ]'

b="$image/usr/local/bin"
differs "one file more" ': >"$b/sh"' "/usr/local/bin/sh"
differs "one folder more under /run" 'mkdir -p "$image/run/sallyport"' "/run/sallyport"
differs "one file more under /models" 'mkdir "$image/models" && : >"$image/models/x"' "/models/x"
differs "one link more" 'ln -s llama-server "$b/ls"' "/usr/local/bin/ls -> llama-server"
differs "a name with a newline" ': >"$b/x${nl}y"' "/usr/local/bin/x?y"
differs "a folder with another mode" 'chmod 775 "$b"' "d 775"
differs "a set-uid file" ': >"$b/s" && chmod 4755 "$b/s"' "set-id entries"
esc=$'\033'
differs "a set-uid file with a control byte in its name" \
  ': >"$b/s$esc" && chmod 4755 "$b/s$esc"' "set-id entries"
check "the control byte is not repeated" '[[ "$err" != *"$esc"* ]]'
differs "the engine at 0644" 'chmod 644 "$b/llama-server"' \
  "no executable entry at /usr/local/bin/llama-server"
differs "no engine" 'rm "$b/llama-server"' "no executable entry at /usr/local/bin/llama-server"

differs "one variable more" 'printf "[\"PATH=%s\",\"X=1\"]\n" "$path" >"$tmp/env"' "environment"
differs "one label more" \
  'printf "{\"sallyport.contract\":\"1\",\"sallyport.engine-commit\":\"%s\",\"x\":\"1\"}\n" \
     "$commit" >"$tmp/labels"' "labels"
differs "no label of the commit" 'printf "{\"sallyport.contract\":\"1\"}\n" >"$tmp/labels"' "labels"
differs "another commit in the label" \
  'printf "{\"sallyport.contract\":\"1\",\"sallyport.engine-commit\":\"%040d\"}\n" 0 \
     >"$tmp/labels"' "labels"

# What the program needs, read by readelf from outside. The host's own shell is a dynamic program.
differs "a program that needs libraries" \
  'cp --remove-destination /bin/sh "$b/llama-server" && chmod 755 "$b/llama-server"' "libc.so"
# A static program as the committed lists want it, but not the one the engine's build recorded: a
# tag that another image holds, or a context changed while podman read it, would leave this.
differs "another static program in the image" 'printf x >>"$b/llama-server"' \
  "/usr/local/bin/llama-server in the image is not the file built into it"
# The same when the tag is already there and nothing is built: the image under it is judged too.
rm -f "$tmp/build-argv"
: >"$tmp/tag-there"
reset
rc=0
inference || rc=$?
check "an image found under its tag passes ($err)" '[ "$rc" -eq 0 ] && [ ! -e "$tmp/build-argv" ]'
differs "another static program in an image found under its tag" 'printf x >>"$b/llama-server"' \
  "/usr/local/bin/llama-server in the image is not the file built into it"
check "nothing was built for it" '[ ! -e "$tmp/build-argv" ]'
rm "$tmp/tag-there"
differs "a program that is no ELF file" 'printf "#!/bin/sh\n" >"$b/llama-server"' \
  "was not read as a position-independent program"
differs "a cut ELF file" 'head -c 100 "$tmp/static" >"$b/llama-server"' \
  "was not read as a position-independent program"
check "its error names the image and the path" \
  '[[ "$err" == *"images: inference: that was /usr/local/bin/llama-server"* ]]'

# The two checks after check_image, each alone: a mount of the image left behind refuses it.
reset
sha="$(_sha "$tmp/static")"
engine_path=/usr/local/bin/llama-server
alone() {
  "$1" "$tmp/helper" "${@:2}" 2>"$tmp/err"
}
paths_check=(check_engine_image "$name@$digest" "$src/inference" "$out/engine")
bytes_check=(launched_bytes inference "$name@$digest" "$engine_path=$sha")
check "the check of the paths passes" 'alone "${paths_check[@]}"'
check "the check of the bytes passes" 'alone "${bytes_check[@]}"'
printf '%s %s\n' "$name" "$image" >"$tmp/mounted"
check "a mount left by the check of the paths is refused" \
  '! alone "${paths_check[@]}" && grep -q "an image mount remains" "$tmp/err"'
check "a mount left by the check of the bytes is refused" \
  '! alone "${bytes_check[@]}" && grep -q "an image mount remains" "$tmp/err"'
: >"$tmp/mounted"
check "a check of no file's bytes is refused" \
  '! alone launched_bytes inference "$name@$digest" && grep -q "no file to compare" "$tmp/err"'
check "a file with no hash to compare is refused" \
  '! alone launched_bytes inference "$name@$digest" "$engine_path="'
check "a file that is not there is refused, as unread and not as different" \
  '! alone launched_bytes inference "$name@$digest" "/usr/local/bin/none=$sha" &&
   ! grep -q "is not the file built into it" "$tmp/err"'
# check_image refuses a link before this; here the comparison's own refusal is seen alone.
chmod 755 "$image"
mv "$image/usr/local/bin/llama-server" "$image/usr/local/bin/other"
ln -s other "$image/usr/local/bin/llama-server"
check "a link to the same bytes is refused by the check of the bytes" \
  '! alone "${bytes_check[@]}" && grep -q "a link at $engine_path" "$tmp/err"'
reset
# The files that are compared are the ones the walk looks for, by one list.
check "each image has its launched files" \
  '[ "$(for i in workspace harness inference; do _launched "$i"; done)" = \
     "sally-shim /opt/sallyport/sally-shim
sally-shim /opt/sallyport/sally-shim
harness /opt/sallyport/harness
llama-server $engine_path" ]'

# The engine that goes in is the one the engine's build recorded.
differs "an engine that is not its record's" 'printf x >>"$out/engine/llama-server"' \
  "no engine with its record"
differs "an engine without a record" 'rm "$out/engine/record"' "no engine with its record"
reset
inference
printf x >>"$ctx/llama-server"
rc=0
inference || rc=$?
check "an engine changed in the build context: refused ($err)" \
  '[ "$rc" -ne 0 ] && [[ "$err" == *"llama-server in $ctx differs from its source or pin"* ]]'

# elf_needs over readelf's own words: each entry by which a program names something to load.
needs() {
  printf '%s\n' "  Type:                              DYN (Position-Independent Executable file)" \
    "Dynamic section at offset 0x1000 contains 2 entries:" "$1" >"$tmp/elf"
  elf_needs "$tmp/elf"
}
check "a program that names nothing: none" \
  '[ "$(needs " 0x0000000000000000 (NULL)               0x0")" = none ]'
for tag in NEEDED RPATH RUNPATH AUXILIARY FILTER AUDIT DEPAUDIT; do
  check "a program with a $tag entry" \
    '[[ "$(needs " 0x000000000000000f ($tag)  Library: [/x]")" == *"($tag) Library: [/x]" ]]'
done
check "a program with a loader" \
  '[[ "$(needs "      [Requesting program interpreter: /lib/ld.so]")" == *"/lib/ld.so]" ]]'
check "a program with a loader's header alone" \
  '[[ "$(needs "  INTERP         0x000318 0x0000000000000318")" == *"INTERP 0x000318"* ]]'
# A tool that fails is no answer: `none` is what the committed list holds.
needed=" 0x0000000000000001 (NEEDED)  Shared library: [libx.so]"
check "a search that fails is refused" \
  '! (grep() { [[ "$*" != *NEEDED* ]] && command grep "$@" || return 2; } && needs "$needed") \
     2>/dev/null'
check "a rewrite that fails is refused" '! (tr() { return 1; } && needs "$needed") 2>/dev/null'
printf '%s\n' "  Type:                              EXEC (Executable file)" \
  "Dynamic section at offset 0x1000 contains 2 entries:" >"$tmp/elf"
check "a program that is not position-independent is refused" '! elf_needs "$tmp/elf" 2>/dev/null'
printf '%s\n' "  Type:                              DYN (Position-Independent Executable file)" \
  "There is no dynamic section in this file." >"$tmp/elf"
check "a program whose dynamic section was not read is refused" \
  '! elf_needs "$tmp/elf" 2>/dev/null'

# The install: the image and the engine's commit come together or not at all.
state="$tmp/state"
mkdir -m 700 "$state"
printf 'inference=localhost/sallyport-inference@%s\nengine_commit=%s\n' "$digest" "$commit" \
  >"$tmp/lock"
check "a lock with both is installed" 'install_lock "$tmp/lock" "$state" >/dev/null'
sed -n 1p "$tmp/lock" >"$tmp/lock-image"
sed -n 2p "$tmp/lock" >"$tmp/lock-commit"
for part in image commit; do
  rc=0
  err="$(install_lock "$tmp/lock-$part" "$state" 2>&1)" || rc=$?
  check "a lock with the $part alone is refused ($err)" \
    '[ "$rc" -ne 0 ] && [[ "$err" == *"inference and engine_commit"* ]]'
done
# The engine image for the graphics card stands only beside those two.
card="inference-gpu=localhost/sallyport-inference-gpu@$digest"
{ cat "$tmp/lock" && echo "$card"; } >"$tmp/lock-card"
check "a lock with the card's image beside both is installed" \
  'install_lock "$tmp/lock-card" "$state" >/dev/null && cmp -s "$tmp/lock-card" "$state/images.lock"'
echo "$card" >"$tmp/card-alone"
{ cat "$tmp/lock-image" && echo "$card"; } >"$tmp/card-image"
{ cat "$tmp/lock-commit" && echo "$card"; } >"$tmp/card-commit"
for part in alone image commit; do
  rc=0
  err="$(install_lock "$tmp/card-$part" "$state" 2>&1)" || rc=$?
  check "a lock with the card's image and not both others is refused: $part ($err)" \
    '[ "$rc" -ne 0 ] && [[ "$err" == *"come together"* || "$err" == *"stands beside"* ]]'
done
for pair in "inference-gpu inference" "inference inference-gpu"; do
  read -r key other <<<"$pair"
  { grep -v "^$key=" "$tmp/lock-card" && echo "$key=localhost/sallyport-$other@$digest"; } \
    >"$tmp/crossed"
  rc=0
  err="$(install_lock "$tmp/crossed" "$state" 2>&1)" || rc=$?
  check "$key with the image of $other is refused ($err)" \
    '[ "$rc" -ne 0 ] && [[ "$err" == *"$key names another image"* ]]'
done
check "a refused install leaves the installed lock" 'cmp -s "$tmp/lock-card" "$state/images.lock"'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_inference_test: ok"
