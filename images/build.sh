#!/usr/bin/env bash
# images/build.sh [all|fetch|build|install]: the image build behind `make images` (all) and
# `make images-install` (install). Run as a script, or sourced for its functions (the tests); every
# seam is a function argument that main wires once, never a variable read from the environment
# (env_state_dir, which main calls, is its one read of XDG_DATA_HOME and HOME).
#
# Every podman call runs through the build helper (crates/sallyd/examples/build_podman.rs):
# sallyd's own hermetic podman setup, in a state directory of this checkout (never sallyd's),
# with the storage roots read and judged first and the private state re-checked around each call.
# Built images go to the user's image store, the one sallyd's launches read: the store of this
# shell's XDG_DATA_HOME (else HOME/.local/share), as sallyd derives its own. A sallyd started
# with another XDG_DATA_HOME (a service unit, say) reads another store and another images.lock:
# run the build and the install with the same environment as sallyd.
#
# fetch    Has the network. Pulls each base image of images/pins by digest (with an auth file of
#          its own holding no credential) and compares the digest the store reports; downloads
#          each pinned file with images/fetch.sh. Runs nothing it fetched.
# build    No network. First, for each pinned base: reads its raw config (the blob whose sha256
#          is the image ID, from `save`) and refuses an ONBUILD trigger in it, which would run as
#          a step of the build that the Containerfile check never sees. Then for each image: assembles a build context from its images/<image> files,
#          the static shim and the fetched files only; checks the whole context at use (exactly
#          the named regular files, each mode and each byte, fetched files against the pins);
#          runs images/check-containerfile.sh on the context's Containerfile; builds with
#          --network=none --pull=never; then checks the image without running it: its config,
#          and from outside under `podman unshare` no set-uid or set-gid entry (files and
#          directories), no file capability, the entry (and in the harness image its command) in
#          place, no mount left behind. Only when
#          every image passes does it write images.lock and, beside it, images.fetched.
# install  Copies a checked images.lock into sallyd's state directory (separate from build).
#
# Output: target/images/. No recursive delete here; fetch and the install unlink only their own
# temporary file. Each context goes into a directory named by its
# inputs' key (bytes and modes) and is reused only when identical; a differing one is refused by
# name. Contexts and the helper's state accumulate under target/images; clear it by hand.
# Tags are named by the same key and never moved or removed.

IMAGES_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/lib.sh
source "$IMAGES_SRC/lib.sh"
# shellcheck source=images/fetch.sh
source "$IMAGES_SRC/fetch.sh"

# The entry the launch argv runs, the relay, in every image (crates/sallyd/src/sandbox/argv.rs
# SHIM; a test compares them).
ENTRY=/opt/sallyport/sally-shim
# The harness image's command, the relay's child in run mode (argv.rs HARNESS_COMMAND; the same
# test). Only the harness image carries it.
HARNESS_COMMAND=/opt/sallyport/harness
# The user every image declares (the launch sets the session's own with --user).
IMAGE_USER=65534:65534
# The keys of images.lock and the form of each value.
LOCK_DIGEST_RE='^(workspace|harness|inference)=localhost/sallyport-(workspace|harness|inference)@sha256:[0-9a-f]{64}$'
LOCK_COMMIT_RE='^engine_commit=[0-9a-f]{40}$'
# The most bytes a base image's config may hold (the pinned python base's: about 6 KiB).
BASE_CONFIG_MAX_BYTES=1048576
# Reads a base image's config (argv[1]) and prints `clean` when it is one JSON object with no
# key, at any depth, whose lower case is `onbuild`, whatever its value. Every key is judged as
# decoded (escapes resolved) and every duplicate is seen, so a later or escaped copy cannot hide
# a trigger. Any exception refuses: nothing is printed.
# shellcheck disable=SC2016 # Python source
BASE_CONFIG_PY='
import json, sys

def pairs(items):
    for key, _ in items:
        if key.lower() == "onbuild":
            raise ValueError("an onbuild key: " + repr(key))
    return dict(items)

with open(sys.argv[1], "rb") as f:
    value = json.loads(f.read(), object_pairs_hook=pairs)
if not isinstance(value, dict):
    raise ValueError("the config is not one object")
print("clean")
'

# sha256 of one file, hex only.
_sha() {
  local s
  s="$(sha256sum -- "$1")" || return 1
  printf '%s' "${s%% *}"
}

# fetch_inputs <pins> <out> <helper> <curl> <max bytes> <timeout s>
fetch_inputs() (
  set -euo pipefail
  local pins="$1" out="$2" helper="$3" curl="$4" max="$5" timeout="$6" i ref got
  read_pins "$pins" || exit 1
  mkdir -p "$out/fetched" || exit 1
  printf '{}\n' >"$out/auth.json" || exit 1
  chmod 600 "$out/auth.json" || exit 1
  for i in "${!PIN_BASE_REFS[@]}"; do
    ref="${PIN_BASE_REFS[$i]}"
    "$helper" pull -q --authfile "$out/auth.json" "$ref" >/dev/null || exit 1
    got="$("$helper" image inspect --format '{{.Digest}}' "$ref")" || exit 1
    if [[ "$got" != "${ref##*@}" ]]; then
      echo "images: ${PIN_BASE_NAMES[$i]}: the store reports $got for $ref" >&2
      exit 1
    fi
  done
  for i in "${!PIN_FILE_NAMES[@]}"; do
    fetch_file "$curl" "$max" "$timeout" "${PIN_FILE_NAMES[$i]}" "${PIN_FILE_URLS[$i]}" \
      "${PIN_FILE_SHAS[$i]}" "${PIN_FILE_BYTES[$i]}" "$out/fetched" || exit 1
  done
)

# _has_command <image>: whether the image carries a command for the relay to run, at
# HARNESS_COMMAND: the harness image alone. The context and the walk both ask here.
_has_command() {
  [[ "$1" == harness ]]
}

# _sources <src> <image> <shim> <out>: "name mode source" lines, what the context holds and
# nothing else. Needs read_pins to have run.
_sources() {
  local src="$1" img="$2" shim="$3" out="$4" i
  printf 'Containerfile 644 %s\n' "$src/$img/Containerfile"
  printf 'sally-shim 755 %s\n' "$shim"
  if _has_command "$img"; then
    printf 'harness 755 %s\n' "$src/$img/harness"
  fi
  for i in "${!PIN_FILE_NAMES[@]}"; do
    printf '%s 644 %s\n' "${PIN_FILE_NAMES[$i]}" "$out/fetched/${PIN_FILE_NAMES[$i]}"
  done
}

# _want_sha <name> <source>: the bytes a context file must hold: the pinned hash for a fetched
# file, else its source's.
_want_sha() {
  local i
  for i in "${!PIN_FILE_NAMES[@]}"; do
    if [[ "${PIN_FILE_NAMES[$i]}" == "$1" ]]; then
      printf '%s' "${PIN_FILE_SHAS[$i]}"
      return 0
    fi
  done
  _sha "$2"
}

# context_at_use <pins> <src> <image> <shim> <out> <context>: the context holds exactly the
# named entries, each a regular file with its mode and bytes. Checked just before the build.
context_at_use() (
  set -euo pipefail
  local pins="$1" src="$2" img="$3" shim="$4" out="$5" ctx="$6" name mode file want got
  read_pins "$pins" || exit 1
  want="$(_sources "$src" "$img" "$shim" "$out" | while read -r name mode file; do
    printf '%s f %s\n' "$name" "$mode"
  done | LC_ALL=C sort)" || exit 1
  got="$(find "$ctx" -mindepth 1 -printf '%P %y %m\n' | LC_ALL=C sort)" || exit 1
  if [[ "$got" != "$want" ]]; then
    echo "images: $img: $ctx does not hold exactly its named files:" >&2
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") >&2 || true
    exit 1
  fi
  while read -r name mode file; do
    if [[ "$(_sha "$ctx/$name")" != "$(_want_sha "$name" "$file")" ]]; then
      echo "images: $img: $name in $ctx differs from its source or pin" >&2
      exit 1
    fi
  done < <(_sources "$src" "$img" "$shim" "$out")
)

# assemble <pins> <src> <image> <shim> <out>: prints "<context> <key>". The key covers each
# input's name, mode and bytes and the pins file. A new context is made in a temporary directory
# and renamed into place; an existing one is left as it is (context_at_use judges it).
assemble() (
  set -euo pipefail
  local pins="$1" src="$2" img="$3" shim="$4" out="$5" name mode file key=() k ctx tmp
  read_pins "$pins" || exit 1
  while read -r name mode file; do
    if [[ ! -f "$file" || -L "$file" ]]; then
      echo "images: $img: $name: not a regular file ($file)" >&2
      exit 1
    fi
    if [[ "$(_sha "$file")" != "$(_want_sha "$name" "$file")" ]]; then
      echo "images: $img: $name differs from images/pins" >&2
      exit 1
    fi
    key+=("$name $mode $(_want_sha "$name" "$file")") || exit 1
  done < <(_sources "$src" "$img" "$shim" "$out")
  k="$(printf '%s\n' "${key[@]}" "$(_sha "$pins")" | sha256sum)" || exit 1
  k="${k:0:16}"
  ctx="$out/context/$img-$k"
  if [[ ! -e "$ctx" && ! -L "$ctx" ]]; then
    mkdir -p "$out/context" || exit 1
    tmp="$(mktemp -d "$out/context/.$img-$k.XXXXXX")" || exit 1
    while read -r name mode file; do
      cp -- "$file" "$tmp/$name" || exit 1
      chmod "$mode" "$tmp/$name" || exit 1
    done < <(_sources "$src" "$img" "$shim" "$out")
    chmod 755 "$tmp" || exit 1
    mv -T -- "$tmp" "$ctx" || exit 1
  fi
  printf '%s %s\n' "$ctx" "$k"
)

# base_config_ok <config file> <image ID>: the file is at most BASE_CONFIG_MAX_BYTES, hashes to
# the ID, and BASE_CONFIG_PY prints `clean` for it (/usr/bin/python3 -I, cleared environment).
base_config_ok() (
  set -euo pipefail
  local file="$1" id="$2" size verdict
  if [[ ! -f "$file" || -L "$file" ]]; then
    echo "images: base config $file: not a regular file" >&2
    exit 1
  fi
  size="$(stat -c %s -- "$file")" || exit 1
  if ((size > BASE_CONFIG_MAX_BYTES)); then
    echo "images: base config $file: over $BASE_CONFIG_MAX_BYTES bytes" >&2
    exit 1
  fi
  if [[ "$(_sha "$file")" != "$id" ]]; then
    echo "images: base config $file: does not hash to its image ID $id" >&2
    exit 1
  fi
  verdict="$(env -i /usr/bin/python3 -I -c "$BASE_CONFIG_PY" "$file")" || verdict=""
  if [[ "$verdict" != clean ]]; then
    echo "images: base config $file: refused (an ONBUILD trigger, or not one JSON object)" >&2
    exit 1
  fi
)

# check_base <helper> <out> <name> <ref>: the pinned base's raw config holds no ONBUILD trigger.
# `image inspect` does not show one (docs/dev/PROBE_NOTES.md), so the config blob is taken from
# `save` once, into <out>/base-config/<image ID>.json (a temporary file renamed into place), and
# judged by base_config_ok.
check_base() (
  set -euo pipefail
  local helper="$1" out="$2" name="$3" ref="$4" id dir tmp rc=0
  if [[ ! -x /usr/bin/python3 ]]; then
    echo "images: the base check needs /usr/bin/python3" >&2
    exit 1
  fi
  id="$("$helper" image inspect --format '{{.Id}}' "$ref")" || exit 1
  if [[ ! "$id" =~ ^[0-9a-f]{64}$ ]]; then
    echo "images: base $name: image ID '$id'" >&2
    exit 1
  fi
  dir="$out/base-config"
  mkdir -p "$dir" || exit 1
  tmp="$(mktemp "$dir/.$id.XXXXXX")" || exit 1
  "$helper" save --format docker-archive "$ref" | tar -xOf - "$id.json" |
    head -c "$((BASE_CONFIG_MAX_BYTES + 1))" >"$tmp" || rc=$?
  mv -f -T -- "$tmp" "$dir/$id.json" || exit 1
  if [[ "$rc" -ne 0 && "$(stat -c %s -- "$dir/$id.json")" -le "$BASE_CONFIG_MAX_BYTES" ]]; then
    echo "images: base $name: its config could not be read from save" >&2
    exit 1
  fi
  if ! base_config_ok "$dir/$id.json" "$id"; then
    echo "images: base $name ($ref): its config is refused" >&2
    exit 1
  fi
)

# check_image <helper> <image> <ref>: the image's config, then its files from outside, running
# nothing from it. The walk mounts the image under `podman unshare`, unmounts it on exit, and
# then confirms its mount point is no longer listed (another image's mount is not its own).
check_image() (
  set -euo pipefail
  local helper="$1" img="$2" ref="$3" cfg want left mounted line
  # RT-SUP-05's image facts: no entrypoint, no health check, no volume, the non-root user.
  cfg="$("$helper" image inspect --format \
    'entrypoint={{json .Config.Entrypoint}} health={{json .Config.Healthcheck}} volumes={{len .Config.Volumes}} user={{.Config.User}}' \
    "$ref")" || exit 1
  want="entrypoint=null health=null volumes=0 user=$IMAGE_USER"
  if [[ "$cfg" != "$want" ]]; then
    echo "images: $img: config: $cfg (want $want)" >&2
    exit 1
  fi
  if [[ ! -x /usr/bin/find || ! -x /usr/sbin/getcap ]]; then
    echo "images: the walk needs /usr/bin/find and /usr/sbin/getcap" >&2
    exit 1
  fi
  # The paths the launch runs: the relay in every image, and the harness command in the harness
  # image.
  local paths=("$ENTRY")
  if _has_command "$img"; then
    paths+=("$HARNESS_COMMAND")
  fi
  # The walk prints the image's mount point, its one line on stdout.
  # shellcheck disable=SC2016 # expanded by the shell inside podman unshare
  if ! mounted="$("$helper" unshare /bin/sh -c '
    set -eu
    r="$1"
    shift
    m="$(podman image mount "$r")"
    trap "podman image umount \"$r\" >/dev/null" EXIT
    printf "%s\n" "$m"
    # For each path the launch runs: no link on any component, since from outside an absolute
    # link would be followed onto the host. Then an executable regular file.
    for e in "$@"; do
      p="$m"
      rest="${e#/}"
      while [ -n "$rest" ]; do
        c="${rest%%/*}"
        p="$p/$c"
        if [ "$rest" = "$c" ]; then rest=""; else rest="${rest#*/}"; fi
        [ ! -L "$p" ] || { echo "no executable entry at $e: a link at ${p#"$m"}" >&2; exit 1; }
      done
      [ -f "$m$e" ] && [ -x "$m$e" ] || { echo "no executable entry at $e" >&2; exit 1; }
    done
    # RT-FS-08, the image clause: no set-uid or set-gid entry, files and directories.
    s="$(/usr/bin/find "$m" -xdev -perm /6000 -printf "%M /%P\n")"
    [ -z "$s" ] || { echo "set-id entries: $s" >&2; exit 1; }
    # `getcap -r` skips a directory it cannot read and exits 0; find fails on one, and getcap
    # reports a file it cannot read on stdout. So find drives it, and any output fails.
    c="$(/usr/bin/find "$m" -xdev -type f -exec /usr/sbin/getcap {} + 2>&1)"
    [ -z "$c" ] || { echo "file capabilities, or files getcap could not read: $c" >&2; exit 1; }
  ' sh "$ref" "${paths[@]}")"; then
    echo "images: $img: the walk from outside failed" >&2
    exit 1
  fi
  if [[ "$mounted" != /* || "$mounted" == *$'\n'* ]]; then
    echo "images: $img: the walk named no mount point: $mounted" >&2
    exit 1
  fi
  # Only this image's mount point counts: another image's (a parallel build's walk) is not ours.
  # A mount point is the image's top layer's, so a parallel walk of an image sharing that layer
  # still fails this check (fail-closed). Each listed line ends with a space and its mount
  # point; matched literally.
  left="$("$helper" unshare podman image mount)" || exit 1
  while IFS= read -r line; do
    if [[ "$line" == *" $mounted" ]]; then
      echo "images: $img: an image mount remains: $mounted" >&2
      exit 1
    fi
  done <<<"$left"
)

# build_context <helper> <mounts file> <context> <tag>: the one podman build of the chain, with
# the helper's empty mounts file as the global --default-mounts-file. --network=none: no step
# reaches a network; --pull=never: a FROM not in the store fails, nothing is pulled.
build_context() {
  "$1" --default-mounts-file "$2" build --pull=never --network=none --no-cache --layers=false \
    --timestamp 0 -q -f "$3/Containerfile" -t "$4" "$3" >/dev/null
}

# build_images <pins> <src> <out> <helper> <mounts file> <shim> <repo> <tag prefix> <image>...:
# builds each image as <repo>:<tag prefix><key> (<repo> with {} replaced by the image's name),
# with the helper's empty mounts file as the global --default-mounts-file, checks it, and only
# when every image passes writes <out>/images.lock (one <image>=<repo>@<digest> line each) and
# <out>/images.fetched.
build_images() (
  set -euo pipefail
  local pins="$1" src="$2" out="$3" helper="$4" mounts="$5" shim="$6" repo="$7" prefix="$8"
  shift 8
  local img line ctx key name tag digest lock=() fetched=() i
  # Every step's failure is checked explicitly: a caller's `||` turns off `set -e` in here.
  read_pins "$pins" || exit 1
  # Every pinned base, before anything is assembled, on every call.
  for i in "${!PIN_BASE_REFS[@]}"; do
    check_base "$helper" "$out" "${PIN_BASE_NAMES[$i]}" "${PIN_BASE_REFS[$i]}" || exit 1
  done
  for img in "$@"; do
    line="$(assemble "$pins" "$src" "$img" "$shim" "$out")" || exit 1
    read -r ctx key <<<"$line"
    context_at_use "$pins" "$src" "$img" "$shim" "$out" "$ctx" || exit 1
    bash "$IMAGES_SRC/check-containerfile.sh" "$ctx/Containerfile" "$pins" || exit 1
    name="${repo//\{\}/$img}"
    tag="$name:$prefix$key"
    if ! "$helper" image exists "$tag"; then
      build_context "$helper" "$mounts" "$ctx" "$tag" || exit 1
    fi
    # The digest first, then every check by it: the image checked is the image locked.
    digest="$("$helper" image inspect --format '{{.Digest}}' "$tag")" || exit 1
    if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      echo "images: $img: digest '$digest'" >&2
      exit 1
    fi
    check_image "$helper" "$img" "$name@$digest" || exit 1
    lock+=("$img=$name@$digest")
  done
  for i in "${!PIN_BASE_REFS[@]}"; do
    fetched+=("base ${PIN_BASE_NAMES[$i]} ${PIN_BASE_REFS[$i]}")
  done
  for i in "${!PIN_FILE_NAMES[@]}"; do
    fetched+=("file ${PIN_FILE_NAMES[$i]} ${PIN_FILE_SHAS[$i]} ${PIN_FILE_URLS[$i]}")
  done
  printf '%s\n' "${fetched[@]}" >"$out/images.fetched.tmp" || exit 1
  printf '%s\n' "${lock[@]}" >"$out/images.lock.tmp" || exit 1
  mv -f -T -- "$out/images.fetched.tmp" "$out/images.fetched" || exit 1
  mv -f -T -- "$out/images.lock.tmp" "$out/images.lock" || exit 1
)

# state_dir <XDG_DATA_HOME value> <HOME value>: sallyd's state directory as
# sally_core::paths::Paths::state() derives it (a test compares them): the data home (an absolute
# XDG_DATA_HOME, else HOME/.local/share) joined with sallyport. HOME not absolute refuses.
state_dir() {
  local data="$1" home="$2"
  if [[ "$home" != /* ]]; then
    echo "images: HOME is not an absolute path" >&2
    return 1
  fi
  if [[ "$data" != /* ]]; then
    data="$home/.local/share"
  fi
  printf '%s/sallyport' "$data"
}

# env_state_dir: state_dir over this process's XDG_DATA_HOME and HOME. main's one read of the
# environment, wired here so a test can hold its order.
env_state_dir() {
  state_dir "${XDG_DATA_HOME:-}" "${HOME:-}"
}

# install_lock <lock> <state dir>: re-parses the lock strictly (the agreed keys and value forms,
# each key once), requires the state directory to exist as a directory of the user, mode 0700,
# not a link, and replaces <state dir>/images.lock by a 0600 temporary file renamed over it.
install_lock() (
  set -euo pipefail
  local lock="$1" dir="$2" line key seen=() tmp
  if [[ ! -f "$lock" || -L "$lock" ]]; then
    echo "images: $lock: not a regular file" >&2
    exit 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ ! "$line" =~ $LOCK_DIGEST_RE && ! "$line" =~ $LOCK_COMMIT_RE ]]; then
      echo "images: $lock: not a lock line: $line" >&2
      exit 1
    fi
    key="${line%%=*}"
    if [[ " ${seen[*]} " == *" $key "* ]]; then
      echo "images: $lock: $key twice" >&2
      exit 1
    fi
    if [[ "$key" != engine_commit && "$line" != "$key=localhost/sallyport-$key@"* ]]; then
      echo "images: $lock: $key names another image" >&2
      exit 1
    fi
    seen+=("$key")
  done <"$lock"
  if [[ ${#seen[@]} -eq 0 ]]; then
    echo "images: $lock: empty" >&2
    exit 1
  fi
  if [[ -L "$dir" || ! -d "$dir" || "$(stat -c '%u %a' -- "$dir")" != "$(id -u) 700" ]]; then
    echo "images: $dir must be sallyd's state directory (yours, mode 0700, not a link); start" \
      "sallyd once to create it" >&2
    exit 1
  fi
  tmp="$(mktemp "$dir/.images.lock.XXXXXX")" || exit 1
  if ! { chmod 600 "$tmp" && cat -- "$lock" >"$tmp" && mv -f -T -- "$tmp" "$dir/images.lock"; }; then
    rm -f -- "$tmp"
    exit 1
  fi
  echo "images: installed $dir/images.lock; a sallyd with this XDG_DATA_HOME and HOME reads it" \
    "at its next start"
)

# main [all|fetch|build|install]: the checkout's paths, wired once.
main() {
  set -euo pipefail
  local root out helper_bin state shim h
  root="$(cd "$IMAGES_SRC/.." && pwd)"
  out="$root/target/images"
  helper_bin="$root/target/debug/examples/build_podman"
  state="$out/podman"
  shim="$root/target/x86_64-unknown-linux-musl/release/sally-shim"
  h="$out/helper"
  case "${1:-all}" in
    install)
      install_lock "$out/images.lock" "$(env_state_dir)"
      return
      ;;
    fetch | build | all) ;;
    *)
      echo "usage: build.sh [all|fetch|build|install]" >&2
      exit 2
      ;;
  esac
  if [[ ! -x "$helper_bin" ]]; then
    echo "images: no build helper (cargo build -p sallyd --example build_podman)" >&2
    exit 1
  fi
  mkdir -p "$out"
  # The functions take the helper as one command: this wrapper, with the state wired in.
  printf '#!/usr/bin/env bash\nexec %q %q "$@"\n' "$helper_bin" "$state" >"$h.tmp"
  chmod 755 "$h.tmp"
  mv -f -T -- "$h.tmp" "$h"
  case "${1:-all}" in
    fetch) fetch_inputs "$IMAGES_SRC/pins" "$out" "$h" "$FETCH_CURL" "$FETCH_MAX_BYTES" \
      "$FETCH_TIMEOUT" ;;
    build) build_images "$IMAGES_SRC/pins" "$IMAGES_SRC" "$out" "$h" "$state/mounts.conf" \
      "$shim" 'localhost/sallyport-{}' '' workspace harness ;;
    all)
      fetch_inputs "$IMAGES_SRC/pins" "$out" "$h" "$FETCH_CURL" "$FETCH_MAX_BYTES" \
        "$FETCH_TIMEOUT"
      build_images "$IMAGES_SRC/pins" "$IMAGES_SRC" "$out" "$h" "$state/mounts.conf" \
        "$shim" 'localhost/sallyport-{}' '' workspace harness
      ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
