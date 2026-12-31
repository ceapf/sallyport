#!/usr/bin/env bash
# images/build.sh [all|fetch|build|gpu|gpu-build|install]: the image build behind `make images`
# (all), `make images-gpu` (gpu) and `make images-install` (install). Run as a script, or sourced
# for its functions (the tests); every seam is a function argument that main wires once, never a
# variable read from the environment (env_state_dir, which main calls, is its one read of
# XDG_DATA_HOME and HOME). The tools the script runs itself (sha256sum, tar, stat, cp, mv, the
# context check's find, ...) are found on the invoking shell's PATH, as make finds cargo, and the
# record names sha256sum and tar by the path this shell found; the walk's find and getcap and the
# sha256sum that reads the finished image (inside `podman unshare`, under the helper's environment)
# and the base check's python3 (under `env -i`) are absolute paths, since no shell PATH reaches
# them. The other tools of a script inside `podman unshare` (stat, cp, mv, ...) are found on the
# helper's own PATH.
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
#          each pinned file with images/fetch.sh into the fetched-inputs folder, sallyd's state
#          directory joined with image-inputs (INPUTS_DIR; 0700, each file 0600). The state
#          directory must already exist (start sallyd once); fetch creates only that folder. Runs
#          and opens nothing it fetched: files are hashed as opaque bytes.
# build    No network. First the engine (images/engine.sh): llama.cpp's server compiled from its
#          pinned source in the same confined build step, read out of that image from outside and
#          compared with the snapshots in images/engine. It goes to target/images/engine/ with a
#          record of its own, and from there into the inference image; the image it was compiled
#          in has no lock line. A failure there ends the build.
#          Then, for each pinned base: reads its raw config (the blob whose sha256 is the image
#          ID, from `save`) and refuses an ONBUILD trigger in it, which would run as a step of
#          the build that the Containerfile check never sees. Then for each image:
#          re-checks the fetched-inputs folder and each input (regular file, not a link, 0600)
#          and hashes each against images/pins at use, never against anything fetch wrote;
#          assembles a build context from its images/<image> files, the static shim (in the
#          inference image the engine in its place) and the fetched files only; checks the whole
#          context at use (exactly the named regular files, each mode and each byte, fetched
#          files against the pins); runs
#          images/check-containerfile.sh on the context's Containerfile, which may start from
#          the one base images/bases sets for this image; builds it confined
#          (build_context); then checks the image without running it: its config, its labels
#          (sallyport.contract, from images/contract, and no other), its environment (exactly the
#          list in images/env, read strictly: no proxy, certificate or verification variable), and
#          from outside under `podman unshare` no set-uid or set-gid entry (files and
#          directories), no file capability, the entry (and in the harness image its command)
#          in place and, by its bytes, the file of the context (launched_bytes), no mount left
#          behind. The inference image differs: its entry is the engine, its variables are PATH
#          alone, and it has a second label, the engine's commit. The engine that goes into its
#          context is the one the engine's record names (engine_built), and two checks more read
#          the finished image (check_engine_image): every path in it equals
#          images/inference/files, and what the engine would load at its start equals
#          images/inference/libs (none).
#          Only when every image passes, and every host tool's version reads as one line, does it
#          write images.lock and, beside it, the record
#          images.fetched: each base by its pinned reference and image ID, each pinned file,
#          every file of each context with the sha256 taken at use, the engine's own record, the
#          lock's lines, and each host tool by the path that ran and its version. A developer
#          machine's record holds host paths (its home, its user name): never publish one
#          unredacted. A CI runner's holds the runner's paths only.
# gpu      fetch and build, and the engine image for the graphics card besides (images/card.sh);
#          gpu-build is the same without the fetch. Refused at once, before anything is moved, where
#          sallyd's state directory is missing or the disk has too little room. The card's own
#          inputs are those of images/pins-gpu, compared with images/pins first. After the
#          processor's engine the card's is compiled, into target/images/engine-gpu/ with a record
#          of its own, and its tables are compared with the same snapshots. The card's image is
#          built last, and its checks differ: the loader and the C libraries are compared by their
#          bytes as the engine is, what each of those files would load is on the list
#          images/inference-gpu/libs, a second variable names the folder of the driver, and a third
#          label says what the image is for. One images.lock at the end names all the images; a
#          failure once the fetch or the build has started leaves none.
# install  Copies a checked images.lock into sallyd's state directory (separate from build). A
#          lock that names the inference image without the engine's commit, or the commit alone,
#          or the card's image without those two, is refused.
#
# Output: target/images/. Nothing is deleted there; fetch and the install unlink only their own
# temporary file, and podman_tools removes the fresh HOME it made for one call (outside this
# folder). A fetch that is interrupted leaves its unfinished file, `.<name>.part.*`, in
# image-inputs, up to 944 MB for the card's image: nothing reads it, and you may delete it. A fetch
# or a build that starts first moves an earlier images.lock to images.lock.previous and the records
# images.fetched and engine/record (for the card's image engine-gpu/record too) to their .previous
# names (retire_lock: renames, never a delete), so a fetch or build that fails leaves no
# images.lock for the install to copy and no record. A run
# stopped before either starts (a failed shim or helper build in `make images`, no build helper, and
# for `gpu` no state directory or too little room) moves nothing: the earlier lock stays. Each
# context goes into a directory named by its key and is reused only when identical; a differing one
# is refused by name. The key covers the context's inputs (bytes and modes), the pins,
# images/contract and build_context's own text, so a changed build flag never reuses an older tag.
# It does not cover the helper's generated containers.conf, its environment allowlist, podman or
# the runtime: a tag of the same key is reused whatever those were when it was built, and the record's tool
# lines name this run's tools even for a reused tag (#437). Contexts and the helper's state
# accumulate under target/images; clear it by hand. Tags are named by the same key and never
# moved or removed.

IMAGES_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=images/lib.sh
source "$IMAGES_SRC/lib.sh"
# shellcheck source=images/fetch.sh
source "$IMAGES_SRC/fetch.sh"
# shellcheck source=images/engine.sh
source "$IMAGES_SRC/engine.sh"
# shellcheck source=images/card.sh
source "$IMAGES_SRC/card.sh"

# The entry the launch argv runs in the workspace and harness images, the relay
# (crates/sallyd/src/sandbox/argv.rs SHIM; a test compares them).
ENTRY=/opt/sallyport/sally-shim
# The harness image's command, the relay's child in run mode (argv.rs HARNESS_COMMAND; the same
# test). Only the harness image carries it.
HARNESS_COMMAND=/opt/sallyport/harness
# The user every image declares (the launch sets the session's own with --user).
IMAGE_USER=65534:65534
# The keys of images.lock and the form of each value.
LOCK_DIGEST_RE='^(workspace|harness|inference|inference-gpu)=localhost/sallyport-(workspace|harness|inference|inference-gpu)@sha256:[0-9a-f]{64}$'
LOCK_COMMIT_RE='^engine_commit=[0-9a-f]{40}$'
# The folder of sallyd's state directory that holds the fetched inputs.
INPUTS_DIR=image-inputs
# The label each image carries, its value images/contract's number
# (sally_core::image_contract::IMAGE_CONTRACT reads the same file).
CONTRACT_LABEL=sallyport.contract
# Parts of a variable name images/env may not hold, in any case: a proxy, certificate or
# verification setting in an image would steer the sandbox's traffic or weaken its trust (TLS,
# SSL and VERIFY catch the switches that turn certificate checks off, INSECURE and TRUSTED the
# names that exempt a host from them, KEYLOG the one that writes session keys out). The exact
# list in images/env is the allowlist; these parts stop such a name riding in on a base bump.
# They catch the known switches by name and are not complete: a variable that points at a
# configuration file or carries options (CURL_HOME, NODE_OPTIONS, GIT_CONFIG_*) is not refused
# here and is judged by whoever reviews the edit of images/env. Values are not scanned.
ENV_FORBIDDEN=(PROXY CERT CA_BUNDLE CAINFO CAPATH CAFILE TLS SSL VERIFY KEYLOG INSECURE TRUSTED)
# The most bytes images/env may hold, and the most a recorded tool version line may.
ENV_MAX_BYTES=65536
TOOL_LINE_MAX=200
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
# Compares an image's decoded environment and labels (argv[1], argv[2]: JSON from `image
# inspect`) with the committed list (argv[3]: read_env's lines) and the contract (argv[4]), and
# prints `equal` only when the environment is that list in that order and the labels are exactly
# the contract label and, when the engine's commit is given (argv[5]), its label, and when a kind of
# engine is given too (argv[6]), the kind's. The arrays are compared decoded, so a value holding a
# newline cannot pass as two entries. Any exception refuses: nothing is printed.
# shellcheck disable=SC2016 # Python source
IMAGE_CONFIG_PY='
import json, sys

def pairs(items):
    keys = [k for k, _ in items]
    if len(keys) != len(set(keys)):
        raise ValueError("a key twice")
    return dict(items)

env = json.loads(sys.argv[1], object_pairs_hook=pairs)
labels = json.loads(sys.argv[2], object_pairs_hook=pairs)
want = sys.argv[3].split("\n")
if want[-1] != "":
    raise ValueError("the list does not end in a newline")
want = want[:-1]
if env != want:
    raise ValueError("environment " + repr(env) + ", want " + repr(want))
want = {"sallyport.contract": sys.argv[4]}
if len(sys.argv) > 5:
    want["sallyport.engine-commit"] = sys.argv[5]
if len(sys.argv) > 6:
    want["sallyport.engine-kind"] = sys.argv[6]
if labels != want:
    raise ValueError("labels " + repr(labels))
print("equal")
'

# Shell text for the scripts that read a mounted image from outside: first_link <mount> <path>
# prints the first component of the image's <path> that is a link, or nothing. From outside, an
# absolute link would be followed onto the host.
# shellcheck disable=SC2016 # expanded by the shell inside podman unshare
FIRST_LINK_SH='
first_link() {
  at="$1"
  rest="${2#/}"
  while [ -n "$rest" ]; do
    part="${rest%%/*}"
    at="$at/$part"
    if [ "$rest" = "$part" ]; then rest=""; else rest="${rest#*/}"; fi
    if [ -L "$at" ]; then
      printf "%s" "${at#"$1"}"
      return 0
    fi
  done
}
'

# sha256 of one file, hex only; fails, printing nothing, unless sha256sum gave 64 hex digits. Every
# caller takes the hash into a variable and checks the status: two failed substitutions would
# compare equal.
_sha() {
  local s
  s="$(sha256sum -- "$1")" || return 1
  s="${s%% *}"
  [[ "$s" =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$s"
}

# _private_dir <dir>: a directory of this user, mode 0700, not a link.
_private_dir() {
  [[ ! -L "$1" && -d "$1" && "$(stat -c '%u %a' -- "$1")" == "$(id -u) 700" ]]
}

# _state_dir_ok <dir>: sallyd's state directory as the build may use it, else one line naming it.
_state_dir_ok() {
  if ! _private_dir "$1"; then
    echo "images: $1 must be sallyd's state directory (yours, mode 0700, not a link); start" \
      "sallyd once to create it" >&2
    return 1
  fi
}

# _inputs_ok <inputs>: the fetched-inputs folder, re-checked at every use.
_inputs_ok() {
  if [[ ! -e "$1" && ! -L "$1" ]]; then
    # make images never creates sallyd's state directory: fetch needs it to exist.
    echo "images: $1: the fetched inputs must be in a directory of yours, mode 0700, not a" \
      "link; there is none: fetch first (make images), and start sallyd once to create its" \
      "state directory" >&2
    return 1
  fi
  if ! _private_dir "$1"; then
    echo "images: $1: the fetched inputs must be in a directory of yours, mode 0700, not a link" >&2
    return 1
  fi
}

# _input_ok <name> <file>: one fetched input at use: a regular file of this user, mode 0600, not a
# link. Its bytes are judged against the pins next.
_input_ok() {
  if [[ -L "$2" || ! -f "$2" || "$(stat -c '%u %a' -- "$2")" != "$(id -u) 600" ]]; then
    echo "images: $1: $2 must be a regular file of yours, mode 0600, not a link" >&2
    return 1
  fi
}

# _text_ok <file> <max bytes> <what>: a regular file, not a link, 1 to max bytes, each byte
# printable ASCII (0x20-0x7E) or a newline, the last a newline.
_text_ok() {
  local file="$1" max="$2" what="$3" size bad last
  if [[ ! -f "$file" || -L "$file" ]]; then
    echo "images: $what: $file is not a regular file" >&2
    return 1
  fi
  size="$(stat -c %s -- "$file")" || return 1
  if ((size < 1 || size > max)); then
    echo "images: $what: $file holds $size bytes (1 to $max)" >&2
    return 1
  fi
  bad="$(LC_ALL=C tr -d '\040-\176\n' <"$file" | wc -c)" || return 1
  last="$(tail -c 1 -- "$file" | od -An -tx1)" || return 1
  if [[ "$bad" != 0 || "$last" != " 0a" ]]; then
    echo "images: $what: $file: a byte that is not printable ASCII, or no final newline" >&2
    return 1
  fi
}

# read_contract <file>: prints images/contract's number: one decimal without a leading zero, 1 to
# 4294967295, then one newline and nothing else (sally-core's image_contract::parse, the same
# form). Anything else refuses.
read_contract() {
  local file="$1" text size
  _text_ok "$file" 11 contract || return 1
  text="$(cat -- "$file")" || return 1
  size="$(stat -c %s -- "$file")" || return 1
  if [[ ! "$text" =~ ^[1-9][0-9]{0,9}$ ]] || ((size != ${#text} + 1)) ||
    ((10#$text > 4294967295)); then
    echo "images: contract: $file: want one decimal from 1 to 4294967295 and one newline" >&2
    return 1
  fi
  printf '%s' "$text"
}

# read_env <file>: prints images/env's entries, one NAME=value per line, in order. A line starting
# with # is a comment. Every other line: a name ([A-Za-z_][A-Za-z0-9_]*), the first =, a value;
# printable ASCII only; no name twice; no name holding any ENV_FORBIDDEN part in any case; at
# least one entry. Anything else refuses, every build.
read_env() (
  set -euo pipefail
  local file="$1" line name n=0 f
  local -A seen=()
  _text_ok "$file" "$ENV_MAX_BYTES" env || exit 1
  while IFS= read -r line; do
    n=$((n + 1))
    [[ "$line" == "#"* ]] && continue
    name="${line%%=*}"
    if [[ "$line" != *=* || ! "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      echo "images: env: $file:$n: want NAME=value" >&2
      exit 1
    fi
    for f in "${ENV_FORBIDDEN[@]}"; do
      if [[ "${name^^}" == *"$f"* ]]; then
        echo "images: env: $file:$n: '$name' is a proxy, certificate or verification setting" >&2
        exit 1
      fi
    done
    if [[ -n "${seen[$name]:-}" ]]; then
      echo "images: env: $file:$n: '$name' named twice" >&2
      exit 1
    fi
    seen[$name]=1
    printf '%s\n' "$line"
  done <"$file"
  if ((${#seen[@]} == 0)); then
    echo "images: env: $file: no entry" >&2
    exit 1
  fi
)

# retire_lock <out> [<record>]: moves an earlier <out>/images.lock (or a link of that name) to
# <out>/images.lock.previous, then the record <out>/images.fetched to images.fetched.previous,
# then the record named, if any (the engine's, by the fetch and the engine's build: the images'
# build runs after it), each replacing an earlier one there; renames, never a delete. The lock
# moves first: a failure between them leaves a record without a lock, never a lock without its
# record. The first step of a fetch and of a build, so a run that fails leaves no images.lock for
# the install and no record to read as the current build's.
retire_lock() {
  local out="$1" f
  for f in images.lock images.fetched ${2:+"$2"}; do
    if [[ -e "$out/$f" || -L "$out/$f" ]]; then
      mv -f -T -- "$out/$f" "$out/$f.previous" || return 1
    fi
  done
}

# fetch_inputs <pins> <out> <state dir> <helper> <curl> <max bytes> <timeout s> [<pins fetched
# before>]: pulls the bases and downloads each pinned file into <state dir>/INPUTS_DIR, which it
# creates (0700, one level) when absent; the state directory itself must exist. What stands in the
# pins fetched before is not asked for again (fetch_card, which has compared the two files).
fetch_inputs() (
  set -euo pipefail
  local pins="$1" out="$2" state="$3" helper="$4" curl="$5" max="$6" timeout="$7" i ref got
  local inputs="$state/$INPUTS_DIR"
  local -A had=()
  retire_lock "$out" engine/record || exit 1
  if [[ -n "${8:-}" ]]; then
    read_pins "$8" || exit 1
    for i in "${PIN_BASE_NAMES[@]}" "${PIN_FILE_NAMES[@]}"; do
      had["$i"]=1
    done
  fi
  read_pins "$pins" || exit 1
  _state_dir_ok "$state" || exit 1
  if [[ ! -e "$inputs" && ! -L "$inputs" ]]; then
    mkdir -m 700 -- "$inputs" || exit 1
  fi
  _inputs_ok "$inputs" || exit 1
  mkdir -p "$out" || exit 1
  printf '{}\n' >"$out/auth.json" || exit 1
  chmod 600 "$out/auth.json" || exit 1
  for i in "${!PIN_BASE_REFS[@]}"; do
    [[ -z "${had[${PIN_BASE_NAMES[$i]}]:-}" ]] || continue
    ref="${PIN_BASE_REFS[$i]}"
    "$helper" pull -q --authfile "$out/auth.json" "$ref" >/dev/null || exit 1
    got="$("$helper" image inspect --format '{{.Digest}}' "$ref")" || exit 1
    if [[ "$got" != "${ref##*@}" ]]; then
      echo "images: ${PIN_BASE_NAMES[$i]}: the store reports $got for $ref" >&2
      exit 1
    fi
  done
  for i in "${!PIN_FILE_NAMES[@]}"; do
    [[ -z "${had[${PIN_FILE_NAMES[$i]}]:-}" ]] || continue
    fetch_file "$curl" "$max" "$timeout" "${PIN_FILE_NAMES[$i]}" "${PIN_FILE_URLS[$i]}" \
      "${PIN_FILE_SHAS[$i]}" "${PIN_FILE_BYTES[$i]}" "$inputs" || exit 1
  done
)

# _has_command <image>: whether the image carries a command for the relay to run, at
# HARNESS_COMMAND: the harness image alone. The context and the walk both ask here.
_has_command() {
  [[ "$1" == harness ]]
}

# _launched <image>: "name path" lines: each file of the context that the launch starts, and where
# it lies in the image. The relay, and in the harness image its command; in the inference image
# the engine, and in the graphics card's the loader and the libraries too. The walk from outside and
# the comparison of the bytes both take their paths here.
_launched() {
  case "$1" in
    inference)
      printf 'llama-server %s\n' "$ENGINE_ENTRY"
      return
      ;;
    inference-gpu)
      printf 'llama-server %s\n' "$ENGINE_ENTRY"
      card_libs_at
      return
      ;;
  esac
  printf 'sally-shim %s\n' "$ENTRY"
  if _has_command "$1"; then
    printf 'harness %s\n' "$HARNESS_COMMAND"
  fi
}

# _sources <src> <image> <entry> <inputs>: "name mode source" lines, what the context holds and
# nothing else: of the pinned files, those pinned for this image. <entry> is the file the launch
# starts: the relay, or the engine in the inference image. The engine's build (engine.sh) holds
# its build step and its table program, and no entry: nothing of its image ever starts. Needs
# read_pins to have run.
_sources() {
  local src="$1" img="$2" entry="$3" inputs="$4" i
  printf 'Containerfile 644 %s\n' "$src/$img/Containerfile"
  case "$img" in
    engine)
      printf 'compile.sh 644 %s\n' "$src/$img/compile.sh"
      printf 'tables.cpp 644 %s\n' "$src/$img/tables.cpp"
      ;;
    engine-gpu)
      printf 'compile.sh 644 %s\n' "$src/$img/compile.sh"
      printf 'libc-header-start.h 644 %s\n' "$src/$img/libc-header-start.h"
      printf 'tables.cpp 644 %s\n' "$src/engine/tables.cpp"
      ;;
    inference) printf 'llama-server 755 %s\n' "$entry" ;;
    inference-gpu)
      printf 'llama-server 755 %s\n' "$entry"
      # From the folder of the engine, where its build left them.
      for i in "${CARD_LIBS[@]}"; do
        printf '%s 755 %s\n' "$i" "${entry%/*}/$i"
      done
      ;;
    *) printf 'sally-shim 755 %s\n' "$entry" ;;
  esac
  if _has_command "$img"; then
    printf 'harness 755 %s\n' "$src/$img/harness"
  fi
  for i in "${!PIN_FILE_NAMES[@]}"; do
    [[ "${PIN_FILE_IMAGES[$i]}" == "$img" ]] || continue
    printf '%s 644 %s\n' "${PIN_FILE_NAMES[$i]}" "$inputs/${PIN_FILE_NAMES[$i]}"
  done
}

# _files_used <src>: every pinned file names an image that <src> holds a Containerfile for: one
# that names another would be fetched and reach no context. Needs read_pins to have run.
_files_used() {
  local i
  for i in "${!PIN_FILE_NAMES[@]}"; do
    if [[ ! -f "$1/${PIN_FILE_IMAGES[$i]}/Containerfile" ]]; then
      echo "images: ${PIN_FILE_NAMES[$i]} is pinned for the image ${PIN_FILE_IMAGES[$i]}, which" \
        "has no Containerfile" >&2
      return 1
    fi
  done
}

# _pinned_sha <name>: the pinned hash of a fetched file; fails for any other name.
_pinned_sha() {
  local i
  for i in "${!PIN_FILE_NAMES[@]}"; do
    if [[ "${PIN_FILE_NAMES[$i]}" == "$1" ]]; then
      printf '%s' "${PIN_FILE_SHAS[$i]}"
      return 0
    fi
  done
  return 1
}

# _want_sha <name> <source>: the bytes a context file must hold: the pinned hash for a fetched
# file, else its source's.
_want_sha() {
  _pinned_sha "$1" || _sha "$2"
}

# context_at_use <pins> <src> <image> <entry> <inputs> <context>: the context holds exactly the
# named entries, each a regular file with its mode and bytes. Checked just before the build. Prints
# "<name> <sha256>" for each, the hash that was compared: whoever needs it later takes it from
# here, since a file hashed again may have changed.
context_at_use() (
  set -euo pipefail
  local pins="$1" src="$2" img="$3" entry="$4" inputs="$5" ctx="$6" name mode file want got
  read_pins "$pins" || exit 1
  want="$(_sources "$src" "$img" "$entry" "$inputs" | while read -r name mode file; do
    printf '%s f %s\n' "$name" "$mode"
  done | LC_ALL=C sort)" || exit 1
  got="$(find "$ctx" -mindepth 1 -printf '%P %y %m\n' | LC_ALL=C sort)" || exit 1
  if [[ "$got" != "$want" ]]; then
    echo "images: $img: $ctx does not hold exactly its named files:" >&2
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") >&2 || true
    exit 1
  fi
  while read -r name mode file; do
    got="$(_sha "$ctx/$name")" || exit 1
    want="$(_want_sha "$name" "$file")" || exit 1
    # A fetched file's copy is compared with its pin, never with its source: this is what catches
    # an input swapped between assemble's hash and its copy.
    if [[ "$got" != "$want" ]]; then
      echo "images: $img: $name in $ctx differs from its source or pin" >&2
      exit 1
    fi
    printf '%s %s\n' "$name" "$got"
  done < <(_sources "$src" "$img" "$entry" "$inputs")
)

# assemble <pins> <src> <image> <entry> <inputs> <out>: prints "<context> <key>". Each fetched
# input is re-checked (_input_ok) and hashed against the pins here, at use (RT-SUP-07: the key
# names the pinned hash, so an existing context would hide a changed input). The key covers each
# input's name, mode and bytes, the pins file, <src>/contract and build_context's text. A new
# context is made in a temporary directory and renamed into place; an existing one is left as it
# is (context_at_use judges it).
assemble() (
  set -euo pipefail
  local pins="$1" src="$2" img="$3" entry="$4" inputs="$5" out="$6" name mode file key=() k ctx tmp
  local want got p c b
  read_pins "$pins" || exit 1
  _inputs_ok "$inputs" || exit 1
  while read -r name mode file; do
    if want="$(_pinned_sha "$name")"; then
      _input_ok "$name" "$file" || exit 1
      got="$(_sha "$file")" || exit 1
      if [[ "$got" != "$want" ]]; then
        echo "images: $img: $name differs from images/${pins##*/}" >&2
        exit 1
      fi
    elif [[ ! -f "$file" || -L "$file" ]]; then
      echo "images: $img: $name: not a regular file ($file)" >&2
      exit 1
    else
      want="$(_sha "$file")" || exit 1
    fi
    key+=("$name $mode $want")
  done < <(_sources "$src" "$img" "$entry" "$inputs")
  p="$(_sha "$pins")" || exit 1
  c="$(_sha "$src/contract")" || exit 1
  b="$(declare -f build_context | sha256sum)" || exit 1
  b="${b%% *}"
  [[ "$b" =~ ^[0-9a-f]{64}$ ]] || exit 1
  k="$(printf '%s\n' "${key[@]}" "pins $p" "contract $c" "build $b" | sha256sum)" || exit 1
  k="${k:0:16}"
  ctx="$out/context/$img-$k"
  if [[ ! -e "$ctx" && ! -L "$ctx" ]]; then
    mkdir -p "$out/context" || exit 1
    tmp="$(mktemp -d "$out/context/.$img-$k.XXXXXX")" || exit 1
    while read -r name mode file; do
      cp -- "$file" "$tmp/$name" || exit 1
      chmod "$mode" "$tmp/$name" || exit 1
    done < <(_sources "$src" "$img" "$entry" "$inputs")
    chmod 755 "$tmp" || exit 1
    mv -T -- "$tmp" "$ctx" || exit 1
  fi
  printf '%s %s\n' "$ctx" "$k"
)

# base_config_ok <config file> <image ID>: the file is at most BASE_CONFIG_MAX_BYTES, hashes to
# the ID, and BASE_CONFIG_PY prints `clean` for it (/usr/bin/python3 -I, cleared environment).
base_config_ok() (
  set -euo pipefail
  local file="$1" id="$2" size verdict got
  if [[ ! -f "$file" || -L "$file" ]]; then
    echo "images: base config $file: not a regular file" >&2
    exit 1
  fi
  size="$(stat -c %s -- "$file")" || exit 1
  if ((size > BASE_CONFIG_MAX_BYTES)); then
    echo "images: base config $file: over $BASE_CONFIG_MAX_BYTES bytes" >&2
    exit 1
  fi
  got="$(_sha "$file")" || exit 1
  if [[ "$got" != "$id" ]]; then
    echo "images: base config $file: does not hash to its image ID $id" >&2
    exit 1
  fi
  verdict="$(env -i /usr/bin/python3 -I -c "$BASE_CONFIG_PY" "$file")" || verdict=""
  if [[ "$verdict" != clean ]]; then
    echo "images: base config $file: refused (an ONBUILD trigger, or not one JSON object)" >&2
    exit 1
  fi
)

# check_base <helper> <out> <name> <ref>: the pinned base's raw config holds no ONBUILD trigger;
# prints the base's image ID (for the record). `image inspect` does not show a trigger
# (docs/dev/PROBE_NOTES.md), so the config blob is taken from `save` once, into
# <out>/base-config/<image ID>.json (a temporary file renamed into place), and judged by
# base_config_ok.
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
  printf '%s\n' "$id"
)

# check_image <helper> <image> <ref> <contract> <env list> [<engine commit> [<kind of engine>]]: the
# image's config, labels and environment, then its files from outside, running nothing from it. The
# walk mounts the image under `podman unshare`, unmounts it on exit, and then confirms its mount
# point is no longer listed (another image's mount is not its own).
check_image() (
  set -euo pipefail
  local helper="$1" img="$2" ref="$3" contract="$4" envfile="$5" commit="${6:-}" cfg want mounted
  local list env labels verdict kind="${7:-}"
  # No health check and no volume (RT-SUP-05); no entrypoint and the non-root user (no row yet).
  cfg="$("$helper" image inspect --format \
    'entrypoint={{json .Config.Entrypoint}} health={{json .Config.Healthcheck}} volumes={{len .Config.Volumes}} user={{.Config.User}}' \
    "$ref")" || exit 1
  want="entrypoint=null health=null volumes=0 user=$IMAGE_USER"
  if [[ "$cfg" != "$want" ]]; then
    echo "images: $img: config: $cfg (want $want)" >&2
    exit 1
  fi
  # The labels exactly the contract's (and the engine commit's), and the environment exactly the
  # committed list, read strictly every build (read_env).
  # Every entry is a non-empty line, so the one newline the substitution strips is put back.
  list="$(read_env "$envfile")" || exit 1
  list+=$'\n'
  env="$("$helper" image inspect --format '{{json .Config.Env}}' "$ref")" || exit 1
  labels="$("$helper" image inspect --format '{{json .Config.Labels}}' "$ref")" || exit 1
  verdict="$(env -i /usr/bin/python3 -I -c "$IMAGE_CONFIG_PY" "$env" "$labels" "$list" \
    "$contract" ${commit:+"$commit"} ${kind:+"$kind"})" || verdict=""
  if [[ "$verdict" != equal ]]; then
    echo "images: $img: environment $env and labels $labels: want $envfile's list in order and" \
      "exactly $CONTRACT_LABEL=$contract${commit:+ and $ENGINE_LABEL=$commit}${kind:+ and $CARD_LABEL=$kind}" >&2
    exit 1
  fi
  if [[ ! -x /usr/bin/find || ! -x /usr/sbin/getcap ]]; then
    echo "images: the walk needs /usr/bin/find and /usr/sbin/getcap" >&2
    exit 1
  fi
  local paths=() launched path
  launched="$(_launched "$img")" || exit 1
  while read -r _ path; do
    paths+=("$path")
  done <<<"$launched"
  # The walk prints the image's mount point, its one line on stdout.
  # shellcheck disable=SC2016 # expanded by the shell inside podman unshare
  if ! mounted="$("$helper" unshare /bin/sh -c "$FIRST_LINK_SH"'
    set -eu
    r="$1"
    shift
    m="$(podman image mount "$r")"
    trap "podman image umount \"$r\" >/dev/null" EXIT
    printf "%s\n" "$m"
    # A name of the image is shown with every byte that is not printable as `?`.
    shown() { printf "%s\n" "$1" | LC_ALL=C tr -c "\n\040-\176" "?" >&2; }
    # For each path the launch runs: no link on any component, then an executable regular file.
    for e in "$@"; do
      l="$(first_link "$m" "$e")"
      [ -z "$l" ] || { echo "no executable entry at $e: a link at $l" >&2; exit 1; }
      [ -f "$m$e" ] && [ -x "$m$e" ] || { echo "no executable entry at $e" >&2; exit 1; }
    done
    # RT-FS-08, the image clause: no set-uid or set-gid entry, files and directories.
    s="$(/usr/bin/find "$m" -xdev -perm /6000 -printf "%M /%P\n")"
    [ -z "$s" ] || { shown "set-id entries: $s"; exit 1; }
    # `getcap -r` skips a directory it cannot read and exits 0; find fails on one, and getcap
    # reports a file it cannot read on stdout. So find drives it, and any output fails.
    c="$(/usr/bin/find "$m" -xdev -type f -exec /usr/sbin/getcap {} + 2>&1)"
    [ -z "$c" ] || { shown "file capabilities, or files getcap could not read: $c"; exit 1; }
  ' sh "$ref" "${paths[@]}")"; then
    echo "images: $img: the walk from outside failed" >&2
    exit 1
  fi
  no_mount_left "$helper" "$img" "$mounted"
)

# launched_bytes <helper> <image> <ref> <path>=<sha256>...: each file of ours that the launch
# starts (_launched) has, in the finished image, the bytes hashed before its build, whether the
# image was built now or found under its tag. What the base brings, a script's interpreter
# included, is not compared. After check_image, which judged each one's type, mode and path.
# RT-SUP-03 for the engine, the image build's part.
launched_bytes() (
  set -euo pipefail
  local helper="$1" img="$2" ref="$3" mounted
  shift 3
  if [[ $# -eq 0 || ! -x /usr/bin/sha256sum ]]; then
    echo "images: $img: no file to compare, or no /usr/bin/sha256sum" >&2
    exit 1
  fi
  # shellcheck disable=SC2016 # expanded by the shell inside podman unshare
  if ! mounted="$("$helper" unshare /bin/sh -c "$FIRST_LINK_SH"'
    set -eu
    r="$1"
    shift
    m="$(podman image mount "$r")"
    trap "podman image umount \"$r\" >/dev/null" EXIT
    printf "%s\n" "$m"
    for w in "$@"; do
      e="${w%=*}"
      l="$(first_link "$m" "$e")"
      [ -z "$l" ] || { echo "$e: a link at $l" >&2; exit 1; }
      s="$(/usr/bin/sha256sum <"$m$e")"
      [ "${s%% *}" = "${w##*=}" ] ||
        { echo "$e in the image is not the file built into it" >&2; exit 1; }
    done
  ' sh "$ref" "$@")"; then
    echo "images: $img: the files it runs were not found as built" >&2
    exit 1
  fi
  no_mount_left "$helper" "$img" "$mounted"
)

# no_mount_left <helper> <image> <mount point>: after a script that mounted the image under
# `podman unshare` and named its mount point, the one line on its stdout: that mount is gone.
# Only this image's mount point counts: another image's (a parallel build's walk) is not ours. A
# mount point is the image's top layer's, so a parallel walk of an image sharing that layer still
# fails this check (fail-closed). Each listed line ends with a space and its mount point; matched
# literally.
no_mount_left() (
  set -euo pipefail
  local helper="$1" img="$2" mounted="$3" left line
  if [[ "$mounted" != /* || "$mounted" == *$'\n'* ]]; then
    echo "images: $img: the walk named no mount point: $mounted" >&2
    exit 1
  fi
  left="$("$helper" unshare podman image mount)" || exit 1
  while IFS= read -r line; do
    if [[ "$line" == *" $mounted" ]]; then
      echo "images: $img: an image mount remains: $mounted" >&2
      exit 1
    fi
  done <<<"$left"
)

# build_context <helper> <mounts file> <context> <tag> <contract> [<engine commit>]: the one podman
# build of the chain, confined by its own flags (RT-SUP-07), never by the build tool's defaults,
# besides the helper's private environment (no user configuration, no hooks directory, the
# configured runtime, a cleared process environment) and its empty mounts file, given as the global
# --default-mounts-file. --network=none: no step reaches a network; --pull=never: a FROM not in
# the store fails, nothing is pulled; --cap-drop=all: every step runs with no capability (the
# committed list is empty: a step that needs one is the maintainer's decision, never a flag added
# here; the helper's containers.conf sets default_capabilities = [] as well); --http-proxy=false:
# no proxy variable is passed in; --identity-label=false: the only label is the contract's, and
# the engine commit's when one is given. No --device and no --volume: the context is the only
# thing a step sees of the host.
build_context() {
  "$1" --default-mounts-file "$2" build --pull=never --network=none --cap-drop=all \
    --http-proxy=false --identity-label=false --no-cache --layers=false --timestamp 0 \
    --label "sallyport.contract=$5" ${6:+--label "sallyport.engine-commit=$6"} \
    -q -f "$3/Containerfile" -t "$4" "$3" >/dev/null
}

# _line_ok <text>: one line of printable ASCII, 1 to TOOL_LINE_MAX bytes.
_line_ok() {
  local LC_ALL=C
  [[ -n "$1" && ${#1} -le $TOOL_LINE_MAX && "$1" =~ ^[[:print:]]+$ ]]
}

# tool_line <path>: "tool <path> <version>" for one host tool the build ran, its first version
# line, read under a cleared environment. getcap prints no version: its sha256 stands in. A tool
# that is not an executable file, fails, or whose line is empty, not printable ASCII or over
# TOOL_LINE_MAX bytes fails the build before the record and the lock.
tool_line() (
  set -euo pipefail
  local path="$1" v
  if [[ "$path" != /* || ! -f "$path" || ! -x "$path" ]]; then
    echo "images: tool $path: not an executable file" >&2
    exit 1
  fi
  case "${path##*/}" in
    getcap) v="sha256:$(_sha "$path")" || exit 1 ;;
    python3) v="$(env -i "$path" -I --version 2>&1)" || exit 1 ;;
    *) v="$(env -i PATH=/usr/bin:/bin "$path" --version 2>&1)" || exit 1 ;;
  esac
  v="${v%%$'\n'*}"
  if ! _line_ok "$v"; then
    echo "images: tool $path: no one-line version" >&2
    exit 1
  fi
  printf 'tool %s %s\n' "$path" "$v"
)

# podman_tools <helper>: the record's lines for podman (its own binary, as the process that runs
# `unshare`, with its buildah version) and the runtime it ran (its path and first version line,
# from podman's own report, never a binary found on PATH). `podman info` asks the host's package
# manager for its tools' versions, and rpm as Debian builds it keeps a database in HOME. So that
# one call runs under `unshare`, by the podman that ran it and in the helper's environment, but
# with HOME a fresh empty folder, removed after (one stopped by a signal may leave it): the
# helper's private HOME stays empty.
podman_tools() (
  set -euo pipefail
  local helper="$1" path version report buildah rpath rversion x
  # shellcheck disable=SC2016 # expanded inside podman unshare
  path="$("$helper" unshare /bin/sh -c 'readlink /proc/$PPID/exe')" || exit 1
  if [[ "$path" != /* ]]; then
    echo "images: podman's own binary: '$path' is not an absolute path" >&2
    exit 1
  fi
  version="$("$helper" version --format '{{.Client.Version}}')" || exit 1
  # The runtime's version runs to several lines, so it comes last. The other two hold no newline:
  # the configured runtime path is refused with a control character in it (sallyd's toml_path).
  # shellcheck disable=SC2016 # expanded inside podman unshare
  report="$("$helper" unshare /bin/sh -c '
    set -eu
    h="$(mktemp -d)"
    rc=0
    HOME="$h" "$1" info --format "$2" || rc=$?
    rm -r -- "$h"
    exit "$rc"
  ' sh "$path" '{{println .Host.BuildahVersion}}{{println .Host.OCIRuntime.Path}}{{.Host.OCIRuntime.Version}}')" ||
    exit 1
  { IFS= read -r buildah && IFS= read -r rpath && IFS= read -r rversion; } <<<"$report" || {
    echo "images: podman's report has fewer than three lines" >&2
    exit 1
  }
  for x in "$path" "$version" "$buildah" "$rpath" "$rversion"; do
    if ! _line_ok "$x"; then
      echo "images: podman's report: '$x' is not one printable line" >&2
      exit 1
    fi
  done
  if [[ "$rpath" != /* ]]; then
    echo "images: podman's report: the runtime $rpath: not an absolute path" >&2
    exit 1
  fi
  printf 'tool %s podman %s buildah %s\n' "$path" "$version" "$buildah"
  printf 'tool %s %s\n' "$rpath" "$rversion"
)

# build_images <pins> <src> <out> <inputs> <helper> <mounts file> <shim> <repo> <tag prefix>
# <image>...: builds each image as <repo>:<tag prefix><key> (<repo> with {} replaced by the
# image's name), checks it against <src>/contract and <src>/env, and only when every image passes
# and every tool line reads writes <out>/images.lock (one <image>=<repo>@<digest> line each) and
# the record <out>/images.fetched. The inference image needs build_engine to have run: it holds
# the engine of <out>/engine and is checked against <src>/inference besides, and its lock line is
# followed by the engine's commit. The graphics card's (inference-gpu) comes after it, goes by pins
# of its own (images/card.sh) and holds the engine of <out>/engine-gpu, at the same commit.
build_images() (
  set -euo pipefail
  local pins="$1" src="$2" out="$3" inputs="$4" helper="$5" mounts="$6" shim="$7" repo="$8"
  local prefix="$9"
  shift 9
  local img line ctx key name tag digest lock=() rec=() i id contract file t sha
  local entry envfile commit held launched runs=() by kind plain=""
  local -A sums=()
  local tools=(/usr/bin/find /usr/sbin/getcap /usr/bin/python3)
  # The comparison's own (launched_bytes), named beside the one this shell finds when they differ.
  if [[ "$(type -P sha256sum)" != /usr/bin/sha256sum ]]; then
    tools+=(/usr/bin/sha256sum)
  fi
  # Every step's failure is checked explicitly: a caller's `||` turns off `set -e` in here.
  retire_lock "$out" || exit 1
  read_pins "$pins" || exit 1
  _files_used "$src" || exit 1
  contract="$(read_contract "$src/contract")" || exit 1
  read_env "$src/env" >/dev/null || exit 1
  # Every pinned base, before anything is assembled, on every call.
  for i in "${!PIN_BASE_REFS[@]}"; do
    id="$(check_base "$helper" "$out" "${PIN_BASE_NAMES[$i]}" "${PIN_BASE_REFS[$i]}")" || exit 1
    rec+=("base ${PIN_BASE_NAMES[$i]} ${PIN_BASE_REFS[$i]} $id")
  done
  for i in "${!PIN_FILE_NAMES[@]}"; do
    rec+=("file ${PIN_FILE_NAMES[$i]} ${PIN_FILE_SHAS[$i]} ${PIN_FILE_URLS[$i]}")
  done
  if [[ " $* " == *" inference-gpu "* ]]; then
    line="$(card_inputs "$pins" "$src")" || exit 1
    while IFS= read -r line; do
      [[ -z "$line" ]] || rec+=("$line")
    done <<<"$line"
  fi
  for img in "$@"; do
    entry="$shim" envfile="$src/env" commit="" kind="" by="$(pins_of "$pins" "$img")"
    case "$img" in
      inference) entry="$out/engine/llama-server" envfile="$src/inference/env" ;;
      inference-gpu)
        entry="$out/engine-gpu/llama-server" envfile="$src/inference-gpu/env" kind="$CARD_KIND"
        ;;
    esac
    line="$(assemble "$by" "$src" "$img" "$entry" "$inputs" "$out")" || exit 1
    read -r ctx key <<<"$line"
    held="$(context_at_use "$by" "$src" "$img" "$entry" "$inputs" "$ctx")" || exit 1
    sums=()
    while read -r name sha; do
      rec+=("context $img $name $sha")
      sums["$name"]="$sha"
    done <<<"$held"
    if [[ "$img" == inference ]]; then
      line="$(engine_built "$out" "$ctx/llama-server")" || exit 1
      read -r commit sha <<<"$line"
      sums[llama-server]="$sha"
      plain="$commit"
    elif [[ "$img" == inference-gpu ]]; then
      commit="$(card_built "$out" "$held" "$plain")" || exit 1
    fi
    # A file with no hash here has none to equal, and is refused.
    launched="$(_launched "$img")" || exit 1
    runs=()
    while read -r name file; do
      runs+=("$file=${sums["$name"]:-}")
    done <<<"$launched"
    bash "$IMAGES_SRC/check-containerfile.sh" "$ctx/Containerfile" "$by" "$img" "$src/bases" ||
      exit 1
    name="${repo//\{\}/$img}"
    tag="$name:$prefix$key"
    # TODO(#437): the key does not cover the helper's configuration, so a tag built under an
    # older one is reused here.
    if ! "$helper" image exists "$tag"; then
      build_context "$helper" "$mounts" "$ctx" "$tag" "$contract" ${commit:+"$commit"} || exit 1
    fi
    # The digest first, then every check by it: the image checked is the image locked.
    digest="$("$helper" image inspect --format '{{.Digest}}' "$tag")" || exit 1
    if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      echo "images: $img: digest '$digest'" >&2
      exit 1
    fi
    check_image "$helper" "$img" "$name@$digest" "$contract" "$envfile" ${commit:+"$commit"} \
      ${kind:+"$kind"} || exit 1
    lock+=("$img=$name@$digest")
    if [[ "$img" == inference ]]; then
      check_engine_image "$helper" "$name@$digest" "$src/inference" "$out/engine" || exit 1
      lock+=("engine_commit=$commit")
      while IFS= read -r line; do
        rec+=("$line")
      done <"$out/engine/record" || exit 1
      tools+=(/usr/bin/readelf)
    elif [[ "$img" == inference-gpu ]]; then
      check_engine_image "$helper" "$name@$digest" "$src/$img" "$out/engine-gpu" "$img" || exit 1
      while IFS= read -r line; do
        rec+=("$line")
      done <"$out/engine-gpu/record" || exit 1
    fi
    launched_bytes "$helper" "$img" "$name@$digest" "${runs[@]}" || exit 1
  done
  for line in "${lock[@]}"; do
    rec+=("lock $line")
  done
  # The host tools the build ran: podman and the runtime from podman's report, the walk's find
  # and getcap, the base check's python3, the readelf that read the engine, and sha256sum and tar
  # as this shell finds them.
  t="$(podman_tools "$helper")" || exit 1
  rec+=("$t")
  for file in "${tools[@]}" "$(type -P sha256sum)" "$(type -P tar)"; do
    t="$(tool_line "$file")" || exit 1
    rec+=("$t")
  done
  printf '%s\n' "${rec[@]}" >"$out/images.fetched.tmp" || exit 1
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
  local lock="$1" dir="$2" line key seen=() tmp engine=0
  if [[ ! -e "$lock" && ! -L "$lock" ]]; then
    echo "images: no build has completed: $lock does not exist (run make images)" >&2
    exit 1
  fi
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
  for key in inference engine_commit; do
    [[ " ${seen[*]} " == *" $key "* ]] && engine=$((engine + 1))
  done
  if ((engine == 1)); then
    echo "images: $lock: inference and engine_commit come together" >&2
    exit 1
  fi
  if ((engine == 0)) && [[ " ${seen[*]} " == *" inference-gpu "* ]]; then
    echo "images: $lock: inference-gpu stands beside inference and engine_commit only" >&2
    exit 1
  fi
  _state_dir_ok "$dir" || exit 1
  tmp="$(mktemp "$dir/.images.lock.XXXXXX")" || exit 1
  if ! { chmod 600 "$tmp" && cat -- "$lock" >"$tmp" && mv -f -T -- "$tmp" "$dir/images.lock"; }; then
    rm -f -- "$tmp"
    exit 1
  fi
  echo "images: installed $dir/images.lock; a sallyd with this XDG_DATA_HOME and HOME reads it" \
    "at its next start"
)

# main [all|fetch|build|gpu|gpu-build|install]: the checkout's paths, wired once. `gpu` is `all` with
# the graphics card's engine image besides (images/card.sh), and `gpu-build` the same without the
# fetch.
main() {
  set -euo pipefail
  local root out helper_bin pstate shim h state inputs word="${1:-all}"
  local images=(workspace harness inference)
  root="$(cd "$IMAGES_SRC/.." && pwd)"
  out="$root/target/images"
  helper_bin="$root/target/debug/examples/build_podman"
  pstate="$out/podman"
  shim="$root/target/x86_64-unknown-linux-musl/release/sally-shim"
  h="$out/helper"
  state="$(env_state_dir)"
  inputs="$state/$INPUTS_DIR"
  case "$word" in
    install)
      install_lock "$out/images.lock" "$state"
      return
      ;;
    fetch | build | all) ;;
    gpu | gpu-build)
      images+=(inference-gpu)
      _state_dir_ok "$state" || exit 1
      # The folder that is written to: it may be on another disk than the checkout.
      mkdir -p "$out" || exit 1
      card_room "$CARD_ROOM_BYTES" "$out" "$state" || exit 1
      ;;
    *)
      echo "usage: build.sh [all|fetch|build|gpu|gpu-build|install]" >&2
      exit 2
      ;;
  esac
  if [[ ! -x "$helper_bin" ]]; then
    echo "images: no build helper (cargo build -p sallyd --example build_podman)" >&2
    exit 1
  fi
  mkdir -p "$out"
  # The functions take the helper as one command: this wrapper, with the state wired in.
  printf '#!/usr/bin/env bash\nexec %q %q "$@"\n' "$helper_bin" "$pstate" >"$h.tmp"
  chmod 755 "$h.tmp"
  mv -f -T -- "$h.tmp" "$h"
  # Each step's failure is checked explicitly, as in the functions: a caller's `||` turns off
  # `set -e` in here.
  case "$word" in
    fetch | all)
      fetch_inputs "$IMAGES_SRC/pins" "$out" "$state" "$h" "$FETCH_CURL" "$FETCH_MAX_BYTES" \
        "$FETCH_TIMEOUT" || exit 1
      ;;
    gpu)
      fetch_card "$IMAGES_SRC/pins" "$out" "$state" "$h" "$FETCH_CURL" "$FETCH_MAX_BYTES" \
        "$CARD_FETCH_TIMEOUT" || exit 1
      ;;
    gpu-build)
      # As the card's fetch does before it asks for anything.
      retire_lock "$out" engine/record || exit 1
      retire_lock "$out" engine-gpu/record || exit 1
      card_pins_agree "$IMAGES_SRC/pins" "$IMAGES_SRC/pins-gpu" || exit 1
      ;;
  esac
  [[ "$word" != fetch ]] || return 0
  build_engine "$IMAGES_SRC/pins" "$IMAGES_SRC" "$out" "$inputs" "$h" "$pstate/mounts.conf" \
    "$root/crates/sally-core/src/model/mod.rs" 'localhost/sallyport-{}' '' || exit 1
  if [[ "$word" == gpu* ]]; then
    build_engine "$IMAGES_SRC/pins" "$IMAGES_SRC" "$out" "$inputs" "$h" "$pstate/mounts.conf" \
      "$root/crates/sally-core/src/model/mod.rs" 'localhost/sallyport-{}' '' engine-gpu || exit 1
  fi
  build_images "$IMAGES_SRC/pins" "$IMAGES_SRC" "$out" "$inputs" "$h" "$pstate/mounts.conf" \
    "$shim" 'localhost/sallyport-{}' '' "${images[@]}" || exit 1
  if [[ "$word" != gpu* ]]; then
    echo "images: the lock has no engine image for a graphics card; make images-gpu builds one"
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
