#!/usr/bin/env bash
# images/build.sh [all|fetch|build]: the image build behind `make images` (default: all).
#
# Every podman call runs through the build helper (crates/sallyd/examples/build_podman.rs):
# sallyd's own hermetic podman setup, in a state directory of this checkout (never sallyd's),
# with the storage roots read and judged first and the private state re-checked around each call.
# Built images go to the user's image store, the one sallyd's launches read.
#
# fetch  Has the network. Pulls each base image of images/pins by digest (with an auth file of
#        its own holding no credential) and compares the digest the store reports; downloads each
#        pinned file with images/fetch.sh. Runs nothing it fetched.
# build  No network. For each image: assembles a build context from images/ files, the static
#        shim and the fetched files only; refuses a file it did not name; hashes every input at
#        use; runs images/check-containerfile.sh on the context's Containerfile; builds with
#        --network=none --pull=never; then checks the image from outside (its config, no
#        set-uid or set-gid entry, no file capability, the entry in place) without running it.
#        Only when every image passes does it write images.lock and, beside it, images.fetched.
#
# Output: target/images/ (IMAGES_OUT). `make images` never changes what a running sallyd uses:
# installing the lock is a separate step.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${IMAGES_OUT:-$root/target/images}"
state="$out/podman"
helper="${BUILD_PODMAN:-$root/target/debug/examples/build_podman}"
shim="${SHIM:-$root/target/x86_64-unknown-linux-musl/release/sally-shim}"
pins="$root/images/pins"
# The entry the launch argv runs (crates/sallyd/src/sandbox/argv.rs ENTRY; a test compares them).
ENTRY=/opt/sallyport/entry
# The user every image declares (the launch sets the session's own with --user).
IMAGE_USER=65534:65534
IMAGES=(workspace harness)

# shellcheck source=images/lib.sh
source "$root/images/lib.sh"

die() {
  echo "images: $*" >&2
  exit 1
}

# One podman call through the helper.
hp() {
  "$helper" "$state" "$@"
}

sha() {
  local s
  s="$(sha256sum -- "$1")"
  printf '%s' "${s%% *}"
}

fetch() {
  mkdir -p "$out/fetched"
  printf '{}\n' >"$out/auth.json"
  chmod 600 "$out/auth.json"
  local i ref got
  for i in "${!PIN_BASE_REFS[@]}"; do
    ref="${PIN_BASE_REFS[$i]}"
    hp pull -q --authfile "$out/auth.json" "$ref" >/dev/null
    got="$(hp image inspect --format '{{.Digest}}' "$ref")"
    [[ "$got" == "${ref##*@}" ]] || die "${PIN_BASE_NAMES[$i]}: the store reports $got for $ref"
  done
  for i in "${!PIN_FILE_NAMES[@]}"; do
    bash "$root/images/fetch.sh" "${PIN_FILE_NAMES[$i]}" "${PIN_FILE_URLS[$i]}" \
      "${PIN_FILE_SHAS[$i]}" "${PIN_FILE_BYTES[$i]}" "$out/fetched"
  done
}

# The context's files, as "name source" lines: what the build copies, and nothing else.
sources() {
  local img="$1" i
  printf 'Containerfile %s\n' "$root/images/$img/Containerfile"
  printf 'entry %s\n' "$root/images/entry"
  printf 'sally-shim %s\n' "$shim"
  for i in "${!PIN_FILE_NAMES[@]}"; do
    printf '%s %s\n' "${PIN_FILE_NAMES[$i]}" "$out/fetched/${PIN_FILE_NAMES[$i]}"
  done
}

# The pinned SHA-256 of a fetched file, or nothing for a file from this checkout.
pinned_sha() {
  local i
  for i in "${!PIN_FILE_NAMES[@]}"; do
    if [[ "${PIN_FILE_NAMES[$i]}" == "$1" ]]; then
      printf '%s' "${PIN_FILE_SHAS[$i]}"
    fi
  done
}

# assemble <image>: prints the context directory, named by the inputs' key. A directory already
# there must hold exactly these bytes; it is reused, never cleaned.
assemble() {
  local img="$1" name src want key=() k ctx
  while read -r name src; do
    [[ -f "$src" ]] || die "$img: $name: missing ($src)"
    want="$(pinned_sha "$name")"
    if [[ -n "$want" && "$(sha "$src")" != "$want" ]]; then
      die "$img: $name: differs from images/pins"
    fi
    key+=("$name $(sha "$src")")
  done < <(sources "$img")
  k="$(printf '%s\n' "${key[@]}" "$(sha "$pins")" | sha256sum)"
  k="${k:0:16}"
  ctx="$out/context/$img-$k"
  if [[ ! -d "$ctx" ]]; then
    mkdir -p "$ctx.new"
    while read -r name src; do
      cp -- "$src" "$ctx.new/$name"
      chmod 0644 "$ctx.new/$name"
    done < <(sources "$img")
    chmod 0755 "$ctx.new/entry" "$ctx.new/sally-shim"
    mv -T -- "$ctx.new" "$ctx"
  fi
  printf '%s %s\n' "$ctx" "$k"
}

# at_use <image> <context>: the context holds exactly the named files, each with the bytes of
# its source, and each fetched file the bytes images/pins names. Checked just before the build.
at_use() {
  local img="$1" ctx="$2" name src want names=() got
  while read -r name src; do
    names+=("$name")
    want="$(pinned_sha "$name")"
    [[ -n "$want" ]] || want="$(sha "$src")"
    [[ "$(sha "$ctx/$name")" == "$want" ]] || die "$img: $name changed before the build"
  done < <(sources "$img")
  got="$(cd "$ctx" && find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort)"
  [[ "$got" == "$(printf '%s\n' "${names[@]}" | LC_ALL=C sort)" ]] ||
    die "$img: the context holds a file it did not name: $(tr '\n' ' ' <<<"$got")"
}

# check_image <image> <tag>: the image's config, then its files from outside, running nothing
# from it. The walk mounts the image under `podman unshare`, unmounts it on exit, and then
# confirms no mount of it remains.
check_image() {
  local img="$1" tag="$2" cfg want left
  cfg="$(hp image inspect --format \
    'entrypoint={{json .Config.Entrypoint}} health={{json .Config.Healthcheck}} volumes={{len .Config.Volumes}} user={{.Config.User}}' \
    "$tag")"
  want="entrypoint=null health=null volumes=0 user=$IMAGE_USER"
  [[ "$cfg" == "$want" ]] || die "$img: config: $cfg (want $want)"
  [[ -x /usr/bin/find && -x /usr/sbin/getcap ]] || die "the walk needs /usr/bin/find and /usr/sbin/getcap"
  # shellcheck disable=SC2016 # expanded by the shell inside podman unshare
  hp unshare /bin/sh -c '
    set -eu
    m="$(podman image mount "$1")"
    trap "podman image umount \"$1\" >/dev/null" EXIT
    [ -f "$m$2" ] && [ -x "$m$2" ] || { echo "no executable entry at $2" >&2; exit 1; }
    s="$(/usr/bin/find "$m" -xdev -perm /6000 -printf "%m /%P\n")"
    [ -z "$s" ] || { echo "set-id entries: $s" >&2; exit 1; }
    c="$(/usr/sbin/getcap -r "$m")"
    [ -z "$c" ] || { echo "file capabilities: $c" >&2; exit 1; }
  ' sh "$tag" "$ENTRY" || die "$img: the walk from outside failed"
  left="$(hp unshare podman image mount)"
  [[ -z "$left" ]] || die "$img: an image mount remains: $left"
}

build() {
  local img ctx key tag lock=() digest line
  for img in "${IMAGES[@]}"; do
    line="$(assemble "$img")"
    read -r ctx key <<<"$line"
    at_use "$img" "$ctx"
    bash "$root/images/check-containerfile.sh" "$ctx/Containerfile" "$pins"
    tag="localhost/sallyport-$img:$key"
    if ! hp image exists "$tag"; then
      hp --default-mounts-file "$state/mounts.conf" build --pull=never --network=none \
        --no-cache --timestamp 0 -q -f "$ctx/Containerfile" -t "$tag" "$ctx" >/dev/null
    fi
    check_image "$img" "$tag"
    digest="$(hp image inspect --format '{{.Digest}}' "$tag")"
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "$img: digest '$digest'"
    lock+=("$img=localhost/sallyport-$img@$digest")
  done
  local i fetched=()
  for i in "${!PIN_BASE_REFS[@]}"; do
    fetched+=("base ${PIN_BASE_NAMES[$i]} ${PIN_BASE_REFS[$i]}")
  done
  for i in "${!PIN_FILE_NAMES[@]}"; do
    fetched+=("file ${PIN_FILE_NAMES[$i]} ${PIN_FILE_SHAS[$i]} ${PIN_FILE_URLS[$i]}")
  done
  printf '%s\n' "${fetched[@]}" >"$out/images.fetched.tmp"
  printf '%s\n' "${lock[@]}" >"$out/images.lock.tmp"
  mv -f -- "$out/images.fetched.tmp" "$out/images.fetched"
  mv -f -- "$out/images.lock.tmp" "$out/images.lock"
  echo "images: wrote $out/images.lock"
}

main() {
  local step="${1:-all}"
  [[ -x "$helper" ]] || die "no build helper at $helper (cargo build -p sallyd --example build_podman)"
  read_pins "$pins"
  mkdir -p "$out"
  case "$step" in
    fetch) fetch ;;
    build) build ;;
    all) fetch && build ;;
    *) die "usage: build.sh [all|fetch|build]" ;;
  esac
}

main "$@"
