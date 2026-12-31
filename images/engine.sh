# images/engine.sh: the engine's build, llama.cpp's server compiled from its pinned source, and the
# inference image's own checks (sourced by images/build.sh, not run). The image build_engine
# builds is a place to compile in: it is never locked, installed or run, and check_image never
# sees it. Only its outputs are used, and they are read from outside, with nothing of the image
# running. build_images puts the engine into the inference image (images/inference).
#
# The committed side is images/engine/: its Containerfile, compile.sh (the build step) and
# tables.cpp, and three snapshots of what the engine says about itself, each after a first line
# `# engine commit <40 hex>`: `flags` (its whole help text), `key-names` (the metadata keys it
# names) and `value-types` (its tensor and metadata types). The build fails when the engine it
# built says anything else, so a moved engine cannot pass with these tables of the old one.
# sally-core's tests hold its tensor types, its key names and its metadata types against the same
# snapshots.
#
# <out>/engine/llama-server is a finished build's only while <out>/engine/record stands beside it
# with its sha256: a run that fails may leave the file of an earlier build, or a refused one.

# Where the pinned source comes from, and the one line of sally-core that names its commit.
ENGINE_URL_RE='^https://codeload\.github\.com/ggml-org/llama\.cpp/tar\.gz/([0-9a-f]{40})$'
ENGINE_CONST_RE='^pub const ENGINE_COMMIT: &str = "([0-9a-f]{40})";$'
ENGINE_TABLES=(flags key-names value-types)
# The folder of the built image that holds the outputs, and the most bytes one may hold (the
# engine: about 17 MiB).
ENGINE_OUT=/opt/out
ENGINE_FILE_MAX_BYTES=67108864

# Where the inference image holds the engine: the launch starts it by its bare name, through the
# image's PATH (images/inference/env; a test of sallyd compares them).
ENGINE_ENTRY=/usr/local/bin/llama-server
# The label the inference image carries besides the contract's: the engine's commit.
ENGINE_LABEL=sallyport.engine-commit

# engine_commit <src> <model file>: prints the engine's commit when every committed copy of it is
# the same: the pinned source's address, sally-core's constant (exactly one line names it) and the
# first line of each snapshot. The step itself adds the one in the source's own header. Needs
# read_pins to have run.
engine_commit() {
  local src="$1" model="$2" commit="" line got="" n=0 i t
  for i in "${!PIN_FILE_NAMES[@]}"; do
    if [[ "${PIN_FILE_NAMES[$i]}" == engine-source &&
      "${PIN_FILE_URLS[$i]}" =~ $ENGINE_URL_RE ]]; then
      commit="${BASH_REMATCH[1]}"
    fi
  done
  if [[ -z "$commit" ]]; then
    echo "images: engine: no engine-source at one commit of ggml-org/llama.cpp is pinned" >&2
    return 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == *"const ENGINE_COMMIT"* ]]; then
      n=$((n + 1)) got="$line"
    fi
  done <"$model" || return 1
  if [[ "$n" -ne 1 || ! "$got" =~ $ENGINE_CONST_RE || "${BASH_REMATCH[1]}" != "$commit" ]]; then
    echo "images: engine: $model: want one line, ENGINE_COMMIT at the pinned $commit" >&2
    return 1
  fi
  for t in "${ENGINE_TABLES[@]}"; do
    line=""
    IFS= read -r line <"$src/engine/$t" || true
    if [[ "$line" != "# engine commit $commit" ]]; then
      echo "images: engine: images/engine/$t is not stamped with the pinned commit $commit" >&2
      return 1
    fi
  done
  printf '%s' "$commit"
}

# engine_outputs <helper> <ref> <dir> <image> <max bytes> <file>...: copies the files, the engine
# and its tables, out of the image into <dir>, from outside (`podman unshare`): each one a regular
# file with no link on its path, no set-id bit and 1 to <max> bytes, copied under a temporary name
# and renamed.
engine_outputs() (
  set -euo pipefail
  local helper="$1" ref="$2" dir="$3" img="$4" max="$5" mounted
  shift 5
  mkdir -p "$dir" || exit 1
  # shellcheck disable=SC2016 # expanded by the shell inside podman unshare
  if ! mounted="$("$helper" unshare /bin/sh -c "$FIRST_LINK_SH"'
    set -eu
    r="$1" d="$2" from="$3" max="$4"
    shift 4
    m="$(podman image mount "$r")"
    trap "podman image umount \"$r\" >/dev/null" EXIT
    printf "%s\n" "$m"
    for f in "$@"; do
      p="$m$from/$f"
      l="$(first_link "$m" "$from/$f")"
      [ -z "$l" ] || { echo "$f: a link at $l" >&2; exit 1; }
      [ -f "$p" ] || { echo "$f: not a regular file" >&2; exit 1; }
      [ ! -u "$p" ] && [ ! -g "$p" ] || { echo "$f: a set-id bit" >&2; exit 1; }
      s="$(stat -c %s -- "$p")"
      [ "$s" -ge 1 ] && [ "$s" -le "$max" ] || { echo "$f: $s bytes (1 to $max)" >&2; exit 1; }
      cp --remove-destination -- "$p" "$d/.$f.tmp"
      chmod 644 -- "$d/.$f.tmp"
      mv -f -T -- "$d/.$f.tmp" "$d/$f"
    done
  ' sh "$ref" "$dir" "$ENGINE_OUT" "$max" "$@")"; then
    echo "images: $img: its outputs were not taken from the image" >&2
    exit 1
  fi
  no_mount_left "$helper" "$img" "$mounted"
)

# as_committed <image> <committed file> <read file>: the two are the same bytes. Else the first
# lines that differ go to stderr, cut, every byte that is not printable shown as `?`.
as_committed() {
  local at="images/${2#"${2%/*/*}/"}"
  cmp -s -- "$2" "$3" && return 0
  echo "images: $1: ${2##*/} differs from $at (< committed, > built):" >&2
  { diff -a -- "$2" "$3" || true; } | head -n 20 | head -c 4096 |
    LC_ALL=C tr -c '\n\040-\176' '?' >&2 || true
  return 1
}

# build_engine <pins> <src> <out> <inputs> <helper> <mounts file> <model file> <repo> <tag prefix>
# [<image>]: compiles the engine and leaves it with its tables in <out>/<image>/, and beside them
# the record: the commit and the image, the files of the context and the outputs with their sha256.
# <image> is `engine`, or `engine-gpu` for the graphics card's (images/card.sh), whose tables are
# compared with the same snapshots. Every output is read again and compared on every run, whether
# the image was built now or before (#437). Any failure leaves no images.lock and no record.
build_engine() (
  set -euo pipefail
  local src="$2" out="$3" inputs="$4" helper="$5" mounts="$6" model="$7" repo="$8" prefix="$9"
  local img="${10:-engine}" pins dir="$3/${10:-engine}" max="$ENGINE_FILE_MAX_BYTES"
  local commit contract line ctx key held name i base="" tag digest sha t rec=()
  local files=(llama-server "${ENGINE_TABLES[@]}")
  if is_card "$img"; then
    max="$CARD_FILE_MAX_BYTES"
    files+=("${CARD_LIBS[@]}" "$CARD_NOTES")
  fi
  # Every step's failure is checked explicitly: a caller's `||` turns off `set -e` in here.
  retire_lock "$out" "$img/record" || exit 1
  pins="$(pins_of "$1" "$img")" || exit 1
  read_pins "$pins" || exit 1
  commit="$(engine_commit "$src" "$model")" || exit 1
  contract="$(read_contract "$src/contract")" || exit 1
  line="$(assemble "$pins" "$src" "$img" "" "$inputs" "$out")" || exit 1
  read -r ctx key <<<"$line"
  held="$(context_at_use "$pins" "$src" "$img" "" "$inputs" "$ctx")" || exit 1
  bash "$IMAGES_SRC/check-containerfile.sh" "$ctx/Containerfile" "$pins" "$img" "$src/bases" ||
    exit 1
  # The file names exactly one pinned base; an ONBUILD trigger in it would be a step of ours.
  for i in "${!PIN_BASE_REFS[@]}"; do
    if grep -Fxq -- "FROM ${PIN_BASE_REFS[$i]}" "$ctx/Containerfile"; then
      base="${PIN_BASE_REFS[$i]}"
      check_base "$helper" "$out" "${PIN_BASE_NAMES[$i]}" "$base" >/dev/null || exit 1
    fi
  done
  if [[ -z "$base" ]]; then
    echo "images: $img: no line is FROM and a pinned base reference" >&2
    exit 1
  fi
  name="${repo//\{\}/$img}"
  tag="$name:$prefix$key"
  if ! "$helper" image exists "$tag"; then
    build_context "$helper" "$mounts" "$ctx" "$tag" "$contract" || exit 1
  fi
  digest="$("$helper" image inspect --format '{{.Digest}}' "$tag")" || exit 1
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "images: $img: digest '$digest'" >&2
    exit 1
  fi
  engine_outputs "$helper" "$name@$digest" "$dir" "$img" "$max" "${files[@]}" || exit 1
  for t in "${ENGINE_TABLES[@]}"; do
    as_committed "$img" "$src/engine/$t" "$dir/$t" || exit 1
  done
  if is_card "$img"; then
    as_committed "$img" "$src/$img/$CARD_NOTES" "$dir/$CARD_NOTES" || exit 1
  fi
  rec+=("engine $commit $name@$digest")
  while IFS= read -r line; do
    rec+=("context $img $line")
  done <<<"$held"
  for t in "${files[@]}"; do
    sha="$(_sha "$dir/$t")" || exit 1
    rec+=("output $t $sha")
  done
  printf '%s\n' "${rec[@]}" >"$dir/.record.tmp" || exit 1
  mv -f -T -- "$dir/.record.tmp" "$dir/record" || exit 1
)

# engine_built <out> <file>: <file> (the engine in the inference image's build context) is the one
# the engine's build recorded; prints "<commit> <sha256>" as recorded.
engine_built() {
  local record="$1/engine/record" kind name value commit="" sha="" got
  if [[ -f "$record" && ! -L "$record" ]]; then
    while read -r kind name value; do
      case "$kind $name" in
        "engine "*) commit="$name" ;;
        "output llama-server") sha="$value" ;;
      esac
    done <"$record"
  fi
  got="$(_sha "$2")" || return 1
  if [[ ! "$commit" =~ ^[0-9a-f]{40}$ || "$got" != "$sha" ]]; then
    echo "images: inference: $1/engine holds no engine with its record: build it first" >&2
    return 1
  fi
  printf '%s %s' "$commit" "$sha"
}

# elf_needs <file> [library]: over what readelf printed of a program's header, program headers and
# dynamic section: what it would load at its start, one line each (a library, a search path, a
# loader), or `none`. Refused unless it is position-independent (or, with `library`, a shared
# library), its dynamic section was read and the search itself ran, so an empty answer never stands
# for a program that could not be read.
elf_needs() {
  local found rc=0 type='Position-Independent Executable' what="the engine" as="program"
  local entries='NEEDED|RPATH|RUNPATH|AUXILIARY|FILTER|AUDIT|DEPAUDIT'
  if [[ "${2:-}" == library ]]; then
    type='Shared object' what="a library" as="shared one"
  fi
  if ! grep -Eq "^ *Type: +DYN \\($type file\\)\$" "$1" ||
    ! grep -Eq '^Dynamic section at offset 0x[0-9a-f]+ contains [0-9]+ entr(y|ies):$' "$1"; then
    echo "images: $what was not read as a position-independent $as" >&2
    return 1
  fi
  found="$(grep -aE "\\(($entries)\\)|^ *INTERP |program interpreter" "$1")" || rc=$?
  # grep ends 1 when it found nothing, and higher when it failed.
  case "$rc" in
    0) found="$(tr -s ' ' <<<"$found")" || rc=2 ;;
    1) found=none rc=0 ;;
  esac
  if [[ "$rc" -ne 0 ]]; then
    echo "images: what $what would load was not read" >&2
    return 1
  fi
  printf '%s\n' "$found"
}

# check_engine_image <helper> <ref> <committed> <dir> [<image>]: the inference image from outside,
# running nothing from it, after check_image: every path in it, with its type, mode, owner and link
# target, equals <committed>/files, and what the engine would load equals <committed>/libs. With
# inference-gpu, that list has the needs of each file of ours in the image, the loader and the
# libraries too, each line after the file's path. What was read stays in <dir>. A byte of a name
# that is not printable is shown as `?`. The list of libraries does not show what is linked into the
# program itself. RT-SUP-03, the image build's part.
check_engine_image() (
  set -euo pipefail
  local helper="$1" ref="$2" committed="$3" dir="$4" img="${5:-inference}" mounted what name path
  local launched needs n=0 paths=()
  for what in find readelf; do
    if [[ ! -x "/usr/bin/$what" ]]; then
      echo "images: $img: the checks need /usr/bin/$what" >&2
      exit 1
    fi
  done
  launched="$(_launched "$img")" || exit 1
  while read -r name path; do
    paths+=("$path")
  done <<<"$launched"
  # shellcheck disable=SC2016 # expanded by the shell inside podman unshare
  if ! mounted="$("$helper" unshare /bin/sh -c "$FIRST_LINK_SH"'
    set -eu
    r="$1" d="$2"
    shift 2
    m="$(podman image mount "$r")"
    trap "podman image umount \"$r\" >/dev/null" EXIT
    printf "%s\n" "$m"
    /usr/bin/find "$m" -xdev \( -type l -printf "%y %m %U:%G /%P -> %l\0" \) \
      -o -printf "%y %m %U:%G /%P\0" >"$d/.paths.tmp"
    n=0
    for e in "$@"; do
      l="$(first_link "$m" "$e")"
      [ -z "$l" ] || { echo "a link at $l" >&2; exit 1; }
      # A file readelf cannot read is judged by what it printed, not by its status.
      LC_ALL=C /usr/bin/readelf -W -h -l -d "$m$e" >"$d/.elf.$n.tmp" 2>&1 || true
      n=$((n + 1))
    done
  ' sh "$ref" "$dir" "${paths[@]}")"; then
    echo "images: $img: the image was not read from outside" >&2
    exit 1
  fi
  no_mount_left "$helper" "$img" "$mounted" || exit 1
  LC_ALL=C tr '\0\001-\037\177-\377' '\n?' <"$dir/.paths.tmp" | LC_ALL=C sort >"$dir/files" ||
    exit 1
  if is_card "$img"; then
    : >"$dir/libs" || exit 1
    while read -r name path; do
      what=""
      [[ "$name" == llama-server ]] || what=library
      if ! needs="$(elf_needs "$dir/.elf.$n.tmp" "$what")"; then
        echo "images: $img: that was $path" >&2
        exit 1
      fi
      while IFS= read -r what; do
        printf '%s: %s\n' "$path" "$what"
      done <<<"$needs" >>"$dir/libs" || exit 1
      n=$((n + 1))
    done <<<"$launched"
  else
    if ! elf_needs "$dir/.elf.0.tmp" >"$dir/libs"; then
      echo "images: $img: that was ${paths[0]}" >&2
      exit 1
    fi
  fi
  for what in files libs; do
    as_committed "$img" "$committed/$what" "$dir/$what" || exit 1
  done
)
