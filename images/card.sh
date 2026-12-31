# images/card.sh: what the engine image for the graphics card adds to the image build (sourced by
# images/build.sh, not run). It is built by `make images-gpu` alone, from pins of its own
# (images/pins-gpu), and no session uses it yet.
#
# The processor's images do not depend on any of it: images/pins is part of every image's key, so
# the card's inputs stand in a file of their own.

# The images that go by images/pins-gpu: the one the card's engine is compiled in, and the one that
# holds it.
CARD_IMAGES=(engine-gpu inference-gpu)
# The inputs that both engines are built from; each stands in both files.
CARD_SHARED=(compiler engine-source cmake)
# What the image holds beside the engine, from the compiler's base: the loader, and the C libraries
# that the engine or a file of the graphics driver names. The driver's files come with the machine.
CARD_LIBS=(ld-linux-x86-64.so.2 libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1)
# What the engine's help writes to stderr where there is no driver: compared with the committed
# file images/engine-gpu/help-stderr, never passed over.
CARD_NOTES=help-stderr
# The most bytes one output of the card's compile image may hold: the engine's 824,783,664, most of
# them NVIDIA's matrix library, and a tenth more.
CARD_FILE_MAX_BYTES=907262030
# The label that the card's image carries besides the contract's and the engine's commit, and its
# value: a LABEL line of images/inference-gpu/Containerfile. The processor's image must not have it.
CARD_LABEL=sallyport.engine-kind
CARD_KIND=card

# What a build of the card's image needs free, in bytes: the archives, their copy in the build's
# context, the compile image and the finished one.
CARD_ROOM_BYTES=21474836480
# The most seconds one download may take: the matrix library's 944 MB pass at 270 kB a second.
CARD_FETCH_TIMEOUT=3600

# card_room <bytes> <dir>...: each folder's filesystem has that much free, else one line that names
# the first that has not. The image store lies beside sallyd's state directory.
card_room() {
  local need="$1" dir free
  shift
  for dir in "$@"; do
    free="$(df --output=avail -B1 -- "$dir" | tail -n 1)" || return 1
    free="${free//[[:space:]]/}"
    if [[ ! "$free" =~ ^[0-9]+$ ]] || ((free < need)); then
      echo "images: the graphics card's engine image needs $((need >> 30)) GiB free at $dir," \
        "which has ${free:-an unknown number of} bytes" >&2
      return 1
    fi
  done
}

# card_libs_at: "name path" lines: where the card's image holds the loader and the libraries: the
# path that programs name for the loader, and a folder it searches by itself.
card_libs_at() {
  local f
  for f in "${CARD_LIBS[@]}"; do
    case "$f" in
      ld-*) printf '%s /lib64/%s\n' "$f" "$f" ;;
      *) printf '%s /lib/x86_64-linux-gnu/%s\n' "$f" "$f" ;;
    esac
  done
}

# is_card <image>: whether the image is one of the card's.
is_card() {
  local img
  for img in "${CARD_IMAGES[@]}"; do
    [[ "$1" != "$img" ]] || return 0
  done
  return 1
}

# pins_of <pins> <image>: the pins file the image goes by: the card's beside the one given for the
# card's images, else the one given.
pins_of() {
  if is_card "$2"; then
    printf '%s-gpu' "$1"
  else
    printf '%s' "$1"
  fi
}

# _pin_lines: after read_pins, one line for each entry: its name, then all that pins it, without
# the image a file is for.
_pin_lines() {
  local i
  for i in "${!PIN_BASE_NAMES[@]}"; do
    printf '%s base %s\n' "${PIN_BASE_NAMES[$i]}" "${PIN_BASE_REFS[$i]}"
  done
  for i in "${!PIN_FILE_NAMES[@]}"; do
    printf '%s file %s %s %s\n' "${PIN_FILE_NAMES[$i]}" "${PIN_FILE_URLS[$i]}" \
      "${PIN_FILE_SHAS[$i]}" "${PIN_FILE_BYTES[$i]}"
  done
}

# card_pins_agree <pins> <card's pins>: a name that stands in both files is the same input in both,
# the three that both engines are built from do, every file of the card's is for its compile image,
# and no file of the processor's is for the card or comes from NVIDIA. Else one line that names it.
card_pins_agree() (
  set -euo pipefail
  local pins="$1" card="$2" i name rest lines
  local -A plain=() both=()
  _disagree() {
    echo "images: pins: $*" >&2
    exit 1
  }
  read_pins "$pins" || exit 1
  for i in "${!PIN_FILE_NAMES[@]}"; do
    if is_card "${PIN_FILE_IMAGES[$i]}" || [[ "${PIN_FILE_URLS[$i],,}" == *nvidia* ]]; then
      _disagree "${PIN_FILE_NAMES[$i]} is the card's and stands in $pins"
    fi
  done
  lines="$(_pin_lines)" || exit 1
  while read -r name rest; do
    plain["$name"]="$rest"
  done <<<"$lines"
  read_pins "$card" || exit 1
  for i in "${!PIN_FILE_NAMES[@]}"; do
    [[ "${PIN_FILE_IMAGES[$i]}" == engine-gpu ]] ||
      _disagree "$card: ${PIN_FILE_NAMES[$i]} is for ${PIN_FILE_IMAGES[$i]}, not for engine-gpu"
  done
  lines="$(_pin_lines)" || exit 1
  while read -r name rest; do
    [[ -n "${plain[$name]:-}" ]] || continue
    [[ "${plain[$name]}" == "$rest" ]] || _disagree "$name differs between $pins and $card"
    both["$name"]=1
  done <<<"$lines"
  for name in "${CARD_SHARED[@]}"; do
    [[ -n "${both[$name]:-}" ]] || _disagree "$name does not stand in both $pins and $card"
  done
)

# card_inputs <pins> <src>: the two pins files agree, every file of the card's reaches an image that
# <src> has, and prints the record's line for each file that stands in the card's alone.
card_inputs() (
  set -euo pipefail
  local pins="$1" src="$2" i
  local -A plain=()
  card_pins_agree "$pins" "$pins-gpu" || exit 1
  read_pins "$pins" || exit 1
  for i in "${PIN_FILE_NAMES[@]}"; do
    plain["$i"]=1
  done
  read_pins "$pins-gpu" || exit 1
  _files_used "$src" || exit 1
  for i in "${!PIN_FILE_NAMES[@]}"; do
    [[ -z "${plain[${PIN_FILE_NAMES[$i]}]:-}" ]] || continue
    printf 'file %s %s %s\n' "${PIN_FILE_NAMES[$i]}" "${PIN_FILE_SHAS[$i]}" "${PIN_FILE_URLS[$i]}"
  done
)

# card_built <out> <held> <commit of the processor's engine>: the engine, the loader and every
# library in the context of the card's image are the ones that the engine's build recorded, by the
# hashes that context_at_use printed (<held>; a file hashed again may have changed), and that
# engine has the processor's commit, which one line of the lock gives for both. Prints it.
card_built() (
  set -euo pipefail
  local record="$1/engine-gpu/record" held="$2" plain="$3" kind name value commit="" f
  local -A sums=() has=()
  if [[ -z "$plain" ]]; then
    echo "images: inference-gpu: built only beside the processor's inference image" >&2
    exit 1
  fi
  if [[ -f "$record" && ! -L "$record" ]]; then
    while read -r kind name value; do
      case "$kind" in
        engine) commit="$name" ;;
        output) sums["$name"]="$value" ;;
      esac
    done <"$record"
  fi
  while read -r name value; do
    has["$name"]="$value"
  done <<<"$held"
  for f in llama-server "${CARD_LIBS[@]}"; do
    if [[ -z "$commit" || -z "${has[$f]:-}" || "${has[$f]}" != "${sums[$f]:-}" ]]; then
      echo "images: inference-gpu: $1/engine-gpu holds no $f with its record: build it first" >&2
      exit 1
    fi
  done
  if [[ "$commit" != "$plain" ]]; then
    echo "images: inference-gpu: $commit and $plain: the lock has one engine commit for both" >&2
    exit 1
  fi
  printf '%s' "$commit"
)

# fetch_card <pins> <out> <state dir> <helper> <curl> <max bytes> <timeout s>: the inputs of all the
# images, the card's too, each once. The two pins files are compared before anything is asked for,
# so an input that stands in both is the same one. A fetch that fails leaves neither engine's
# record.
fetch_card() (
  set -euo pipefail
  retire_lock "$2" engine/record || exit 1
  retire_lock "$2" engine-gpu/record || exit 1
  card_pins_agree "$1" "$1-gpu" || exit 1
  fetch_inputs "$@" || exit 1
  fetch_inputs "$1-gpu" "${@:2}" "$1" || exit 1
)
