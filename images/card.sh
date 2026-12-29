# images/card.sh: what the engine image for the graphics card adds to the image build (sourced by
# images/build.sh, not run). It is built by `make images-gpu` alone, from pins of its own
# (images/pins-gpu), and no launch uses it.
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
# The most bytes one output of the card's compile image may hold.
CARD_FILE_MAX_BYTES=536870912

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

# fetch_card <pins> <out> <state dir> <helper> <curl> <max bytes> <timeout s>: the inputs of all the
# images, the card's too, each once. The two pins files are compared before anything is asked for,
# so an input that stands in both is the same one. A fetch that fails leaves neither engine's record.
fetch_card() (
  set -euo pipefail
  retire_lock "$2" engine-gpu/record || exit 1
  card_pins_agree "$1" "$1-gpu" || exit 1
  fetch_inputs "$@" || exit 1
  fetch_inputs "$1-gpu" "${@:2}" "$1" || exit 1
)
