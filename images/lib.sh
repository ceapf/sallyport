# images/lib.sh: the pins file reader shared by the image build's scripts (sourced, not run).
#
# read_pins <file> fills, in file order:
#   PIN_BASE_NAMES, PIN_BASE_REFS                          (base entries)
#   PIN_FILE_NAMES, PIN_FILE_URLS, PIN_FILE_SHAS, PIN_FILE_BYTES, PIN_FILE_IMAGES   (file entries)
# and fails (exit 1, one line on stderr naming the line) on any line that is not a comment, a
# blank line or one well-formed entry, and on a name used twice.

# A base reference: a fully qualified registry host (a dotted name, optionally with a port), a
# lowercase repository path, and a sha256 digest. No tag, no transport prefix, no short name
# that the system registries.conf could expand.
PIN_REF_RE='^[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]+)?/[a-z0-9]+([._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}$'
PIN_NAME_RE='^[a-z0-9][a-z0-9-]{0,62}$'
PIN_URL_RE='^https://[^[:space:][:cntrl:]]+$'
PIN_SHA_RE='^[0-9a-f]{64}$'
PIN_BYTES_RE='^[1-9][0-9]{0,11}$'

read_pins() {
  local file="$1" n=0 line kind name
  local -a f
  local -A seen=()
  PIN_BASE_NAMES=() PIN_BASE_REFS=()
  PIN_FILE_NAMES=() PIN_FILE_URLS=() PIN_FILE_SHAS=() PIN_FILE_BYTES=() PIN_FILE_IMAGES=()
  if [[ ! -f "$file" ]]; then
    echo "pins: $file: not a regular file" >&2
    return 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    if [[ "$line" == *$'\r'* || "$line" == *$'\t'* ]]; then
      echo "pins: $file:$n: a carriage return or tab" >&2
      return 1
    fi
    [[ -z "$line" || "$line" == "#"* ]] && continue
    read -r -a f <<<"$line"
    kind="${f[0]}" name="${f[1]:-}"
    if [[ ! "$name" =~ $PIN_NAME_RE ]]; then
      echo "pins: $file:$n: bad name '$name'" >&2
      return 1
    fi
    # The build context's own files (Containerfile cannot match the name form).
    if [[ "$name" == harness || "$name" == sally-shim ]]; then
      echo "pins: $file:$n: '$name' is reserved" >&2
      return 1
    fi
    if [[ -n "${seen[$name]:-}" ]]; then
      echo "pins: $file:$n: '$name' named twice" >&2
      return 1
    fi
    seen[$name]=1
    case "$kind" in
      base)
        if [[ ${#f[@]} -ne 3 || ! "${f[2]}" =~ $PIN_REF_RE ]]; then
          echo "pins: $file:$n: want: base <name> <registry>/<repository>@sha256:<64 hex>" >&2
          return 1
        fi
        PIN_BASE_NAMES+=("$name") PIN_BASE_REFS+=("${f[2]}")
        ;;
      file)
        if [[ ${#f[@]} -ne 6 || ! "${f[2]}" =~ $PIN_URL_RE || ! "${f[3]}" =~ $PIN_SHA_RE ||
          ! "${f[4]}" =~ $PIN_BYTES_RE || ! "${f[5]}" =~ $PIN_NAME_RE ]]; then
          echo "pins: $file:$n: want: file <name> https://<url> <sha256> <bytes> <image>" >&2
          return 1
        fi
        PIN_FILE_NAMES+=("$name") PIN_FILE_URLS+=("${f[2]}")
        PIN_FILE_SHAS+=("${f[3]}") PIN_FILE_BYTES+=("${f[4]}") PIN_FILE_IMAGES+=("${f[5]}")
        ;;
      *)
        echo "pins: $file:$n: unknown entry '$kind'" >&2
        return 1
        ;;
    esac
  done <"$file"
}
