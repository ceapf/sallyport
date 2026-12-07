#!/usr/bin/env bash
# images/fetch.sh <name> <https url> <sha256> <bytes> <dir>: the image build's one fetcher, for
# every file entry of images/pins (wheels, distribution packages, tarballs). Run as a script, or
# sourced for fetch_file (images/build.sh, the tests).
#
# fetch_file downloads the file as opaque bytes (it never opens or runs it) with curl under a
# cleared environment (no proxy variable, no curlrc), https only, following no redirect (a
# redirect fails the size or hash check), within a size bound and a time limit; then checks the
# size and the SHA-256 and only then renames the download to <dir>/<name>. On any failure it
# leaves no new file and names the input. The build hashes the file again at use, against the
# pins file, not against anything this wrote.

# Defaults main wires; callers and tests pass their own.
FETCH_CURL=/usr/bin/curl
FETCH_MAX_BYTES=2147483648
FETCH_TIMEOUT=600

# shellcheck source=images/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# fetch_curl <curl> <bytes> <timeout s> <output> <url>: the one download, as fetch_file runs it.
fetch_curl() {
  env -i PATH=/usr/bin:/bin HOME=/nonexistent "$1" -q --proto =https --tlsv1.2 --fail \
    --silent --show-error --max-filesize "$2" --max-time "$3" --output "$4" -- "$5"
}

# fetch_file <curl> <max bytes> <timeout s> <name> <https url> <sha256> <bytes> <dir>
fetch_file() {
  local curl="$1" max="$2" timeout="$3" name="$4" url="$5" sha="$6" bytes="$7" dir="$8"
  local part rc=0 got
  _fetch_fail() {
    echo "fetch: $name: $*" >&2
    return 1
  }
  [[ "$name" =~ $PIN_NAME_RE ]] || { _fetch_fail "bad name"; return 1; }
  [[ "$url" =~ $PIN_URL_RE ]] || { _fetch_fail "not an https URL: $url"; return 1; }
  [[ "$sha" =~ $PIN_SHA_RE ]] || { _fetch_fail "bad sha256"; return 1; }
  [[ "$bytes" =~ $PIN_BYTES_RE ]] || { _fetch_fail "bad size"; return 1; }
  [[ "$timeout" =~ ^[1-9][0-9]{0,5}$ ]] || { _fetch_fail "bad time limit"; return 1; }
  [[ "$max" =~ $PIN_BYTES_RE ]] || { _fetch_fail "bad size bound"; return 1; }
  ((bytes <= max)) || { _fetch_fail "$bytes bytes is over the bound of $max"; return 1; }
  [[ -d "$dir" ]] || { _fetch_fail "$dir is not a directory"; return 1; }
  part="$(mktemp "$dir/.$name.part.XXXXXX")" || { _fetch_fail "no temporary file"; return 1; }
  fetch_curl "$curl" "$bytes" "$timeout" "$part" "$url" || rc=$?
  if ((rc != 0)); then
    rm -f -- "$part"
    _fetch_fail "download failed (curl exit $rc)"
    return 1
  fi
  got="$(stat -c %s -- "$part")"
  if [[ "$got" != "$bytes" ]]; then
    rm -f -- "$part"
    _fetch_fail "$got bytes, pinned $bytes"
    return 1
  fi
  got="$(sha256sum -- "$part")"
  if [[ "${got%% *}" != "$sha" ]]; then
    rm -f -- "$part"
    _fetch_fail "sha256 ${got%% *}, pinned $sha"
    return 1
  fi
  mv -f -T -- "$part" "$dir/$name"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  if [[ $# -ne 5 ]]; then
    echo "usage: fetch.sh <name> <https url> <sha256> <bytes> <dir>" >&2
    exit 2
  fi
  fetch_file "$FETCH_CURL" "$FETCH_MAX_BYTES" "$FETCH_TIMEOUT" "$@"
fi
