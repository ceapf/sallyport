#!/usr/bin/env bash
# images/fetch.sh <name> <https url> <sha256> <bytes> <dir>: the image build's one fetcher, for
# every file entry of images/pins (wheels, distribution packages, tarballs). It downloads the
# file as opaque bytes (it never opens or runs it) with curl under a cleared environment (no
# proxy variable, no curlrc), https only, redirects included, within a size bound and a time
# limit; then checks the size and the SHA-256 and only then renames the download to <dir>/<name>.
# On any failure it leaves no new file and names the input. The build hashes the file again at
# use, against the pins file, not against anything this wrote.
#
# Settings (environment, with defaults; tests shorten them):
#   FETCH_TIMEOUT    seconds for one download (600)
#   FETCH_MAX_BYTES  the largest pinned size accepted (2147483648)
#   CURL             the curl binary (/usr/bin/curl)
set -euo pipefail

if [[ $# -ne 5 ]]; then
  echo "usage: fetch.sh <name> <https url> <sha256> <bytes> <dir>" >&2
  exit 2
fi
name="$1" url="$2" sha="$3" bytes="$4" dir="$5"
timeout="${FETCH_TIMEOUT:-600}"
max="${FETCH_MAX_BYTES:-2147483648}"
curl="${CURL:-/usr/bin/curl}"
# shellcheck source=images/lib.sh
source "$(dirname "$0")/lib.sh"

fail() {
  echo "fetch: $name: $*" >&2
  exit 1
}

[[ "$name" =~ $PIN_NAME_RE ]] || fail "bad name"
[[ "$url" =~ $PIN_URL_RE ]] || fail "not an https URL: $url"
[[ "$sha" =~ $PIN_SHA_RE ]] || fail "bad sha256"
[[ "$bytes" =~ $PIN_BYTES_RE ]] || fail "bad size"
[[ "$timeout" =~ ^[1-9][0-9]{0,5}$ ]] || fail "bad FETCH_TIMEOUT"
[[ "$max" =~ $PIN_BYTES_RE ]] || fail "bad FETCH_MAX_BYTES"
((bytes <= max)) || fail "$bytes bytes is over the bound of $max"
[[ -d "$dir" ]] || fail "$dir is not a directory"

part="$(mktemp "$dir/.$name.part.XXXXXX")"
trap 'rm -f "$part"' EXIT
rc=0
env -i PATH=/usr/bin:/bin HOME=/nonexistent "$curl" -q --proto =https --proto-redir =https \
  --tlsv1.2 --location --fail --silent --show-error --max-filesize "$bytes" \
  --max-time "$timeout" --output "$part" -- "$url" || rc=$?
((rc == 0)) || fail "download failed (curl exit $rc)"
got="$(stat -c %s -- "$part")"
[[ "$got" == "$bytes" ]] || fail "$got bytes, pinned $bytes"
got="$(sha256sum -- "$part")"
[[ "${got%% *}" == "$sha" ]] || fail "sha256 ${got%% *}, pinned $sha"
mv -f -- "$part" "$dir/$name"
trap - EXIT
