#!/usr/bin/env bash
# images/check-containerfile.sh <Containerfile> <pins> <image> <bases>: the image build's
# Containerfile check. images/build.sh runs it on the file in the assembled build context, the
# exact bytes podman builds from, just before the build.
#
# `--network=none` covers RUN steps only: podman itself fetches an `ADD <url>` on the host's
# network, and a RUN flag could ask for another network (docs/dev/PROBE_NOTES.md, "Image
# build"). This check is the only control on RUN flags, so it reads the file the plain way and
# refuses whatever it would otherwise have to parse as buildah does:
# - bytes first, over the raw file: only printable ASCII (0x20-0x7E), tab and newline. A NUL, a
#   carriage return, a vertical tab, a form feed, a no-break space or any byte above 0x7E is
#   refused;
# - no continuation lines: a line whose last non-blank character is a backslash is refused,
#   comments included. Buildah joins a continuation with no space between the lines, so
#   `RUN -\` then `-network=host` is one flag to it; there is no joining here to keep equal;
# - no parser directive (escape, syntax, check);
# - only these instructions, in any case: one FROM, first, naming exactly the pinned reference of
#   the base that images/bases sets for this image, no other image's; RUN with no flag and no
#   heredoc; COPY with no flag and no heredoc; ENV, LABEL, USER, WORKDIR, ENTRYPOINT, CMD. The
#   images named `inference` and `inference-gpu`, and no other, start from nothing (`FROM scratch`):
#   the first holds its engine alone, the second its engine with the loader and the C libraries. In
#   both no RUN is allowed.
# Exit 0 when the file passes; else exit 1 and one line on stderr naming the line.
export LC_ALL=C
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: check-containerfile.sh <Containerfile> <pins> <image> <bases>" >&2
  exit 2
fi
file="$1"
# shellcheck source=images/lib.sh
source "$(dirname "$0")/lib.sh"
read_pins "$2"
base="$(image_base "$4" "$3")"

fail() {
  echo "check-containerfile: $file:$1: $2" >&2
  exit 1
}

# The allowed bytes, as a tr set: tab, newline, space through tilde.
allowed='\t\n\040-\176'

# bytes_ok: the byte rule, over the raw file. tr and wc count every byte, NUL included.
bytes_ok() {
  local other
  other="$(tr -d "$allowed" <"$file" | wc -c)"
  [[ "$other" -eq 0 ]] && return 0
  # The line of the first other byte: cmp against a copy with each other byte replaced names it.
  local at
  at="$(cmp -- "$file" <(tr -c "$allowed" '?' <"$file") 2>/dev/null |
    sed -n 's/.*, line \([0-9][0-9]*\)$/\1/p')" || true
  fail "${at:-1}" "a byte other than printable ASCII, tab or newline"
}

froms=0

# check <line number> <line>
check() {
  local at="$1" text="$2" name rest first
  text="${text#"${text%%[![:space:]]*}"}"
  [[ -z "$text" || "$text" == "#"* ]] && return 0
  name="${text%%[[:space:]]*}"
  rest="${text#"$name"}"
  rest="${rest#"${rest%%[![:space:]]*}"}"
  name="${name^^}"
  if [[ "$name" != FROM && $froms -eq 0 ]]; then
    fail "$at" "the first instruction must be FROM"
  fi
  case "$name" in
    FROM)
      froms=$((froms + 1))
      [[ $froms -eq 1 ]] || fail "$at" "a second FROM"
      [[ "$rest" == "$base" ]] ||
        fail "$at" "FROM must name a pinned base reference exactly, the one of this image: $base"
      ;;
    RUN)
      [[ "$base" != scratch ]] || fail "$at" "a RUN in an image that starts from nothing"
      [[ -n "$rest" ]] || fail "$at" "an empty RUN"
      first="${rest%%[[:space:]]*}"
      [[ "$first" != --* ]] || fail "$at" "a flag on RUN ($first)"
      [[ "$rest" != *"<<"* ]] || fail "$at" "a heredoc in RUN"
      ;;
    COPY)
      [[ "$rest" != *"<<"* ]] || fail "$at" "a heredoc in COPY"
      local w
      local -a words
      read -r -a words <<<"$rest"
      for w in "${words[@]}"; do
        [[ "$w" != --* ]] || fail "$at" "a flag on COPY ($w)"
      done
      ;;
    ENV | LABEL | USER | WORKDIR | ENTRYPOINT | CMD) ;;
    *) fail "$at" "instruction $name is not allowed" ;;
  esac
}

bytes_ok

directive='^[[:space:]]*#[[:space:]]*(escape|syntax|check)[[:space:]]*='
continuation='\\[[:blank:]]*$'
n=0
while IFS= read -r line || [[ -n "$line" ]]; do
  n=$((n + 1))
  if [[ "${line,,}" =~ $directive ]]; then
    fail "$n" "a parser directive"
  fi
  if [[ "$line" =~ $continuation ]]; then
    fail "$n" "a continuation line (a backslash at the end of a line)"
  fi
  check "$n" "$line"
done <"$file"
[[ $froms -eq 1 ]] || fail "$n" "no FROM"
