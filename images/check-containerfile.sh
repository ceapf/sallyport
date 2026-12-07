#!/usr/bin/env bash
# images/check-containerfile.sh <Containerfile> <pins>: the image build's Containerfile check.
# images/build.sh runs it on the file in the assembled build context, the exact bytes podman
# builds from, just before the build.
#
# `--network=none` covers RUN steps only: podman itself fetches an `ADD <url>` on the host's
# network, and a RUN flag could ask for another network (docs/dev/PROBE_NOTES.md, "Image
# build"). So the file may hold only these instructions, in any case, after joining continuation
# lines: one FROM, first, naming a reference from the pins file exactly; RUN with no flag and no
# heredoc; COPY with no flag; ENV, LABEL, USER, WORKDIR, ENTRYPOINT, CMD. Refused besides: any
# parser directive (escape, syntax, check), a carriage return, a continuation at the end of the
# file. Exit 0 when the file passes; else exit 1 and one line on stderr naming the line.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: check-containerfile.sh <Containerfile> <pins>" >&2
  exit 2
fi
file="$1"
# shellcheck source=images/lib.sh
source "$(dirname "$0")/lib.sh"
read_pins "$2"

fail() {
  echo "check-containerfile: $file:$1: $2" >&2
  exit 1
}

froms=0

# check <line number> <logical line>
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
      local ref ok=0
      for ref in "${PIN_BASE_REFS[@]}"; do
        [[ "$rest" == "$ref" ]] && ok=1
      done
      [[ $ok -eq 1 ]] || fail "$at" "FROM must name a pinned base reference exactly"
      ;;
    RUN)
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

directive='^[[:space:]]*#[[:space:]]*(escape|syntax|check)[[:space:]]*='
n=0
start=0
logical=""
while IFS= read -r line || [[ -n "$line" ]]; do
  n=$((n + 1))
  [[ "$line" != *$'\r'* ]] || fail "$n" "a carriage return"
  if [[ "${line,,}" =~ $directive ]]; then
    fail "$n" "a parser directive"
  fi
  [[ -n "$logical" ]] || start=$n
  if [[ "$line" == *\\ ]]; then
    logical+="${line%\\} "
    continue
  fi
  logical+="$line"
  check "$start" "$logical"
  logical=""
done <"$file"
[[ -z "$logical" ]] || fail "$start" "a continuation at the end of the file"
[[ $froms -eq 1 ]] || fail "$n" "no FROM"
