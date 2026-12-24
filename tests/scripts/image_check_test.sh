#!/usr/bin/env bash
# tests/scripts/image_check_test.sh — the image build's pins reader (images/lib.sh) and its
# Containerfile check (images/check-containerfile.sh). A plain file and the repository's own
# Containerfiles pass; each form that could reach a network or change how the file is parsed is
# refused, with a passing neighbour beside it. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
check="$root/images/check-containerfile.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
ref="registry.example/base/img@sha256:$(printf 'a%.0s' {1..64})"
printf 'base img %s\n' "$ref" >"$tmp/pins"

# expect <want exit> <label> <Containerfile text> [<pins file>]: the check's exit code matches;
# a refusal names a line.
expect() {
  printf '%s' "$3" >"$tmp/Containerfile"
  expect_file "$1" "$2" "${4:-$tmp/pins}"
}

# expect_bytes <want exit> <label> <printf format>: as expect, for bytes a shell string cannot
# hold (NUL). The format's one %s is the pinned reference.
expect_bytes() {
  # shellcheck disable=SC2059
  printf "$3" "$ref" >"$tmp/Containerfile"
  expect_file "$1" "$2" "$tmp/pins"
}

# expect_file <want exit> <label> <pins file>: checks the Containerfile already written.
expect_file() {
  local want="$1" label="$2" pins="$3" rc=0 err
  err="$(bash "$check" "$tmp/Containerfile" "$pins" 2>&1)" || rc=$?
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $label: exit $rc, want $want: $err" >&2
    fail=1
  elif [ "$want" -ne 0 ] && ! grep -Eq 'Containerfile:[0-9]+: |pins: ' <<<"$err"; then
    echo "FAIL: $label: the refusal names no line: $err" >&2
    fail=1
  fi
}

from="FROM $ref"$'\n'

# Passing forms.
expect 0 "plain file" "${from}RUN echo ok
COPY sally-shim /opt/sallyport/sally-shim
ENV A=1
LABEL a=b
USER 65534:65534
WORKDIR /
ENTRYPOINT []
CMD []
"
expect 0 "instruction names in any case" "from $ref
run echo ok
copy a /b
"
expect 0 "a command on one line" "${from}RUN echo a && echo b
"
expect 0 "a tab between words" "${from}RUN"$'\t'"echo ok
"
expect 0 "a backslash inside a line" "${from}RUN echo a\\b && echo c
"
expect 0 "comments and blank lines" "# a comment
${from}
# another
RUN true
"
expect 0 "no final newline" "${from}RUN true"
expect 0 "a flag word later in RUN is the command's own" "${from}RUN echo --network=host
"
for f in "$root"/images/*/Containerfile; do
  if [ -e "$f" ]; then
    rc=0
    err="$(bash "$check" "$f" "$root/images/pins" 2>&1)" || rc=$?
    if [ "$rc" -ne 0 ]; then
      echo "FAIL: $f: $err" >&2
      fail=1
    fi
  fi
done

# Network reach and parsing changes.
expect 1 "ADD of a URL" "${from}ADD https://probe.invalid/f /f
"
expect 1 "ADD of a local file" "${from}add a /a
"
expect 1 "RUN asking for the host network" "${from}RUN --network=host true
"
expect 1 "RUN flag in lower case, after spaces" "${from}run    --network=host true
"
# Refused as a continuation; its second line alone is no instruction either.
expect 1 "RUN flag after a continuation" "${from}RUN \\
  --mount=type=bind,target=/x true
"
# The body and terminator are allowed instruction words: only the heredoc check refuses these.
expect 1 "heredoc RUN" "${from}RUN <<CMD
ENV a=b
CMD
"
expect 1 "heredoc COPY" "${from}COPY <<CMD /x
ENV a=b
CMD
"
expect 1 "syntax directive" "# syntax=docker/dockerfile:1
${from}RUN true
"
expect 1 "escape directive, upper case, no space" "#ESCAPE=\`
${from}RUN true
"
expect 1 "check directive" "# check=skip=all
${from}RUN true
"
expect 1 "ONBUILD" "${from}ONBUILD RUN true
"
expect 1 "COPY --from" "${from}COPY --from=registry.example/x@sha256:$(printf 'b%.0s' {1..64}) /x /x
"
expect 1 "COPY --chmod" "${from}COPY --chmod=4755 a /a
"
expect 1 "FROM not pinned" "FROM registry.example/base/img:latest
RUN true
"
expect 1 "FROM pinned with a stage name" "FROM $ref AS x
RUN true
"
expect 1 "FROM with a platform flag" "FROM --platform=linux/amd64 $ref
"
expect 1 "a second FROM" "${from}${from}"
expect 1 "an instruction before FROM" "RUN true
${from}"
expect 1 "no FROM" "# only a comment
"
expect 1 "a carriage return" "${from}RUN true"$'\r\n'
expect 1 "a continuation at the end" "${from}RUN true \\"

# Continuation lines are refused, not joined: buildah joins them with no space, so a parser here
# would have to match its joining byte for byte.
# The next line is an allowed instruction, so only the continuation rule refuses these.
expect 1 "continuation lines" "${from}RUN echo a \\
ENV b=c
"
# Buildah reads these two lines as RUN --network=host; the second line alone is no instruction,
# so this leg shows the form, not the rule.
expect 1 "a flag split across a continuation" "${from}RUN -\\
-network=host true
"
expect 1 "a backslash then a space" "${from}RUN echo \\ "$'\n'"ENV a=b
"
expect 1 "a backslash then a tab" "${from}RUN echo \\"$'\t\n'"ENV a=b
"
expect 1 "a comment ending in a backslash" "${from}# note \\
RUN true
"

# Bytes: only printable ASCII, tab and newline.
expect_bytes 1 "a NUL" 'FROM %s\nRUN true\0\n'
expect 1 "a no-break space before a flag" "${from}RUN "$'\xc2\xa0'"--network=host true
"
expect 1 "a vertical tab" "${from}RUN echo a"$'\v'"b
"
expect 1 "a form feed" "${from}RUN echo a"$'\f'"b
"
expect 1 "a high byte in a comment" "${from}# caf"$'\xe9'"
RUN true
"
for i in HEALTHCHECK VOLUME ARG SHELL EXPOSE STOPSIGNAL MAINTAINER; do
  expect 1 "$i" "${from}$i x
"
done

# The pins file itself.
pin() {
  printf '%s\n' "$1" >"$tmp/bad-pins"
  expect 1 "pins: $2" "${from}" "$tmp/bad-pins"
}
pin "base img registry.example/base/img:latest" "a tag"
pin "base img base/img@sha256:$(printf 'a%.0s' {1..64})" "a short name"
pin "base img docker://registry.example/img@sha256:$(printf 'a%.0s' {1..64})" "a transport"
pin "base Img $ref" "a name in upper case"
pin "base img $ref extra" "an extra field"
pin "image img $ref" "an unknown kind"
pin "file f http://x.example/f $(printf 'c%.0s' {1..64}) 10 img" "a file over http"
pin "file f https://x.example/f $(printf 'c%.0s' {1..63}) 10 img" "a short hash"
pin "file f https://x.example/f $(printf 'c%.0s' {1..64}) 0 img" "a file of 0 bytes"
pin "file f https://x.example/f $(printf 'c%.0s' {1..64}) 10" "a file that names no image"
pin "file f https://x.example/f $(printf 'c%.0s' {1..64}) 10 img img2" "a file that names two images"
pin "file f https://x.example/f $(printf 'c%.0s' {1..64}) 10 ../img" "a file whose image is a path"
pin "file harness https://x.example/f $(printf 'c%.0s' {1..64}) 10 img" "the harness command's name"
pin "file sally-shim https://x.example/f $(printf 'c%.0s' {1..64}) 10 img" "the shim's name"
printf 'base img %s\nfile img https://x.example/f %s 10 img\n' "$ref" \
  "$(printf 'c%.0s' {1..64})" >"$tmp/twice"
expect 1 "pins: a name twice" "${from}" "$tmp/twice"
printf 'base img %s\nfile f https://x.example/f %s 10 img\n' "$ref" \
  "$(printf 'c%.0s' {1..64})" >"$tmp/both"
expect 0 "pins: one of each kind" "${from}" "$tmp/both"

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_check_test: ok"
