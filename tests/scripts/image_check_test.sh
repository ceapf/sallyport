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
other="registry.example/base/other@sha256:$(printf 'e%.0s' {1..64})"
printf 'base python %s\nbase compiler %s\n' "$ref" "$other" >"$tmp/pins"
# The image the check is told the file is for, and the committed list of each image's base.
image=workspace
bases="$root/images/bases"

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
  err="$(bash "$check" "$tmp/Containerfile" "$pins" "$image" "$bases" 2>&1)" || rc=$?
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
# The graphics card's two go by pins of their own (images/pins-gpu).
for f in "$root"/images/*/Containerfile; do
  if [ -e "$f" ]; then
    rc=0
    name="$(basename "$(dirname "$f")")"
    case "$name" in
      engine-gpu | inference-gpu) pins="$root/images/pins-gpu" ;;
      *) pins="$root/images/pins" ;;
    esac
    err="$(bash "$check" "$f" "$pins" "$name" "$bases" 2>&1)" || rc=$?
    if [ "$rc" -ne 0 ]; then
      echo "FAIL: $f: $err" >&2
      fail=1
    fi
  fi
done

# Each image starts from its own base: the same two lines pass for one image and are refused for
# the other.
from_other="FROM $other
RUN true
"
image=engine
expect 0 "the engine's build from the compiler" "$from_other"
expect 1 "the engine's build from another image's base" "${from}RUN true
"
image=harness
expect 0 "the harness from its base" "${from}RUN true
"
expect 1 "the harness from the compiler" "$from_other"
image=workspace
expect 1 "the workspace from the compiler" "$from_other"

# no_base <label> <text the error must hold> [<argument after the pins>...]: a file that passes
# for the workspace is refused, for the reason named.
no_base() {
  local label="$1" text="$2" err
  shift 2
  printf '%s' "${from}RUN true"$'\n' >"$tmp/Containerfile"
  if err="$(bash "$check" "$tmp/Containerfile" "$tmp/pins" "$@" 2>&1)"; then
    echo "FAIL: $label: accepted" >&2
    fail=1
  elif [[ "$err" != *"$text"* ]]; then
    echo "FAIL: $label: want '$text': $err" >&2
    fail=1
  fi
}
no_base "no image named" "usage: "
no_base "an image named, but no list" "usage: " workspace
no_base "an empty image name" "no base is set for the image ''" "" "$bases"
no_base "an image with no base set" "no base is set for the image 'img'" img "$bases"
no_base "a list that is not there" "not a regular file" workspace "$tmp/no-bases"
# bases_line <label> <text the error must hold> <line>: a list with one line more than a good one.
bases_line() {
  printf 'workspace python\n%s\n' "$3" >"$tmp/bases"
  no_base "bases: $1" "$2" workspace "$tmp/bases"
}
printf 'workspace python\n' >"$tmp/bases"
if ! bash "$check" "$tmp/Containerfile" "$tmp/pins" workspace "$tmp/bases"; then
  echo "FAIL: a list of one image is refused" >&2
  fail=1
fi
bases_line "an image named twice" "'workspace' named twice" "workspace compiler"
bases_line "an image with two bases" "bases:2: want: " "harness python compiler"
bases_line "an image with no base" "bases:2: want: " "harness"
bases_line "a leading space" "bases:2: want: " " harness python"
bases_line "a base name in upper case" "bases:2: want: " "harness Python"
bases_line "an image name that is a path" "bases:2: want: " "../harness python"
printf 'workspace python3\n' >"$tmp/bases"
no_base "a base the pins do not name" "'python3', the base of workspace, is not in the pins" \
  workspace "$tmp/bases"

# An image that starts from nothing: the two inference images alone, the processor's and the card's,
# by the one exact line, and with no step to run.
scratch="FROM scratch
COPY llama-server /usr/local/bin/llama-server
"
image=inference
expect 0 "the inference image from nothing" "$scratch"
expect 1 "the inference image from a pinned base" "${from}COPY llama-server /llama-server
"
expect 1 "from nothing, with a step" "${scratch}RUN true
"
expect 1 "from nothing, with a stage name" "FROM scratch AS x
"
expect 1 "from nothing, in capitals" "FROM SCRATCH
"
expect 1 "from nothing, twice" "${scratch}FROM scratch
"
# The graphics card's inference image too, by the same rule; the one its engine is compiled in is not.
image=inference-gpu
expect 0 "the card's inference image from nothing" "$scratch"
expect 1 "the card's inference image from nothing, with a step" "${scratch}RUN true
"
for image in workspace harness engine engine-gpu; do
  expect 1 "$image from nothing" "$scratch"
  # A list that says so for another image is refused itself, whatever the file holds.
  printf '%s scratch\n' "$image" >"$tmp/bases"
  no_base "a list with $image from nothing" "only the two inference images start from nothing" \
    "$image" "$tmp/bases"
done
image=workspace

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
pin "file llama-server https://x.example/f $(printf 'c%.0s' {1..64}) 10 img" "the engine's name"
pin "base scratch $ref" "a base called scratch"
printf 'base img %s\nfile img https://x.example/f %s 10 img\n' "$ref" \
  "$(printf 'c%.0s' {1..64})" >"$tmp/twice"
expect 1 "pins: a name twice" "${from}" "$tmp/twice"
printf 'base python %s\nfile f https://x.example/f %s 10 img\n' "$ref" \
  "$(printf 'c%.0s' {1..64})" >"$tmp/both"
expect 0 "pins: one of each kind" "${from}" "$tmp/both"

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_check_test: ok"
