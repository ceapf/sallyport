#!/usr/bin/env bash
# tests/scripts/image_card_files_test.sh — what the engine image for the graphics card holds is
# written down in several committed places, and CI does not build that image, so nothing else there
# would see one of them part from the rest. CARD_LIBS in images/card.sh is what the build goes by.
# Held against it, as text: the libraries that images/engine-gpu/compile.sh takes out, and of
# images/inference-gpu the COPY lines, the list of paths (files) and the files whose needs are
# listed (libs). Also the image's ENV lines against its list of variables (env), and its one LABEL
# line against CARD_LABEL and CARD_KIND. Each kind of difference alone is refused, in copies. Runs
# via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=images/build.sh
source "$root/images/build.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# instruction <word> <Containerfile>: its lines with that instruction, in any case and indented or
# not, as they are.
instruction() {
  grep -iE "^[[:space:]]*$1([[:space:]]|\$)" "$2" || true
}

# copied <Containerfile>: "name path" for each file that a COPY line puts into the image. A line of
# another form shows as itself, so it is no such pair.
copied() {
  local line words to name
  while IFS= read -r line; do
    read -ra words <<<"$line"
    to="${words[-1]}"
    if [ "${#words[@]}" -eq 3 ] && [[ "$to" != */ ]]; then
      echo "${words[1]} $to"
    elif [ "${#words[@]}" -ge 3 ] && [[ "$to" == */ ]]; then
      for name in "${words[@]:1:${#words[@]}-2}"; do
        echo "$name $to$name"
      done
    else
      echo "not read: $line"
    fi
  done < <(instruction COPY "$1")
}

# same <what> <want> <got>: the two texts are the same, else both are shown.
same() {
  [ "$2" = "$3" ] || { printf '%s: want\n%s\nhave\n%s\n' "$1" "$2" "$3" && return 1; }
}

# agree <images folder>: the committed places say the same, else what differs. card.sh is the one
# that this script has read, with CARD_LIBS, CARD_LABEL and CARD_KIND as they are now.
agree() {
  local step="$1/engine-gpu/compile.sh" dir="$1/inference-gpu" want paths env
  want="$(_launched inference-gpu | LC_ALL=C sort)"
  paths="$(sed 's/^[^ ]* //' <<<"$want" | LC_ALL=C sort)"
  # shellcheck disable=SC2016 # the step's own text
  same "the libraries that the step takes out" "for f in ${CARD_LIBS[*]}; do
  cp -L \"/lib/x86_64-linux-gnu/\$f\" \"\$out/\$f\"" \
    "$(grep -B 1 -E '(^|[^[:alnum:]_])cp[[:space:]].*\$out' "$step")" || return 1
  same "what is copied into the image" "$want" "$(copied "$dir/Containerfile" | LC_ALL=C sort)" ||
    return 1
  same "nothing is added in another way" "" "$(instruction '(ADD|RUN)' "$dir/Containerfile")" ||
    return 1
  same "the list of paths" "$paths" \
    "$(sed -n '/^d /d;s/^f 755 0:0 //;p' "$dir/files" | LC_ALL=C sort)" || return 1
  same "the files whose needs are listed" "$paths" \
    "$(sed 's/: .*//' "$dir/libs" | LC_ALL=C sort -u)" || return 1
  env="$(read_env "$dir/env")" || return 1
  same "the variables" "$(sed 's/^/ENV /' <<<"$env")" \
    "$(instruction ENV "$dir/Containerfile")" || return 1
  same "the label" "LABEL $CARD_LABEL=$CARD_KIND" "$(instruction LABEL "$dir/Containerfile")"
}

fail=0
if ! said="$(agree "$root/images" 2>&1)"; then
  echo "FAIL: the committed files do not agree: $said" >&2
  fail=1
fi

# refused <label> <file> <sed expression> <text of the difference>: the one change in a copy, which
# must change something, is refused for what it changed.
refused() {
  rm -rf "$tmp/images"
  cp -r "$root/images" "$tmp/images"
  sed -E "$3" "$root/images/$2" >"$tmp/images/$2"
  if cmp -s "$root/images/$2" "$tmp/images/$2"; then
    echo "FAIL: $1: the change '$3' changed nothing" >&2
    fail=1
  fi
  if said="$(agree "$tmp/images" 2>&1)" || [[ "$said" != "$4"* ]]; then
    echo "FAIL: $1: not refused as '$4': $said" >&2
    fail=1
  fi
}

step=engine-gpu/compile.sh
out="the libraries that the step takes out"
refused "the step leaves one out" "$step" '/^for f in ld-/s/ librt\.so\.1//' "$out"
refused "the step takes one more" "$step" '/^for f in ld-/s/ librt\.so\.1/& libmvec.so.1/' "$out"
refused "the step takes one from elsewhere" "$step" 's|cp -L "/lib/|cp -L "/opt/|' "$out"
refused "the step takes one more by itself" "$step" 's|^  cp -L .*$|&\n  cp -L /lib/x "$out/x"|' "$out"

file=inference-gpu/Containerfile
into="what is copied into the image"
refused "one is not copied" "$file" '/^COPY/s/ librt\.so\.1//' "$into"
refused "one more is copied" "$file" '/^COPY/s/ librt\.so\.1/& libmvec.so.1/' "$into"
refused "one is copied to another place" "$file" 's|/lib64/ld-|/lib/ld-|' "$into"
refused "one more line copies" "$file" 's|^USER .*$|&\n copy x /x|' "$into"
refused "a line adds" "$file" 's|^USER .*$|&\nadd x /x|' "nothing is added in another way"
refused "a variable more" "$file" 's|^USER .*$|&\nENV A=b|' "the variables"
refused "a variable less" "$file" '/^ENV LD_LIBRARY_PATH/d' "the variables"
refused "another value" "$file" 's|^(ENV LD_LIBRARY_PATH=).*|\1/usr/lib|' "the variables"
refused "no label" "$file" '/^LABEL/d' "the label"
refused "another label" "$file" '/^LABEL/s/=card/=cpu/' "the label"
refused "a label more" "$file" 's|^LABEL .*$|&\nLABEL a=b|' "the label"

refused "a path less" inference-gpu/files '/librt\.so\.1$/d' "the list of paths"
refused "a path more" inference-gpu/files 's|^f .*/librt\.so\.1$|&\nf 755 0:0 /bin/sh|' \
  "the list of paths"
refused "a link in the list" inference-gpu/files 's|^f .*/librt\.so\.1$|&\nl 777 0:0 /x -> y|' \
  "the list of paths"
refused "another mode" inference-gpu/files 's|^f 755 (.*/librt\.so\.1)$|f 4755 \1|' \
  "the list of paths"
refused "the needs of one not listed" inference-gpu/libs '/librt\.so\.1:/d' \
  "the files whose needs are listed"
refused "another variable in the list" inference-gpu/env 's|^LD_LIBRARY_PATH=.*|&:/x|' "the variables"

# The list that all of it is held against, and the label's two halves.
libs=("${CARD_LIBS[@]}")
for changed in "${libs[*]:0:5}" "${libs[*]} libmvec.so.1"; do
  read -ra CARD_LIBS <<<"$changed"
  if agree "$root/images" >/dev/null 2>&1; then
    echo "FAIL: CARD_LIBS as '$changed': not refused" >&2
    fail=1
  fi
done
CARD_LIBS=("${libs[@]}")
if CARD_KIND=cpu agree "$root/images" >/dev/null 2>&1 ||
  CARD_LABEL=sallyport.kind agree "$root/images" >/dev/null 2>&1; then
  echo "FAIL: another label or kind in images/card.sh: not refused" >&2
  fail=1
fi
if ! said="$(agree "$root/images" 2>&1)"; then
  echo "FAIL: put back, the committed files do not agree: $said" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_files_test: ok"
