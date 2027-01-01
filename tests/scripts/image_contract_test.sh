#!/usr/bin/env bash
# tests/scripts/image_contract_test.sh — scripts/image-contract.sh lets no change to what goes into
# an image pass without a word on it: it fails unless images/contract was raised or the pull
# request's description says, in one fixed line, why no security fix is in the change. A lower
# number and a malformed one always fail. Also that its list holds every source of the image build,
# that what it leaves out is a test, and that ci.yml runs it on the description as it is now.
# Runs via `make test-scripts`. Builds a throwaway repository with planted identities only.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
check="$root/scripts/image-contract.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
repo="$tmp/repo"
mkdir "$repo"
g() { git -C "$repo" -c user.name=Planted -c user.email=planted@example.invalid \
  -c core.hooksPath=/dev/null -c commit.gpgsign=false "$@"; }

fail=0
bad() {
  echo "FAIL: $*" >&2
  fail=1
}
# put <file> <text>: writes a file of the throwaway repository.
put() {
  mkdir -p "$repo/$(dirname "$1")"
  printf '%s' "$2" >"$repo/$1"
}
commit() {
  g add -A
  g commit -q --allow-empty -m "$1"
}

g init -q
put images/contract $'2\n'
put images/pins 'pins'
put images/harness/harness 'harness'
put crates/sally-shim/Cargo.toml 'shim'
put crates/sally-shim/src/relay.rs $'fn relay() {}\nfn one() {}\nfn two() {}\nfn three() {}\n'
put crates/sally-shim/src/relay_tests.rs 'tests'
put crates/sally-shim/src/deep/part.rs 'part'
put crates/sally-shim/src/deep/part_tests.rs 'tests'
put crates/sally-shim/tests/relay.rs 'tests'
put crates/sally-shim/examples/stand_in_engine.rs 'example'
put crates/sallyd/src/lib.rs 'sallyd'
put crates/sallyd/examples/build_podman.rs 'helper'
put crates/sallyd/src/daemon/helper.rs 'helper'
put crates/sallyd/src/sandbox/hermetic.rs 'helper'
put crates/sallyd/src/sandbox/hermetic_tests.rs 'tests'
put crates/sallyd/src/sandbox/podman.rs 'launches too'
put Cargo.toml 'workspace'
put Cargo.lock 'lock'
put rust-toolchain.toml 'toolchain'
put README.md 'readme'
put .cargo/mutants.toml 'mutants'
commit base
base="$(g rev-parse HEAD)"

line='Image contract: not raised, no security fix here:'
# start: back to the base, with an empty description.
start() {
  g reset -q --hard "$base"
  g clean -fdq
  : >"$tmp/text"
}
# expect <want exit> <label> [<message fragment>]: commits what was put and runs the check on it.
out=
expect() {
  local want="$1" label="$2" part="${3:-}" rc=0
  commit "$label"
  out="$(cd "$repo" && bash "$check" check "$base" HEAD "$tmp/text" 2>&1)" || rc=$?
  [ "$rc" -eq "$want" ] || bad "$label: exit $rc, want $want: $out"
  grep -qF -- "$part" <<<"$out" || bad "$label: output lacks '$part': $out"
}

start
put crates/sallyd/src/lib.rs 'other'
put README.md 'other'
expect 0 "nothing of an image changed"

# Each file that goes into an image, or decides how the relay or an image is built, needs one of the
# two.
for file in images/pins images/harness/harness images/new/file crates/sally-shim/Cargo.toml \
  crates/sally-shim/src/relay.rs crates/sally-shim/src/deep/part.rs crates/sally-shim/build.rs \
  Cargo.toml rust-toolchain.toml .cargo/config.toml .cargo/config \
  crates/sallyd/examples/build_podman.rs crates/sallyd/src/daemon/helper.rs \
  crates/sallyd/src/sandbox/hermetic.rs; do
  start
  put "$file" 'other'
  expect 1 "$file changed and nothing said" "$file"
  grep -qF -- "$line" <<<"$out" || bad "$file: the failure does not show the line to write: $out"
  start
  put "$file" 'other'
  printf '%s only a comment changed\n' "$line" >"$tmp/text"
  expect 0 "$file changed and the line is there"
  start
  put "$file" 'other'
  put images/contract $'3\n'
  expect 0 "$file changed and the number raised"
done

# What never reaches an image, or changes nothing there, needs neither; nor does podman.rs, which
# sallyd's launches use too (the script's header says why).
for file in crates/sally-shim/tests/relay.rs crates/sally-shim/examples/stand_in_engine.rs \
  crates/sally-shim/src/relay_tests.rs crates/sally-shim/src/deep/part_tests.rs Cargo.lock \
  .cargo/mutants.toml crates/sallyd/images/x crates/sallyd/src/sandbox/hermetic_tests.rs \
  crates/sallyd/src/sandbox/podman.rs; do
  start
  put "$file" 'other'
  expect 0 "$file alone"
done

start
rm "$repo/images/pins"
expect 1 "a file of an image removed" "images/pins"
# A file that moves out of an image is still a change to it.
start
g mv crates/sally-shim/src/relay.rs crates/sally-shim/tests/moved.rs
expect 1 "a file of an image moved out" "crates/sally-shim/src/relay.rs"
# One that moves inside of them is named by the name it had.
start
g mv crates/sally-shim/src/relay.rs crates/sally-shim/src/moved.rs
expect 1 "a file of an image moved inside" "crates/sally-shim/src/relay.rs"
start
put images/pins 'one'
commit "the first of two"
put README.md 'other'
expect 1 "the change is in an earlier commit" "images/pins"

# The number: strictly above the merge base's, in the one form the build reads.
start
put images/contract $'10\n'
expect 0 "a number with more digits is higher"
start
put images/contract $'1\n'
printf '%s a reason\n' "$line" >"$tmp/text"
expect 1 "a lower number, whatever the text says" "lower"
for text in '' '3' $'03\n' $'3\n\n' $'0\n' $'3 \n' $'x\n' $'-3\n' $'4294967296\n' $'3\r\n'; do
  start
  put images/contract "$text"
  printf '%s a reason\n' "$line" >"$tmp/text"
  expect 1 "a malformed number: $(printf '%q' "$text")" "images/contract"
done
start
rm "$repo/images/contract"
printf '%s a reason\n' "$line" >"$tmp/text"
expect 1 "no contract file" "images/contract"

# The line: at a line's start, in exact case, with a reason in words.
says() { # says <want exit> <label> <description>
  start
  put images/pins 'other'
  printf '%s' "$3" >"$tmp/text"
  expect "$1" "$2"
}
says 0 "the line among others" "Text."$'\n\n'"$line a new comment"$'\n'"More."
says 0 "the line with a carriage return" "Text."$'\r\n'"$line a new comment"$'\r\n'
says 0 "the line at the end, without a newline" "$line a new comment"
says 0 "a reason that holds a less-than sign" "$line sizes < 3 are the same"
says 1 "no reason" "$line"
says 1 "a reason of spaces" "$line   "
says 1 "a reason of spaces and a carriage return" "$line   "$'\r\n'
says 1 "a reason without a letter" "$line 1 - 2."
says 1 "the placeholder" "$line <why>"
says 1 "the placeholder after more spaces" "$line    <why>"
says 1 "the placeholder after a tab" "$line "$'\t'"<why>"
says 0 "a reason of one letter after spaces" "$line   x"
says 1 "no space before the reason" "${line}why"
says 1 "the line inside a sentence" "We say: $line a comment"
says 1 "the line indented" "  $line a comment"
says 1 "the line quoted" "> $line a comment"
says 1 "another case" "${line,,} a comment"
says 1 "the reason on the next line" "$line"$'\n'"a comment"
says 1 "a description that only names the number" "images/contract stays as it is"

# Two branches: only what this one changed counts, and its number is compared with the merge
# base's, not with the other's.
start
put images/pins 'main moved on'
put images/contract $'3\n'
commit "main"
main="$(g rev-parse HEAD)"
start
put README.md 'other'
commit "the branch"
rc=0
out="$(cd "$repo" && bash "$check" check "$main" HEAD "$tmp/text" 2>&1)" || rc=$?
[ "$rc" -eq 0 ] || bad "main's own change counted as the branch's: exit $rc: $out"
# Once the branch holds main, main's raise is not the branch's own.
g reset -q --hard "$main"
put images/pins 'the branch'
commit "the branch on main"
rc=0
out="$(cd "$repo" && bash "$check" check "$main" HEAD "$tmp/text" 2>&1)" || rc=$?
[ "$rc" -eq 1 ] || bad "main's raise passed for the branch's: exit $rc: $out"

# The run's log says which files the line let through, since a description can hide a line.
start
put images/pins 'other'
printf '<!--\n%s a planted reason\n-->\n' "$line" >"$tmp/text"
expect 0 "a line that the rendered description does not show" "  images/pins"
if grep -qF 'planted reason' <<<"$out"; then bad "the log prints the reason: $out"; fi

# What cannot be read is red, never empty.
start
put README.md 'other'
commit "nothing of an image"
for args in "0123456789abcdef0123456789abcdef01234567 HEAD $tmp/text" \
  "$base 0123456789abcdef0123456789abcdef01234567 $tmp/text" "$base HEAD $tmp/none" "$base HEAD" \
  "$base"; do
  rc=0
  # shellcheck disable=SC2086 # the words are the arguments
  out="$(cd "$repo" && bash "$check" check $args 2>&1)" || rc=$?
  [ "$rc" -ne 0 ] || bad "check $args passed: $out"
done
rc=0
(cd "$tmp" && bash "$check" check "$base" HEAD "$tmp/text") >/dev/null 2>&1 || rc=$?
[ "$rc" -ne 0 ] || bad "outside a repository it passed"
rc=0
(cd "$repo" && bash "$check" other) >/dev/null 2>&1 || rc=$?
[ "$rc" -ne 0 ] || bad "an unknown mode passed"

# The description is untrusted text: a failure does not print it.
start
put images/pins 'other'
printf 'a planted sentence\n' >"$tmp/text"
expect 1 "a description that says nothing of it"
if grep -qF 'planted sentence' <<<"$out"; then bad "the failure prints the description: $out"; fi

# The real tree. Every file the image build copies out of the checkout is in the list.
files="$(cd "$root" && bash "$check" files)" || bad "files: exit $?"
listed() { grep -qxF -- "$1" <<<"$files"; }
sources="$(
  # shellcheck source=images/build.sh
  source "$root/images/build.sh"
  read_pins "$IMAGES_SRC/pins" || exit 1
  for dir in "$IMAGES_SRC"/*/; do
    _sources "$IMAGES_SRC" "$(basename "$dir")" /built/entry /inputs || exit 1
  done
)" || bad "the build's sources could not be read"
n=0
while read -r name _ file; do
  case "$file" in
    # The entry is the relay, or the engine that images/engine or images/engine-gpu compiles, and
    # beside the second lie the loader and the C libraries of its pinned base; an input is a
    # download that images/pins or images/pins-gpu names.
    /built/* | /inputs/*) continue ;;
  esac
  n=$((n + 1))
  listed "${file#"$root/"}" || bad "the build copies $name from $file, which the list lacks"
done <<<"$sources"
[ "$n" -ge 6 ] || bad "the build names $n files of the checkout, want 6 or more: $sources"
# A path of the list that matches nothing is silent in git, so a file that was renamed shows here.
for file in images/pins images/pins-gpu images/bases images/env images/contract images/build.sh \
  images/engine.sh images/engine/flags images/card.sh images/engine-gpu/compile.sh images/inference-gpu/env \
  Cargo.toml rust-toolchain.toml crates/sally-shim/Cargo.toml \
  crates/sallyd/examples/build_podman.rs crates/sallyd/src/daemon/helper.rs \
  crates/sallyd/src/sandbox/hermetic.rs; do
  listed "$file" || bad "the list lacks $file"
done
# The helper's two modules are watched as one file each: a part split off, into a folder or beside
# them, must join the list, and then the ones that are left out here. A `*` of git's matches a `/`
# too.
parts="$(cd "$root" && git ls-files -- 'crates/sallyd/src/daemon/helper*' 'crates/sallyd/src/sandbox/hermetic*' \
  ':!crates/sallyd/src/daemon/helper.rs' ':!crates/sallyd/src/sandbox/hermetic.rs' \
  ':!crates/sallyd/src/sandbox/hermetic_tests.rs')"
[ -z "$parts" ] || bad "the build's helper has parts that the list may lack: $parts"
# The relay's crate: every file but its tests and its example, and what is left out by its name is
# compiled for the tests only.
while read -r file; do
  case "$file" in
    crates/sally-shim/tests/* | crates/sally-shim/examples/*)
      if listed "$file"; then bad "the list holds the test file $file"; fi
      ;;
    crates/sally-shim/src/*_tests.rs)
      if listed "$file"; then bad "the list holds the test file $file"; fi
      name="$(basename "$file")"
      at="$(grep -rn -B3 -F "#[path = \"$name\"]" "$root/$(dirname "$file")")" || true
      [ "$(grep -cF "#[path = \"$name\"]" <<<"$at")" -eq 1 ] || bad "$file: not one #[path] names it"
      grep -qF '#[cfg(test)]' <<<"$at" || bad "$file is left out and not under #[cfg(test)]"
      ;;
    *) listed "$file" || bad "the list lacks $file" ;;
  esac
done < <(cd "$root" && git ls-files -- crates/sally-shim)
# How the relay is built. The Makefile is not in the list, so its command is held here, as make
# would run it, and so is that the file sets nothing in cargo's environment.
want='cargo --locked build --release -p sally-shim --target x86_64-unknown-linux-musl'
got="$(env -i PATH="$PATH" make --no-print-directory -n -C "$root" shim 2>&1)" || true
[ "$got" = "$want" ] || bad "the Makefile builds the relay in another way: look whether images/contract \
has to be raised, then write the new command here: $got"
if got="$(grep -nE '^([^#]*:)?[[:space:]]*(override )?(un)?export|RUSTFLAGS|_LINKER|CARGO_(PROFILE|BUILD)' "$root/Makefile")"; then
  bad "the Makefile sets what cargo reads when it builds the relay: $got"
fi

# ci.yml: a step of doctor-syntax, before the one that runs third-party packages, reads the
# description as it is now, with the token. The step is compared whole, so that it cannot be
# switched off or given another commit.
wf="$root/.github/workflows/ci.yml"
job="$(awk '/^  [a-z-]+:$/ { on = ($1 == "doctor-syntax:") } on' "$wf")"
[ -n "$job" ] || bad "ci.yml has no job doctor-syntax"
for text in '      contents: read' '      pull-requests: read' '          fetch-depth: 0'; do
  grep -qxF -- "$text" <<<"$job" || bad "ci.yml's doctor-syntax lacks the line '$text'"
done
want="$(cat <<'STEP'
      - name: the images' contract number is raised, or the description says why not
        if: github.event_name == 'pull_request'
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          NUMBER: ${{ github.event.pull_request.number }}
          BASE_REF: ${{ github.base_ref }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          set -euo pipefail
          gh api "repos/$REPO/pulls/$NUMBER" --jq '.body // ""' >"$RUNNER_TEMP/description"
          bash scripts/image-contract.sh check "refs/remotes/origin/$BASE_REF" "$HEAD_SHA" \
            "$RUNNER_TEMP/description"
STEP
)"
got="$(awk '/^      [-#]/ { on = /- name: the images. contract number/ } on' <<<"$job")"
[ "$got" = "$want" ] || bad "ci.yml's step is another one: $(diff <(echo "$want") <(echo "$got"))"
# Its one condition is true on every pull request, whatever the job `merged` says.
# shellcheck disable=SC2016 # the expression is GitHub's
[ "$(grep -E '^    (if|continue-on-error):' <<<"$job")" = \
  '    if: ${{ !cancelled() && (github.event_name != '"'push' || needs.merged.outputs.same != 'yes') }}" ] ||
  bad "the job doctor-syntax has another condition"
# The token goes to that step, and to the one of the job `merged`, which runs on a push alone.
right='pull-requests:|github\.token|secrets\.'
[ "$(grep -cE "$right" <<<"$job")" -eq 2 ] || bad "doctor-syntax gives a token or a right to another step"
merged="$(awk '/^  [a-z]/ { on = ($0 == "  merged:") } on' "$wf")"
[ "$(grep -E "$right" <<<"$merged")" = '          GH_TOKEN: ${{ github.token }}' ] ||
  bad "the job merged has another token or right"
[ "$(grep -cE "$right" "$wf")" -eq 3 ] || bad "ci.yml gives a token or a right to a third step"
step="$(grep -n 'image-contract.sh check' <<<"$job" | cut -d: -f1)"
harness="$(grep -n 'make test-harness' <<<"$job" | cut -d: -f1)"
[ "${step:-0}" -gt 0 ] && [ "$step" -lt "${harness:-0}" ] ||
  bad "the check does not run before make test-harness (lines '$step' and '$harness')"

[ "$fail" -eq 0 ] && echo "image_contract_test: ok"
exit "$fail"
