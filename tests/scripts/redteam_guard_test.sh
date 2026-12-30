#!/usr/bin/env bash
# tests/scripts/redteam_guard_test.sh — scripts/redteam-guard.sh holds the red-team tests that run to
# the names in tests/redteam/test-names: a test that is gone, one swapped for another, a name with no
# test and a test with no name each fail, and so does an ignored rt_ test other than the approved WSL
# one. A name that leaves the file is in the pull request's description. Also that the real file is
# in order, and that the Makefile, git and ci.yml use it. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
guard="$root/scripts/redteam-guard.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

fail=0
bad() {
  echo "FAIL: $*" >&2
  fail=1
}
# expect <want exit> <label> <message fragment> <argument>...: runs the guard, its output in $out.
out=
expect() {
  local want="$1" label="$2" part="$3" rc=0
  shift 3
  out="$(bash "$guard" "$@" 2>&1)" || rc=$?
  [ "$rc" -eq "$want" ] || bad "$label: exit $rc, want $want: $out"
  grep -qF -- "$part" <<<"$out" || bad "$label: output lacks '$part': $out"
}
lines() { printf '%s\n' "$@"; }

wsl=rt_fs_11_wsl_a_windows_executable_does_not_reach_windows
lines "sallyd::escape $wsl" >"$tmp/ignored"
lines "sallyd::a rt_x_1" "sallyd::a rt_x_2" "sallyd::b m::rt_tests::one" >"$tmp/names"
run() { expect "$1" "$2" "$3" run "$wsl" "$tmp/names" "$tmp/ignored" "$tmp/run"; }

cp "$tmp/names" "$tmp/run"
run 0 "the tests are the names" "3 rt_ tests run, each named in $tmp/names; the only ignored one is $wsl"
lines "sallyd::b m::rt_tests::one" "sallyd::a rt_x_2" "sallyd::a rt_x_1" >"$tmp/run"
run 0 "in another order" "3 rt_ tests run"
lines "sallyd::a rt_x_1" "sallyd::b m::rt_tests::one" >"$tmp/run"
run 1 "a test is gone" "named, but no test that runs: sallyd::a rt_x_2"
lines "sallyd::a rt_x_1" "sallyd::a rt_x_3" "sallyd::b m::rt_tests::one" >"$tmp/run"
run 1 "a test is swapped for another" "named, but no test that runs: sallyd::a rt_x_2"
grep -qF "runs, but is not named: sallyd::a rt_x_3" <<<"$out" || bad "the test that came is not named: $out"
lines "sallyd::a rt_x_1" "sallyd::b rt_x_2" "sallyd::b m::rt_tests::one" >"$tmp/run"
run 1 "a test in another binary" "runs, but is not named: sallyd::b rt_x_2"
cat "$tmp/names" <(lines "sallyd::a rt_x_9") >"$tmp/run"
run 1 "a test with no name" "runs, but is not named: sallyd::a rt_x_9"
grep -qF "make redteam-names" <<<"$out" || bad "it does not say how the file is written: $out"
: >"$tmp/run"
run 1 "no test runs" "names no test"
cp "$tmp/names" "$tmp/run"
echo garbage >>"$tmp/run"
run 1 "a run line that is no test" "unexpected line in $tmp/run: garbage"
cp "$tmp/names" "$tmp/run"

# The file itself.
cp "$tmp/names" "$tmp/good"
lines "sallyd::a rt_x_7" >>"$tmp/names"
run 1 "a name with no test" "named, but no test that runs: sallyd::a rt_x_7"
cat "$tmp/good" <(head -n 1 "$tmp/good") >"$tmp/names"
run 1 "a name twice" "named twice: sallyd::a rt_x_1"
: >"$tmp/names"
run 1 "no name" "names no test"
lines "sallyd::a rt_x_1" "<<<<<<< HEAD" >"$tmp/names"
run 1 "a name that is none" "unexpected line in $tmp/names: <<<<<<< HEAD"
rm "$tmp/names"
run 1 "no file" "$tmp/names"
cp "$tmp/good" "$tmp/names"

# The one approved ignored test.
ignored() {
  printf '%s' "$1" >"$tmp/ignored"
  run 1 "$2" "$3"
}
ignored "sallyd::escape $wsl
sallyd::launch rt_fs_13_x
" "a second ignored rt_ test" "rt_fs_13_x"
ignored "" "the WSL test not ignored" "ignored rt_ tests must be exactly $wsl"
ignored "sallyd::launch rt_fs_13_x
" "another test ignored instead" "rt_fs_13_x"
ignored "sallyd::escape $wsl
garbage
" "an ignored line that is no test" "unexpected line in $tmp/ignored"
ignored "sallyd::escape $wsl
sallyd::launch rt_fs_13_x" "a second ignored test on a line with no end" "rt_fs_13_x"
lines "sallyd::escape $wsl" >"$tmp/ignored"

# write: the file as `make redteam-names` puts it, sorted, each test once.
lines "sallyd::b m::rt_tests::one" "sallyd::a rt_x_2" "sallyd::a rt_x_1" >"$tmp/run"
[ "$(bash "$guard" write "$tmp/run")" = "$(cat "$tmp/good")" ] || bad "write does not print the sorted names"
: >"$tmp/run"
expect 1 "write with no test" "names no test" write "$tmp/run"

# kept: a name that the merge base has and the head has not is in the description.
repo="$tmp/repo"
file=tests/redteam/test-names
mkdir -p "$repo/tests/redteam"
cd "$repo"
git init -q -b main .
git config user.name t
git config user.email t@example.invalid
commit() {
  git add -A
  git commit -q --allow-empty -m "$1"
  git rev-parse HEAD
}
none="$(commit none)"
cp "$tmp/good" "$file"
base="$(commit base)"
: >"$tmp/text"
kept() { expect "$1" "$2" "$3" kept "$4" "$5" "$tmp/text"; }
kept 0 "the file is new" "has no $file" "$none" "$base"
kept 0 "nothing changed" "no name left" "$base" "$base"
lines "sallyd::a rt_x_0" "sallyd::b rt_x_1" "sallyd::a rt_x_2" "sallyd::b m::rt_tests::one" >"$file"
kept 0 "a test added, and one moved to another binary" "no name left" "$base" "$(commit moved)"
lines "sallyd::a rt_x_1" "sallyd::b m::rt_tests::one" >"$file"
gone="$(commit gone)"
kept 1 "a name left without a word" "Red-team test removed: rt_x_2" "$base" "$gone"
for text in "Red-team test removed: rt_x_1" "Red-team test removed: rt_x_22" "rt_x_2 is gone" \
  "Red-team test removed: <name>" "No Red-team test removed: rt_x_2"; do
  lines "$text" >"$tmp/text"
  kept 1 "the description says '$text'" "Red-team test removed: rt_x_2" "$base" "$gone"
done
# shellcheck disable=SC2016 # the backticks are the description's
for text in 'Red-team test removed: rt_x_2' 'Red-team test removed: `rt_x_2`' $'Red-team test removed: rt_x_2 \r'; do
  printf 'Words.\n%s\nMore.\n' "$text" >"$tmp/text"
  kept 0 "the description says '$text'" "the description names each" "$base" "$gone"
done
lines "sallyd::a rt_x_1" >"$file"
two="$(commit two)"
kept 1 "one of two names is in the description" "Red-team test removed: m::rt_tests::one" "$base" "$two"
# A line that Markdown does not show is no word.
for text in $'<!--\nRed-team test removed: rt_x_2\n-->' $'<?\nRed-team test removed: rt_x_2\n?>'; do
  lines "$text" >"$tmp/text"
  kept 1 "a line in hidden HTML" "HTML that is not shown" "$base" "$gone"
  kept 0 "hidden HTML, and no name left" "no name left" "$base" "$base"
done
# The same name in two binaries: one of them gone, and both.
lines "sallyd::a rt_x_1" "sallyd::b rt_x_1" "sallyd::b rt_x_2" >"$file"
double="$(commit double)"
lines "sallyd::a rt_x_1" "sallyd::b rt_x_2" >"$file"
single="$(commit single)"
: >"$tmp/text"
kept 1 "one of two of the same name is gone" "Red-team test removed: rt_x_1" "$double" "$single"
lines "sallyd::b rt_x_2" >"$file"
neither="$(commit neither)"
lines "Red-team test removed: rt_x_1" >"$tmp/text"
kept 0 "one of two is gone and named" "the description names each" "$double" "$single"
kept 1 "both are gone and one is named" "Red-team test removed: rt_x_1" "$double" "$neither"
lines "Red-team test removed: rt_x_1" "Red-team test removed: rt_x_1" >"$tmp/text"
kept 0 "both are gone and named" "the description names each" "$double" "$neither"
lines "Red-team test removed: rt_x_2" >"$tmp/text"
# Main went on: what it has since is not missing from the branch.
git checkout -q -b later "$base"
lines "sallyd::a rt_x_5" >>"$file"
kept 0 "main has a new name since" "the description names each" "$(commit later)" "$gone"
git checkout -q main
rm "$file"
kept 1 "the file is gone" "$file" "$base" "$(commit deleted)"
kept 1 "a base that is no commit" "" nosuchcommit "$gone"
# Two merge bases: the branch took main's new name in a merge and dropped it, and main took the
# branch's first commit. git names that commit, the newer one, when it is asked for one base.
: >"$tmp/text"
for start in "$base" "$none"; do # with the file at the start, and without it
  git checkout -q -B crossed "$start"
  GIT_COMMITTER_DATE="2031-01-01T00:00:00Z" git commit -q --allow-empty -m "branch 1"
  one="$(git rev-parse HEAD)"
  git checkout -q -B crossed-main "$start"
  mkdir -p tests/redteam
  cat "$tmp/good" <(lines "sallyd::a rt_x_3") >"$file"
  commit "main 1" >/dev/null
  git checkout -q crossed
  git merge -q -m "branch 2" crossed-main
  cp "$tmp/good" "$file"
  crossed="$(commit "branch 3")"
  git checkout -q crossed-main
  git merge -q -m "main 2" "$one"
  [ "$(git merge-base crossed-main "$crossed")" = "$one" ] &&
    [ "$(git merge-base --all crossed-main "$crossed" | grep -c .)" -eq 2 ] || bad "the case has not two merge bases"
  kept 1 "a name dropped behind a second merge base" "Red-team test removed: rt_x_3" crossed-main "$crossed"
done
git checkout -q main
# A git that cannot say whether the file was there is no "not there".
mkdir "$tmp/git"
printf '#!/bin/sh\n[ "$1" != ls-tree ] || exit 1\nexec %s "$@"\n' "$(command -v git)" >"$tmp/git/git"
chmod +x "$tmp/git/git"
PATH="$tmp/git:$PATH" kept 1 "a git that fails" "" "$base" "$gone"
rm "$tmp/text"
kept 1 "no description" "description cannot be read" "$base" "$gone"
# Two branches that each add a name merge with no conflict, and none is lost.
git reset -q --hard "$base"
echo "$file merge=union" >.gitattributes
base="$(commit attributes)"
lines "sallyd::a rt_x_1" "sallyd::a rt_x_2" "sallyd::a rt_x_3" "sallyd::b m::rt_tests::one" >"$file"
commit ours >/dev/null
git checkout -q -b other "$base"
lines "sallyd::a rt_x_1" "sallyd::a rt_x_2" "sallyd::a rt_x_4" "sallyd::b m::rt_tests::one" >"$file"
commit theirs >/dev/null
git merge -q -m merge main >/dev/null 2>&1 || bad "two added names conflict"
[ "$(grep -c . "$file")" -eq 5 ] || bad "a name is lost in the merge: $(cat "$file")"
cd "$root"

# A tool that fails is no "nothing found".
cp "$tmp/good" "$tmp/run"
: >"$tmp/text"
mkdir "$tmp/bin"
for tool in none sort comm uniq sed; do
  rm -f "$tmp/bin"/*
  [ "$tool" = none ] || {
    printf '#!/bin/sh\nexit 1\n' >"$tmp/bin/$tool"
    chmod +x "$tmp/bin/$tool"
  }
  rc=0
  PATH="$tmp/bin:$PATH" bash "$guard" run "$wsl" "$tmp/names" "$tmp/ignored" "$tmp/run" >/dev/null 2>&1 || rc=$?
  case "$tool" in none | sed) want=0 ;; *) want=1 ;; esac
  [ "$rc" -eq "$want" ] || bad "run with a failing $tool: exit $rc, want $want"
  rc=0
  (cd "$repo" && PATH="$tmp/bin:$PATH" bash "$guard" kept "$base" "$base" "$tmp/text") >/dev/null 2>&1 || rc=$?
  # uniq is for the names that left.
  case "$tool" in none | uniq) want=0 ;; *) want=1 ;; esac
  [ "$rc" -eq "$want" ] || bad "kept with a failing $tool: exit $rc, want $want"
done

for args in "" "run a b c" "run a b c d e" "write" "kept a b" "count 5"; do
  # shellcheck disable=SC2086 # the words are the arguments
  expect 2 "usage: '$args'" "usage" $args
done

# The real file, and who uses it.
expect 0 "the real file" "" write "$root/$file"
[ "$out" = "$(cat "$root/$file")" ] || bad "$file is not sorted: make redteam-names"
[ "$(git check-attr merge "$file")" = "$file: merge: union" ] || bad "$file does not merge by union"
recipe="$(make -n redteam-lists)"
grep -qF "scripts/redteam-guard.sh run $wsl $file " <<<"$recipe" || bad "make redteam-lists does not read $file"
recipe="$(make -n redteam-joined)"
grep -qxF "bash scripts/test-parts.sh joined $file" <<<"$recipe" || bad "make redteam-joined does not read $file"
# The step is compared whole, so that it cannot be switched off or given another commit. It comes
# right after the one that reads the description, whose file it takes (image_contract_test.sh has
# that one, the job's condition and its rights).
job="$(awk '/^  [a-z]/ { on = ($0 == "  doctor-syntax:") } on' .github/workflows/ci.yml)"
want="$(cat <<'STEP'
      - name: the description names every red-team test that left
        if: github.event_name == 'pull_request'
        env:
          BASE_REF: ${{ github.base_ref }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          bash scripts/redteam-guard.sh kept "refs/remotes/origin/$BASE_REF" "$HEAD_SHA" \
            "$RUNNER_TEMP/description"
STEP
)"
got="$(awk '/^      [-#]/ { on = /- name: the description names every red-team test/ } on' <<<"$job")"
[ "$got" = "$want" ] || bad "ci.yml's step is another one: $(diff <(echo "$want") <(echo "$got"))"
order="$(grep -oE '^      - name: the (images. contract|description names)' <<<"$job")"
[ "$order" = $'      - name: the images\' contract\n      - name: the description names' ] ||
  bad "the step does not come after the one that reads the description: $order"

[ "$fail" -eq 0 ] && echo "redteam_guard_test: ok"
exit "$fail"
