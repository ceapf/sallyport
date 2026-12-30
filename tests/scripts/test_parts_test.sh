#!/usr/bin/env bash
# tests/scripts/test_parts_test.sh — scripts/test-parts.sh finds what a divided test run could lose:
# a test that neither of two lists has, or that both have; a part that ran other tests than its
# list; parts that together ran other than the count, or one test twice; a part that failed, was
# cancelled or was skipped. Also that ci.yml's jobs are divided the way the script assumes. Runs via
# `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
parts="$root/scripts/test-parts.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
bad() {
  echo "FAIL: $*" >&2
  fail=1
}
# expect <want exit> <label> <message fragment> <argument>...: runs the script, its output in $out.
out=
expect() {
  local want="$1" label="$2" part="$3" rc=0
  shift 3
  out="$(bash "$parts" "$@" 2>&1)" || rc=$?
  [ "$rc" -eq "$want" ] || bad "$label: exit $rc, want $want: $out"
  grep -qF -- "$part" <<<"$out" || bad "$label: output lacks '$part': $out"
}
# tests <file> <name>...: a list with one line "<binary> <name>" for each name.
tests() {
  local file="$1"
  shift
  : >"$file"
  [ "$#" -eq 0 ] || printf 'sallyd::bin %s\n' "$@" >"$file"
}

# split: two lists are the whole list, each test in one of them.
tests "$tmp/whole" a_one rt_x_1 b_two rt_x_2
tests "$tmp/rest" a_one b_two
tests "$tmp/red" rt_x_1 rt_x_2
expect 0 "the whole list" "2 and 2 tests are the whole list of 4" split "$tmp/whole" "$tmp/rest" "$tmp/red"

tests "$tmp/lost" a_one
expect 1 "a test in neither list" "in neither list: sallyd::bin b_two" \
  split "$tmp/whole" "$tmp/lost" "$tmp/red"
tests "$tmp/twice" a_one b_two rt_x_1
expect 1 "a test in both lists" "in both lists: sallyd::bin rt_x_1" \
  split "$tmp/whole" "$tmp/twice" "$tmp/red"
tests "$tmp/more" a_one b_two c_three
expect 1 "a test that the whole list lacks" "not in the whole list: sallyd::bin c_three" \
  split "$tmp/whole" "$tmp/more" "$tmp/red"
# The same name in another binary is another test.
printf 'sallyd::other b_two\nsallyd::bin a_one\n' >"$tmp/other"
expect 1 "the same name in another binary" "in neither list: sallyd::bin b_two" \
  split "$tmp/whole" "$tmp/other" "$tmp/red"
tests "$tmp/none"
expect 1 "an empty list" "$tmp/none names no test" split "$tmp/red" "$tmp/none" "$tmp/red"
expect 1 "an empty whole list" "$tmp/none names no test" split "$tmp/none" "$tmp/rest" "$tmp/red"
expect 1 "an empty red-team list" "$tmp/none names no test" split "$tmp/rest" "$tmp/rest" "$tmp/none"
{ cat "$tmp/rest"; echo garbage; } >"$tmp/odd"
expect 1 "a line that is no test" "unexpected line in $tmp/odd: garbage" \
  split "$tmp/whole" "$tmp/odd" "$tmp/red"
expect 1 "a missing list" "$tmp/absent" split "$tmp/whole" "$tmp/absent" "$tmp/red"

# ran: nextest's report has the tests of the part's list, each once; they are printed.
# report <file> <name>...: a report in nextest's form.
report() {
  local file="$1" n
  shift
  {
    echo '<?xml version="1.0" encoding="UTF-8"?>'
    echo '<testsuites name="nextest-run" tests="2" failures="0" errors="0">'
    echo '    <testsuite name="sallyd::bin" tests="2" disabled="0" errors="0" failures="0">'
    for n in "$@"; do
      echo "        <testcase name=\"$n\" classname=\"sallyd::bin\" timestamp=\"2026-12-29T00:00:00+00:00\" time=\"0.1\">"
      echo '        </testcase>'
    done
    echo '    </testsuite>'
    echo '</testsuites>'
  } >"$file"
}
tests "$tmp/part" rt_x_1 rt_x_2
report "$tmp/junit" rt_x_2 rt_x_1
expect 0 "a part that ran its list" "sallyd::bin rt_x_1" ran "$tmp/part" "$tmp/junit"
[ "$(bash "$parts" ran "$tmp/part" "$tmp/junit" 2>/dev/null)" = "$(cat "$tmp/part")" ] ||
  bad "a part that ran its list: prints other than the tests"
report "$tmp/junit" rt_x_1
expect 1 "a part that ran one test less" "did not run: sallyd::bin rt_x_2" ran "$tmp/part" "$tmp/junit"
report "$tmp/junit" rt_x_1 rt_x_2 rt_x_3
expect 1 "a part that ran one test more" "ran and is not listed: sallyd::bin rt_x_3" \
  ran "$tmp/part" "$tmp/junit"
report "$tmp/junit" rt_x_1 rt_x_2 rt_x_2
expect 1 "a part that ran a test twice" "ran more than once: sallyd::bin rt_x_2" \
  ran "$tmp/part" "$tmp/junit"
report "$tmp/junit"
expect 1 "a report without a test" "no test" ran "$tmp/part" "$tmp/junit"
expect 1 "no report" "$tmp/absent" ran "$tmp/part" "$tmp/absent"

# joined: the last job, given the parts' result and what each says it ran.
one="$(printf 'sallyd::bin rt_x_1\nsallyd::bin rt_x_4')"
two="$(printf 'sallyd::bin rt_x_2\nsallyd::bin rt_x_5')"
three="$(printf 'sallyd::bin rt_x_3\nsallyd::bin rt_x_6')"
# last <want exit> <label> <message fragment> <names file> <result> <part 1> <part 2> <part 3>
last() { RESULT="$5" RAN_1="$6" RAN_2="$7" RAN_3="$8" expect "$1" "$2" "$3" joined "$4"; }
six="$tmp/six"
# In no order: the file merges by union.
tests "$six" rt_x_1 rt_x_3 rt_x_2 rt_x_4 rt_x_6 rt_x_5
last 0 "all parts" "the three parts together ran each of the 6 tests in $six once" "$six" success "$one" "$two" "$three"
for result in failure cancelled skipped "" Success; do
  last 1 "a part's result '$result'" "ended with '$result', not success" "$six" "$result" "$one" "$two" "$three"
done
less="named in $six, but in no part: sallyd::bin"
last 1 "part 1 ran one test less" "$less rt_x_4" "$six" success "sallyd::bin rt_x_1" "$two" "$three"
last 1 "part 2 ran one test less" "$less rt_x_5" "$six" success "$one" "sallyd::bin rt_x_2" "$three"
last 1 "part 3 ran one test less" "$less rt_x_6" "$six" success "$one" "$two" "sallyd::bin rt_x_3"
tests "$tmp/five" rt_x_1 rt_x_2 rt_x_3 rt_x_4 rt_x_5
last 1 "a test that is not named" "ran, but is not named in $tmp/five: sallyd::bin rt_x_6" \
  "$tmp/five" success "$one" "$two" "$three"
# As many as are named, in each of these.
other="$(printf 'sallyd::bin rt_x_3\nsallyd::bin rt_x_7')"
last 1 "a test in another's place, the one lost" "$less rt_x_6" "$six" success "$one" "$two" "$other"
last 1 "a test in another's place, the one that came" "ran, but is not named in $six: sallyd::bin rt_x_7" \
  "$six" success "$one" "$two" "$other"
last 1 "the same part twice" "ran more than once: sallyd::bin rt_x_1" "$six" success "$one" "$two" "$one"
again="$(printf 'sallyd::bin rt_x_1\nsallyd::bin rt_x_2')"
last 1 "a test in parts 1 and 2" "ran more than once: sallyd::bin rt_x_1" "$six" success "$one" "$again" "$three"
last 1 "a test in parts 1 and 3" "ran more than once: sallyd::bin rt_x_1" "$six" success "$one" "$two" "$again"
last 1 "a test in parts 2 and 3" "ran more than once: sallyd::bin rt_x_2" "$six" success "$three" "$two" "$again"
last 1 "a test twice in one part" "ran more than once: sallyd::bin rt_x_2" \
  "$six" success "$one" "$(printf 'sallyd::bin rt_x_2\nsallyd::bin rt_x_2')" "$three"
# Every named test ran, and one of them twice.
last 1 "all of them, and one again" "ran more than once: sallyd::bin rt_x_1" \
  "$six" success "$one" "$two" "$three"$'\n'"sallyd::bin rt_x_1"
# Named are the tests of the other two parts alone, so only the empty part is wrong.
last 1 "a first part that says nothing" "part 1 names no test" <(printf '%s\n' "$two" "$three") success "" "$two" "$three"
last 1 "a second part that says nothing" "part 2 names no test" <(printf '%s\n' "$one" "$three") success "$one" "" "$three"
last 1 "a third part that says nothing" "part 3 names no test" <(printf '%s\n' "$one" "$two") success "$one" "$two" ""
last 1 "a part that says something else" "unexpected line in part 1: garbage" "$six" success garbage "$two" "$three"
last 1 "a third part that says something else" "unexpected line in part 3: garbage" "$six" success "$one" "$two" garbage
: >"$tmp/empty"
last 1 "a file that names nothing" "$tmp/empty names no test" "$tmp/empty" success "$one" "$two" "$three"
last 1 "no file of names" "$tmp/absent" "$tmp/absent" success "$one" "$two" "$three"
for n in 1 2 3; do
  if out="$(RESULT=success RAN_1="$one" RAN_2="$two" RAN_3="$three" env -u "RAN_$n" bash "$parts" joined "$six" 2>&1)"; then
    bad "part $n was not given: passes"
  fi
done

# A tool that fails is no "nothing found". The control: all three pass with the tools as they are.
report "$tmp/junit" rt_x_1 rt_x_2
mkdir "$tmp/bin"
for tool in none sort comm uniq; do
  rm -f "$tmp/bin"/*
  if [ "$tool" != none ]; then
    printf '#!/bin/sh\nexit 1\n' >"$tmp/bin/$tool"
    chmod +x "$tmp/bin/$tool"
  fi
  passed=
  PATH="$tmp/bin:$PATH" bash "$parts" split "$tmp/whole" "$tmp/rest" "$tmp/red" >/dev/null 2>&1 &&
    passed+=" split"
  PATH="$tmp/bin:$PATH" bash "$parts" ran "$tmp/part" "$tmp/junit" >/dev/null 2>&1 && passed+=" ran"
  PATH="$tmp/bin:$PATH" RESULT=success RAN_1="$one" RAN_2="$two" RAN_3="$three" bash "$parts" joined "$six" \
    >/dev/null 2>&1 && passed+=" joined"
  case "$tool" in
    none) want=" split ran joined" ;;
    sort) want="" ;;
    comm) want="" ;;
    uniq) want=" split" ;; # which has no use for it
  esac
  [ "$passed" = "$want" ] || bad "with a failing $tool these pass:${passed:- none}; want:${want:- none}"
done

# Usage errors.
for args in "" "split a b" "ran a" "joined" "joined a b" "both 4" "other a b c"; do
  # shellcheck disable=SC2086 # the words are the arguments
  expect 2 "usage: '$args'" "usage" $args
done

# ci.yml: the last job keeps the required name, always runs, and is given the parts' result and what
# each ran; every part runs on a pull request; only a pull request's `rust` leaves the rt_ tests out.
ci="$root/.github/workflows/ci.yml"
# job <name>: the lines of that job.
job() { awk -v j="  $1:" '/^  [a-z]/ { on = ($0 == j) } on' "$ci"; }
# has <job> <line>: that job has this line, but for its indentation.
has() {
  job "$1" | sed 's/^ *\(- \)\{0,1\}//' | grep -qxF -- "$2" || bad "ci.yml, job $1: no line '$2'"
}
# The job's own lines: on a step, `always()` would leave the job skipped after a failed part. What
# stands beside `always()` is true on every pull request (tested_tree_test.sh has it for each job).
# The expressions are GitHub's, not the shell's.
# shellcheck disable=SC2016
{
  whole="(github.event_name != 'push' || needs.merged.outputs.same != 'yes')"
  for line in '    if: ${{ always() && '"$whole"' }}' "    needs: [merged, redteam-part]"; do
    job redteam | grep -qxF -- "$line" || bad "ci.yml, job redteam: no line '$line' of the job's own"
  done
  has redteam-part 'if: ${{ !cancelled() && '"$whole"' }}'
  has redteam 'RESULT: ${{ needs.redteam-part.result }}'
  for n in 1 2 3; do
    has redteam "RAN_$n: "'${{ needs.redteam-part.outputs.ran_'"$n }}"
    has redteam-part "ran_$n: "'${{ steps.ran.outputs.ran_'"$n }}"
  done
}
has redteam "run: make redteam-joined"
has redteam-part "part: [1, 2, 3]"
has redteam-part "fail-fast: false"
[ "$(job redteam-part | grep -c '^ *\(- \)\{0,1\}if:')" -eq 1 ] || bad "ci.yml: a part has another if, or a step of it has one"
[ "$(job redteam | grep -c '^ *\(- \)\{0,1\}if:')" -eq 1 ] || bad "ci.yml: the last job has another if"
! grep -qE 'continue-on-error|exclude:' "$ci" || bad "ci.yml: a job may fail or be left out unseen"
[ "$(job rust | sed -n 's/^      *\(- \)\{0,1\}//p' | grep '^if:\|^run: make nextest')" = "$(
  cat <<'EOF'
if: github.event_name == 'pull_request'
run: make nextest-rest shim-check
if: github.event_name != 'pull_request'
run: make nextest shim-check
EOF
)" ] || bad "ci.yml: rust's tests on a pull request and on a push are not the two expected steps"
# With `-n` in make's own variable every target above would end with success and run nothing.
! grep -qF MAKEFLAGS "$ci" || bad "ci.yml: MAKEFLAGS changes what make does"

# The Makefile's targets call the script, and each list and run has the filter it should.
# makes <target> <part of a line>: `make -n` of that target has it.
makes() {
  local all
  all="$(cd "$root" && make -n "$1" PART=1)" || bad "make -n $1 fails"
  grep -qF -- "$2" <<<"$all" || bad "make $1 has no '$2'"
}
lists=target/redteam-lists
filter='test(/(^|::)rt_/)'
makes nextest-rest "bash scripts/test-parts.sh split $lists/whole $lists/rest $lists/run"
makes nextest-rest "nextest run --workspace --no-fail-fast --no-tests=fail -E 'not $filter'"
makes redteam-part "bash scripts/redteam-guard.sh "
makes redteam-part "--message-format oneline -E '$filter' --partition slice:1/3 >$lists/part"
makes redteam-part "--no-tests=fail -E '$filter' --partition slice:1/3"
makes redteam-part "bash scripts/test-parts.sh ran $lists/part target/nextest/redteam-part/junit.xml"
makes redteam-joined "bash scripts/test-parts.sh joined "

[ "$fail" -eq 0 ] && echo "test_parts_test: ok"
exit "$fail"
