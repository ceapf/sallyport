#!/usr/bin/env bash
# tests/scripts/mutants_gate_test.sh — scripts/mutants-gate.sh fails on missed mutants (maintainer
# ruling, issue #36): a timed-out mutant counts as detected and is listed in the job summary; any
# other cargo-mutants failure still fails, and so does a run in which no mutant was caught, missed
# or timed out (an unviable mutant counts for nothing), or in which the build of an unviable mutant
# crashed or left no log. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
gate="$root/scripts/mutants-gate.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
# A clean unmutated baseline: nextest's summary, no SLOW line.
clean_baseline='
*** baseline
     Summary [   2.966s] 909 tests run: 909 passed, 0 skipped
'
# fresh_out: an output directory with one caught mutant and a clean baseline log.
fresh_out() {
  rm -rf "$tmp/out" "$tmp/summary"
  mkdir -p "$tmp/out/log"
  printf '%s\n' 'src/z.rs:1:1: replace z -> bool with true' >"$tmp/out/caught.txt"
  : >"$tmp/out/missed.txt"
  : >"$tmp/out/timeout.txt"
  : >"$tmp/out/unviable.txt"
  printf '%s' "$clean_baseline" >"$tmp/out/log/baseline.log"
}
# gate_rc <cargo-mutants exit>: the gate's exit code on $tmp/out.
gate_rc() {
  local rc=0
  GITHUB_STEP_SUMMARY="$tmp/summary" bash "$gate" "$1" "$tmp/out" >/dev/null 2>&1 || rc=$?
  echo "$rc"
}
# expect <want exit> <label> <cargo-mutants exit> <missed lines> <timeout lines>
expect() {
  fresh_out
  printf '%s' "$4" >"$tmp/out/missed.txt"
  printf '%s' "$5" >"$tmp/out/timeout.txt"
  local rc
  rc="$(gate_rc "$3")"
  if [ "$rc" -ne "$1" ]; then
    echo "FAIL: $2: exit $rc, want $1" >&2
    fail=1
  fi
}
t1='src/a.rs:1:2: replace == with != in f'
m1='src/b.rs:3:4: replace > with >= in g'
expect 0 "all caught" 0 "" ""
expect 0 "timeouts only" 3 "" "$t1"$'\n'
expect 1 "missed" 2 "$m1"$'\n' ""
expect 1 "missed and timeouts" 2 "$m1"$'\n' "$t1"$'\n'
expect 1 "missed, reported with the timeout code" 3 "$m1"$'\n' "$t1"$'\n'
expect 1 "exit 2 but nothing listed missed" 2 "" ""
expect 1 "baseline failed" 4 "" ""
expect 1 "usage error" 1 "" ""
expect 1 "exit 0 but a mutant listed missed" 0 "$m1"$'\n' ""
expect 1 "exit 3 but nothing listed timed out" 3 "" ""

# Without GITHUB_STEP_SUMMARY the list goes to stdout, and a closed stdout does not fail a
# timeouts-only run. Here and below no output is piped into `grep -q`: it ends at its first match,
# and under pipefail the closed pipe could fail a writer that had more to say (#478).
fresh_out
printf '%s\n' "$t1" >"$tmp/out/timeout.txt"
if ! out="$(unset GITHUB_STEP_SUMMARY; bash "$gate" 3 "$tmp/out" 2>/dev/null)" ||
  ! grep -Fq "$t1" <<<"$out"; then
  echo "FAIL: without a summary file the timed-out mutant is not printed" >&2
  fail=1
fi
rc=0
(unset GITHUB_STEP_SUMMARY; bash "$gate" 3 "$tmp/out" >&- 2>/dev/null) || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "FAIL: a timeouts-only run with stdout closed: exit $rc, want 0" >&2
  fail=1
fi

# The summary lists each timed-out mutant.
expect 0 "timeouts listed" 3 "" "$t1"$'\n'
if ! grep -Fq "$t1" "$tmp/summary"; then
  echo "FAIL: the summary does not list the timed-out mutant" >&2
  fail=1
fi
# A mutant whose log shows a test terminated by nextest's per-test limit (#82), plain or in
# colour, is listed in the summary; the verdict stays "caught". A log without one is not listed.
h1='src/c.rs:5:6: replace step -> u64 with 0'
h2='src/d.rs:7:8: replace h -> bool with true'
c1='src/e.rs:9:10: replace k -> bool with false'
fresh_out
# cargo-mutants opens each log with a blank line.
printf '\n*** %s\n*** mutation diff:\n     TIMEOUT [   4.004s] (2/2) runaway tests::t\n' "$h1" \
  >"$tmp/out/log/h1.log"
printf '*** %s\n\033[1;31m     TIMEOUT\033[0m [  30.002s] (1/2) x tests::u\n' "$h2" \
  >"$tmp/out/log/h2.log"
printf '*** %s\n        PASS [   0.004s] (1/1) x tests::v\n' "$c1" >"$tmp/out/log/c1.log"
rc=0
GITHUB_STEP_SUMMARY="$tmp/summary" bash "$gate" 0 "$tmp/out" >/dev/null 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "FAIL: mutants caught by the per-test limit: exit $rc, want 0" >&2
  fail=1
fi
for m in "$h1" "$h2"; do
  if ! grep -Fq "$m" "$tmp/summary" 2>/dev/null; then
    echo "FAIL: the summary does not list the per-test-limit mutant $m" >&2
    fail=1
  fi
done
if grep -Fq "$c1" "$tmp/summary" 2>/dev/null; then
  echo "FAIL: the summary lists a mutant no test hung for" >&2
  fail=1
fi
# Missed mutants still fail when some were caught by the per-test limit.
printf '%s\n' "$m1" >"$tmp/out/missed.txt"
rc=0
GITHUB_STEP_SUMMARY="$tmp/summary" bash "$gate" 2 "$tmp/out" >/dev/null 2>&1 || rc=$?
if [ "$rc" -ne 1 ]; then
  echo "FAIL: missed mutants beside per-test-limit ones: exit $rc, want 1" >&2
  fail=1
fi

# A mutant whose test was refused memory by the data cap (#82) is listed apart; the verdict stays
# "caught". The baseline itself is never listed.
o1='src/f.rs:11:12: replace step -> usize with 0'
fresh_out
printf '\n*** %s\nmemory allocation of 2147483648 bytes failed\n' "$o1" >"$tmp/out/log/o1.log"
printf '\n*** baseline\nmemory allocation of 8 bytes failed\n     TIMEOUT [ 1s] x\n' \
  >"$tmp/out/log/baseline.log"
if [ "$(gate_rc 0)" -ne 0 ]; then
  echo "FAIL: a mutant caught by the memory cap failed the gate" >&2
  fail=1
fi
if ! grep -Fq "$o1" <<<"$(grep -A3 'memory cap' "$tmp/summary" 2>/dev/null)"; then
  echo "FAIL: the summary does not list the memory-cap mutant under its heading" >&2
  fail=1
fi
if grep -Fq "$o1" <<<"$(grep -A3 'per-test limit' "$tmp/summary" 2>/dev/null)"; then
  echo "FAIL: the memory-cap mutant is listed as hung" >&2
  fail=1
fi
if grep -Fxq 'baseline' "$tmp/summary" 2>/dev/null; then
  echo "FAIL: the summary lists the baseline as a mutant" >&2
  fail=1
fi

# The per-test limit's margin: a SLOW line in the unmutated baseline, plain
# or in colour, fails the gate; so does a missing baseline log once any mutant was tested. A clean
# baseline passes. A run that tested no mutant fails whatever its baseline (below).
slow_plain='        SLOW [>  7.500s] (───) sallyd llm::server::tests::t'
slow_colour=$'\033[1;33m        SLOW\033[0m [>  7.500s] (───) sallyd x::y'
for line in "$slow_plain" "$slow_colour"; do
  fresh_out
  printf '%s\n%s\n' "$clean_baseline" "$line" >"$tmp/out/log/baseline.log"
  if [ "$(gate_rc 0)" -ne 1 ]; then
    echo "FAIL: a SLOW line in the baseline passed: $line" >&2
    fail=1
  fi
done
fresh_out
printf '%s\n%s\n' "$clean_baseline" "$slow_plain" >"$tmp/out/log/baseline.log"
printf '%s\n' "$m1" >"$tmp/out/missed.txt"
err="$(GITHUB_STEP_SUMMARY="$tmp/summary" bash "$gate" 2 "$tmp/out" 2>&1 >/dev/null || true)"
if ! grep -Fq "$m1" <<<"$err"; then
  echo "FAIL: a slow baseline hides the missed mutants from the report" >&2
  fail=1
fi
fresh_out
rm "$tmp/out/log/baseline.log"
if [ "$(gate_rc 0)" -ne 1 ]; then
  echo "FAIL: a run that tested mutants passed without a baseline log" >&2
  fail=1
fi
# A run that tested no mutant proves nothing: a --file that matches nothing, or a file with no
# mutant, leaves all four lists empty and no baseline log (cargo-mutants 27.1.0 returns before the
# baseline), and an unviable mutant never built. The gate fails it with its own message, whatever
# the exit code; one caught or timed-out mutant beside unviable ones still passes.
empty_msg='no mutant was tested'
# gate_err <cargo-mutants exit>: the gate's exit code, then its stderr, on $tmp/out.
gate_err() {
  local rc=0 err
  err="$(GITHUB_STEP_SUMMARY="$tmp/summary" bash "$gate" "$1" "$tmp/out" 2>&1 >/dev/null)" || rc=$?
  printf '%s\n%s' "$rc" "$err"
}
# expect_empty <label> <cargo-mutants exit>: the gate fails on $tmp/out with the empty-run message.
expect_empty() {
  local out rc
  out="$(gate_err "$2")"
  rc="${out%%$'\n'*}"
  if [ "$rc" -ne 1 ]; then
    echo "FAIL: $1: exit $rc, want 1" >&2
    fail=1
  fi
  if ! grep -Fq "$empty_msg" <<<"$out"; then
    echo "FAIL: $1: the gate does not say that no mutant was tested" >&2
    fail=1
  fi
}
fresh_out
: >"$tmp/out/caught.txt"
expect_empty "no mutant tested, clean baseline, exit 0" 0
fresh_out
rm "$tmp/out/log/baseline.log"
: >"$tmp/out/caught.txt"
expect_empty "no mutant tested and no baseline log, exit 0" 0
# unviable_out <build output>: fresh_out with the unviable mutant $u1 beside the caught one, and its
# log: cargo-mutants' lines and nextest's last one around <build output>. A type error of its own is
# why it is unviable.
u1='src/u.rs:1:1: replace u -> String with Default::default()'
own_error='error[E0277]: the trait bound `U: Default` is not satisfied'
cargo_end=$'\033[31;1merror\033[0m: command `\033[1mcargo test --no-run\033[0m` exited with code 101'
unviable_out() {
  fresh_out
  printf '%s\n' "$u1" >"$tmp/out/unviable.txt"
  printf '\n*** %s\n\n*** mutation diff:\n*** cargo nextest run --no-run\n%s\n%s\n\n*** result: Failure(101)\n' \
    "$u1" "$1" "$cargo_end" >"$tmp/out/log/u1.log"
}
unviable_out "$own_error"
: >"$tmp/out/caught.txt"
expect_empty "only unviable mutants, exit 0" 0
if ! grep -Fq '(1 unviable)' <<<"$(gate_err 0)"; then
  echo "FAIL: only unviable mutants: the gate does not give the unviable count" >&2
  fail=1
fi
for code in 2 3; do
  fresh_out
  rm "$tmp/out/log/baseline.log"
  : >"$tmp/out/caught.txt"
  expect_empty "no mutant tested, exit $code" "$code"
done
unviable_out "$own_error"
if [ "$(gate_rc 0)" -ne 0 ]; then
  echo "FAIL: one caught mutant beside an unviable one failed the gate" >&2
  fail=1
fi

# An unviable mutant whose build crashed was never tested, and whether it can be built at all is not
# known: the gate fails and names it, whatever else was caught, also beside an error of its own.
# Control, above: the same mutant with that error alone passes. A build has crashed when the compiler
# reports an internal error or panicked, when cargo says that a program was ended by a signal, when
# the linker failed, whatever its driver says of it, or when cargo itself did not end as after a
# failed build.
crash_msg='the build of these mutants crashed'
# expect_crash <label> <build output>
expect_crash() {
  local got
  unviable_out "$2"
  got="$(gate_err 0)"
  if [ "${got%%$'\n'*}" -ne 1 ]; then
    echo "FAIL: a crashed build passed: $1" >&2
    fail=1
  fi
  if ! grep -Fq "$crash_msg" <<<"$got" || ! grep -Fxq "$u1" <<<"$got"; then
    echo "FAIL: the gate does not name the mutant whose build crashed: $1" >&2
    fail=1
  fi
}
ice='error: internal compiler error: encountered incremental compilation error with evaluate_obligation(b5)'
by_signal='  process didn'"'"'t exit successfully: `rustc --crate-name u src/lib.rs` (signal: 11, SIGSEGV: invalid memory reference)'
linker='error: linking with `cc` failed: signal: 9 (SIGKILL)'
expect_crash "an internal compiler error" "$ice"
expect_crash "an internal compiler error with a code" "${ice/error:/error[E0080]:}"
expect_crash "in colour" $'\033[1;31merror\033[0m\033[1m: internal compiler error: x\033[0m'
expect_crash "beside an error of the mutant's own" "$own_error"$'\n'"$ice"
expect_crash "a compiler ended by a signal" "error: could not compile \`u\` (lib)"$'\n\nCaused by:\n'"$by_signal"
expect_crash "a linker ended by a signal" "$linker"
panicked='error: the compiler unexpectedly panicked. This is a bug'
expect_crash "a compiler that panicked" "thread 'rustc' (7) panicked at x.rs:1:1:"$'\n'"$panicked"
linker_failed='error: linking with `cc` failed: exit status: 1'
for said in 'collect2: fatal error: ld terminated with signal 9 [Killed]' \
  'cc: fatal error: Killed signal terminated program collect2' \
  'collect2: error: ld returned 1 exit status'; do
  expect_crash "a linker that failed, '$said'" "$linker_failed"$'\n'"  = note: $said"
done
no_linker='error: could not exec the linker `cc`'
expect_crash "a linker that could not be started" "$no_linker"$'\n  = note: Cannot allocate memory (os error 12)'
# Words of the source that the compiler quotes are no crash: each form, a line's number before it.
quoted="$own_error"
for form in "$ice" "$by_signal" "$linker" "$panicked" "$linker_failed" "$no_linker"; do
  quoted+=$'\n1 | '"$form"$'\n2 | // '"$form"
done
unviable_out "$quoted"
if [ "$(gate_rc 0)" -ne 0 ]; then
  echo "FAIL: a quoted line of the source was taken for a crash" >&2
  fail=1
fi
# A build that failed ends with cargo's exit code, 101, which nextest says in its last line. Without
# that line, or with another code in it, cargo did not get to its own end.
for said in 'exited' 'exited with code 137' ''; do
  unviable_out "$own_error"
  sed -i "s/^.*exited with code 101$/${said:+error: command \`cargo test\` $said}/" "$tmp/out/log/u1.log"
  got="$(gate_err 0)"
  if [ "${got%%$'\n'*}" -ne 1 ] || ! grep -Fxq "$u1" <<<"$got"; then
    echo "FAIL: a build passed, or is not named, whose cargo '$said'" >&2
    fail=1
  fi
done
# nextest ends with 101 then too. Any other end, or none, says that nextest did not get to its own.
for end in 'Failure(137)' 'Signalled(9)' ''; do
  unviable_out "$own_error"
  sed -i "s/^\(\*\*\* result: \).*/${end:+\\1$end}/" "$tmp/out/log/u1.log"
  got="$(gate_err 0)"
  if [ "${got%%$'\n'*}" -ne 1 ] || ! grep -Fxq "$u1" <<<"$got"; then
    echo "FAIL: a build passed, or is not named, that ended with '$end'" >&2
    fail=1
  fi
done
# A mutant that was caught did build: a signal that ended its test is what caught it, also in a run
# with an unviable one.
unviable_out "$own_error"
printf '\n*** %s\n%s\n' "$(cat "$tmp/out/caught.txt")" "$by_signal" >"$tmp/out/log/z.log"
if [ "$(gate_rc 0)" -ne 0 ]; then
  echo "FAIL: a caught mutant whose test was ended by a signal failed the gate" >&2
  fail=1
fi
# Without its log nobody knows why a mutant did not build: no log, or none that begins with its name.
unviable_out "$own_error"
rm "$tmp/out/log/u1.log"
got="$(gate_err 0)"
if [ "${got%%$'\n'*}" -ne 1 ] || ! grep -Fxq "$u1" <<<"$got"; then
  echo "FAIL: an unviable mutant without a log passed, or is not named" >&2
  fail=1
fi
unviable_out "$own_error"
sed -i 's/^\*\*\* src/*** other/' "$tmp/out/log/u1.log"
if [ "$(gate_rc 0)" -ne 1 ]; then
  echo "FAIL: an unviable mutant passed whose log is under another name" >&2
  fail=1
fi
# untested.txt holds the same names, for scripts/mutants_diff.py: the crashed ones and those without
# a log, and none when every unviable mutant has an error of its own.
# untested_is <label> <want>: what the gate wrote for $tmp/out, whatever an earlier run left there.
untested_is() {
  echo stale >"$tmp/out/untested.txt"
  gate_rc 0 >/dev/null
  if [ "$(cat "$tmp/out/untested.txt")" != "$2" ]; then
    echo "FAIL: untested.txt, $1: '$(cat "$tmp/out/untested.txt")', want '$2'" >&2
    fail=1
  fi
}
fresh_out
untested_is "no unviable mutant" ""
unviable_out "$own_error"
untested_is "an error of the mutant's own" ""
unviable_out "$ice"
u2='src/u.rs:2:2: replace v -> bool with true'
u3='src/u.rs:3:3: replace w -> bool with true'
printf '%s\n' "$u2" "$u3" >>"$tmp/out/unviable.txt"
untested_is "one crashed and two without a log" "$u1"$'\n'"$u2"$'\n'"$u3"
# refused.txt says why the run as a whole was refused, for scripts/mutants_diff.py too: whatever is no
# single mutant's own fault. It is empty when nothing is, also if a mutant was missed or never tested.
# refused_is <label> <cargo-mutants exit> <want>: what the gate wrote, whatever an earlier run left.
refused_is() {
  echo stale >"$tmp/out/refused.txt"
  gate_rc "$2" >/dev/null
  if [ "$(cat "$tmp/out/refused.txt")" != "$3" ]; then
    echo "FAIL: refused.txt, $1: '$(cat "$tmp/out/refused.txt")', want '$3'" >&2
    fail=1
  fi
}
fresh_out
refused_is "a run that passes" 0 ""
printf '%s\n' "$m1" >"$tmp/out/missed.txt"
refused_is "a missed mutant" 2 ""
unviable_out "$ice"
refused_is "a crashed build" 0 ""
rm "$tmp/out/log/u1.log"
refused_is "a build without a log" 0 ""
unviable_out "$own_error"
: >"$tmp/out/caught.txt"
refused_is "no mutant that was tested" 0 ""
fresh_out
refused_is "exit 2, none missed" 2 "exit 2, but no missed mutant"
refused_is "exit 3, no timeout" 3 "exit 3, but no timeout"
printf '%s\n%s\n' "$clean_baseline" "$slow_plain" >"$tmp/out/log/baseline.log"
refused_is "a slow baseline" 0 "a slow test in the baseline"
printf '%s\n' "$m1" >"$tmp/out/missed.txt"
refused_is "a slow baseline beside a missed mutant" 2 "a slow test in the baseline"
rm "$tmp/out/log/baseline.log"
refused_is "no baseline" 2 "no log of the baseline"
# What could not be written says nothing: no file is left, rather than an empty one, which would say
# that the run was not refused.
rm "$tmp/out/refused.txt"
ln -s /dev/full "$tmp/out/refused.tmp"
if [ "$(gate_rc 2)" -ne 1 ] || [ -e "$tmp/out/refused.txt" ]; then
  echo "FAIL: a refusal that could not be written left a refused.txt, or passed" >&2
  fail=1
fi
fresh_out
: >"$tmp/out/caught.txt"
printf '%s\n' "$t1" >"$tmp/out/timeout.txt"
if [ "$(gate_rc 3)" -ne 0 ]; then
  echo "FAIL: a run whose only tested mutant timed out failed the gate" >&2
  fail=1
fi
fresh_out
printf '\n*** src/z.rs\n        SLOW [>  7.500s] (───) x tests::slow_under_a_mutant\n' \
  >"$tmp/out/log/z.log"
if [ "$(gate_rc 0)" -ne 0 ]; then
  echo "FAIL: a SLOW line in a mutant's log (not the baseline) failed the gate" >&2
  fail=1
fi

# Exit 3 can hide missed mutants (timeouts outrank them): without missed.txt, or without
# timeout.txt, the gate fails rather than trusting the exit code. Without unviable.txt nobody knows
# whether a build crashed. The gate says which list is gone. Control, above: "timeouts only", the
# same run with its three lists.
for gone in missed.txt timeout.txt unviable.txt; do
  fresh_out
  printf '%s\n' "$t1" >"$tmp/out/timeout.txt"
  rm "$tmp/out/$gone"
  got="$(gate_err 3)"
  if [ "${got%%$'\n'*}" -ne 1 ] ||
    ! grep -Fxq "mutants-gate: $tmp/out/$gone is missing or unreadable" <<<"$got"; then
    echo "FAIL: exit 3 without $gone passed, or the gate does not say that it is gone" >&2
    fail=1
  fi
done
# A missing output directory (cargo-mutants never ran) fails.
rc=0
GITHUB_STEP_SUMMARY="$tmp/summary" bash "$gate" 0 "$tmp/nowhere" >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then
  echo "FAIL: a missing mutants.out passed" >&2
  fail=1
fi

[ "$fail" -eq 0 ] && echo "mutants_gate_test: ok"
exit "$fail"
