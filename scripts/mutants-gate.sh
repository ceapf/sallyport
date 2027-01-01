#!/usr/bin/env bash
# scripts/mutants-gate.sh <cargo-mutants exit code> <mutants.out dir> — the mutation gate
# (maintainer ruling, issue #36): it fails on missed mutants. A mutant that hangs a test counts
# as detected. The job summary ($GITHUB_STEP_SUMMARY, else stdout) lists the timed-out mutants,
# those caught by nextest's per-test limit, and those caught by the test memory cap (#82). Any
# other cargo-mutants failure (usage, baseline, internal error) still fails, and so does an
# unmutated baseline in which a test ran past nextest's slow period: that breaks the per-test
# limit's margin (#82). A run in which no mutant was caught, missed or timed
# out fails too: it proves nothing (a `--file` that matches nothing, a file with no mutant, or
# only unviable mutants, which never built). And so does one with an unviable mutant whose build
# crashed, or that has no log: it was never tested. The gate writes those to untested.txt in
# <mutants.out dir>, and to refused.txt there why it refused the run as a whole, empty if it did not.
# Where it ends early, because cargo-mutants failed or a list is missing, it leaves no refused.txt.
# Tested by tests/scripts/mutants_gate_test.sh.
set -euo pipefail

code="${1:?usage: mutants-gate.sh <exit code> <mutants.out dir>}"
out="${2:?usage: mutants-gate.sh <exit code> <mutants.out dir>}"

# cargo-mutants exit codes: 0 all caught, 2 missed mutants, 3 timeouts (which outrank missed
# mutants, so 3 can hide them: missed.txt decides); anything else failed.
case "$code" in
  0 | 2 | 3) ;;
  *)
    echo "mutants-gate: cargo-mutants failed with exit $code" >&2
    exit 1
    ;;
esac
if [ ! -d "$out" ]; then
  echo "mutants-gate: $out does not exist" >&2
  exit 1
fi
# cargo-mutants creates its lists at the start of a run; a missing one means the run, or a new
# cargo-mutants version, did not produce what this gate reads.
for f in missed.txt timeout.txt unviable.txt; do
  if [ ! -f "$out/$f" ] || [ ! -r "$out/$f" ]; then
    echo "mutants-gate: $out/$f is missing or unreadable" >&2
    exit 1
  fi
done
missed="$(cat "$out/missed.txt")"
timeouts="$(cat "$out/timeout.txt")"
# A mutant some test ran against lands in caught, missed or timeout.txt; an unviable one never
# built, so no test ran against it. With no mutant at all, cargo-mutants 27.1.0 still writes the
# four lists, empty (output.rs:148-158), and returns before the baseline (lab.rs:46-49), after
# rotating any earlier output away (main.rs:616). Not so with an --in-diff that holds no mutant: it
# exits 0 before that (main.rs:596-608), so scripts/mutants_diff.py takes the earlier output away
# itself. Re-read those on a version bump.
tested="$(cat "$out"/caught.txt "$out"/missed.txt "$out"/timeout.txt 2>/dev/null || true)"
unviable="$(grep -c '' "$out/unviable.txt" 2>/dev/null || true)"

# The mutants whose log matches an extended regex, colour codes stripped. A log's first "*** "
# line names its mutant (the log opens with a blank line); the baseline is not a mutant.
logs_matching() {
  [ -d "$out/log" ] || return 0
  local f
  for f in "$out"/log/*.log; do
    [ -f "$f" ] || continue
    [ "$(basename "$f")" = baseline.log ] && continue
    # grep without -q reads to the end, so sed never takes a SIGPIPE that pipefail would report.
    if sed 's/\x1b\[[0-9;]*m//g' "$f" | grep -E "$1" >/dev/null; then
      grep -m 1 '^\*\*\* ' "$f" | sed 's/^\*\*\* //'
    fi
  done
}
# Caught, so in neither timeout.txt nor missed.txt, but worth seeing: a test nextest terminated at
# the per-test limit (.config/nextest.toml) hangs; an allocation refused by the data cap (Makefile
# MUTANTS_DATA_CAP) means the mutant allocates without end.
hung="$(logs_matching '^ *TIMEOUT \[' 2>/dev/null || true)"
oom="$(logs_matching 'memory allocation of [0-9]+ bytes failed' 2>/dev/null || true)"

section() {
  [ -n "$2" ] || return 0
  echo "### $1"
  echo
  echo '```'
  echo "$2"
  echo '```'
}
report() {
  section "Timed-out mutants (detected: each hangs a test)" "$timeouts"
  section "Mutants caught by the per-test limit (each hangs a test)" "$hung"
  section "Mutants caught by the test memory cap (each allocates without end)" "$oom"
}
# The lists are information: failing to write them (no summary file, a closed stdout) never
# changes the verdict.
if [ -n "$timeouts$hung$oom" ]; then
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    report >>"$GITHUB_STEP_SUMMARY" || true
  else
    report 2>/dev/null || true
  fi
fi

fail=0
# Why the run as a whole is refused: what is no single mutant's own fault.
refused=""
if [ -n "$missed" ]; then
  echo "mutants-gate: missed mutants:" >&2
  echo "$missed" >&2
  fail=1
fi
if [ "$code" -eq 2 ] && [ -z "$missed" ]; then
  echo "mutants-gate: cargo-mutants reported missed mutants but $out/missed.txt is empty" >&2
  fail=1
  refused+="exit 2, but no missed mutant"$'\n'
fi
if [ "$code" -eq 3 ] && [ -z "$timeouts" ]; then
  echo "mutants-gate: cargo-mutants reported timeouts but $out/timeout.txt is empty" >&2
  fail=1
  refused+="exit 3, but no timeout"$'\n'
fi
if [ -z "$tested" ]; then
  echo "mutants-gate: no mutant was tested: caught.txt, missed.txt and timeout.txt in $out are" \
    "empty (${unviable:-0} unviable); a --file that matches nothing, or a file with no mutant," \
    "proves nothing" >&2
  fail=1
fi
# A mutant is unviable because of an error of its own. One whose build crashed was never tested, and
# whether it can be built is not known. So is one without a log that begins with its name. A build
# has crashed when the compiler reports an internal error or panicked, when cargo says that a program
# it ran was ended by a signal, or when a link failed or could not start: no mutant here can break a
# link by itself, and each linker's driver has its own words for a linker that was ended below it.
# Each at the start of a line, cargo's behind its indent: the compiler quotes the source behind the
# line's number. It has crashed, too, when cargo did not end as it does after a build that failed,
# with 101, which cargo-nextest says; or when cargo-nextest did not, which ends with 101 then as well
# (cargo-mutants writes that end last).
# TODO(#669): a build that a full disk ended outside the link, or cargo itself, ends with 101 too and
# is not told from a mutant's own error.
crash='^error(\[E[0-9]+\])?: internal compiler error'
crash+='|^error: the compiler unexpectedly panicked'
crash+='|^ *process didn.t exit successfully: .*\(signal: [0-9]+'
crash+='|^error: linking with .* failed: '
crash+='|^error: could not exec the linker '
cargo_failed='^error: command .* exited with code 101$'
failed_build='*** result: Failure(101)'
crashed="" logged="" unlogged=""
if [ -s "$out/unviable.txt" ]; then
  for f in "$out"/log/*.log; do
    [ -f "$f" ] || continue
    name="$(sed -n '/^\*\*\* /{s///p;q}' "$f")"
    grep -Fxq -- "$name" "$out/unviable.txt" || continue
    logged+="$name"$'\n'
    end="$(sed -n '/^\*\*\* result: /h;${x;p}' "$f")"
    if [ "$end" != "$failed_build" ] ||
      ! sed 's/\x1b\[[0-9;]*m//g' "$f" | grep -E "$cargo_failed" >/dev/null ||
      sed 's/\x1b\[[0-9;]*m//g' "$f" | grep -E "$crash" >/dev/null; then
      crashed+="$name"$'\n'
    fi
  done
  unlogged="$(grep -Fxv -f <(printf '%s' "$logged") "$out/unviable.txt" || true)"
  if [ -n "$crashed" ]; then
    echo "mutants-gate: the build of these mutants crashed, so they were never tested; run them" \
      "again (if it is the compiler's own error, see that nothing in the environment switches" \
      "cargo's incremental cache on):" >&2
    printf '%s' "$crashed" >&2
    fail=1
  fi
  if [ -n "$unlogged" ]; then
    echo "mutants-gate: no log in $out/log says why these mutants did not build:" >&2
    echo "$unlogged" >&2
    fail=1
  fi
fi
# The same names as a list beside cargo-mutants' own, empty when there is none: scripts/mutants_diff.py
# runs a file whole when no mutant of its change could be built, and only this tells it that one of
# them was never tested.
printf '%s' "$crashed${unlogged:+$unlogged$'\n'}" >"$out/untested.txt"
# The per-test limit's margin (.config/nextest.toml): a test that runs past the slow period in the
# unmutated baseline, on this machine under this profile, is too slow for the limit. Without the
# baseline's log the margin is unknown, so a run that tested any mutant fails.
baseline="$out/log/baseline.log"
if [ -n "$tested" ]; then
  if [ ! -f "$baseline" ] || [ ! -r "$baseline" ]; then
    echo "mutants-gate: $baseline is missing or unreadable" >&2
    fail=1
    refused+="no log of the baseline"$'\n'
  elif slow="$(sed 's/\x1b\[[0-9;]*m//g' "$baseline" | grep -E '^ *SLOW \[')"; then
    echo "mutants-gate: a test in the unmutated baseline ran past nextest's slow period;" \
      "split or speed it up, never raise the limit (.config/nextest.toml):" >&2
    echo "$slow" >&2
    fail=1
    refused+="a slow test in the baseline"$'\n'
  fi
fi
# For scripts/mutants_diff.py too, which judges each file of a run by its own results: in a run that
# was refused as a whole none of them counts. Without this file, as after each exit above, it takes
# the run for refused. So the file is moved into place: a disk that is full leaves none.
printf '%s' "$refused" >"$out/refused.tmp"
mv "$out/refused.tmp" "$out/refused.txt"
exit "$fail"
