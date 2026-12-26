#!/usr/bin/env bash
# scripts/nightly-shards.sh <workflow file> <Makefile> — the nightly runs every mutation set's
# shards exactly once. A matrix row of job J reads `- { shard: <k>/<n> }`, which runs make target
# J, or `- { set: <s>, shard: <k>/<n> }`, which runs J-<s>. For each target, its rows agree on n
# (at least 1) and list every k in 0..n-1 once. Every `mutants` and `mutants-wide-<set>` target in
# the Makefile has rows, and every row names a target there. Every line holding `shard:` must be
# such a row. A job with rows passes `MUTANTS_SHARD="$SHARD"` and sets `SHARD: ${{ matrix.shard }}`,
# and no other value of either appears. It passes it on one line, `run: make <target>
# MUTANTS_SHARD="$SHARD"`, whose target is the rows' own: `J`, or `"J-$SET"` with
# `SET: ${{ matrix.set }}` when the rows name sets; a job that ran another target would leave its
# rows' mutants untested with every row in place (#193). Only `MUTANTS_OUT=<dir>` may follow it,
# and no deeper line continues it, so the command cannot narrow a list. Nor may a job with rows skip
# them: its only condition, on the job or a step, is `if: always()`, it needs no other job (it would
# be skipped with that one), its matrix has no `exclude`, and nothing in the workflow sets
# MAKEFLAGS. A shard left out of the matrix drops its mutants without any job failing, so this
# guards "more shards, never fewer mutants". The `loaded-repeat` job (the #141 repeat, which reports
# and does not gate) alone carries `continue-on-error: true`, at job level, and no job needs it: on
# a mutation job the key would remove the zero-survivor gate from the run's conclusion. Prints one
# line per target; names every problem with the workflow file, then exits 1. Tested by
# tests/scripts/nightly_shards_test.sh, which also checks the real nightly.yml and Makefile.
set -euo pipefail

usage="usage: nightly-shards.sh <workflow file> <Makefile>"
if [ "$#" -ne 2 ]; then
  echo "nightly-shards: $usage" >&2
  exit 1
fi
file="$1" makefile="$2"
for f in "$file" "$makefile"; do
  if [ ! -f "$f" ] || [ ! -r "$f" ]; then
    echo "nightly-shards: $f is missing or unreadable" >&2
    exit 1
  fi
done

fail=0
bad() {
  echo "nightly-shards: $file: $1" >&2
  fail=1
}
declare -A target=() count=() seen=() passes=() sets=() rowjob=() runs=() hassets=() setenv=()
declare -A skips=()
mapfile -t targets < <(grep -oE '^mutants(-wide-[a-z0-9]+)?:' "$makefile" | tr -d : | sort -u)
if [ "${#targets[@]}" -eq 0 ]; then
  echo "nightly-shards: $makefile has no mutants targets" >&2
  exit 1
fi
for t in "${targets[@]}"; do
  target[$t]=1
done

row='^[[:space:]]*- \{ (set: ([a-z][a-z0-9]*), )?shard: (0|[1-9][0-9]*)/(0|[1-9][0-9]*) \}[[:space:]]*$'
job_line='^  ([A-Za-z0-9_-]+):[[:space:]]*$'
shard_env='SHARD: ${{ matrix.shard }}'
set_env='SET: ${{ matrix.set }}'
run_line='^(- )?run: make ("[^"]*"|[^"[:space:]]+) MUTANTS_SHARD="\$SHARD"( MUTANTS_OUT=[A-Za-z0-9_./-]+)?$'
if_key='(^|[-{,[:space:]])["'\'']?if["'\'']?[[:space:]]*:'
needs_key='(^|[-{,[:space:]])["'\'']?needs["'\'']?[[:space:]]*:'
exclude_key='(^|[-{,[:space:]])["'\'']?exclude["'\'']?[[:space:]]*:'
repeat=loaded-repeat
# run_col: the column of the `run` key when the last line read was a job's shard run line, else -1.
# if_col: the same for the `if` key of a line that reads `if: always()`.
in_jobs=0 job="" run_col=-1 if_col=-1 in_needs=0 lenient=0 has_repeat=0
while IFS= read -r line || [ -n "$line" ]; do
  trimmed="${line#"${line%%[![:space:]]*}"}"
  if [[ "$line" == jobs:* ]]; then
    in_jobs=1
    continue
  fi
  if [ "$in_jobs" -eq 1 ] && [[ "$line" =~ $job_line ]]; then
    job="${BASH_REMATCH[1]}" in_needs=0 run_col=-1 if_col=-1
    [ "$job" != "$repeat" ] || has_repeat=1
    continue
  fi
  if [ -n "$trimmed" ] && [[ "$trimmed" != "#"* ]]; then
    # YAML folds a line deeper than the `run` key into the run line's command.
    if [ "$run_col" -ge 0 ] && [ $((${#line} - ${#trimmed})) -gt "$run_col" ]; then
      bad "$job: '$trimmed' continues the run line"
    fi
    run_col=-1
    # What would skip a step, a job or a row, or change what make does. Kept until the job is known
    # to have shard rows, except make's flags, which the whole workflow could set for it. A line
    # deeper than an `if` key is folded into its condition, as with `run`.
    if [ "$if_col" -ge 0 ] && [ $((${#line} - ${#trimmed})) -gt "$if_col" ]; then
      skips[${job:--}]+="'$trimmed' continues its condition"$'\n'
    fi
    if_col=-1
    if [ "${trimmed#- }" = "if: always()" ]; then
      item="${trimmed%"${trimmed#- }"}"
      if_col=$((${#line} - ${#trimmed} + ${#item}))
    fi
    if [[ "$trimmed" == *MAKEFLAGS* ]]; then
      bad "${job:-(outside any job)}: '$trimmed' changes what make does"
    elif [[ "$trimmed" =~ $if_key ]] && [ "${trimmed#- }" != "if: always()" ]; then
      skips[${job:--}]+="'$trimmed' is not 'if: always()'"$'\n'
    elif [[ "$trimmed" =~ $needs_key ]]; then
      skips[${job:--}]+="'$trimmed' lets another job skip it"$'\n'
    elif [[ "$trimmed" =~ $exclude_key ]]; then
      skips[${job:--}]+="'$trimmed' takes rows out of the matrix"$'\n'
    fi
  fi
  # Every MUTANTS_SHARD value, wherever it appears, is the step's SHARD variable, quoted, inside a
  # job (an empty job name is no array key).
  while read -r v; do
    if [ -z "$job" ]; then
      bad "$v is outside any job"
    elif [ "$v" = 'MUTANTS_SHARD="$SHARD"' ]; then
      passes[$job]=1
      # What the job runs, kept to compare with its rows below.
      if [[ "$trimmed" =~ $run_line ]]; then
        runs[$job]="${runs[$job]:+${runs[$job]} }${BASH_REMATCH[2]}"
        run_col=$((${#line} - ${#trimmed} + ${#BASH_REMATCH[1]}))
      else
        bad "$job: '$trimmed' is not of the form 'run: make <target> MUTANTS_SHARD=\"\$SHARD\"'"
      fi
    else
      bad "$job: $v is not MUTANTS_SHARD=\"\$SHARD\""
    fi
  done < <(grep -oE 'MUTANTS_SHARD=("[^"]*"|[^[:space:]]*)' <<<"$line" || true)
  if [[ "$trimmed" == SHARD:* ]]; then
    if [ -z "$job" ]; then
      bad "'$trimmed' is outside any job"
    elif [ "$trimmed" = "$shard_env" ]; then
      sets[$job]=1
    else
      bad "$job: '$trimmed' is not '$shard_env'"
    fi
  fi
  if [[ "$trimmed" == SET:* ]] && [ -n "$job" ]; then
    if [ "$trimmed" = "$set_env" ]; then
      setenv[$job]=1
    else
      bad "$job: '$trimmed' is not '$set_env'"
    fi
  fi
  # The loaded repeat reports and does not gate: it alone may carry continue-on-error, as the one
  # job-level line `continue-on-error: true`, and no job may need it. On a mutation job the key
  # would remove the gate. The key is found in any form outside a comment (a step's list item,
  # quoted, inside a flow map); a mention inside a run line fails too, which is the safe side.
  if [[ "$trimmed" != "#"* ]] && [[ "$trimmed" =~ (^|[-{,[:space:]])[\"\']?continue-on-error[\"\']?[[:space:]]*: ]]; then
    if [ "$job" != "$repeat" ]; then
      bad "${job:-(outside any job)}: continue-on-error is allowed only on the $repeat job"
    elif [ "$line" = "    continue-on-error: true" ]; then
      lenient=1
    else
      bad "$repeat: '$trimmed' is not the job-level 'continue-on-error: true'"
    fi
  fi
  # The repeat job runs no mutation shard: no SHARD env and no MUTANTS_SHARD (a `shard:` line is
  # refused below, as a row naming no mutation target).
  if [ "$job" = "$repeat" ] && [[ "$line" == *SHARD:* || "$line" == *MUTANTS_SHARD=* ]]; then
    bad "$repeat: no shard settings in the repeat job: $trimmed"
  fi
  # A needs entry runs from its `needs:` line to the next job-level key or job; blank lines,
  # comments, list items and a flow list's continuation lines stay inside it.
  if [[ "$trimmed" != "#"* ]] && [[ "$trimmed" =~ $needs_key ]]; then
    in_needs=1
  elif [ "$in_needs" -eq 1 ] && [[ "$line" =~ ^\ {0,4}[^[:space:]#-] ]]; then
    in_needs=0
  fi
  if [ "$in_needs" -eq 1 ] && [[ "$trimmed" != "#"* ]] &&
    [[ "$trimmed" =~ (^|[^A-Za-z0-9_-])$repeat([^A-Za-z0-9_-]|$) ]]; then
    bad "${job:-(outside any job)}: no job may need the $repeat job"
  fi
  case "$line" in
    *shard:*) ;;
    *) continue ;;
  esac
  # A row outside any job runs target "" or "-<set>", which the target check below refuses.
  if [[ ! "$line" =~ $row ]]; then
    bad "not a matrix row of the form '- { [set: <name>, ]shard: <k>/<n> }': $trimmed"
    continue
  fi
  t="$job${BASH_REMATCH[2]:+-${BASH_REMATCH[2]}}" k="${BASH_REMATCH[3]}" n="${BASH_REMATCH[4]}"
  # An empty target (a row outside any job) is no array key: test it before the lookup.
  if [ -z "$t" ] || [ -z "${target[$t]:-}" ]; then
    bad "$t is not a make target with mutants in its name in $makefile"
    continue
  fi
  rowjob[$t]="$job"
  [ "$t" = "$job" ] || hassets[$job]=1
  # k is at least 0, so this also refuses n = 0.
  if [ "$k" -ge "$n" ]; then
    bad "$t: shard $k/$n is out of range"
    continue
  fi
  if [ -z "${count[$t]:-}" ]; then
    count[$t]="$n"
  elif [ "${count[$t]}" != "$n" ]; then
    count[$t]=mixed
  fi
  seen[$t/$k/$n]=$((${seen[$t/$k/$n]:-0} + 1))
done <"$file"
if [ "$has_repeat" -eq 1 ] && [ "$lenient" -eq 0 ]; then
  bad "$repeat: the job must carry 'continue-on-error: true' (it reports and does not gate)"
fi

declare -A checked=()
for t in "${targets[@]}"; do
  n="${count[$t]:-}"
  if [ -z "$n" ]; then
    bad "$t has no shard rows"
    continue
  fi
  j="${rowjob[$t]}"
  if [ -z "${checked[$j]:-}" ]; then
    checked[$j]=1
    [ -n "${passes[$j]:-}" ] || bad "job $j passes no MUTANTS_SHARD=\"\$SHARD\""
    [ -n "${sets[$j]:-}" ] || bad "job $j sets no '$shard_env'"
    want="$j"
    if [ -n "${hassets[$j]:-}" ]; then
      want="\"$j-\$SET\""
      [ -n "${setenv[$j]:-}" ] || bad "job $j sets no '$set_env'"
    fi
    # A target run twice, or two targets, is not the one either.
    if [ -n "${runs[$j]:-}" ] && [ "${runs[$j]}" != "$want" ]; then
      bad "job $j runs '${runs[$j]}', not '$want'"
    fi
    while IFS= read -r why; do
      [ -z "$why" ] || bad "job $j: $why"
    done <<<"${skips[$j]:-}"
  fi
  if [ "$n" = mixed ]; then
    bad "$t: rows disagree on the shard count"
    continue
  fi
  ok=1
  for ((k = 0; k < n; k++)); do
    times="${seen[$t/$k/$n]:-0}"
    if [ "$times" -eq 0 ]; then
      bad "$t: shard $k/$n is missing"
      ok=0
    elif [ "$times" -gt 1 ]; then
      bad "$t: shard $k/$n is listed $times times"
      ok=0
    fi
  done
  if [ "$ok" -eq 1 ]; then
    echo "nightly-shards: $t: $n shard$([ "$n" -eq 1 ] || echo s)"
  fi
done
exit "$fail"
