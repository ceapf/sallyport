#!/usr/bin/env bash
# scripts/fuzz-parts.sh — runs the fuzz targets in three parts, and shows that none is lost.
#
#   list <part>        the targets of part 1, 2 or 3: every third one of fuzz/, by name
#   run <part> <ran>   runs each of them for $FUZZ_SECS seconds with cargo-fuzz ($CARGO_FUZZ_TOOLCHAIN
#                      picks the toolchain) and writes into the file <ran> those that ended well after
#                      that time; the first that does not ends the part (`make fuzz-part`). The time
#                      is cargo's start and the target's together, in whole seconds
#   joined             the last job (`make fuzz-joined`): $RESULT, the parts' result, is `success`, and
#                      $RAN_1, $RAN_2 and $RAN_3, what `run` wrote in each part, name every target once
#
# The targets are the [[bin]] entries of fuzz/Cargo.toml, and each must be a file that stands in
# fuzz/fuzz_targets/ itself and has a fuzz_target!, and each such file an entry: a target that only one
# of the two knows fails every command here, and so does one in a folder there. A link counts as what
# it names. Names every problem on stderr, then exits 1; exit 2 is a usage error. Tested by
# tests/scripts/fuzz_parts_test.sh, which also checks ci.yml.
export LC_ALL=C
set -euo pipefail
cd "$(dirname "$0")/.."

dir="${FUZZ_DIR:-fuzz}"

usage() {
  echo "usage: fuzz-parts.sh list 1|2|3 | run 1|2|3 <ran> |" \
    "RESULT=.. RAN_1=.. RAN_2=.. RAN_3=.. fuzz-parts.sh joined" >&2
  exit 2
}

fail=0
bad() {
  echo "fuzz-parts: $1" >&2
  fail=1
}
# each <text> <lines>: one problem for each of the lines.
each() {
  local line
  [ -n "$2" ] || return 0
  while IFS= read -r line; do bad "$1$line${3:-}"; done <<<"$2"
}
done_or_fail() { [ "$fail" -eq 0 ] || exit 1; }

# Every target, sorted. A tool that fails would read as nothing found, and `set -e` is off in a
# function whose caller looks at its status, so each step here ends the script itself.
targets() {
  local listed once twice files foreign lost
  listed="$(awk '/^\[/ { bin = ($0 == "[[bin]]") } bin && /^name = "[^"]+"$/ { gsub(/^name = "|"$/, ""); print }' \
    "$dir/Cargo.toml" | sort)" || exit 1
  [ -n "$listed" ] || {
    echo "fuzz-parts: fuzz/Cargo.toml has no target" >&2
    exit 1
  }
  once="$(uniq <<<"$listed")" || exit 1
  twice="$(uniq -d <<<"$listed")" || exit 1
  # -R, not -r: that one passes a link over. grep's 1 is a folder without a target; the rest is a fault.
  files="$(cd "$dir/fuzz_targets" >/dev/null || exit 2; grep -Rl --include='*.rs' 'fuzz_target!' .)" ||
    [ "$?" -eq 1 ] || {
    echo "fuzz-parts: fuzz/fuzz_targets cannot be read" >&2
    exit 1
  }
  files="$(sed 's|^\./||; s|\.rs$||' <<<"$files" | sort)" || exit 1
  foreign="$(comm -23 <(echo "$once") <(echo "$files"))" || exit 1
  lost="$(comm -13 <(echo "$once") <(echo "$files"))" || exit 1
  each "fuzz/Cargo.toml has " "$twice" " twice"
  each "fuzz_targets/" "$foreign" ".rs is no fuzz target"
  each "fuzz/Cargo.toml has no target " "$lost"
  done_or_fail
  echo "$once"
}

# part <n>: every third target, from the n-th.
part() {
  local all own
  all="$(targets)" || exit 1
  own="$(awk -v n="$1" 'NR % 3 == n % 3' <<<"$all")" || exit 1
  [ -n "$own" ] || {
    echo "fuzz-parts: part $1 has no target" >&2
    exit 1
  }
  echo "$own"
}

run() {
  local own t start took n=0
  own="$(part "$1")" || exit 1
  : >"$2"
  for t in $own; do
    start=$SECONDS
    # --target: cargo-fuzz's own default is what it was built for itself, and that is musl for its
    # release binary. </dev/null: nothing of this script is ever input to a target.
    cargo ${CARGO_FUZZ_TOOLCHAIN:+"$CARGO_FUZZ_TOOLCHAIN"} fuzz run --target x86_64-unknown-linux-gnu \
      --fuzz-dir "$dir" "$t" "$dir/corpus/$t" -- "-max_total_time=$FUZZ_SECS" </dev/null || {
      echo "fuzz-parts: $t failed" >&2
      exit 1
    }
    took=$((SECONDS - start))
    [ "$took" -ge "$FUZZ_SECS" ] || {
      echo "fuzz-parts: $t ended after $took s, not $FUZZ_SECS" >&2
      exit 1
    }
    echo "$t" >>"$2"
    n=$((n + 1))
  done
  echo "fuzz-parts: part $1 ran $n targets, $FUZZ_SECS s each"
}

joined() {
  local all ran twice lost foreign
  all="$(targets)" || exit 1
  # The parts' result first: without a success the lists may be empty or old.
  [ "${RESULT?}" = success ] || {
    echo "fuzz-parts: a part ended with '$RESULT', not success" >&2
    exit 1
  }
  ran="${RAN_1?}"$'\n'"${RAN_2?}"$'\n'"${RAN_3?}"
  ran="$(sed '/^$/d' <<<"$ran" | sort)"
  twice="$(uniq -d <<<"$ran")"
  ran="$(uniq <<<"$ran")"
  lost="$(comm -23 <(echo "$all") <(echo "$ran"))"
  foreign="$(comm -13 <(echo "$all") <(echo "$ran"))"
  each "ran more than once: " "$twice"
  each "in no part: " "$lost"
  each "no target of fuzz/: " "$foreign"
  done_or_fail
  echo "fuzz-parts: the three parts ran each of the $(wc -l <<<"$all") targets once"
}

case "${1:-}:${2:-}:$#" in
  list:[123]:2) part "$2" ;;
  run:[123]:3) run "$2" "$3" ;;
  joined::1) joined ;;
  *) usage ;;
esac
