#!/usr/bin/env bash
# scripts/test-parts.sh — shows that a test run divided over several CI jobs loses no test.
#
#   split <whole> <rest> <red team>  each test of <whole> is in exactly one of the two other lists,
#                                    and they hold no other (`make nextest-rest`)
#   ran <list> <report>              nextest's JUnit report has each test of <list> once and no
#                                    other; prints them, sorted (`make redteam-part`)
#   joined <names>                   the last job (`make redteam-joined`): $RESULT, the parts' result,
#                                    is `success`, and the tests that $RAN_1, $RAN_2 and $RAN_3 name,
#                                    what `ran` printed in each part, are those of the file <names>,
#                                    each once
#
# A list, and <names> too, is `cargo nextest list --message-format oneline` output, "<binary> <test>"
# per line. What a test did is nextest's own exit status, not looked at here: a report also has the
# tests that failed.
# Names every problem on stderr, then exits 1; exit 2 is a usage error. Tested by
# tests/scripts/test_parts_test.sh, which also checks ci.yml.
export LC_ALL=C
set -euo pipefail

usage() {
  echo "usage: test-parts.sh split <whole> <rest> <red team> | ran <list> <report> |" \
    "RESULT=.. RAN_1=.. RAN_2=.. RAN_3=.. test-parts.sh joined <names>" >&2
  exit 2
}

fail=0
bad() {
  echo "test-parts: $1" >&2
  fail=1
}
# each <text> <lines>: one problem for each of the lines.
each() {
  local line
  [ -n "$2" ] || return 0
  while IFS= read -r line; do bad "$1: $line"; done <<<"$2"
}
done_or_fail() { [ "$fail" -eq 0 ] || exit 1; }

# tests <name>: the lines on stdin, sorted, if each is "<binary> <test>".
tests() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    if ! [[ "$line" =~ ^[^[:space:]]+\ [^[:space:]]+$ ]]; then
      echo "test-parts: unexpected line in $1: $line" >&2
      return 1
    fi
    printf '%s\n' "$line"
  done | sort
}
# some <name> <lines>: fails when there is no line.
some() {
  [ -n "$2" ] || {
    echo "test-parts: $1 names no test" >&2
    exit 1
  }
}
count() { wc -l <<<"$1"; }

# Below, what a comparison finds goes into a variable first: there `set -e` sees a tool that fails,
# which would otherwise read as nothing found.
split() {
  local whole rest red both twice lost foreign
  whole="$(tests "$1" <"$1")" || exit 1
  rest="$(tests "$2" <"$2")" || exit 1
  red="$(tests "$3" <"$3")" || exit 1
  some "$1" "$whole"
  some "$2" "$rest"
  some "$3" "$red"
  both="$(sort -u <<<"$rest"$'\n'"$red")"
  twice="$(comm -12 <(echo "$rest") <(echo "$red"))"
  lost="$(comm -23 <(echo "$whole") <(echo "$both"))"
  foreign="$(comm -13 <(echo "$whole") <(echo "$both"))"
  each "in both lists" "$twice"
  each "in neither list" "$lost"
  each "not in the whole list" "$foreign"
  done_or_fail
  echo "test-parts: $(count "$rest") and $(count "$red") tests are the whole list of $(count "$whole")"
}

ran() {
  local listed got once twice less more
  listed="$(tests "$1" <"$1")" || exit 1
  some "$1" "$listed"
  [ -f "$2" ] || {
    echo "test-parts: no report $2" >&2
    exit 1
  }
  # A test's own output stands in the report with its `<` escaped, so it can add no test.
  got="$(sed -nE 's/^.*<testcase name="([^"]+)" classname="([^"]+)".*$/\2 \1/p' "$2" | sort)"
  some "$2" "$got"
  once="$(uniq <<<"$got")"
  twice="$(uniq -d <<<"$got")"
  less="$(comm -23 <(echo "$listed") <(echo "$once"))"
  more="$(comm -13 <(echo "$listed") <(echo "$once"))"
  each "ran more than once" "$twice"
  each "did not run" "$less"
  each "ran and is not listed" "$more"
  done_or_fail
  echo "test-parts: the $(count "$got") listed tests ran" >&2
  printf '%s\n' "$got"
}

joined() {
  local named all one two three twice lost foreign
  # The parts' result first: without a success the lists may be empty or old.
  [ "${RESULT?}" = success ] || {
    echo "test-parts: a part ended with '$RESULT', not success" >&2
    exit 1
  }
  named="$(tests "$1" <"$1")" || exit 1
  some "$1" "$named"
  one="$(printf '%s' "${RAN_1?}" | tests "part 1")" || exit 1
  two="$(printf '%s' "${RAN_2?}" | tests "part 2")" || exit 1
  three="$(printf '%s' "${RAN_3?}" | tests "part 3")" || exit 1
  some "part 1" "$one"
  some "part 2" "$two"
  some "part 3" "$three"
  all="$(sort <<<"$one"$'\n'"$two"$'\n'"$three")"
  twice="$(uniq -d <<<"$all")"
  all="$(uniq <<<"$all")"
  lost="$(comm -23 <(echo "$named") <(echo "$all"))"
  foreign="$(comm -13 <(echo "$named") <(echo "$all"))"
  each "ran more than once" "$twice"
  each "named in $1, but in no part" "$lost"
  each "ran, but is not named in $1" "$foreign"
  done_or_fail
  echo "test-parts: the three parts together ran each of the $(count "$named") tests in $1 once"
}

case "${1:-}:$#" in
  split:4) split "$2" "$3" "$4" ;;
  ran:3) ran "$2" "$3" ;;
  joined:2) joined "$2" ;;
  *) usage ;;
esac
