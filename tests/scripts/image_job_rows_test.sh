#!/usr/bin/env bash
# tests/scripts/image_job_rows_test.sh — scripts/image-job-rows.sh ties the red-team rows that
# name the relay to the tests the image job runs on the built images: a row that names the relay
# and is not listed fails, and so does a listed row that names it nowhere; a listed test that does
# not exist, is not marked for the image job or is listed twice fails, and so does a marked test
# that is not listed; a run that ran anything but exactly the listed tests fails. The real suite,
# list and tests are checked at the end. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/image-job-rows.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
# expect <want exit> <label> <args>...: the exit code matches; stderr is kept in $last and stdout
# in $out.
expect() {
  local want="$1" label="$2" rc=0
  shift 2
  out="$(bash "$script" "$@" 2>"$tmp/err")" || rc=$?
  last="$(cat "$tmp/err")"
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $label: exit $rc, want $want ($last)" >&2
    fail=1
  fi
}
# names <label> <text>: the last run's stderr holds the text.
names() {
  if ! grep -Fq -- "$2" <<<"$last"; then
    echo "FAIL: $1: the script does not name '$2' ($last)" >&2
    fail=1
  fi
}
# is <label> <want>: the last run's stdout is exactly this.
is() {
  if [ "$out" != "$2" ]; then
    echo "FAIL: $1: stdout '$out', want '$2'" >&2
    fail=1
  fi
}

# suite <row>...: a suite file with one category table, the rows' files beside it, and an old-to-new
# table whose row names the relay (it must select nothing). A row `| ID | Name | Attack | PASS
# condition | CI/GPU | M | Test |` becomes a file and its index line; any other line stands in the
# table as it is, with no file.
suite() {
  local line id name attack wanted runs milestone column
  rm -rf "$tmp/rows"
  mkdir "$tmp/rows"
  {
    printf '# Red-team suite\n\nThe shim, relay and /opt/sallyport/ in prose select nothing.\n\n'
    printf '| ID | Name | CI/GPU | M |\n|---|---|---|---|\n'
    for line in "$@"; do
      if [[ "$line" == '| RT-'* ]]; then
        IFS='|' read -r _ id name attack wanted runs milestone column _ <<<"${line// | /|}"
        id="${id# }" column="${column% }"
        printf '# %s\n\nName: %s\nRuns on: %s\nMilestone: %s\n\n## Attack\n\n%s\n\n' \
          "$id" "$name" "$runs" "$milestone" "$attack" >"$tmp/rows/$id.md"
        printf '## PASS condition\n\n%s\n\n## Test\n\n%s\n' "$wanted" "$column" >>"$tmp/rows/$id.md"
        printf '| [%s](rows/%s.md) | %s | %s | %s |\n' "$id" "$id" "$name" "$runs" "$milestone"
      else
        printf '%s\n' "$line"
      fi
    done
    printf '\n| Row | Old | New | Lands |\n|---|---|---|---|\n| RT-SEC-99 | the shim | the relay | 9 |\n'
  } >"$tmp/suite.md"
}
# tests <attribute> <name> [<attribute> <name>]...: a tests directory with one file of these tests.
tests() {
  rm -rf "$tmp/tests"
  mkdir -p "$tmp/tests/sub"
  while [ "$#" -gt 0 ]; do
    printf '#[test]\n%s\nfn %s() {}\n\n' "$1" "$2"
    shift 2
  done >"$tmp/tests/sub/t.rs"
}
# list <line>...: the list file.
list() {
  printf '%s\n' "$@" >"$tmp/list"
}
MARK='#[ignore = "image job only (make images first): runs on target/images/images.lock"]'
plain='| RT-AA-01 | Plain | the entry, a relish, shimmer, the shims, unrelayed, a mishshim | none | CI | M1 | t |'
relay='| RT-BB-02 | Named | through the Relay | none | CI | M1 | t |'
good() {
  suite "$plain" "$relay"
  list '# a comment' '' 'RT-BB-02 the_built_image_b'
  tests "$MARK" the_built_image_b
}
check() {
  expect "$1" "$2" check "$tmp/suite.md" "$tmp/list" "$tmp/tests"
}

good
check 0 "one row, listed, its test marked"
is "one row, listed, its test marked" "image-job-rows: 1 rows, 1 tests"

# Each form the matcher selects by, in any case, and near misses it must not select.
for text in 'the shim' 'THE SHIM.' '`shim`' 'relays' 'relay-lost' 'at /opt/sallyport/x' \
  'is podman-init' 'sally-shim'; do
  good
  suite "$plain" "$relay" "| RT-CC-03 | $text | a | b | CI | M1 | t |"
  check 1 "a row with '$text' not listed"
  names "a row with '$text' not listed" "RT-CC-03 names the relay and is not in the list"
done
good
suite "$plain" "$relay" '| RT-CC-03b | x | the shim | b | CI | M1 | t |'
check 1 "a lettered row not listed"
names "a lettered row not listed" "RT-CC-03b names the relay"
# The index line holds the name alone: the other sections are read in the row's file.
for only in '| RT-CC-03 | x | the shim | b | CI | M1 | t |' '| RT-CC-03 | x | a | relays | CI | M1 | t |' \
  '| RT-CC-03 | x | a | b | CI | M1 | `crates/sally-shim/tests/x.rs` |'; do
  good
  suite "$plain" "$relay" "$only"
  check 1 "$only not listed"
  names "$only not listed" "RT-CC-03 names the relay and is not in the list"
done
good
rm "$tmp/rows/RT-AA-01.md"
check 1 "an index line with no file"
names "an index line with no file" "$tmp/rows/RT-AA-01.md is missing or unreadable"
good
rm "$tmp/rows/RT-AA-01.md"
mkdir "$tmp/rows/RT-AA-01.md"
check 1 "an index line with a folder in its file's place"
names "an index line with a folder in its file's place" "$tmp/rows/RT-AA-01.md is missing or unreadable"
for odd in '| **RT-CC-03** | x | CI | M1 |' '|  RT-CC-03 | x | the relay | b | CI | M1 | t |' \
  '| [RT-CC-03](rows/RT-AA-01.md) | x | CI | M1 |' '| [RT-CC-03](RT-CC-03.md) | x | CI | M1 |' \
  '| [RT-CC-3b7](rows/RT-CC-3b7.md) | x | CI | M1 |' '|[RT-CC-03](rows/RT-CC-03.md) | x | CI | M1 |' \
  '| [](rows/.md) | x | CI | M1 |'; do
  good
  suite "$plain" "$relay" "$odd"
  check 1 "the row $odd"
  names "the row $odd" "a category table's row has no plain ID that links to its file: ${odd:0:12}"
done

good
list 'RT-BB-02 the_built_image_b' 'RT-AA-01 the_built_image_a'
tests "$MARK" the_built_image_b "$MARK" the_built_image_a
check 1 "a listed row that names the relay nowhere"
names "a listed row that names the relay nowhere" "RT-AA-01 is in the list and does not name the relay"
good
list 'RT-BB-02 the_built_image_b' 'RT-SEC-99 the_built_image_a'
tests "$MARK" the_built_image_b "$MARK" the_built_image_a
check 1 "a listed row only an old-to-new table holds"
names "a listed row only an old-to-new table holds" "RT-SEC-99 is in the list and does not name"

good
tests "$MARK" another
check 1 "a listed test that does not exist"
names "a listed test that does not exist" "the_built_image_b: 0 tests of that name"
names "a marked test that is not listed" "another is marked for the image job and is not in the list"
good
tests '#[ignore = "requires WSL"]' the_built_image_b
check 1 "a listed test without the mark"
names "a listed test without the mark" "the_built_image_b is not marked for the image job"
good
tests '' the_built_image_b
check 1 "a listed test that is not ignored"
names "a listed test that is not ignored" "the_built_image_b is not marked for the image job"
good
tests "$MARK" the_built_image_b "$MARK"$'\n// why\n/// what\n#[allow(x)]' another
check 1 "a marked test with a comment between"
names "a marked test with a comment between" "another is marked for the image job and is not in the list"
good
tests "$MARK" the_built_image_b "$MARK"$'\nconst X: u8 = 1;' another
check 1 "a mark with no test after it"
names "a mark with no test after it" "a mark for the image job has no test after it"
good
tests "$MARK" the_built_image_b "$MARK" the_built_image_b
check 1 "two tests of one name"
names "two tests of one name" "the_built_image_b: 2 tests of that name"
good
list 'RT-BB-02 sub::the_built_image_b'
check 0 "a test in a module"

# bad <label> <want text> <list line>...: this list is refused.
bad() {
  local label="$1" want="$2"
  shift 2
  good
  list "$@"
  check 1 "$label"
  names "$label" "$want"
  expect 1 "$label: filter" filter "$tmp/list"
}
bad "a row with no test" "line 1 is not" 'RT-BB-02'
bad "a row listed twice" "RT-BB-02 is listed 2 times" 'RT-BB-02 the_built_image_b' 'RT-BB-02 the_c'
bad "a test listed twice" "the_built_image_b is listed 2 times" \
  'RT-BB-02 the_built_image_b the_built_image_b'
bad "a red-team test in the list" "line 1 is not" 'RT-BB-02 rt_bb_02_x'
bad "a red-team test of a module in the list" "line 1 is not" 'RT-BB-02 sub::rt_bb_02_x'
bad "a filter expression in the list" "line 1 is not" 'RT-BB-02 the_b)+all()'
bad "a trailing space" "line 1 is not" 'RT-BB-02 the_built_image_b '
bad "an empty list" "no rows" '# nothing'
good
suite "$plain"
list 'RT-AA-01 the_built_image_b'
check 1 "a suite in which no row names the relay"

list 'RT-BB-02 the_b sub::the_c' 'RT-CC-03 the_d'
expect 0 "the selection" filter "$tmp/list"
is "the selection" 'test(=the_b) | test(=sub::the_c) | test(=the_d)'

# ran <want exit> <label> <log line>...: the run's log against that list.
ran() {
  local want="$1" label="$2"
  shift 2
  printf '%s\n' "$@" >"$tmp/log"
  expect "$want" "$label" ran "$tmp/list" "$tmp/log"
}
b='        PASS [   0.012s] (1/3) sallyd::escape the_b'
c='        PASS [  12.012s] (2/3) sallyd::rpc sub::the_c'
d='        PASS [   0.012s] (3/3) sallyd::escape the_d'
sum='     Summary [  20.000s] 3 tests run: 3 passed, 900 skipped'
ran 0 "exactly the listed tests ran" "$b" "$c" "$d" "$sum"
is "exactly the listed tests ran" "image-job-rows: 3 listed tests ran and passed"
ran 0 "a slow test's extra line" "$b" '        SLOW [> 60.000s] (2/3) sallyd::rpc sub::the_c' \
  "$c" "$d" "$sum"
ran 1 "a listed test that did not run" "$b" "$c" "$sum"
names "a listed test that did not run" "the_d did not pass once (0 times)"
ran 1 "a listed test that failed" "$b" "$c" \
  '        FAIL [   0.012s] (3/3) sallyd::escape the_d' "$sum"
names "a listed test that failed" "the_d did not pass once (0 times)"
ran 1 "a test beside the listed ones" "$b" "$c" "$d" \
  '        PASS [   0.012s] (4/4) sallyd::escape the_e' "$sum"
names "a test beside the listed ones" "the_e ran and is not in the list"
ran 1 "a test of the same name in two binaries" "$b" "$c" "$d" \
  '        PASS [   0.012s] (4/4) sallyd::egress the_b' "$sum"
names "a test of the same name in two binaries" "the_b did not pass once (2 times)"
ran 1 "a test beside the listed ones that left something running" "$b" "$c" "$d" \
  '        LEAK [   0.012s] (4/4) sallyd::escape the_e' \
  '     Summary [  20.000s] 4 tests run: 4 passed (1 leaky), 900 skipped'
names "a test beside the listed ones that left something running" "the run's summary is not"
ran 1 "a log cut off before its summary" "$b" "$c" "$d"
names "a log cut off before its summary" "the run's summary is not '3 tests run: 3 passed'"
ran 1 "an empty log" ""

expect 2 "no mode"
expect 2 "an unknown mode" other "$tmp/list"
expect 1 "a missing list" filter "$tmp/none"

# The real files. The matcher selects at least these rows: a matcher that went blind fails here.
expect 0 "the real suite, list and tests" check "$root/tests/redteam/REDTEAM_SUITE.md" \
  "$root/tests/redteam/image-job-rows" "$root/crates/sallyd/tests"
expect 0 "the rows the matcher selects" rows "$root/tests/redteam/REDTEAM_SUITE.md"
for id in RT-FS-09 RT-NET-03 RT-NET-09 RT-NET-10 RT-SEC-09 RT-SEC-13 RT-AG-11 RT-AG-12; do
  if ! grep -Fxq "$id" <<<"$out"; then
    echo "FAIL: the matcher does not select $id ($out)" >&2
    fail=1
  fi
done
# The job builds its selection from the list and checks what ran against it.
wf="$root/.github/workflows/images.yml"
for text in 'scripts/image-job-rows.sh filter tests/redteam/image-job-rows' \
  'scripts/image-job-rows.sh ran tests/redteam/image-job-rows' \
  "-E 'test(=drill::a_drill_on_the_built_image_meets_every_wall)'"; do
  if ! grep -Fq -- "$text" "$wf"; then
    echo "FAIL: images.yml does not run '$text'" >&2
    fail=1
  fi
done
# The job runs, on a pull request and on main, when a file changes that holds a listed test or one
# on the built engine, or the file that declares that one as its module (a test in a subfolder uses
# its parent's helpers).
tests="$root/crates/sallyd/tests"
needed=()
while read -r file; do
  needed+=("$file")
  part="${file#"$tests/"}"
  [[ "$part" == */* ]] || continue
  parents="$(grep -rlFx -- "#[path = \"$part\"]" "$tests")" || true
  if [ -z "$parents" ]; then
    echo "FAIL: no file under crates/sallyd/tests declares $part" >&2
    fail=1
  fi
  while read -r parent; do
    [ -z "$parent" ] || needed+=("$parent")
  done <<<"$parents"
done < <(grep -rlE '^ *#\[ignore = "(image job only|needs the built (engine|workspace image))' \
  "$tests" | sort)
# The drill's test on the built image runs the client's own drill: its session, acts and judging.
for file in drill.rs drill/acts.rs drill/folder.rs drill/judge.rs drill/tries.py; do
  needed+=("$root/crates/sally-cli/src/$file")
done
# And the build's podman helper: the files of sallyd that the images' contract check watches.
helper="$(cd "$root" && bash scripts/image-contract.sh files | grep '^crates/sallyd/')" || true
if [ -z "$helper" ]; then
  echo "FAIL: scripts/image-contract.sh watches no file of the build's podman helper" >&2
  fail=1
fi
while read -r file; do
  [ -z "$file" ] || needed+=("$root/$file")
done <<<"$helper"
# And the file of each test binary the job names whole, by its plain name only: another form would
# name a file that is not looked for here.
named="$(grep -oE 'binary(_id)?\([^)]*\)?' "$wf" | sort -u)" || true
if [ -z "$named" ]; then
  echo "FAIL: images.yml names no test binary" >&2
  fail=1
fi
while read -r b; do
  if [[ "$b" =~ ^binary\(([A-Za-z0-9_-]+)\)$ ]]; then
    needed+=("$tests/${BASH_REMATCH[1]}.rs")
  elif [ -n "$b" ]; then
    echo "FAIL: images.yml names a test binary as $b, not as binary(<name>)" >&2
    fail=1
  fi
done <<<"$named"
while read -r file; do
  n="$(grep -cFx -- "      - \"${file#"$root/"}\"" "$wf")" || true
  if [ "$n" -ne 2 ]; then
    echo "FAIL: images.yml's two path filters name ${file#"$root/"} $n times" >&2
    fail=1
  fi
done < <(printf '%s\n' "${needed[@]}" | sort -u)

[ "$fail" -eq 0 ] && echo "image_job_rows_test: ok"
exit "$fail"
