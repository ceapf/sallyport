#!/usr/bin/env bash
# scripts/image-job-rows.sh — which red-team rows the image job (.github/workflows/images.yml)
# runs on the built images, and proof that it ran them.
#
#   rows <suite>                    the rows of the suite's index whose file, rows/<ID>.md beside
#                                   the suite, names the relay: the word shim, a word starting
#                                   relay, /opt/sallyport/ or podman-init, in any case. There is
#                                   no way to leave a row out.
#   check <suite> <list> <tests>    those rows are exactly the list's rows, and the list's tests
#                                   are exactly the tests under <tests> marked for the image job
#                                   (`#[ignore = "image job only …"]`), each defined once
#   filter <list>                   the nextest expression selecting exactly the list's tests
#   ran <list> <log>                the nextest log (no colour) shows each listed test passing
#                                   once and no other test, and ends in a summary of that many
#
# The list (tests/redteam/image-job-rows) has one line per row: its ID, then its tests' names as
# nextest prints them, single spaces between; blank lines and lines starting with # are skipped.
# Names every problem on stderr, then exits 1; exit 2 is a usage error. Tested by
# tests/scripts/image_job_rows_test.sh, which also checks the real files.
export LC_ALL=C
set -euo pipefail

usage() {
  echo "usage: image-job-rows.sh rows <suite> | check <suite> <list> <tests dir> | filter <list> |" \
    "ran <list> <log>" >&2
  exit 2
}

fail=0
bad() {
  echo "image-job-rows: $1" >&2
  fail=1
}

readable() {
  if [[ ! -f "$1" || ! -r "$1" ]]; then
    echo "image-job-rows: $1 is missing or unreadable" >&2
    exit 1
  fi
}

# indexed <suite>: the ID of each row of the category tables, whose header starts `| ID | Name |`;
# the table ends at the first line that is not a row. A row that starts in any other form than
# `| [<ID>](rows/<ID>.md) |` fails: it would be left out.
indexed() {
  awk '
    /^\| *ID *\| *Name *\|/ { table = 1; next }
    !/^\|/ { table = 0 }
    table && !/^[-|: ]+$/ {
      id = ""
      if (match($0, /^\| \[RT-[A-Z]+-[0-9]+[a-z]?\]/)) id = substr($0, 4, RLENGTH - 4)
      start = "| [" id "](rows/" id ".md) |"
      if (id != "" && substr($0, 1, length(start)) == start) {
        print id
      } else {
        print "image-job-rows: a category table'\''s row has no plain ID that links to its file: " \
          substr($0, 1, 60) >"/dev/stderr"
        odd = 1
      }
    }
    END { exit odd }' "$1"
}

# rows <suite>: the whole text of a row is in its file, rows/<ID>.md beside the suite.
rows() {
  local ids id file relay='(^|[^a-z0-9_])(shim([^a-z0-9_]|$)|relay)|/opt/sallyport/|podman-init'
  ids="$(indexed "$1")" || exit 1
  for id in $ids; do
    file="$(dirname "$1")/rows/$id.md"
    readable "$file"
    if grep -qiE -- "$relay" "$file"; then
      echo "$id"
    fi
  done
}

ids=() names=()
# read_list <list>: fills ids and names; every line strictly in the list's form, nothing twice.
read_list() {
  local line n=0 word
  local name='([a-z][a-z0-9_]*::)*[a-z][a-z0-9_]*'
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    [[ -z "$line" || "$line" == "#"* ]] && continue
    if [[ ! "$line" =~ ^RT-[A-Z]+-[0-9]+[a-z]?(\ $name)+$ || "$line" =~ [\ :]rt_ ]]; then
      bad "$1: line $n is not '<row ID> <test>...' with tests that are not named rt_"
      continue
    fi
    ids+=("${line%% *}")
    for word in ${line#* }; do
      names+=("$word")
    done
  done <"$1"
  if [[ "${#ids[@]}" -eq 0 ]]; then
    bad "$1: no rows"
  fi
  while read -r n word; do
    [[ -z "$word" || "$n" -eq 1 ]] || bad "$1: $word is listed $n times"
  done < <(printf '%s\n' "${ids[@]}" "${names[@]}" | sort | uniq -c)
  [[ "$fail" -eq 0 ]] || exit 1
}

# has <word> <word>...: the first is among the rest.
has() {
  local want="$1" w
  shift
  for w in "$@"; do
    [[ "$w" == "$want" ]] && return 0
  done
  return 1
}

check() {
  local suite="$1" list="$2" dir="$3" id test fn n found marked=() selected=() fns=()
  found="$(rows "$suite")" || exit 1
  mapfile -t selected < <(printf '%s' "${found:+$found$'\n'}")
  for id in "${selected[@]}"; do
    has "$id" "${ids[@]}" || bad "$id names the relay and is not in the list ($list)"
  done
  for id in "${ids[@]}"; do
    has "$id" "${selected[@]}" || bad "$id is in the list and does not name the relay ($suite)"
  done
  # The marked tests: the function after the mark, with attributes and comments between at most.
  # A mark with anything else after it prints `?`.
  mapfile -t marked < <(find "$dir" -name '*.rs' -type f -exec awk '
    mark && match($0, /fn [a-z0-9_]+\(/) { print substr($0, RSTART + 3, RLENGTH - 4); mark = 0; next }
    mark && !/^ *(#\[|\/\/)/ { print "?"; mark = 0 }
    /^ *#\[ignore = "image job only/ { mark = 1 }
    END { if (mark) print "?" }' {} \;)
  for test in "${names[@]}"; do
    fn="${test##*::}"
    fns+=("$fn")
    n="$(find "$dir" -name '*.rs' -type f -exec cat {} + | grep -cE "fn $fn\(")" || true
    if [[ "$n" -ne 1 ]]; then
      bad "$fn: $n tests of that name under $dir (want 1)"
    elif ! has "$fn" "${marked[@]}"; then
      bad "$fn is not marked for the image job"
    fi
  done
  for fn in "${marked[@]}"; do
    if [[ "$fn" == "?" ]]; then
      bad "a mark for the image job has no test after it ($dir)"
      continue
    fi
    has "$fn" "${fns[@]}" || bad "$fn is marked for the image job and is not in the list ($list)"
  done
  [[ "$fail" -eq 0 ]] || exit 1
  echo "image-job-rows: ${#ids[@]} rows, ${#names[@]} tests"
}

filter() {
  local out="" test
  for test in "${names[@]}"; do
    out+="${out:+ | }test(=$test)"
  done
  echo "$out"
}

# ran <log>: the test's name is the last word of a result line; the summary's counts cover what has
# another word than PASS, and a log that was cut off.
ran() {
  local test n want passed=()
  n="${#names[@]}"
  want="$n tests run: $n passed"
  [[ "$n" -ne 1 ]] || want="1 test run: 1 passed"
  grep -qE "^ *Summary \[[^]]*\] $want(,| \(|\$)" "$1" || bad "the run's summary is not '$want'"
  mapfile -t passed < <(awk '$1 == "PASS" { print $NF }' "$1")
  for test in "${names[@]}"; do
    n="$(printf '%s\n' "${passed[@]}" | grep -cFx -- "$test")" || true
    [[ "$n" -eq 1 ]] || bad "$test did not pass once ($n times)"
  done
  for test in "${passed[@]}"; do
    has "$test" "${names[@]}" || bad "$test ran and is not in the list"
  done
  [[ "$fail" -eq 0 ]] || exit 1
  echo "image-job-rows: ${#names[@]} listed tests ran and passed"
}

case "${1:-}:$#" in
  rows:2)
    readable "$2"
    rows "$2"
    ;;
  check:4)
    readable "$2"
    readable "$3"
    read_list "$3"
    check "$2" "$3" "$4"
    ;;
  filter:2)
    readable "$2"
    read_list "$2"
    filter
    ;;
  ran:3)
    readable "$2"
    readable "$3"
    read_list "$2"
    ran "$3"
    ;;
  *) usage ;;
esac
