#!/usr/bin/env bash
# scripts/redteam-guard.sh — the red-team tests that run are the ones named in tests/redteam/test-names,
# and no name leaves that file without a word. So neither an added #[ignore] nor a lost, renamed or
# swapped test turns into a green run that skipped rows.
#
#   run <wsl test> <names> <ignored list> <run list>
#            the guard of `make redteam`: the only ignored rt_ test is <wsl test> (CONTRIBUTING.md:
#            the one approved #[ignore]), and the tests of <run list> are those of <names>, each once
#   write <run list>
#            prints the file as it should be: every test of the list, sorted (`make redteam-names`)
#   kept <base> <head> <description file>
#            each test that the file names at a merge base of the two, and not at <head>, has the line
#            `Red-team test removed: <name>` in the description. A test that moved to another binary
#            keeps its name and needs none, and so does one removed while another of its name came
#
# <names>, <ignored list> and <run list> hold "<binary> <test>" a line, as `cargo nextest list
# --message-format oneline` prints them for the rt_ filter. The file's order does not matter to
# `run`: it merges by union (.gitattributes), so two branches that add tests do not collide.
# The description is untrusted text: it is compared whole lines at a time and never printed.
# Names every problem on stderr, then exits 1; exit 2 is a usage error. Tested by
# tests/scripts/redteam_guard_test.sh.
export LC_ALL=C
set -euo pipefail

file=tests/redteam/test-names

usage() {
  echo "usage: redteam-guard.sh run <wsl test> <names> <ignored list> <run list> | write <run list> |" \
    "kept <base> <head> <description file>" >&2
  exit 2
}

fail=0
bad() {
  echo "redteam-guard: $1" >&2
  fail=1
}
# each <text> <lines>: one problem for each of the lines.
each() {
  local line
  [ -n "$2" ] || return 0
  while IFS= read -r line; do bad "$1: $line"; done <<<"$2"
}

# tests <name>: the lines on stdin, sorted, if each is "<binary> <test>".
tests() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    # Rust names and paths alone: a conflict marker is no test.
    if ! [[ "$line" =~ ^[A-Za-z0-9_:/-]+\ [A-Za-z0-9_:]+$ ]]; then
      echo "redteam-guard: unexpected line in $1: $line" >&2
      return 1
    fi
    printf '%s\n' "$line"
  done | sort
}
# some <name> <lines>: fails when there is no line.
some() {
  [ -n "$2" ] || {
    echo "redteam-guard: $1 names no test" >&2
    exit 1
  }
}

# Below, what a tool finds goes into a variable first: there `set -e` sees one that fails, which
# would otherwise read as nothing found.
run() {
  local wsl="$1" ignored named listed twice lost foreign
  ignored="$(tests "$3" <"$3")" || exit 1
  if [ "${ignored#* }" != "$wsl" ]; then
    echo "redteam-guard: ignored rt_ tests must be exactly $wsl; nextest lists: ${ignored:-none}" >&2
    exit 1
  fi
  named="$(tests "$2" <"$2")" || exit 1
  some "$2" "$named"
  listed="$(tests "$4" <"$4")" || exit 1
  some "$4" "$listed"
  twice="$(uniq -d <<<"$named")"
  lost="$(comm -23 <(echo "$named") <(echo "$listed"))"
  foreign="$(comm -13 <(echo "$named") <(echo "$listed"))"
  each "named twice" "$twice"
  each "named, but no test that runs" "$lost"
  each "runs, but is not named" "$foreign"
  [ "$fail" -eq 0 ] || {
    echo "redteam-guard: a pull request that adds a test writes $file with \`make redteam-names\`." \
      "A test that is gone was lost, or it is removed, which its description says" >&2
    exit 1
  }
  echo "redteam-guard: $(wc -l <<<"$listed") rt_ tests run, each named in $2; the only ignored one is $wsl"
}

write() {
  local listed
  listed="$(tests "$1" <"$1")" || exit 1
  some "$1" "$listed"
  printf '%s\n' "$listed"
}

# names <commit>: the test names alone, sorted, of the file at that commit.
names() {
  local text whole
  text="$(git show "$1:$file")" || exit 1
  whole="$(tests "$file at $1" <<<"$text")" || exit 1
  sed 's/^[^ ]* //' <<<"$whole" | sort
}

# said <gone> <description>: the description has a line for each of the names, as often as it is there.
said() {
  local times name lines missing=0
  times="$(uniq -c <<<"$1")" || exit 1
  while read -r times name; do
    # grep counts nothing with exit 1, and fails with 2.
    lines="$(grep -cxF -- "Red-team test removed: $name" <<<"$2")" || [ "$?" -eq 1 ] || exit 1
    [ "$lines" -ge "$times" ] && continue
    [ "$missing" -ne 0 ] ||
      echo "redteam-guard: these tests left $file, and the description does not say so. If one is" \
        "removed or renamed on purpose, write its line into the description and run this job again:" >&2
    missing=1
    echo "Red-team test removed: $name" >&2
  done <<<"$times"
  [ "$missing" -eq 0 ] || exit 1
}

kept() {
  local bases from there was is gone text left=0
  [ -f "$3" ] && [ -r "$3" ] || {
    echo "redteam-guard: the description cannot be read: $3" >&2
    exit 1
  }
  # As GitHub's own form sends it, a line may end with a carriage return.
  text="$(sed 's/[[:space:]]*$//; s/`//g' "$3")"
  is="$(names "$2")" || exit 1
  # Two branches that merged each other have more than one merge base: each counts. So a name that
  # main itself removed since the older one is asked for here again.
  bases="$(git merge-base --all "$1" "$2")" || exit 1
  while IFS= read -r from; do
    # `ls-tree` tells a file that is not there from a git that failed.
    there="$(git ls-tree --name-only "$from" -- "$file")" || exit 1
    [ -n "$there" ] || {
      echo "redteam-guard: $from has no $file yet"
      continue
    }
    was="$(names "$from")" || exit 1
    gone="$(comm -23 <(echo "$was") <(echo "$is"))"
    [ -n "$gone" ] || continue
    # Markdown shows no HTML comment, so a line in one, as from a template, is a word that nobody
    # reads. Other forms can hide a line on purpose; what left the file is in the diff all the same.
    ! grep -qF -e '<!' -e '<?' <<<"$text" || {
      echo "redteam-guard: tests left $file, and the description has HTML that is not shown (\`<!\` or" \
        "\`<?\`): take it out, a line in there counts for nothing" >&2
      exit 1
    }
    said "$gone" "$text"
    left=1
  done <<<"$bases"
  if [ "$left" -eq 0 ]; then
    echo "redteam-guard: ok, no name left $file"
  else
    echo "redteam-guard: ok, the description names each of the tests that left $file"
  fi
}

case "${1:-}:$#" in
  run:5) run "$2" "$3" "$4" "$5" ;;
  write:2) write "$2" ;;
  kept:4) kept "$2" "$3" "$4" ;;
  *) usage ;;
esac
