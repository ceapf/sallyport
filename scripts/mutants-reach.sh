#!/usr/bin/env bash
# scripts/mutants-reach.sh <package> <entry>... — cargo-mutants, given a mutation run's package and
# files, reaches exactly those files (#193). It drops a `--file` without a word when the file is
# in another package or when no chain of `mod` items it can follow leads there (a `mod` under
# `#[cfg(test)]`, inside a macro call or behind a broken `#[path]`), so the file would leave the
# mutation scope with a green gate. Entries are those of scripts/mutants-paths.sh: a file, or a glob
# that is expanded here. The two sets must be equal; every file on one side only is named. It
# fails too when cargo-mutants fails or lists nothing, on an empty list and on a glob with no
# match. Every failure exits 1. It builds nothing. Each mutation target of the Makefile runs it
# first, on a recipe line of its own: joined to the run, its status would reach
# scripts/mutants-gate.sh as cargo-mutants' own. Paths are relative to the repository root.
# Tested by tests/scripts/mutants_reach_test.sh.
set -euo pipefail
shopt -s nullglob
# One order for sort and comm.
export LC_ALL=C

package="${1:?usage: mutants-reach.sh <package> <entry>...}"
shift
if [ "$#" -eq 0 ]; then
  echo "mutants-reach: $package: no entry to check" >&2
  exit 1
fi

wanted=() args=()
for entry in "$@"; do
  args+=(--file "$entry")
  case "$entry" in
    *[*?[]*)
      # The glob is expanded here, unquoted on purpose; nullglob leaves no match empty.
      # shellcheck disable=SC2206
      matches=($entry)
      if [ "${#matches[@]}" -eq 0 ]; then
        echo "mutants-reach: $package: $entry matches no file" >&2
        exit 1
      fi
      wanted+=("${matches[@]}")
      ;;
    *) wanted+=("$entry") ;;
  esac
done

rc=0
# The nightly sets CARGO_TERM_COLOR=always. 27.1.0 lists plain paths all the same; `never` keeps a
# version that colours them from failing every list.
listed="$(CARGO_TERM_COLOR=never cargo mutants --list-files --package "$package" "${args[@]}")" ||
  rc=$?
if [ "$rc" -ne 0 ]; then
  echo "mutants-reach: $package: cargo mutants --list-files failed with exit $rc" >&2
  exit 1
fi
if [ -z "$listed" ]; then
  echo "mutants-reach: $package: cargo-mutants lists no file" >&2
  exit 1
fi

wanted_set="$(printf '%s\n' "${wanted[@]}" | sort -u)"
listed_set="$(sort -u <<<"$listed")"
unreached="$(comm -23 <(echo "$wanted_set") <(echo "$listed_set"))"
unlisted="$(comm -13 <(echo "$wanted_set") <(echo "$listed_set"))"
fail=0
while IFS= read -r file; do
  [ -n "$file" ] || continue
  echo "mutants-reach: $package: cargo-mutants does not reach $file" >&2
  fail=1
done <<<"$unreached"
while IFS= read -r file; do
  [ -n "$file" ] || continue
  echo "mutants-reach: $package: cargo-mutants also reaches $file, which the list does not hold" >&2
  fail=1
done <<<"$unlisted"
exit "$fail"
