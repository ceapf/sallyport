#!/usr/bin/env bash
# tests/scripts/mutants_paths_test.sh — scripts/mutants-paths.sh fails when a mutation list entry
# matches no Rust file, or lies outside the source folder of the package the list's run mutates: a
# plain entry must be an existing regular `.rs` file, a glob entry must match at least one, and an
# empty list fails. `make mutants-paths` checks every list in the Makefile, quoted, so the script
# sees each glob as written. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/mutants-paths.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
src=crates/pkg/src
mkdir -p "$tmp/tree/$src/dir" "$tmp/tree/$src/empty" "$tmp/tree/$src/d.rs"
: >"$tmp/tree/$src/a.rs"
: >"$tmp/tree/$src/dir/b.rs"
: >"$tmp/tree/$src/dir/c.rs"
: >"$tmp/tree/$src/notes.txt"
: >"$tmp/tree/$src/empty/readme.md"
mkdir -p "$tmp/tree/crates/other/src" "$tmp/tree/crates/pkg/tests"
: >"$tmp/tree/crates/other/src/x.rs"
: >"$tmp/tree/crates/pkg/tests/t.rs"

# run <list name> <package> <entry>...: the script's exit code, then its stderr, run from the
# tree's root.
run() {
  local rc=0 err
  err="$(cd "$tmp/tree" && bash "$script" "$@" 2>&1 >/dev/null)" || rc=$?
  printf '%s\n%s' "$rc" "$err"
}
# expect <want exit> <label> <list name> <package> <entry>...: the exit code matches.
expect() {
  local want="$1" label="$2" out rc
  shift 2
  out="$(run "$@")"
  rc="${out%%$'\n'*}"
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $label: exit $rc, want $want" >&2
    fail=1
  fi
  last="$out"
}
# names <label> <text>...: the last run's stderr holds each text.
names() {
  local label="$1"
  shift
  local t
  for t in "$@"; do
    if ! grep -Fq -- "$t" <<<"$last"; then
      echo "FAIL: $label: the script does not name '$t'" >&2
      fail=1
    fi
  done
}

expect 0 "an existing file" LIST pkg "$src/a.rs"
expect 0 "a glob with matches" LIST pkg "$src/dir/*.rs"
expect 0 "files and globs together" LIST pkg "$src/a.rs" "$src/dir/*.rs" "$src/d?r/b.rs" \
  "$src/[d]ir/c.rs"
expect 1 "a missing file" LIST pkg "$src/a.rs" "$src/gone.rs"
names "a missing file" "$src/gone.rs is not an existing" LIST
expect 1 "a glob with no match" LIST pkg "$src/empty/*.rs"
names "a glob with no match" "$src/empty/*.rs matches no file"
expect 1 "a glob whose directory is missing" LIST pkg "$src/none/*.rs"
names "a glob whose directory is missing" "$src/none/*.rs matches no file"
expect 1 "a file that is not Rust" LIST pkg "$src/notes.txt"
names "a file that is not Rust" "$src/notes.txt is not an existing"
expect 1 "a glob matching a file that is not Rust" LIST pkg "$src/*"
names "a glob matching a file that is not Rust" "matches $src/notes.txt"
expect 1 "a directory" LIST pkg "$src/dir"
names "a directory" "$src/dir is not an existing"
expect 1 "a directory named like a Rust file" LIST pkg "$src/d.rs"
names "a directory named like a Rust file" "$src/d.rs is not an existing"
expect 1 "a glob matching a directory named like a Rust file" LIST pkg "$src/d*.rs"
names "a glob matching a directory named like a Rust file" "matches $src/d.rs"
expect 1 "an empty list" LIST pkg
names "an empty list" 'LIST is empty'
expect 1 "no arguments"
names "no arguments" usage
expect 1 "no package" LIST
names "no package" usage
expect 1 "two bad entries" LIST pkg "$src/gone.rs" "$src/a.rs" "$src/empty/*.rs"
names "two bad entries" "$src/gone.rs" "$src/empty/*.rs"
# Every file named here exists: only the package is wrong.
for entry in crates/other/src/x.rs 'crates/other/src/*.rs' 'crates/*/src/x.rs' \
  crates/pkg/tests/t.rs "$src/../../other/src/x.rs"; do
  expect 1 "$entry, outside the package's source" LIST pkg "$src/a.rs" "$entry"
  names "$entry, outside the package's source" "$entry is not under $src/" LIST
done

# The Makefile's wiring: one call per list (MUTANTS_FILES and the five MUTANTS_WIDE_*), with the
# package its run mutates, each entry quoted so the validate glob reaches the script unexpanded; a
# bad entry or an empty list in any list fails the target, naming it.
dry="$(make -s -C "$root" -n mutants-paths 2>&1)" || {
  echo "FAIL: make -n mutants-paths: $dry" >&2
  fail=1
}
calls="$(grep -o 'scripts/mutants-paths.sh [A-Z_]* [a-z-]*' <<<"$dry" | sort -u || true)"
for list in "MUTANTS_FILES sally-core" "MUTANTS_WIDE_CORE sally-core" "MUTANTS_WIDE_SALLYD sallyd" \
  "MUTANTS_WIDE_SHIM sally-shim" "MUTANTS_WIDE_CLI sally-cli" "MUTANTS_WIDE_KEYS sally-keys"; do
  if ! grep -qx "scripts/mutants-paths.sh $list" <<<"$calls"; then
    echo "FAIL: make mutants-paths does not check $list" >&2
    fail=1
  fi
done
if [ "$(grep -c '' <<<"$calls")" -ne 6 ]; then
  echo "FAIL: make mutants-paths makes other calls than the six lists: $calls" >&2
  fail=1
fi
if ! grep -Fq "'crates/sally-core/src/manifest/validate/*.rs'" <<<"$dry"; then
  echo "FAIL: make mutants-paths does not pass the validate glob quoted" >&2
  fail=1
fi
rc=0
err="$(make -s -C "$root" mutants-paths MUTANTS_WIDE_SHIM=crates/sally-shim/src/nope.rs 2>&1)" ||
  rc=$?
if [ "$rc" -eq 0 ] || ! grep -Fq crates/sally-shim/src/nope.rs <<<"$err"; then
  echo "FAIL: make mutants-paths passed, or did not name, a missing file: exit $rc" >&2
  fail=1
fi
rc=0
err="$(make -s -C "$root" mutants-paths MUTANTS_WIDE_SHIM=crates/sally-core/src/fd.rs 2>&1)" ||
  rc=$?
if [ "$rc" -eq 0 ] || ! grep -Fq 'crates/sally-core/src/fd.rs is not under' <<<"$err"; then
  echo "FAIL: make mutants-paths passed, or did not name, a file of another package: exit $rc" >&2
  fail=1
fi
rc=0
err="$(make -s -C "$root" mutants-paths MUTANTS_WIDE_SHIM= 2>&1)" || rc=$?
if [ "$rc" -eq 0 ] || ! grep -Fq MUTANTS_WIDE_SHIM <<<"$err"; then
  echo "FAIL: make mutants-paths passed, or did not name, an empty list: exit $rc" >&2
  fail=1
fi
rc=0
err="$(make -s -C "$root" mutants-paths MUTANTS_FILES=crates/nope1.rs MUTANTS_WIDE_CLI=crates/nope2.rs \
  2>&1)" || rc=$?
if [ "$rc" -eq 0 ] || ! grep -Fq crates/nope1.rs <<<"$err" || ! grep -Fq crates/nope2.rs <<<"$err"
then
  echo "FAIL: make mutants-paths stopped before naming a bad entry in every list: exit $rc" >&2
  fail=1
fi
rc=0
make -s -C "$root" mutants-paths >/dev/null 2>&1 || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "FAIL: make mutants-paths fails on the Makefile's own lists: exit $rc" >&2
  fail=1
fi

[ "$fail" -eq 0 ] && echo "mutants_paths_test: ok"
exit "$fail"
