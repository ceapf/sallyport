#!/usr/bin/env bash
# tests/scripts/mutants_reach_test.sh — scripts/mutants-reach.sh fails unless cargo-mutants, given
# the package and the files of a mutation run, reaches exactly the files of the list. Then the
# Makefile's wiring: each of the six mutation targets makes that check first, on a recipe line of
# its own, with the package and the files its run gets, and a failed check stops the target before
# the run. A stand-in `cargo` takes the place of cargo-mutants, which only the nightly installs.
# Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/mutants-reach.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
src=crates/pkg/src
mkdir -p "$tmp/tree/$src/dir" "$tmp/tree/$src/empty" "$tmp/tree/crates/other/src" "$tmp/bin"
: >"$tmp/tree/$src/a.rs"
: >"$tmp/tree/$src/dir/b.rs"
: >"$tmp/tree/$src/dir/c.rs"
: >"$tmp/tree/crates/other/src/x.rs"

# The stand-in: it writes its arguments to $RECORD, one line a call. Asked for the file list, it
# does as cargo-mutants does: a `--file` outside the package is dropped without a word, and without
# a `--file` every file of the package is listed. Unlike cargo-mutants 27.1.0, whose list is plain,
# it colours its output unless told not to, as a later version might.
# MODE: `drop=<file>` and `extra=<file>` change the list, `fail` prints it and exits 3, `empty`
# prints nothing. Any other call is a mutation run: it exits 1.
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
shopt -s nullglob
echo "$*" >>"$RECORD"
list=0 package="" files=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --list-files) list=1 ;;
    --package) package="$2"; shift ;;
    --file) files+=("$2"); shift ;;
  esac
  shift
done
[ "$list" -eq 1 ] || exit 1
[ "$MODE" != empty ] || exit 0
[ "${#files[@]}" -gt 0 ] || files=("crates/$package/src/*.rs" "crates/$package/src/*/*.rs")
for f in "${files[@]}"; do
  for m in $f; do
    [[ "$m" == "crates/$package/src/"* ]] || continue
    [ "$MODE" != "drop=$m" ] || continue
    if [ "${CARGO_TERM_COLOR:-}" = never ]; then
      echo "$m"
    else
      printf '\033[1m%s\033[0m\n' "$m"
    fi
  done
done
case "$MODE" in
  extra=*) echo "${MODE#extra=}" ;;
  fail) exit 3 ;;
esac
EOF
chmod +x "$tmp/bin/cargo"

# expect <want exit> <mode> <label> <package> <entry>...: the script's exit code matches, from the
# tree's root. Its output is kept in $last and the stand-in's calls in $calls.
expect() {
  local want="$1" mode="$2" label="$3" rc=0
  shift 3
  : >"$tmp/record"
  last="$(cd "$tmp/tree" && CARGO_TERM_COLOR=always MODE="$mode" RECORD="$tmp/record" \
    PATH="$tmp/bin:$PATH" bash "$script" "$@" 2>&1)" || rc=$?
  calls="$(cat "$tmp/record")"
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $label: exit $rc, want $want: $last" >&2
    fail=1
  fi
}
# names <label> <text>...: the last run's output holds each text.
names() {
  local label="$1" t
  shift
  for t in "$@"; do
    if ! grep -Fq -- "$t" <<<"$last"; then
      echo "FAIL: $label: the script does not say '$t': $last" >&2
      fail=1
    fi
  done
}

expect 0 all "every file reached" pkg "$src/a.rs" "$src/dir/*.rs"
want="mutants --list-files --package pkg --file $src/a.rs --file $src/dir/*.rs"
if [ "$calls" != "$want" ]; then
  echo "FAIL: cargo-mutants is not asked with the run's own arguments: $calls" >&2
  fail=1
fi
expect 0 all "a file listed twice" pkg "$src/dir/b.rs" "$src/dir/*.rs"
expect 1 all "a file of another package" pkg "$src/a.rs" crates/other/src/x.rs
names "a file of another package" "does not reach crates/other/src/x.rs" pkg
expect 1 "drop=$src/dir/c.rs" "a file with no module chain" pkg "$src/a.rs" "$src/dir/*.rs"
names "a file with no module chain" "does not reach $src/dir/c.rs"
expect 1 "extra=$src/dir/d/e.rs" "a file the list does not hold" pkg "$src/dir/*.rs"
names "a file the list does not hold" "also reaches $src/dir/d/e.rs"
expect 1 "extra=$src/z.rs" "two differences" pkg "$src/a.rs" crates/other/src/x.rs
names "two differences" "does not reach crates/other/src/x.rs" "also reaches $src/z.rs"
expect 1 fail "cargo-mutants fails" pkg "$src/a.rs"
names "cargo-mutants fails" "exit 3"
expect 1 empty "no file listed" pkg "$src/a.rs"
names "no file listed" "lists no file"
expect 1 all "a glob with no match" pkg "$src/a.rs" "$src/empty/*.rs"
names "a glob with no match" "$src/empty/*.rs matches no file"
expect 1 all "an empty list" pkg
names "an empty list" "no entry"
expect 1 all "no arguments"
names "no arguments" usage

# The wiring. MUTANTS_HOST is given, so nothing here needs rustc. An outer make's flags are
# dropped: under `make -j` the inner one would print a jobserver warning before its first line.
mk() {
  env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL make -s -C "$root" MUTANTS_HOST=TEST_HOST "$@"
}
rows=(mutants:sally-core mutants-wide-core:sally-core mutants-wide-sallyd:sallyd
  mutants-wide-shim:sally-shim mutants-wide-cli:sally-cli mutants-wide-keys:sally-keys)
# Every mutation target of the Makefile (read as scripts/nightly-shards.sh reads them) has a row.
targets="$(grep -oE '^mutants(-wide-[a-z0-9]+)?:' "$root/Makefile" | tr -d : | sort -u)"
if [ "$(printf '%s\n' "${rows[@]%%:*}" | sort)" != "$targets" ]; then
  echo "FAIL: the mutation targets checked here are not the Makefile's:" $targets >&2
  fail=1
fi
for row in "${rows[@]}"; do
  target="${row%%:*}" package="${row#*:}"
  dry="$(mk -n "$target" 2>&1)" || {
    echo "FAIL: make -n $target: $dry" >&2
    fail=1
  }
  # The first line is the check and nothing else: no `;`, `&&`, `||` or continuation after it.
  first="${dry%%$'\n'*}" rest="${dry#*$'\n'}"
  if ! grep -qxE "bash scripts/mutants-reach\.sh $package( '[^']+')+" <<<"$first"; then
    echo "FAIL: make $target does not check $package's files first, on a line of its own" >&2
    fail=1
  fi
  checked="$(grep -oE "'[^']+'" <<<"$first" || true)"
  run="$(grep -oE -- "--file '[^']+'" <<<"$rest" | sed 's/^--file //' || true)"
  if [ -z "$run" ] || [ "$checked" != "$run" ]; then
    echo "FAIL: make $target checks other files than it runs" >&2
    fail=1
  fi
  if [ "$(grep -oE -- '--package [^ ]+' <<<"$rest")" != "--package $package" ]; then
    echo "FAIL: make $target runs another package than $package" >&2
    fail=1
  fi

  # A failed check ends the target: the stand-in sees the question and no run. After a passed one
  # the run follows (the stand-in fails it, so the target fails there too).
  for case in empty:1 all:2; do
    mode="${case%%:*}" want="${case#*:}" rc=0
    : >"$tmp/record"
    mkdir -p -m 700 "$tmp/xdg"
    err="$(MODE="$mode" RECORD="$tmp/record" XDG_RUNTIME_DIR="$tmp/xdg" PATH="$tmp/bin:$PATH" \
      mk "$target" MUTANTS_OUT="$tmp/out" 2>&1)" || rc=$?
    count="$(grep -c '' "$tmp/record" || true)"
    if [ "$rc" -eq 0 ] || [ "$count" -ne "$want" ] ||
      ! grep -Fq -- '--list-files' <<<"$(head -n 1 "$tmp/record")"; then
      echo "FAIL: make $target, $mode: exit $rc, $count calls, want $want: $err" >&2
      fail=1
    fi
  done
done

[ "$fail" -eq 0 ] && echo "mutants_reach_test: ok"
exit "$fail"
