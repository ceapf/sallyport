#!/usr/bin/env bash
# tests/scripts/mutants_diff_test.sh — scripts/mutants_diff.py picks what a branch's mutation run
# before a merge holds: the mutants of its change, a file whole where only its tests changed, and
# never less than that without a word. Each case is one commit on a small repository, with a
# stand-in for cargo-mutants (a mutant is a line with `MUT`) and mutation targets that note how they
# were called. The Makefile's own targets, the nightly and the real tree are checked at the end.
# Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/mutants_diff.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null LC_ALL=C
unset MUTANTS_DIFF_ONLY MUTANTS_IN_DIFF MUTANTS_SHARD MAKEFLAGS MAKELEVEL MFLAGS

fail=0
bad() {
  echo "FAIL: $1" >&2
  fail=1
}

# The stand-in for `cargo mutants --list … --file F [--in-diff D]`: F's lines with MUT, or those of
# them that D adds. For `cargo mutants --list-files --package P --file F`: F, but for UNREACHED.
# FAKE_CARGO=broken fails.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
[ "${FAKE_CARGO:-}" != broken ] || { echo "no such crate" >&2; exit 1; }
if [ "$1 $2 $3 $5" = "mutants --list-files --package --file" ]; then
  [ "$6" = "${UNREACHED:-}" ] || echo "$6"
  exit
fi
[ "$1 $2" = "mutants --list" ] || { echo "called with $*" >&2; exit 1; }
while [ "$#" -gt 0 ]; do
  case "$1" in
    --file) file="$2" ;;
    --in-diff) diff="$2" ;;
  esac
  shift
done
if [ -n "${diff:-}" ]; then
  awk -v f="+++ b/$file" '/^\+\+\+ /{on = ($0 == f); next} on && /^\+.*MUT/' "$diff"
else
  grep MUT "$file" || true
fi | sed "s|^|$file:1:1: |"
EOF
# What a mutation target does: notes its call, writes the lists and logs that RESULT names, and ends
# with the gate, the real one. RED=<file> misses a mutant of that file alone. With the file UNREACHED
# in it a target fails before anything runs, as the real ones do. AFTER=fails fails it after the gate.
cat >"$tmp/bin/one-run" <<'EOF'
#!/usr/bin/env bash
echo "$1 $2 ${4:-whole}${5:+ shard $5}" >>"$CALLS"
for file in $2; do [ "$file" != "${UNREACHED:-}" ] || exit 1; done
# With a diff that holds no mutant cargo-mutants ends with 0 and touches no output.
[ "${RESULT:-}" != nothing ] || { bash "$GATE" 0 "$3/mutants.out"; exit; }
repo="$PWD"
mkdir -p "$3/mutants.out/log"
cd "$3/mutants.out"
: >caught.txt; : >missed.txt; : >timeout.txt; : >unviable.txt
printf '\n*** baseline\n%s\n' "${SLOW:+        SLOW [> 10.000s] x}" >log/baseline.log
# The mutant $1 does not build; its build said $2.
unviable() {
  echo "$1" >>unviable.txt
  log="log/$(wc -l <unviable.txt).log"
  printf '\n*** %s\n%s\nerror: command `cargo test` exited with code 101\n*** result: Failure(101)\n' "$1" "$2" >"$log"
}
own='error[E0308]: mismatched types'
code=0
for file in $2; do
  how="${RESULT:-green}"
  [ "$file" != "${RED:-}" ] || how=missed
  [ "$file" != "${ODD%% *}" ] || how="${ODD#* }"
  # With the whole file, not its change alone, these would pass.
  [ -n "${4:-}" ] || case "$how" in unviable | crashed | unlogged) how=green ;; esac
  first=y
  while read -r mutant; do
    case "$how" in
      green) echo "$mutant" >>caught.txt ;;
      missed) echo "$mutant" >>missed.txt; code=2 ;;
      timeout) echo "$mutant" >>timeout.txt; [ "$code" -ne 0 ] || code=3 ;;
      unviable | never | unsaid) unviable "$mutant" "$own" ;;
      crashed) unviable "$mutant" 'error: internal compiler error: x' ;;
      unlogged) unviable "$mutant" "$own"; rm "$log" ;;
      # All but the first have a result.
      short) [ -n "$first" ] || echo "$mutant" >>caught.txt ;;
      empty) ;;
      # One result more than the plan has mutants, or one that was missed beside as many as it has.
      twice) printf '%s\n' "$mutant" "$mutant" >>caught.txt ;;
      both) echo "$mutant" | tee -a caught.txt >>missed.txt; code=2 ;;
      broken) code=1 ;;
    esac
    first=
  done < <(cd "$repo" && cargo mutants --list --file "$file" ${4:+--in-diff "$4"})
done
[ -z "${NOLOG:-}" ] || rm log/baseline.log
rc=0
bash "$GATE" "$code" . || rc=$?
# A gate that says nothing of builds that crashed.
[ "${RESULT:-}" != unsaid ] || rm -f untested.txt
# One that does not say whether it refused the run as a whole.
[ -z "${UNSAID:-}" ] || rm -f refused.txt
[ "${AFTER:-}" != fails ] || rc=1
exit "$rc"
EOF
chmod +x "$tmp/bin/cargo" "$tmp/bin/one-run"
export PATH="$tmp/bin:$PATH" CALLS="$tmp/calls" SCRIPT="$script" GATE="$root/scripts/mutants-gate.sh"

repo="$tmp/repo"
C=crates/core/src
D=crates/daemon/src
mkdir -p "$repo/$C/deny" "$repo/$D/part" "$repo/$D/sub" "$repo/$D/kit" "$repo/crates/daemon/tests" "$repo/crates/other/src" "$repo/.cargo" "$repo/.config"
cd "$repo"
git init -q -b main .
git config user.name t
git config user.email t@example.invalid
# Somebody's own settings, under which git's plain diff is one that cargo-mutants cannot read.
git config diff.noprefix true
git config color.ui always
git config diff.external false
git config diff.context 0
git config status.showUntrackedFiles no
echo /target >.gitignore
cat >Makefile <<'EOF'
MUTANTS_FILES := crates/core/src/deny/*.rs
MUTANTS_PACKAGE := core
MUTANTS_WIDE_DAEMON := $(addprefix crates/daemon/src/,part.rs lib.rs bare.rs side.rs sub/mod.rs sub/x.rs sub/y.rs kit.rs kit/x.rs)
MUTANTS_WIDE_PACKAGE_DAEMON := daemon
MUTANTS_WIDE_TESTS_DAEMON := --lib
MUTANTS_SHARD ?=
mutants-paths:
mutants:
	one-run $@ '$(MUTANTS_FILES)' $(MUTANTS_OUT) '$(MUTANTS_IN_DIFF)' $(MUTANTS_SHARD)
mutants-wide-daemon:
	one-run $@ '$(MUTANTS_WIDE_DAEMON)' $(MUTANTS_OUT) '$(MUTANTS_IN_DIFF)' $(MUTANTS_SHARD)
mutants-diff:
	@/usr/bin/python3 -I $(SCRIPT) $(MUTANTS_DIFF_BASE)
EOF
printf 'fn a() {} // MUT\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n' >"$C/deny/a.rs"
printf 'fn b() {} // MUT\n' >"$C/deny/b.rs"
# part.rs: a test module beside it by #[path], which declares one more; and one in its own folder.
printf 'fn p() {} // MUT\nfn q() {} // MUT\nmod inner;\n#[cfg(test)]\n#[path = "part_tests.rs"]\nmod tests;\n#[cfg(all(test, unix))]\n// Words.\n#[allow(dead_code)]\nmod more;\n' >"$D/part.rs"
printf 'mod deep;\nfn t() {}\n' >"$D/part_tests.rs"
echo 'fn t() {}' | tee "$D/deep.rs" "$D/part/more.rs" "$D/loose.rs" "$D/own.rs" "$D/side_tests.rs" \
  "$D/sub/both.rs" "$D/kit/tests.rs" crates/daemon/tests/whole.rs crates/other/src/lib.rs >/dev/null
echo 'fn i() {}' >"$D/part/inner.rs"
printf 'fn m() {} // MUT\n#[cfg(test)]\nmod own;\n#[cfg(test)]\nmod side_tests;\n' >"$D/lib.rs"
printf '// Words.\nfn c() {} // MUT\nconst K: u8 = 1;\n' >"$D/bare.rs"
printf 'fn s() {} // MUT\n' >"$D/side.rs"
# sub/mod.rs declares the tests of its folder; x.rs has none of its own, y.rs has.
printf 'fn f() {} // MUT\n#[cfg(test)]\nmod both;\n' >"$D/sub/mod.rs"
printf 'fn x() {} // MUT\n' >"$D/sub/x.rs"
printf 'fn y() {} // MUT\n#[cfg(test)]\nmod tests {}\n' >"$D/sub/y.rs"
# kit.rs declares its tests and those of the folder kit/, by a comment that ends as an attribute does.
printf 'fn k() {} // MUT\n#[cfg(test)]\n/// See [`k`]\nmod tests;\n' >"$D/kit.rs"
printf '#[cfg(test)]\nfn helper() {}\nfn z() {} // MUT\n' >"$D/kit/x.rs"
echo 'profile = "mutants"' | tee .cargo/mutants.toml .config/nextest.toml >/dev/null
# Outside the crates: what a listed file compiles in, what tests read, and what every run is built by.
mkdir -p profiles fuzz/corpus
echo '{}' | tee profiles/filter.json fuzz/corpus/seed Cargo.toml NOTES.md >/dev/null
git add -A
git commit -q -m base
base="$(git rev-parse HEAD)"

commit() {
  git add -A
  git commit -q --allow-empty -m "$1"
}
# plan <label> <want exit> <want stdout>: the plan of what the tree holds now, as one commit on the
# base; the tree then goes back to the base.
plan() {
  local label="$1" want="$2" rc=0
  commit "$label"
  /usr/bin/python3 -I "$script" --list "$base" >"$tmp/out" 2>"$tmp/err" || rc=$?
  [ "$rc" -eq "$want" ] || bad "$label: exit $rc, want $want ($(cat "$tmp/err"))"
  if [ "$(cat "$tmp/out")" != "$3" ]; then
    bad "$label: printed:"
    diff <(echo "$3") "$tmp/out" >&2 || true
  fi
  git reset -q --hard "$base"
}
# runs <label> <want exit> <want calls> [<make variable>...]: the same, but the plan is run, through make.
runs() {
  local label="$1" want="$2" calls="$3" rc=0
  shift 3
  commit "$label"
  : >"$CALLS"
  make -s mutants-diff MUTANTS_DIFF_BASE="$base" "$@" >"$tmp/out" 2>"$tmp/err" || rc=1
  [ "$rc" -eq "$want" ] || bad "$label: exit $rc, want $want ($(cat "$tmp/err"))"
  [ "$(cat "$CALLS")" = "$calls" ] || bad "$label: called '$(cat "$CALLS")', want '$calls'"
  git reset -q --hard "$base"
}
in_change() { printf '%s: %s mutants, in the change (the change)' "$1" "$2"; }
in_both() {
  local rest="its tests changed too, the rest of the file does not run"
  printf '%s: %s mutants, in the change (the change; %s: %s)' "$1" "$2" "$rest" "$3"
}
tests_of() { printf '%s: %s mutants, the whole file (its tests changed: %s)' "$1" "$2" "$3"; }
no_line() { printf '%s: %s mutants, the whole file (it changed, by no line that has a mutant)' "$1" "$2"; }
unlisted() { printf "%s: changed, in no list and not known as a listed file's test: no run" "$1"; }
beside() { printf '%s: has no tests of its own, and tests beside it changed: no run' "$1"; }
nothing="no mutation run for what changed since $base"

plan "nothing changed" 0 "$nothing"
echo 'fn n() {} // MUT' >>"$D/part.rs"
plan "a mutant in the change" 0 "$(in_change "$D/part.rs" 1)"
echo 'fn n() {} // MUT' >>"$C/deny/b.rs"
plan "a file that a glob names" 0 "$(in_change "$C/deny/b.rs" 1)"
echo 'fn n() {} // MUT' >"$C/deny/c.rs"
plan "a new file that a glob names" 0 "$C/deny/c.rs: 1 mutants, the whole file (it is new in its list)"

# Only the tests changed: beside the file, one deeper, in its own folder. The listed files beside
# them that have no tests are named.
for changed in "$D/part_tests.rs" "$D/deep.rs" "$D/part/more.rs"; do
  echo 'fn u() {}' >>"$changed"
  want="$(tests_of "$D/part.rs" 2 "$changed")"
  [ "$changed" = "$D/part/more.rs" ] || want="$(beside "$D/bare.rs")"$'\n'"$want"
  plan "only $changed changed" 0 "$want"
done
echo 'fn u() {}' >>"$D/own.rs"
# not_own <file>...: a line for each listed file of a module whose tests changed, that has its own.
not_own() { printf "$D/%s: tests of its module changed, none of its own: no run\n" "$@"; }
plan "tests that lib.rs declares" 0 "$(not_own part.rs side.rs sub/mod.rs sub/y.rs kit.rs)
$(for f in lib.rs bare.rs sub/x.rs kit/x.rs; do tests_of "$D/$f" 1 "$D/own.rs"; echo; done)"
# Tests of another listed file by their name, whoever declares them.
echo 'fn u() {}' >>"$D/side_tests.rs"
plan "tests named after a file" 0 "$(not_own part.rs sub/mod.rs sub/y.rs kit.rs)
$(for f in lib.rs bare.rs side.rs sub/x.rs kit/x.rs; do tests_of "$D/$f" 1 "$D/side_tests.rs"; echo; done)"
echo 'fn t() {}' >"$D/kit/x_tests.rs"
commit "tests that no listed file declares"
old="$base" base="$(git rev-parse HEAD)"
echo 'fn u() {}' >>"$D/kit/x_tests.rs"
plan "tests named after a file, declared by no listed one" 0 "$(tests_of "$D/kit/x.rs" 1 "$D/kit/x_tests.rs")"
base="$old"
git reset -q --hard "$base"
# Tests that a module declares stand for the files of its folder that have none; one that has some is
# named.
echo 'fn u() {}' >>"$D/sub/both.rs"
plan "tests of a mod.rs" 0 "$D/sub/y.rs: tests of its module changed, none of its own: no run
$(tests_of "$D/sub/mod.rs" 1 "$D/sub/both.rs")
$(tests_of "$D/sub/x.rs" 1 "$D/sub/both.rs")"
echo 'fn u() {}' >>"$D/kit/tests.rs"
plan "tests of a file with a folder" 0 "$(tests_of "$D/kit.rs" 1 "$D/kit/tests.rs")
$(tests_of "$D/kit/x.rs" 1 "$D/kit/tests.rs")"
# Tests inside the file: gone, and changed beside a comment that cargo-mutants takes for a change.
printf 'fn a() {} // MUT\n#[cfg(test)]\nmod tests {\n}\n' >"$C/deny/a.rs"
plan "a test inside the file is gone" 0 "$(tests_of "$C/deny/a.rs" 1 "$C/deny/a.rs")"
printf '//\n//\n//\n//\nfn a() {} // MUT\n#[cfg(test)]\nmod tests {\n}\n' >"$C/deny/a.rs"
plan "a test inside the file is gone, and the file is longer" 0 "$(tests_of "$C/deny/a.rs" 1 "$C/deny/a.rs")"
printf 'fn a() {} // MUT\n// Words. MUT\n#[cfg(test)]\nmod tests {\n    fn u() {}\n}\n' >"$C/deny/a.rs"
plan "a test inside the file, and a comment" 0 "$(tests_of "$C/deny/a.rs" 2 "$C/deny/a.rs")"
# A changed test is none of the code, though a mutant were found at it.
printf 'fn a() {} // MUT\n#[cfg(test)]\nmod tests {\n    fn u() {} // MUT\n}\n' >"$C/deny/a.rs"
plan "a mutant at a test inside the file" 0 "$(tests_of "$C/deny/a.rs" 2 "$C/deny/a.rs")"
printf 'fn a() {} // MUT\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\nconst K: u8 = 1;\n' >"$C/deny/a.rs"
plan "a line after the tests" 0 "$(no_line "$C/deny/a.rs" 1)"
printf 'fn a() {} // MUT\n' >"$C/deny/a.rs"
plan "the whole module of tests is gone" 0 "$(tests_of "$C/deny/a.rs" 1 "$C/deny/a.rs")"
rm "$D/own.rs"
printf 'fn m() {} // MUT\n#[cfg(test)]\nmod side_tests;\n' >"$D/lib.rs"
plan "the test file is gone" 0 "$(not_own part.rs side.rs sub/mod.rs sub/y.rs kit.rs)
$(for f in lib.rs bare.rs sub/x.rs kit/x.rs; do tests_of "$D/$f" 1 "$D/own.rs"; echo; done)"
# Gone beside a change of the code: the file itself, and one that it declared, which stands there still.
rm "$D/part_tests.rs"
printf 'fn p() {} // MUT\nfn q() {} // MUT\nfn n() {} // MUT\nmod inner;\n#[cfg(all(test, unix))]\nmod more;\n' >"$D/part.rs"
plan "a test file is gone, and the code changed" 0 "$(beside "$D/bare.rs")
$(in_both "$D/part.rs" 1 "$D/deep.rs, $D/part_tests.rs")"
# Of a file whose change runs, too, it is said that tests which may hold it changed.
echo 'fn u() {}' >>"$D/sub/both.rs"
echo 'fn n() {} // MUT' >>"$D/sub/y.rs"
plan "a file, and tests of its module" 0 "$D/sub/y.rs: tests of its module changed, none of its own: only its change runs
$(tests_of "$D/sub/mod.rs" 1 "$D/sub/both.rs")
$(tests_of "$D/sub/x.rs" 1 "$D/sub/both.rs")
$(in_change "$D/sub/y.rs" 1)"
echo 'fn u() {}' >>"$D/sub/both.rs"
echo 'fn n() {} // MUT' >>"$D/sub/mod.rs"
plan "a mod.rs and its tests, which are its own" 0 "$D/sub/y.rs: tests of its module changed, none of its own: no run
$(in_both "$D/sub/mod.rs" 1 "$D/sub/both.rs")
$(tests_of "$D/sub/x.rs" 1 "$D/sub/both.rs")"
echo 'fn u() {}' >>"$D/deep.rs"
echo 'fn n() {} // MUT' >>"$D/bare.rs"
plan "a file with no tests, and tests beside it" 0 "$D/bare.rs: has no tests of its own, and tests beside it changed: only its change runs
$(tests_of "$D/part.rs" 2 "$D/deep.rs")
$(in_change "$D/bare.rs" 1)"
# The gate takes no run without a mutant, so a file that holds none is named.
echo 'const Z: u8 = 1;' >"$D/kit/x.rs"
plan "a file without a mutant" 0 "$D/kit/x.rs: holds no mutant: no run (it changed, by no line that has a mutant)
$nothing"
# One that cargo-mutants does not reach has none either: it stays, and its target says so in red.
echo 'const Z: u8 = 1;' >"$D/kit/x.rs"
UNREACHED="$D/kit/x.rs" plan "a file that is not reached" 0 "$(no_line "$D/kit/x.rs" 0)"
echo 'fn u() {}' >>"$D/sub/both.rs"
printf 'fn y() {} // MUT\nfn n() {} // MUT\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n' >"$D/sub/y.rs"
plan "a file, a test inside it, and tests of its module" 0 "$(tests_of "$D/sub/mod.rs" 1 "$D/sub/both.rs")
$(tests_of "$D/sub/x.rs" 1 "$D/sub/both.rs")
$(in_both "$D/sub/y.rs" 1 "$D/sub/y.rs")"
printf '// Words.\nfn c() {} // MUT\nconst K: u8 = 2;\n' >"$D/bare.rs"
plan "a line with no mutant" 0 "$(no_line "$D/bare.rs" 1)"
echo 'fn u() {}' >>"$D/part/more.rs"
echo 'fn n() {} // MUT' >>"$D/part.rs"
plan "the file and its tests" 0 "$(in_both "$D/part.rs" 1 "$D/part/more.rs")"
printf 'fn a() {} // MUT\nfn n() {} // MUT\n#[cfg(test)]\nmod tests {\n    fn u() {}\n}\n' >"$C/deny/a.rs"
plan "the file and a test inside it" 0 "$(in_both "$C/deny/a.rs" 1 "$C/deny/a.rs")"
# A text over several lines may hold a line that looks like the end of the module of tests.
text='    const T: [&str; 2] = [r#"a"#, r#"{\n}\n"#];\n    const J: &str = r#"\n{"a": 1\n}\n}"#;\n    const L: &str = r#"x"#;\n    const P: &str = "\n}x";\n    const U: &str = r#"\n// "#;\n    // As r#" opens one.\n'
# with_text <code> <test> <last line>: a file whose tests hold such texts.
with_text() {
  printf 'fn a() {} // MUT\n%s#[cfg(test)]\nmod tests {\n%b    fn %s() {}\n}\nconst K: u8 = %s;\n' "$1" "$text" "$2" "$3" >"$C/deny/a.rs"
}
with_text "" u 1
commit "a text in the tests"
old="$base" base="$(git rev-parse HEAD)"
with_text $'fn n() {} // MUT\n' v 1
plan "a file and a test behind a text inside it" 0 "$(in_both "$C/deny/a.rs" 1 "$C/deny/a.rs")"
with_text "" u 2
plan "a line behind tests with a text" 0 "$(no_line "$C/deny/a.rs" 1)"
# A text that only looks like the start of one hides the end: the rest of the file counts as tests.
text='    const R: &str = "a r";\n'
with_text "" u 1
commit "a text that looks like one"
base="$(git rev-parse HEAD)"
with_text "" v 1
plan "a test behind what looks like a text" 0 "$(tests_of "$C/deny/a.rs" 1 "$C/deny/a.rs")"
# A comment behind the opening brace does not close the module.
base="$old"
git reset -q --hard "$base"
printf 'fn a() {} // MUT\n#[cfg(test)]\nmod tests { // Of {a}\n    fn t() {}\n}\n' >"$C/deny/a.rs"
commit "a comment behind the brace"
base="$(git rev-parse HEAD)"
printf 'fn a() {} // MUT\n#[cfg(test)]\nmod tests { // Of {a}\n    fn t() {}\n    fn u() {}\n}\n' >"$C/deny/a.rs"
plan "a test in a module with a comment behind its brace" 0 "$(tests_of "$C/deny/a.rs" 1 "$C/deny/a.rs")"
base="$old"
git reset -q --hard "$base"
# cargo-mutants takes a comment inside a function for a change of it.
echo '// Words in a function. MUT' >>"$D/part.rs"
plan "only a comment, in a function" 0 "$D/part.rs: only comments changed, no run
$nothing"
echo '// Words in a function. MUT' >>"$D/part.rs"
echo 'fn u() {}' >>"$D/part/more.rs"
plan "a comment in a function, and the tests" 0 "$(tests_of "$D/part.rs" 3 "$D/part/more.rs")"
# So the mutant of a comment does not stand in for a line that has none: beside it, above it, gone.
for text in '// Words.\nfn c() {} // MUT\nconst K: u8 = 2;\n// In a function. MUT\n' \
  '// Words.\n// In a function. MUT\nfn c() {} // MUT\nconst K: u8 = 2;\n' \
  'fn c() {} // MUT\nconst K: u8 = 2;\n// In a function. MUT\n'; do
  # The text is a format on purpose.
  # shellcheck disable=SC2059
  printf "$text" >"$D/bare.rs"
  plan "a line with no mutant, and a comment in a function" 0 "$(no_line "$D/bare.rs" 2)"
done
# The last of these took a comment out, which the stand-in does not see: it is no change either.
[ "$(grep -c '^-[^-]' target/mutants-diff/plan-code.diff)" -eq 1 ] || bad "a comment that is gone counts as code"
printf '// Words. MUT\nfn c() {} // MUT\nfn n() {} // MUT\nconst K: u8 = 2;\n' >"$D/bare.rs"
plan "a mutant, a line with none, and a comment" 0 "$(in_change "$D/bare.rs" 2)"
printf '// Other words.\n\nfn c() {} // MUT\nconst K: u8 = 1;\n' >"$D/bare.rs"
plan "only a comment" 0 "$D/bare.rs: only comments changed, no run
$nothing"

# In no list and nobody's test: named, never passed over in silence; gone, or no Rust, too.
echo 'fn u() {}' | tee -a "$D/loose.rs" "$D/part/inner.rs" crates/other/src/lib.rs >/dev/null
rm crates/daemon/tests/whole.rs
echo '{}' >crates/daemon/tests/data.json
plan "in no list" 0 "$(unlisted "$D/loose.rs")
$(unlisted "$D/part/inner.rs")
$(unlisted crates/daemon/tests/data.json)
$(unlisted crates/daemon/tests/whole.rs)
$(unlisted crates/other/src/lib.rs)
$nothing"
# Outside the crates too: a listed file may compile it in, a test may read it, a run is built by it.
echo 'more' | tee -a profiles/filter.json Cargo.toml NOTES.md >/dev/null
rm fuzz/corpus/seed
echo '# Not a list, but a limit of every run, say.' >>Makefile
plan "outside the crates" 0 "$(unlisted Cargo.toml)
$(unlisted Makefile)
$(unlisted NOTES.md)
$(unlisted fuzz/corpus/seed)
$(unlisted profiles/filter.json)
$nothing"
echo 'more' >>profiles/filter.json
echo 'fn n() {} // MUT' >>"$D/part.rs"
plan "outside the crates, beside a change that runs" 0 "$(unlisted profiles/filter.json)
$(in_change "$D/part.rs" 1)"
echo '{}' >crates/daemon/tests/naïve.txt
plan "a name that git would quote" 0 "$(unlisted crates/daemon/tests/naïve.txt)
$nothing"
echo '# more' | tee -a .cargo/mutants.toml .config/nextest.toml >/dev/null
sed 's/:= --lib/:= --lib --test=whole/' Makefile >"$tmp/Makefile" && cp "$tmp/Makefile" Makefile
plan "the settings of the runs" 0 ".cargo/mutants.toml: changed, and every mutation run reads it: no run
.config/nextest.toml: changed, and every mutation run reads it: no run
$(unlisted Makefile)
MUTANTS_WIDE_TESTS_DAEMON: changed, so its list runs with other tests: no run
$nothing"

# A file that enters a list runs whole, though none of its lines changed; so does a new list.
printf 'fn t() {} // MUT\n' >"$D/loose.rs"
commit "a mutant in no list"
old="$base" base="$(git rev-parse HEAD)"
sed 's/bare\.rs/bare.rs loose.rs/' Makefile >"$tmp/Makefile" && cp "$tmp/Makefile" Makefile
plan "a file enters a list" 0 "$(unlisted Makefile)
$D/loose.rs: 1 mutants, the whole file (it is new in its list)"
printf 'MUTANTS_WIDE_NEW_2 = %s/loose.rs\nMUTANTS_WIDE_PACKAGE_NEW_2 = daemon\nmutants-wide-new-2:\n' "$D" >>Makefile
plan "a new list" 0 "$(unlisted Makefile)
$D/loose.rs: 1 mutants, the whole file (it is new in its list)"
sed 's/bare\.rs //' Makefile >"$tmp/Makefile" && cp "$tmp/Makefile" Makefile
plan "a file leaves its list" 0 "$D/bare.rs: taken off its list: no run
$(unlisted Makefile)
no mutation run for what changed since $base"
base="$old"
git reset -q --hard "$base"

# What it cannot answer is an error, never an empty plan. refused <label> <words of the error>
refused() {
  plan "$1" 2 ""
  grep -qF -- "$2" "$tmp/err" || bad "$1: not told why: $(cat "$tmp/err")"
}
printf 'fn b() {} // MUT\n#[cfg(test)]\nmod gone;\n' >"$C/deny/b.rs"
refused "a test module with no file" "deny/b.rs:3: the file of the test module \`gone\` is not found"
printf '#[cfg(test)]\nmod tests {\n    mod within;\n}\n' >"$C/deny/b.rs"
refused "a module inside another" "deny/b.rs:3: a module declared inside another one"
printf '#[cfg(test)]\n#[allow(\n    dead_code\n)]\nmod gone;\n' >"$C/deny/b.rs"
refused "an attribute over several lines" "deny/b.rs:5: an attribute over several lines"
echo 'fn n() {} // MUT' >>"$D/part.rs"
FAKE_CARGO=broken refused "cargo-mutants fails" "no such crate"
printf 'fn n() {} // MUT \377\n' >>"$D/part.rs"
refused "a file that is no text" "can't decode byte 0xff"
rm "$D/side.rs"
refused "a listed file that is gone" "No such file or directory: '$D/side.rs'"
echo 'x := 1' >Makefile
refused "no list" "gives no mutation list"
sed '/^MUTANTS_WIDE_PACKAGE_DAEMON/d' Makefile >"$tmp/Makefile" && cp "$tmp/Makefile" Makefile
refused "a list with no package" "gives MUTANTS_WIDE_DAEMON no package"
printf 'mutants-wide-shim:\n' >>Makefile
refused "a target with no list" "no list and target together: mutants-wide-shim"
echo 'fn u() {}' >"$D/untracked.rs"
rc=0
/usr/bin/python3 -I "$script" --list "$base" >"$tmp/out" 2>&1 || rc=$?
[ "$rc" -eq 2 ] && grep -q "not committed" "$tmp/out" || bad "a tree that is not committed: exit $rc, $(cat "$tmp/out")"
rm "$D/untracked.rs"
for args in "--lists" "--list $base HEAD" "nosuchcommit"; do
  rc=0
  # Words of one string on purpose.
  # shellcheck disable=SC2086
  /usr/bin/python3 -I "$script" $args >"$tmp/out" 2>&1 || rc=$?
  [ "$rc" -eq 2 ] || bad "arguments '$args': exit $rc, want 2"
done

# The runs: each file through the target of its own list, one run after the other, the diff given or not.
diff_file=target/mutants-diff/change.diff
B="mutants $C/deny/b.rs $diff_file"
P="mutants-wide-daemon $D/part.rs $diff_file"
two_files() { echo 'fn n() {} // MUT' | tee -a "$C/deny/b.rs" "$D/part.rs" >/dev/null; }
two_files
echo 'const N: u8 = 1;' >>"$D/sub/y.rs"
runs "three files" 0 "$B
$P
mutants-wide-daemon $D/sub/y.rs whole"
grep -q '^+fn n() {} // MUT' "$diff_file" || bad "the diff does not hold the change"
grep -q '^ fn b() {} // MUT' "$diff_file" || bad "the diff has no lines around the change"
# A plan that is only printed leaves alone what a batch beside it reads.
cp -r target/mutants-diff "$tmp/batch"
echo 'fn n() {} // MUT' >>"$C/deny/b.rs"
echo '// Words.' >>"$C/deny/b.rs"
plan "a plan beside a batch" 0 "$(in_change "$C/deny/b.rs" 1)"
changed="$(diff -rq -x plan.diff -x plan-code.diff "$tmp/batch" target/mutants-diff || true)"
[ -z "$changed" ] || bad "a plan changed what a batch reads: $changed"
# Nothing outside narrows a run or the plan: not the environment, not the outer make's own words.
two_files
echo 'const N: u8 = 1;' >>"$D/sub/y.rs"
MUTANTS_IN_DIFF=stray MUTANTS_SHARD=0/8 runs "variables left in the environment" 0 "$B
$P
mutants-wide-daemon $D/sub/y.rs whole"
two_files
runs "variables of the outer make" 0 "$B
$P" MUTANTS_WIDE_DAEMON="$D/bare.rs" MUTANTS_SHARD=0/8
# A red run is red wherever it stands.
for red in "$C/deny/b.rs" "$D/part.rs"; do
  two_files
  RED="$red" runs "a missed mutant in $red" 1 "$B
$P"
  [ "$(grep -c RED "$tmp/out")" -eq 1 ] && grep -q "^$red: .*RED" "$tmp/out" || bad "red $red is not named alone: $(cat "$tmp/out")"
done
# No mutant of the change builds: the whole file decides. None of the file's builds: red, and once.
echo 'fn n() {} // MUT' >>"$D/part.rs"
RESULT=unviable runs "no mutant builds" 0 "$P
mutants-wide-daemon $D/part.rs whole"
echo 'fn n() {} // MUT' >>"$D/part.rs"
RESULT=never runs "no mutant of the file builds" 1 "$P
mutants-wide-daemon $D/part.rs whole"
# A mutant of the change was never tested, since its build crashed or left no log, or since nobody
# says whether one did: red, and no run of the whole file stands in for it.
for result in crashed unlogged unsaid; do
  echo 'fn n() {} // MUT' >>"$D/part.rs"
  RESULT="$result" runs "a build of the change that is $result" 1 "$P"
  grep -q "^$D/part.rs: 1 mutants, .*RED" "$tmp/out" || bad "$result: the file is not red: $(cat "$tmp/out")"
  [ "$result" = unsaid ] || grep -q "^$D/part.rs:1:1: " "$tmp/err" || bad "$result: the mutant is not named: $(cat "$tmp/err")"
done
echo 'fn n() {} // MUT' >>"$D/part.rs"
RESULT=empty runs "a run that found no mutant" 1 "$P"
# The output of an earlier run says nothing of this one.
echo 'fn n() {} // MUT' >>"$D/part.rs"
runs "an earlier run" 0 "$P"
[ -s target/mutants-diff/daemon-src-part/mutants.out/caught.txt ] || bad "the earlier run left no output"
echo 'fn n() {} // MUT' >>"$D/part.rs"
RESULT=nothing runs "a run that writes nothing after an earlier one" 1 "$P"
echo 'fn n() {} // MUT' >>"$D/part.rs"
RESULT=broken runs "a run that failed before its first mutant" 1 "$P"
# Several files of one list and one kind share a run, and each is judged by its own results.
# together <file of the daemon>...: the call that runs their changes.
together() { printf 'mutants-wide-daemon'; printf " $D/%s" "$@"; printf ' %s' "$diff_file"; }
more() { for f in "$@"; do echo 'fn n() {} // MUT' >>"$D/$f"; done; }
# reds <label> <file of the daemon>...: these files are red, and no other.
reds() {
  local label="$1" want
  shift
  want="$(printf "$D/%s\n" "$@")"
  [ "$(sed -n 's/^\([^ ]*\): .*, RED .*/\1/p' "$tmp/out")" = "$want" ] || bad "$label: not red alone: $want: $(cat "$tmp/out")"
}
more part.rs lib.rs bare.rs side.rs sub/mod.rs sub/x.rs sub/y.rs
runs "seven files" 0 "$(together part.rs lib.rs bare.rs side.rs sub/mod.rs sub/x.rs)
$(together sub/y.rs)"
more part.rs lib.rs
echo 'fn n() {} // MUT' | tee -a "$C/deny/a.rs" "$C/deny/b.rs" >/dev/null
echo 'const N: u8 = 1;' | tee -a "$D/bare.rs" "$D/side.rs" >/dev/null
runs "two lists and both kinds" 0 "mutants $C/deny/a.rs $C/deny/b.rs $diff_file
$(together part.rs lib.rs)
mutants-wide-daemon $D/bare.rs $D/side.rs whole"
# A run ends within the time that the tests of the disk floor wait for its lock: at 15 mutants the
# next begins, and a file with more has one to itself, wherever it stands.
for _ in 1 2 3 4 5 6 7 8; do more part.rs lib.rs; done
runs "sixteen mutants" 0 "$(together part.rs)
$(together lib.rs)"
for _ in 1 2 3 4 5 6 7; do more part.rs lib.rs; done
more part.rs
runs "fifteen mutants" 0 "$(together part.rs lib.rs)"
for _ in 1 2 3 4 5 6 7 8; do more lib.rs lib.rs; done
more part.rs bare.rs
runs "a file above the limit" 0 "$(together part.rs bare.rs)
$(together lib.rs)"
# So has a file with just as many: those behind it go on with the run before.
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do more lib.rs; done
more part.rs bare.rs
runs "a file at the limit" 0 "$(together part.rs bare.rs)
$(together lib.rs)"
# The target of a file that cargo-mutants does not reach fails before anything runs: it takes no other
# file with it, whether it stands before or behind them.
for file in bare.rs sub/y.rs; do echo 'const N: u8 = 1;' >>"$D/$file"; done
echo 'fn s() {}' >"$D/side.rs"
UNREACHED="$D/side.rs" runs "a file that is not reached, among others" 1 "mutants-wide-daemon $D/bare.rs $D/sub/y.rs whole
mutants-wide-daemon $D/side.rs whole"
reds "a file that is not reached, among others" side.rs
# One caught mutant does not stand in for another file, none of whose mutants could be built.
more part.rs lib.rs bare.rs
ODD="$D/lib.rs unviable" runs "a file of which none builds, among others" 0 "$(together part.rs lib.rs bare.rs)
mutants-wide-daemon $D/lib.rs whole"
grep -q "^$D/lib.rs: 1 mutants, not one could be built" "$tmp/out" || bad "it is not said that none could be built"
grep -qE "^$D/bare.rs: 1 mutants, green \([0-9.]+ min for 3 files, target/mutants-diff/daemon-src-part-and-2\)$" "$tmp/out" ||
  bad "it is not said how many files shared a run, or where it lies: $(cat "$tmp/out")"
# Its run of the whole file comes before the runs that are still left.
more part.rs lib.rs
echo 'const N: u8 = 1;' >>"$D/bare.rs"
ODD="$D/lib.rs unviable" runs "a file of which none builds, before another run" 0 "$(together part.rs lib.rs)
mutants-wide-daemon $D/lib.rs whole
mutants-wide-daemon $D/bare.rs whole"
more part.rs lib.rs
ODD="$D/lib.rs never" runs "a file of which none builds, whole neither" 1 "$(together part.rs lib.rs)
mutants-wide-daemon $D/lib.rs whole"
reds "a file of which none builds, whole neither" lib.rs
more part.rs lib.rs
RESULT=unviable runs "none builds in the whole run" 0 "$(together part.rs lib.rs)
mutants-wide-daemon $D/part.rs whole
mutants-wide-daemon $D/lib.rs whole"
# A file with fewer results than the plan has mutants has not run, whatever the gate says.
more part.rs lib.rs lib.rs
ODD="$D/lib.rs short" runs "a file with too few results" 1 "$(together part.rs lib.rs)"
reds "a file with too few results" lib.rs
more part.rs lib.rs
ODD="$D/part.rs empty" runs "a file with no result" 1 "$(together part.rs lib.rs)"
reds "a file with no result" part.rs
# So has one with more.
more part.rs lib.rs
ODD="$D/lib.rs twice" runs "a file with too many results" 1 "$(together part.rs lib.rs)"
reds "a file with too many results" lib.rs
# What is red names its own file alone; a timeout counts as caught, as for the gate. A mutant that
# was missed is one, also beside as many other results as the plan has mutants.
for how in missed both crashed unlogged; do
  more part.rs lib.rs bare.rs
  ODD="$D/lib.rs $how" runs "$how among others" 1 "$(together part.rs lib.rs bare.rs)"
  reds "$how among others" lib.rs
done
more part.rs lib.rs
ODD="$D/lib.rs timeout" runs "a timeout among others" 0 "$(together part.rs lib.rs)"
# A run that is red for none of its files is red for them all.
more part.rs lib.rs
RESULT=broken runs "a run of two files that failed" 1 "$(together part.rs lib.rs)"
reds "a run of two files that failed" part.rs lib.rs
# So is one that the gate refused as a whole, whatever else was wrong with it: a green file beside a red
# one would look done with.
for how in green unviable missed crashed; do
  more part.rs lib.rs
  SLOW=y ODD="$D/lib.rs $how" runs "a slow baseline, one file $how" 1 "$(together part.rs lib.rs)"
  reds "a slow baseline, one file $how" part.rs lib.rs
done
more part.rs lib.rs
NOLOG=y ODD="$D/lib.rs missed" runs "no log of the baseline, one file missed" 1 "$(together part.rs lib.rs)"
reds "no log of the baseline, one file missed" part.rs lib.rs
for how in green missed; do
  more part.rs lib.rs
  UNSAID=y ODD="$D/lib.rs $how" runs "a gate that does not say, one file $how" 1 "$(together part.rs lib.rs)"
  reds "a gate that does not say, one file $how" part.rs lib.rs
done
more part.rs lib.rs
AFTER=fails runs "a target that fails after its gate" 1 "$(together part.rs lib.rs)"
reds "a target that fails after its gate" part.rs lib.rs
more part.rs lib.rs
runs "an earlier run of two files" 0 "$(together part.rs lib.rs)"
more part.rs lib.rs
RESULT=nothing runs "two files that write nothing after an earlier run" 1 "$(together part.rs lib.rs)"
reds "two files that write nothing after an earlier run" part.rs lib.rs
more part.rs lib.rs
MUTANTS_DIFF_ONLY="$D/lib.rs" runs "one of two files" 0 "$(together lib.rs)"
two_files
MUTANTS_DIFF_ONLY="$D/part.rs" runs "one file alone" 0 "$P"
grep -qxF "$C/deny/b.rs: in the plan, left out by MUTANTS_DIFF_ONLY" "$tmp/out" || bad "what is left out is not named"
echo 'fn n() {} // MUT' >>"$D/part.rs"
MUTANTS_DIFF_ONLY="$D/bare.rs" runs "a file that is not in the plan" 1 ""
runs "nothing to run" 0 ""

# The base is the merge base, with origin/main if none is named: what main has since is not the
# branch's change.
echo 'fn n() {} // MUT' >>"$C/deny/b.rs"
commit "main went on"
git update-ref refs/remotes/origin/main HEAD
git reset -q --hard "$base"
echo 'fn n() {} // MUT' >>"$D/part.rs"
commit "the branch"
[ "$(/usr/bin/python3 -I "$script" --list)" = "$(in_change "$D/part.rs" 1)" ] || bad "the plan is not the branch's own change"
git reset -q --hard "$base"

# The Makefile's own targets: the diff reaches cargo-mutants in every one, and only when it is given.
cd "$root"
mapfile -t targets < <(grep -oE '^mutants(-wide-[a-z]+)?:' Makefile | tr -d :)
[ "${#targets[@]}" -ge 6 ] || bad "only ${#targets[@]} mutation targets found"
for target in "${targets[@]}"; do
  make -n "$target" MUTANTS_IN_DIFF=some.diff | tr '\n' ' ' | grep -qE "cargo mutants --package.* --in-diff 'some.diff' .*mutants-gate.sh" ||
    bad "make $target does not hand the diff on"
  ! make -n "$target" | grep -q -e --in-diff || bad "make $target narrows its run without being asked"
done
# A list's test programs are named to every call of cargo, so the build of a mutant makes those that
# its tests run and no other. A set without a list names none, and runs all.
named=0
for target in "${targets[@]}"; do
  set_name=${target#mutants} set_name=${set_name#-wide-}
  # shellcheck disable=SC2016 # make expands it
  want=$(make --no-print-directory --eval 'the-list: ; @echo $(MUTANTS_WIDE_TESTS_'"${set_name^^}"')' the-list)
  got=$(make -n "$target" | { grep -oE -e '(--cargo-(test-)?arg|-C)[= ][^ ;]+' || true; } | tr '\n' ' ')
  # shellcheck disable=SC2086 # a word for each program
  [ "$got" = "$([ -z "$want" ] || printf -- '--cargo-arg=%s ' $want)" ] ||
    bad "make $target names its test programs as: $got"
  [ -z "$want" ] || named=$((named + 1))
done
[ "$named" -ge 4 ] || bad "only $named mutation targets name test programs"
! grep -qiE 'in.diff|mutants-diff' .github/workflows/nightly.yml || bad "the nightly narrows a run"
# The real tree: every list is read, and every test module of a listed file is found.
/usr/bin/python3 -I -B - "$script" <<'EOF' || bad "the real tree is not read whole"
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("mutants_diff", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules["mutants_diff"] = module
spec.loader.exec_module(module)
files = module.lists_of("Makefile").files
lists = {listed.variable for listed in files.values()}
tests, _ = module.tests_of(files)
assert len(lists) == 6 and len(files) > 250
src = "crates/sallyd/src"
for file, test in [
    (f"{src}/approvals/queue.rs", f"{src}/approvals/queue_tests.rs"),
    (f"{src}/approvals/queue/decide.rs", f"{src}/approvals/queue_tests.rs"),
    (f"{src}/sandbox/oci/linux.rs", f"{src}/sandbox/oci/tests.rs"),
    (f"{src}/rpc/control_pull.rs", f"{src}/rpc/control_pull_tests.rs"),
]:
    assert test in tests[file], f"{file} has not {test}"
EOF

[ "$fail" -eq 0 ] && echo "mutants_diff_test: ok"
exit "$fail"
