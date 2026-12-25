#!/usr/bin/env bash
# tests/scripts/suite_names_test.sh — scripts/suite_names.py holds the red-team tests, the suite
# document and the threat model to each other's names. One small tree per rule, each shown to fail
# with its message; the real tree is checked at the end. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/suite_names.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
# expect <want exit> <label> <args>...: the exit code matches; stderr is kept in $last and stdout
# in $out.
expect() {
  local want="$1" label="$2" rc=0
  shift 2
  out="$(/usr/bin/python3 -I "$script" "$@" 2>"$tmp/err")" || rc=$?
  last="$(cat "$tmp/err")"
  if [ "$rc" -ne "$want" ]; then
    echo "FAIL: $label: exit $rc, want $want ($last)" >&2
    fail=1
  fi
}
# refused <label> <text>: the tree fails, and exactly one line of stderr is this text.
refused() {
  expect 1 "$1" "$tree"
  if [ "$last" != "suite-names: $2" ]; then
    echo "FAIL: $1: stderr '$last', want only 'suite-names: $2'" >&2
    fail=1
  fi
}

tree="$tmp/tree"
A=crates/a/tests/a.rs
B=crates/b/src/b.rs
# row <id> <pass text> [<Test column>]
row() {
  printf '| %s | Name | attack \\| `x|y` | %s | CI | M1 | %s |\n' "$1" "$2" "${3:-\`$A\`}"
}
# suite <row line>...
suite() {
  {
    printf '# Red-team suite\n\nNamed `rt_<category>_<nn>_…`; every `rt_` test, and `m::rt_tests`.\n\n'
    printf '| ID | Name | Attack | PASS condition | CI/GPU | M | Test |\n|---|---|---|---|---|---|---|\n'
    printf '%s\n' "$@"
    printf '\n| Row | Old | New | Lands |\n|---|---|---|---|\n| RT-AA-01 | an | old | row |\n'
  } >"$tree/tests/redteam/REDTEAM_SUITE.md"
}
model() {
  printf '%s\n' "$@" >"$tree/THREAT_MODEL.md"
}
waiting() {
  printf '%s\n' "$@" >"$tree/tests/redteam/tests-not-in-the-suite"
}
uncited() {
  printf '%s\n' "$@" >"$tree/tests/redteam/rows-not-in-the-threat-model"
}
# source <file> <function line>...
source_file() {
  local file="$1"
  shift
  mkdir -p "$tree/$(dirname "$file")"
  printf '#[test]\n%s {}\n' "$@" >"$tree/$file"
}
# good: two rows, two tests, one of them waiting, one row not cited.
one="$(row RT-AA-01 '`rt_aa_01_one`')"
two="$(row RT-AA-02b 'x' "\`$A\`, \`$B\`")"
good() {
  rm -rf "$tree"
  mkdir -p "$tree/tests/redteam"
  suite "$one" "$two"
  model '| x | RT-AA-01 |'
  waiting '# why' rt_aa_02b_two
  uncited '# why' 'RT-AA-02b #12 its text comes with the feature'
  source_file "$A" 'fn rt_aa_01_one()' '    pub(crate) async fn rt_aa_02b_two()'
  source_file "$B" '// fn rt_aa_01_in_a_comment()' 'fn rt_aa_02b_two()' 'fn helper()'
}

good
expect 0 "a good tree" "$tree"
if [ "$out" != "suite-names: 2 tests, 1 waiting; 2 rows, 1 not cited" ]; then
  echo "FAIL: a good tree: stdout '$out'" >&2
  fail=1
fi

# Tests and the suite's text.
good
waiting '# none'
refused "a test named nowhere" \
  "rt_aa_02b_two: not named in the suite in full and not on the waiting list"
for cut in 'rt_aa_02b_…' 'rt_aa_02b_tw…' 'rt_aa_02b_*' 'rt_aa_02b_'; do
  good
  suite "$(row RT-AA-01 "\`rt_aa_01_one\` \`$cut\`")" "$two"
  expect 0 "the cut name $cut beside the waiting list" "$tree"
  waiting '# none'
  refused "the cut name $cut names no test" \
    "rt_aa_02b_two: not named in the suite in full and not on the waiting list"
done
good
waiting rt_aa_01_one rt_aa_02b_two
refused "a test in both" "rt_aa_01_one: named in the suite and on the waiting list"
good
waiting rt_aa_02b_two rt_aa_03_gone
refused "a waiting name with no test" "rt_aa_03_gone: on the waiting list, and no test has that name"
good
suite "$(row RT-AA-01 '`rt_aa_{01_one,02b_two}`')" "$two"
waiting '# none'
expect 0 "a brace form names each test it writes" "$tree"
good
suite "$(row RT-AA-01 '`rt_aa_{01_one,02b_gone}`')" "$two"
refused "a brace form with one name that has no test" "rt_aa_02b_gone: written in the suite (line 7), and no test has that name"
good
suite "$(row RT-AA-01 '`rt_aa_01_one` `rt_aa_01_two`')" "$two"
refused "a name with no test" "rt_aa_01_two: written in the suite (line 7), and no test has that name"
for cut in 'rt_aa_03_…' 'rt_aa_03_*' 'rt_aa_03_'; do
  good
  suite "$(row RT-AA-01 "\`rt_aa_01_one\` \`$cut\`")" "$two"
  refused "the cut name $cut matches nothing" "$cut: written in the suite (line 7), and no test's name starts so"
done
for odd in 'rt_aa_01_…_one' 'rt_aa_{01_one' 'rt_aa_01_<x>' 'rt_aa_{01_one}' 'rt_aa_01_one…x' \
  'rt_aa_01_one*…' 'rt_aa_01_one**' 'rt_aa_01_one...' 'rt_aa_{01,02b}_…' 'rt_aa_01_one-gone' \
  'rt_aa_01_one.gone' 'rt_aa_01_one/gone' 'rt_aa_01_one::gone' 'rt_aa_01_one(_gone)' \
  'rt_aa_01_one[_gone]' 'rt\_aa\_01\_gone' 'rt_tests-gone' 'rt_a.rsx'; do
  good
  suite "$(row RT-AA-01 "\`rt_aa_01_one\` \`$odd\`")" "$two"
  expect 1 "the form $odd" "$tree"
  if ! grep -Fq 'suite-names: line 7 of the suite writes a test name in a form this check does not know: rt' <<<"$last"; then
    echo "FAIL: the form $odd: ($last)" >&2
    fail=1
  fi
done
for bare in 'rt_aa_01_two' '_rt_aa_01_two_' 'rt_ tests'; do
  good
  suite "$(row RT-AA-01 "\`rt_aa_01_one\` $bare")" "$two"
  expect 1 "$bare outside a code span" "$tree"
  if ! grep -Fq 'suite-names: line 7 of the suite writes a test name in a form' <<<"$last"; then
    echo "FAIL: $bare outside a code span: ($last)" >&2
    fail=1
  fi
done
good
suite "$(row RT-AA-01 '`rt_aa_01_one` `start_rt_path` `rt_a.rs`')" "$two"
refused "a test file that does not exist" "rt_a.rs: written in the suite (line 7), and no file under crates/ has that name"
source_file crates/a/tests/rt_a.rs 'fn helper()'
expect 0 "a test file that exists, and a name with rt_ inside a word" "$tree"

# Rows and files.
good
suite "$one" "$(row RT-AA-02b x)"
refused "a test's file missing from its row" "RT-AA-02b: its Test column does not name $B, which holds rt_aa_02b_two"
good
suite "$one" "$(row RT-AA-02b x "\`$A\`, \`crates/b/src/\`")"
refused "a folder does not name a file" "RT-AA-02b: its Test column does not name $B, which holds rt_aa_02b_two"
good
suite "$one" "$(row RT-AA-02b x "\`$A\`, \`$B\`, \`crates/b/gone.rs\`")"
refused "a path that does not exist" "RT-AA-02b: its Test column names crates/b/gone.rs, which does not exist"
good
source_file "$A" 'fn rt_aa_01_one()' 'fn rt_aa_02b_two()' 'fn rt_aa_03_three()'
waiting rt_aa_02b_two rt_aa_03_three
expect 0 "a waiting test whose row is not written" "$tree"
suite "$(row RT-AA-01 '`rt_aa_01_one` `rt_aa_03_three`')" "$two"
waiting rt_aa_02b_two
refused "a named test whose row is not written" "rt_aa_03_three: the suite has no row RT-AA-03"
good
source_file "$A" 'fn rt_aa_01_one()' 'fn rt_other()'
waiting rt_aa_02b_two rt_other
refused "a test name without a row's ID" "$A: rt_other does not start with a row's ID"
good
source_file "$A" 'fn rt_aa_01_one()' 'const fn rt_aa_02b_two()'
refused "a function in another form" "$A: line 4 declares an rt_ function in a form this check does not know"
for odd in 'fn r#rt_aa_03_x()' $'fn\n    rt_aa_03_x()'; do
  good
  source_file "$A" 'fn rt_aa_01_one()' 'fn rt_aa_02b_two()' "$odd"
  refused "the declaration $odd" "$A: line 6 declares an rt_ function in a form this check does not know"
done
for form in 'pub fn rt_aa_03_x()' 'pub(super) fn rt_aa_03_x()' 'async fn rt_aa_03_x()' \
  'fn rt_aa_03_x<T>()'; do
  good
  source_file "$A" 'fn rt_aa_01_one()' 'fn rt_aa_02b_two()' "$form"
  refused "the declaration $form" "rt_aa_03_x: not named in the suite in full and not on the waiting list
suite-names: rt_aa_03_x: the suite has no row RT-AA-03"
done

# A test is a function with a test attribute. Without one it is a helper, and names nothing, but
# only when its file calls it: a test in a form the script does not see is never passed over.
for above in '/// #[test]' '#[test]\nfn other() {}' '#[test]\nfn other() {} // why' \
  '#[test]\nuse x;' '#[test]\nmod y {' '#[test]\nfn other() {}\n'; do
  good
  printf "\n$above\nfn rt_aa_09_helper() {}\nfn z() { rt_aa_09_helper(); }\n" >>"$tree/$A"
  expect 0 "a helper needs no name, under $above" "$tree"
  suite "$(row RT-AA-01 '`rt_aa_01_one` `rt_aa_09_helper`')" "$two"
  refused "a helper is no test, under $above" "rt_aa_09_helper: written in the suite (line 7), and no test has that name"
done
good
printf '\nfn rt_aa_09_helper<T>() {}\nfn z() { rt_aa_09_helper::<u8>(); }\n' >>"$tree/$A"
expect 0 "a helper called with a type" "$tree"
unseen="which nothing here calls and which has no test attribute this check knows directly above it"
for above in '#[cfg(unix)] #[test]' '#[test_log::test]' '#[rstest]' $'/// Twin of rt_aa_03_x().\n#[rstest]' $'#[test]\n' $'#[test]\n/* x }\n*/\n}'; do
  good
  printf '\n%s\nfn rt_aa_03_x() {}\n' "$above" >>"$tree/$A"
  refused "a test the script does not see, under $above" \
    "$A: line $(grep -n 'fn rt_aa_03_x' "$tree/$A" | cut -d: -f1) declares rt_aa_03_x, $unseen"
done
for above in '#[tokio::test(start_paused = true)]' $'#[tokio::test(\n    flavor = "x",\n)]' \
  $'#[test]\n// why;\n/// What it shows }\n#[cfg(unix)]' '#[test]
#[allow(dead_code)] // one attack; one control;'; do
  good
  printf '\n%s\nfn rt_aa_03_x() {}\n' "$above" >>"$tree/$A"
  waiting rt_aa_02b_two
  refused "a test under $above" "rt_aa_03_x: not named in the suite in full and not on the waiting list
suite-names: rt_aa_03_x: the suite has no row RT-AA-03"
done
# A name a macro fills in is seen only where the macro is called.
filled="makes a function whose name a macro fills in: take \`fn \$name:ident\`, so that \`fn <name>\` stands where the macro is called"
for body in '#[test] fn $name() {}' '$(#[$a])* fn $name() {}' 'fn [<rt_ $name>]() {}' \
  'fn $name() {} // fn $other:ident'; do
  good
  printf '\n(%s) => { %s }\n' '$name:ident' "$body" >>"$tree/$A"
  refused "the macro body $body" "$A: line 6 $filled"
done
macro='(fn $name:ident() = $n:literal) => {\n    $(#[$attribute])*\n    fn $name() {}\n}\n'
good
printf "\n$macro"'\nm! {\n    #[test]\n    fn rt_aa_03_x() = 0\n}\n' >>"$tree/$A"
refused "a test named where its macro is called" "rt_aa_03_x: not named in the suite in full and not on the waiting list
suite-names: rt_aa_03_x: the suite has no row RT-AA-03"
good
printf "\n$macro"'\nm! {\n    fn rt_aa_03_x() = 0\n}\n' >>"$tree/$A"
refused "a macro that adds the attribute itself" "$A: line 12 declares rt_aa_03_x, $unseen"

# Paths and rows in other shapes.
for odd in 'crates/b/src/{' 'crates/b/src/*' 'crates/b/src/<' 'crates/b/src/[' 'crates/b/src/?' \
  'crates/b/src/…' 'crates/{' 'crates/*' 'crates/<'; do
  good
  suite "$one" "$(row RT-AA-02b x "\`$A\`, \`$B\`, \`${odd}gone.rs\`")"
  refused "the path $odd" "RT-AA-02b: its Test column writes a path this check does not read: $odd"
done
good
suite "$one" "$two" "| RT-AA-03 | n | \`$A\` |"
refused "a row with columns left out" "line 9 of the suite: RT-AA-03 has a column too few"
good
suite "$one" "$two" "${one/RT-AA-01/RT-AA-03} x"
refused "a row that does not end in a bar" "line 9 of the suite: RT-AA-03 has a column too few"
for odd in ' | RT-AA-07 | n | none yet |' '|RT-AA-07|n|none yet|' '|  RT-AA-07 | n |' \
  '| **RT-AA-07** | n |' 'RT-AA-07 | n | none yet' '> | RT-AA-07 | n |' '| RT-AA-07 | n |' \
  '| [RT-AA-07](#x) | n |' '| RT-AA-07 (new) | n |' '| ~~RT-AA-07~~ | n |' '| RT-AA-07[^1] | n |' \
  '| __RT-AA-07__ | n |'; do
  good
  suite "$one" "$two" '' "$odd"
  refused "the stray row $odd" "line 10 of the suite: RT-AA-07 stands in a table this check does not read"
done
good
suite "$one" "$two" ' | RT-AA-07 | n | a | p | CI | M1 | none yet |'
refused "an indented last row" "line 9 of the suite: RT-AA-07 stands in a table this check does not read"
good
printf '| RT-AA-07 | an | old | row |\n' >>"$tree/tests/redteam/REDTEAM_SUITE.md"
refused "an old row with no row of its own" "line 13 of the suite: RT-AA-07 is in no category table"
good
printf '\n| RT-AA-07 | an | old | row |\n' >>"$tree/tests/redteam/REDTEAM_SUITE.md"
refused "a row below the old rows' table" "line 14 of the suite: RT-AA-07 stands in a table this check does not read"
good
suite "$one" "$two" "$one"
refused "a row written twice" "RT-AA-01: 2 rows of that ID"
good
suite "$one" "$two" '| **RT-AA-03** | n | a | p | CI | M1 | none yet |'
refused "a row whose ID is not in the plain form" "line 9 of the suite: a category table's row has no plain ID"
good
suite "$one" "$two" '' '| ID | Name | Test | M |' '|---|---|---|---|' '| RT-AA-03 | n | none yet | M1 |'
refused "a row in a table of another shape" "line 12 of the suite: RT-AA-03 stands in a table this check does not read"

# The threat model. The rows here are RT-AA-01 to RT-AA-04 and RT-AA-02b.
rows() {
  good
  suite "$one" "$(row RT-AA-02 x 'none yet')" "$two" "$(row RT-AA-03 x 'none yet')" \
    "$(row RT-AA-04 x 'none yet')"
}
for cited in 'RT-AA-01..04' 'RT-AA-01, 02, 03, 04 |' 'RT-AA-01, 02..04 when they land' \
  'RT-AA-01 and RT-AA-02, RT-AA-03; RT-AA-04'; do
  rows
  model "$cited"
  expect 0 "cited as '$cited'" "$tree"
done
rows
model 'RT-AA-01, 02b, 02, 03, 04'
uncited '# none'
expect 0 "a lettered row in a list" "$tree"
rows
model 'RT-AA-01..04'
uncited '# none'
refused "a lettered row is not in a range" "RT-AA-02b: THREAT_MODEL.md does not cite it, and it is not on the list of rows that wait"
# What a reader takes for one more item and the script does not is a failure, not a shorter list.
for odd in 'RT-AA-01–09' 'RT-AA-01/09' 'RT-AA-01 & 09' 'RT-AA-01 + 09' 'RT-AA-01 to 09' \
  'RT-AA-01 .. 09' 'RT-AA-01...09' 'RT-AA-01, 09 and more' 'RT-AA-01, 02 and 09' \
  'RT-AA-01, and 09' 'RT-AA-01,  09' 'RT-AA-01, `09`' 'RT-AA-01, **09**' 'RT-AA-01, -09' \
  'RT-AA-01—09' 'RT-AA-01 … 09' 'RT-AA-01; 09' 'RT-AA-01 plus 09' 'RT-AA-01 through 09' \
  'RT-AA-01 or 09' 'RT-AA-01 and 02b' 'RT-AA-01, 04 MiB' $'RT-AA-01,\n│      09]' \
  $'RT-AA-01, 02,\n09'; do
  rows
  model 'RT-AA-01..04' "$odd"
  expect 1 "the list $odd" "$tree"
  if ! grep -Eq '^suite-names: THREAT_MODEL.md line 2 holds a list this check does not read, after RT-AA-01' <<<"$last" ||
    [ "$(wc -l <<<"$last")" -ne 1 ]; then
    echo "FAIL: the list $odd: ($last)" >&2
    fail=1
  fi
done
rows
model 'RT-AA-01,02, 03, 04' 'START-UP, RT-AA-04' '64 of them, XRT-AA-07' 'RT-AA-04, RT-AA-03' '20 more'
expect 0 "a list with no spaces, and words that hold RT-" "$tree"
rows
model 'RT-AA-01..04' 'RT-AA-01, 07'
refused "an unknown list item" "THREAT_MODEL.md line 2 cites RT-AA-07, and the suite has no such row"
rows
model 'RT-AA-01..05'
refused "an unknown range end" "THREAT_MODEL.md line 1 cites RT-AA-05, and the suite has no such row"
rows
model 'RT-AA-01..04' 'RT-AA-03..01'
refused "a reversed range" "THREAT_MODEL.md line 2 holds a range that runs backwards: RT-AA-03..01"
rows
model 'RT-AA-01..04' 'RT-AA-01..02b'
refused "a range to a lettered row" "THREAT_MODEL.md line 2 holds a range with a lettered end: RT-AA-01..02b"
for odd in RT-AA-1 RT-AA-001 RT-AA-01bc RT-aa-01 RT-AA RT-AA-…; do
  rows
  model 'RT-AA-01..04' "RT-AA-01, $odd |"
  refused "the ID $odd" "THREAT_MODEL.md line 2 holds a row's ID in a form this check does not know: $odd"
done
rows
model 'RT-AA-01..04, 02b'
refused "a row in both" "RT-AA-02b: cited in THREAT_MODEL.md and on the list of rows that wait"
good
uncited 'RT-AA-02b #12 its text comes with the feature' 'RT-AA-09 #12 gone'
refused "a listed row that does not exist" "RT-AA-09: on the list of rows that wait, and the suite has no such row"

# The lists' own form.
form="is not in the form the list's header gives"
for line in 'RT-AA-02b' 'RT-AA-02b #12' 'RT-AA-02b 12 why' 'RT-AA-02b why' 'RT-AA-02b #12 ' \
  'RT-AA-02b  #12 why' ' RT-AA-02b #12 why' 'RT-AA-02b #0 why' '' 'RT-AA-02b #12 why '; do
  good
  uncited "$line"
  expect 1 "the row line '$line'" "$tree"
  if ! grep -Fq "suite-names: tests/redteam/rows-not-in-the-threat-model line 1 $form" <<<"$last"; then
    echo "FAIL: the row line '$line': ($last)" >&2
    fail=1
  fi
done
for line in 'rt_aa_02b_two why' ' rt_aa_02b_two' 'rt_aa_02b_…' 'aa_02b_two' ''; do
  good
  waiting "$line"
  expect 1 "the test line '$line'" "$tree"
  if ! grep -Fq "suite-names: tests/redteam/tests-not-in-the-suite line 1 $form" <<<"$last"; then
    echo "FAIL: the test line '$line': ($last)" >&2
    fail=1
  fi
done
good
source_file "$A" 'fn rt_aa_01_one()' 'fn rt_aa_02b_two()' 'fn rt_aa_01_x()'
waiting rt_aa_02b_two rt_aa_01_x
refused "a list out of order" "tests/redteam/tests-not-in-the-suite line 2 is out of byte order or written twice: rt_aa_01_x"
good
waiting rt_aa_02b_two rt_aa_02b_two
refused "a name written twice" "tests/redteam/tests-not-in-the-suite line 2 is out of byte order or written twice: rt_aa_02b_two"

# A matcher that sees nothing must not pass.
good
source_file "$A" 'fn helper()'
source_file "$B" 'fn helper()'
expect 1 "no tests" "$tree"
grep -Fxq 'suite-names: no rt_ test under crates/' <<<"$last" || { echo "FAIL: no tests: ($last)" >&2; fail=1; }
good
suite 'none'
expect 1 "no rows" "$tree"
grep -Fxq 'suite-names: no row in the suite' <<<"$last" || { echo "FAIL: no rows: ($last)" >&2; fail=1; }
good
model 'nothing'
expect 1 "no citation" "$tree"
grep -Fxq 'suite-names: THREAT_MODEL.md cites no row' <<<"$last" || { echo "FAIL: no citation: ($last)" >&2; fail=1; }
good
rm "$tree/tests/redteam/tests-not-in-the-suite"
expect 2 "a list that is not there" "$tree"
good
printf '\xff\n' >>"$tree/THREAT_MODEL.md"
expect 2 "a file that is not UTF-8" "$tree"
good
for roots in "" "$tree $tree"; do
  # shellcheck disable=SC2086 # no tree, then two
  expect 2 "the trees '$roots'" $roots
  if [ "$last" != "usage: suite_names.py [--tests] <repository root>" ]; then
    echo "FAIL: the trees '$roots': stderr '$last'" >&2
    fail=1
  fi
done

# The real tree, and names a blind matcher would miss: one a crate, one `async fn` and one indented.
expect 0 "this repository" "$root"
expect 0 "this repository's tests" --tests "$root"
for name in \
  "crates/sally-cli/tests/cli.rs rt_" \
  "crates/sally-core/tests/rt_manifest.rs rt_fs_05_a_cut_refusal_still_names_the_setting" \
  "crates/sally-shim/tests/relay_bin.rs rt_" \
  "crates/sallyd/src/rpc/agent_tests.rs rt_ag_19_a_peer_with_another_uid_is_refused_and_recorded" \
  "crates/sallyd/src/approvals/render.rs rt_ag_04_"; do
  if ! grep -Fq -- "$name" <<<"$out"; then
    echo "FAIL: this repository's tests: no line starts '$name'" >&2
    fail=1
  fi
done

[ "$fail" -eq 0 ] && echo "suite_names_test: ok"
exit "$fail"
