#!/usr/bin/env bash
# tests/scripts/fuzz_parts_test.sh — scripts/fuzz-parts.sh loses no fuzz target: each of fuzz/ is in
# exactly one part, a target of which fuzz/Cargo.toml knows nothing (or of which there is no file) is
# named, a target that ended early is no run, and the last job fails unless all parts succeeded and
# together ran every target once. Also that ci.yml's jobs are divided the way the script assumes.
# Runs via `make test-scripts`; cargo is a stand-in, nothing is built.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
parts="$root/scripts/fuzz-parts.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
bad() {
  echo "FAIL: $*" >&2
  fail=1
}
# expect <want exit> <label> <message fragment> <argument>...: runs the script on the crate $fuzz,
# its output in $out.
fuzz="$tmp/fuzz"
out=
expect() {
  local want="$1" label="$2" part="$3" rc=0
  shift 3
  out="$(FUZZ_DIR="$fuzz" bash "$parts" "$@" 2>&1)" || rc=$?
  [ "$rc" -eq "$want" ] || bad "$label: exit $rc, want $want: $out"
  grep -qF -- "$part" <<<"$out" || bad "$label: output lacks '$part': $out"
}
# crate <name>...: a fuzz crate with these targets, and a module that is none.
crate() {
  local n
  rm -rf "$fuzz"
  mkdir -p "$fuzz/fuzz_targets"
  printf '[package]\nname = "x-fuzz"\n\n[workspace]\n' >"$fuzz/Cargo.toml"
  for n in "$@"; do
    printf '\n[[bin]]\nname = "%s"\npath = "fuzz_targets/%s.rs"\ntest = false\n' "$n" "$n" >>"$fuzz/Cargo.toml"
    echo 'fuzz_target!(|data: &[u8]| {});' >"$fuzz/fuzz_targets/$n.rs"
  done
  echo 'pub fn check() {}' >"$fuzz/fuzz_targets/oracle.rs"
}

# list: the parts together are every target, none twice, whatever their number.
for n in 3 4 5 26 27; do
  # shellcheck disable=SC2046 # the names are the arguments
  crate $(seq -f 't_%02g' "$n")
  expect 0 "$n targets, part 1" "t_01" list 1
  one="$out"
  expect 0 "$n targets, part 2" "t_02" list 2
  two="$out"
  expect 0 "$n targets, part 3" "t_03" list 3
  three="$out"
  [ "$(printf '%s\n' "$one" "$two" "$three" | sort)" = "$(seq -f 't_%02g' "$n")" ] ||
    bad "$n targets: the parts are not each target once: $one / $two / $three"
  [ $(($(wc -l <<<"$one") - $(wc -l <<<"$three"))) -le 1 ] || bad "$n targets: the parts are not about a third each"
done
# The real crate: its parts are every file that is a target.
fuzz="$root/fuzz"
expect 0 "fuzz/, part 1" "" list 1
one="$out"
expect 0 "fuzz/, part 2" "" list 2
two="$out"
expect 0 "fuzz/, part 3" "" list 3
[ "$(printf '%s\n' "$one" "$two" "$out" | sort)" = "$(cd "$root/fuzz/fuzz_targets" && grep -l 'fuzz_target!' ./*.rs | sed 's|^\./||; s|\.rs$||' | LC_ALL=C sort)" ] ||
  bad "fuzz/: the parts are not every target once"
# Each starts from its folder of seeds, and a run fails without one. The folder may be there on a
# machine that has fuzzed before, so what is committed counts.
unseeded="$(LC_ALL=C comm -23 <(printf '%s\n' "$one" "$two" "$out" | LC_ALL=C sort) \
  <(git -C "$root" ls-files fuzz/corpus | cut -d/ -f3 | LC_ALL=C sort -u))"
[ -z "$unseeded" ] || bad "fuzz/corpus/ has no committed seed for: $unseeded"
fuzz="$tmp/fuzz"

# A target that only a file or only Cargo.toml has, and one that Cargo.toml has twice.
crate a b c
echo 'fuzz_target!(|data: &[u8]| {});' >"$fuzz/fuzz_targets/lost.rs"
for part in 1 2 3; do
  expect 1 "a target without its [[bin]], part $part" "fuzz/Cargo.toml has no target lost" list "$part"
done
# One in a folder of its own, also under the name of a target that Cargo.toml has.
for name in lost a; do
  crate a b c
  mkdir "$fuzz/fuzz_targets/more"
  echo 'fuzz_target!(|data: &[u8]| {});' >"$fuzz/fuzz_targets/more/$name.rs"
  expect 1 "a target in a folder, $name" "fuzz/Cargo.toml has no target more/$name" list 1
done
# A link to a target counts as one, and so does what stands in a folder that a link names.
mkdir "$tmp/elsewhere"
echo 'fuzz_target!(|data: &[u8]| {});' >"$tmp/elsewhere/far.rs"
crate a b c
ln -s "$tmp/elsewhere/far.rs" "$fuzz/fuzz_targets/lost.rs"
expect 1 "a link without its [[bin]]" "fuzz/Cargo.toml has no target lost" list 1
crate a b c
ln -s "$tmp/elsewhere" "$fuzz/fuzz_targets/more"
expect 1 "a link to a folder" "fuzz/Cargo.toml has no target more/far" list 1
crate a b c
ln -sf "$tmp/elsewhere/far.rs" "$fuzz/fuzz_targets/a.rs"
expect 0 "a target that is a link" "" list 1
crate a b c
ln -s "$tmp/gone.rs" "$fuzz/fuzz_targets/lost.rs"
expect 1 "a link to nothing" "fuzz/fuzz_targets cannot be read" list 1
crate a
echo 'fn main() {}' >"$fuzz/fuzz_targets/a.rs"
expect 1 "no file with a target" "fuzz_targets/a.rs is no fuzz target" list 1
crate a b c
rm "$fuzz/fuzz_targets/b.rs"
expect 1 "a target without its file" "fuzz_targets/b.rs is no fuzz target" list 1
crate a b b
expect 1 "a target twice" "fuzz/Cargo.toml has b twice" list 1
crate
expect 1 "no target" "fuzz/Cargo.toml has no target" list 1
crate a b
expect 1 "a part without a target" "part 3 has no target" list 3

# run: each target of the part for its whole time, and each that ended well is said. The stand-in
# for cargo writes what it was asked, and does what $FAKE says for the target `d`.
crate a b c d e
mkdir "$tmp/bin"
cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_LOG"
cat >>"$FAKE_LOG" # what it is given as input: nothing
target="$8"
if [ "$target" = d ]; then
  case "$FAKE" in
    crash) exit 77 ;;
    early) exit 0 ;;
  esac
fi
sleep "${FAKE_SECS}"
EOF
chmod +x "$tmp/bin/cargo"
# run <want exit> <label> <message fragment> <FAKE> <part>
# Three seconds: the clock counts whole ones, so a target that ends at once may read as one second.
run() {
  : >"$tmp/log"
  FAKE="$4" FAKE_LOG="$tmp/log" FAKE_SECS=3 FUZZ_SECS=3 PATH="$tmp/bin:$PATH" \
    CARGO_FUZZ_TOOLCHAIN=+pinned expect "$1" "$2" "$3" run "$5" "$tmp/ran" <<<"not for a target"
}
run 0 "a part" "ran 2 targets, 3 s each" well 1
[ "$(cat "$tmp/ran")" = "$(printf 'a\nd')" ] || bad "a part: says it ran $(cat "$tmp/ran")"
[ "$(cat "$tmp/log")" = "$(printf '%s\n' \
  "+pinned fuzz run --target x86_64-unknown-linux-gnu --fuzz-dir $fuzz a $fuzz/corpus/a -- -max_total_time=3" \
  "+pinned fuzz run --target x86_64-unknown-linux-gnu --fuzz-dir $fuzz d $fuzz/corpus/d -- -max_total_time=3")" ] ||
  bad "a part: asked cargo for $(cat "$tmp/log")"
run 0 "the second part" "ran 2 targets" crash 2
[ "$(cat "$tmp/ran")" = "$(printf 'b\ne')" ] || bad "the second part: says it ran $(cat "$tmp/ran")"
run 0 "the third part" "ran 1 targets" crash 3
[ "$(cat "$tmp/ran")" = c ] || bad "the third part: says it ran $(cat "$tmp/ran")"
run 1 "a target that crashes" "d failed" crash 1
[ "$(cat "$tmp/ran")" = a ] || bad "a target that crashes: says it ran $(cat "$tmp/ran")"
run 1 "a target that ends early" " s, not 3" early 1
[ "$(cat "$tmp/ran")" = a ] || bad "a target that ends early: says it ran $(cat "$tmp/ran")"

# joined: the last job, given the parts' result and what each says it ran.
# last <want exit> <label> <message fragment> <result> <part 1> <part 2> <part 3>
last() { RESULT="$4" RAN_1="$5" RAN_2="$6" RAN_3="$7" expect "$1" "$2" "$3" joined; }
one=$'a\nd' two=$'b\ne' three=c
last 0 "all parts" "the three parts ran each of the 5 targets once" success "$one" "$two" "$three"
for result in failure cancelled skipped "" Success; do
  last 1 "a part's result '$result'" "ended with '$result', not success" "$result" "$one" "$two" "$three"
done
last 1 "a target in no part" "in no part: e" success "$one" b "$three"
last 1 "a target in parts 1 and 2" "ran more than once: a" success "$one" $'a\nb\ne' "$three"
last 1 "a target in parts 1 and 3" "ran more than once: a" success "$one" "$two" $'a\nc'
last 1 "a target in parts 2 and 3" "ran more than once: b" success "$one" "$two" $'b\nc'
last 1 "the same part twice" "in no part: c" success "$one" "$two" "$one"
last 1 "a name that is no target" "no target of fuzz/: x" success "$one" "$two" $'c\nx'
last 1 "a first part that says nothing" "in no part: a" success "" "$two" "$three"
last 1 "a second part that says nothing" "in no part: b" success "$one" "" "$three"
last 1 "a third part that says nothing" "in no part: c" success "$one" "$two" ""
# Every target is named by the parts that are given, so only the missing one can fail it.
every="$one"$'\n'"$two"$'\n'"$three"
for n in 1 2 3; do
  if out="$(
    export FUZZ_DIR="$fuzz" RESULT=success RAN_1='' RAN_2='' RAN_3=''
    export "RAN_$((n % 3 + 1))=$every"
    env -u "RAN_$n" bash "$parts" joined 2>&1
  )"; then
    bad "part $n was not given: passes"
  fi
done

# A tool that fails is no "nothing found": the last job, which passes with the tools as they are
# (above), and a part of a crate with a target too many, which would be missed.
cp -r "$fuzz" "$tmp/odd"
echo 'fuzz_target!(|data: &[u8]| {});' >"$tmp/odd/fuzz_targets/lost.rs"
for tool in sort comm uniq grep sed awk; do
  rm -rf "$tmp/broken"
  mkdir "$tmp/broken"
  printf '#!/bin/sh\nexit 2\n' >"$tmp/broken/$tool"
  chmod +x "$tmp/broken/$tool"
  if PATH="$tmp/broken:$PATH" FUZZ_DIR="$fuzz" RESULT=success RAN_1="$one" RAN_2="$two" RAN_3="$three" \
    bash "$parts" joined >/dev/null 2>&1; then
    bad "with a failing $tool the last job passes"
  fi
  if PATH="$tmp/broken:$PATH" FUZZ_DIR="$tmp/odd" bash "$parts" list 1 >/dev/null 2>&1; then
    bad "with a failing $tool a part is listed"
  fi
done

# Usage errors.
for args in "" "list" "list 0" "list 4" "list x" "run 1" "run 4 x" "joined 1" "both" "other"; do
  # shellcheck disable=SC2086 # the words are the arguments
  expect 2 "usage: '$args'" "usage" $args
done

# ci.yml: the last job keeps the required name, always runs, and is given the parts' result and what
# each ran; every part runs on a pull request, and none sets the time of a target.
ci="$root/.github/workflows/ci.yml"
# job <name>: the lines of that job.
job() { awk -v j="  $1:" '/^  [a-z]/ { on = ($0 == j) } on' "$ci"; }
# has <job> <line>: that job has this line, but for its indentation.
has() {
  job "$1" | sed 's/^ *\(- \)\{0,1\}//' | grep -qxF -- "$2" || bad "ci.yml, job $1: no line '$2'"
}
# The job's own lines: on a step, `always()` would leave the job skipped after a failed part. What
# stands beside `always()` is true on every pull request (tested_tree_test.sh has it for each job).
# The expressions are GitHub's, not the shell's.
# shellcheck disable=SC2016
{
  whole="(github.event_name != 'push' || needs.merged.outputs.same != 'yes')"
  for line in '    if: ${{ always() && '"$whole"' }}' "    needs: [merged, fuzz-part]"; do
    job fuzz | grep -qxF -- "$line" || bad "ci.yml, job fuzz: no line '$line' of the job's own"
  done
  ifs='if: ${{ !cancelled() && '"$whole"' }}'$'\n''if: failure()'
  has fuzz 'RESULT: ${{ needs.fuzz-part.result }}'
  for n in 1 2 3; do
    has fuzz "RAN_$n: "'${{ needs.fuzz-part.outputs.ran_'"$n }}"
    has fuzz-part "ran_$n: "'${{ steps.ran.outputs.ran_'"$n }}"
  done
  has fuzz-part 'run: make fuzz-part PART="$PART" CARGO_FUZZ_TOOLCHAIN="+$FUZZ_NIGHTLY"'
  # The same target as each run's (above): a run that had to build first would count that as its time.
  has fuzz-part 'run: cargo "+$FUZZ_NIGHTLY" fuzz build --target x86_64-unknown-linux-gnu --fuzz-dir fuzz'
}
has fuzz "run: make fuzz-joined"
has fuzz-part "part: [1, 2, 3]"
has fuzz-part "fail-fast: false"
[ "$(job fuzz-part | sed 's/^ *\(- \)\{0,1\}//' | grep '^if:')" = "$ifs" ] ||
  bad "ci.yml: a fuzz part has another if, or a step of it but the upload has one"
[ "$(job fuzz | grep -c '^ *\(- \)\{0,1\}if:')" -eq 1 ] || bad "ci.yml: the last fuzz job has another if"
! grep -qE 'FUZZ_SECS|FUZZ_DIR|FUZZ_RAN' "$ci" || bad "ci.yml: sets what a target's time or list is"

# Counted, not `grep -q`: that ends at the first match, and the job read after it then has no reader.
[ "$({ job fuzz; job fuzz-part; } | grep -c 'continue-on-error')" -eq 0 ] || bad "ci.yml: a fuzz job may fail unseen"

# The Makefile's targets call the script, with 60 s for each target.
# makes <target> <whole line>: `make -n` of that target, for part 2, has the line.
makes() {
  local all
  all="$(cd "$root" && env -u FUZZ_SECS make -n "$1" PART=2)" || bad "make -n $1 fails"
  grep -qxF -- "$2" <<<"$all" || bad "make $1 has no line '$2'"
}
run="FUZZ_SECS='60' CARGO_FUZZ_TOOLCHAIN='+nightly' bash scripts/fuzz-parts.sh run"
makes fuzz-part "$run 2 target/fuzz-ran"
makes fuzz "$run 1 target/fuzz-ran"
makes fuzz "$run 2 target/fuzz-ran"
makes fuzz "$run 3 target/fuzz-ran"
makes fuzz-joined "bash scripts/fuzz-parts.sh joined"

[ "$fail" -eq 0 ] && echo "fuzz_parts_test: ok"
exit "$fail"
