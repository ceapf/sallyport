#!/usr/bin/env bash
# tests/scripts/tested_tree_test.sh — scripts/tested-tree.sh says "same" only for a merge that left
# the tree its pull request was tested on, by a run of the same workflow in which every job ended
# with success; for anything else, an error in reading too, it says "no" and why. Also that ci.yml
# and images.yml ask it on a push alone, and that no answer can leave a job of a pull request out.
# Runs via `make test-scripts`; gh is a stand-in and the repositories are made here.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/scripts/tested-tree.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail=0
bad() {
  echo "FAIL: $*" >&2
  fail=1
}

# The repository: main, a branch from it, and merges of that branch.
repo="$tmp/repo"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
git init -q -b main "$repo"
g() { git -C "$repo" "$@"; }
# put <file> <text>: a commit on the branch that is checked out.
put() {
  printf '%s\n' "$2" >"$repo/$1"
  g add "$1"
  g commit -q -m "$1"
}
# merge <first parent> <second parent> <tree>: a merge commit of the two with that tree.
merge() { g commit-tree -p "$1" -p "$2" -m merge "$3^{tree}"; }

put a 1
old="$(g rev-parse HEAD)"
g switch -q -c branch
put b 1
tip="$(g rev-parse HEAD)"
g switch -q main
put c 1
other="$(g rev-parse HEAD)"

good="$(merge "$old" "$tip" "$tip")"
odd_tree="$(merge "$old" "$tip" "$other")"
# main's commit is not in the branch, and the merge has the branch's tree all the same: the run
# tested the branch merged with what main was then, and nobody knows that tree here.
not_in="$(merge "$other" "$tip" "$tip")"
three="$(g commit-tree -p "$old" -p "$tip" -p "$other" -m three "$tip^{tree}")"

# gh: answers the two questions the script may ask from files, and refuses any other.
mkdir "$tmp/bin"
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$FAKE/log"
[ "$#" -eq 2 ] && [ "$1" = api ] || exit 9
case "$2" in
  "repos/o/r/actions/workflows/ci.yml/runs?head_sha=$FAKE_TIP&event=pull_request&per_page=100") cat "$FAKE/runs" ;;
  "repos/o/r/actions/runs/7/jobs?filter=latest&per_page=100") cat "$FAKE/jobs" ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$tmp/bin/gh"

# run_ <id> <number> <conclusion> [status] [event] [path] [head] [title]: one run, as GitHub tells it.
run_() {
  printf '{"id":%s,"run_number":%s,"conclusion":%s,"status":"%s","event":"%s","path":"%s","head_sha":"%s","display_title":"%s"}' \
    "$1" "$2" "$3" "${4:-completed}" "${5:-pull_request}" "${6:-.github/workflows/ci.yml}" "${7:-$tip}" \
    "${8:-pull request 5 into main}"
}
# runs <count> <run>...
runs() {
  local n="$1" IFS=,
  shift
  printf '{"total_count":%s,"workflow_runs":[%s]}' "$n" "$*" >"$tmp/runs"
}
job_() { printf '{"name":"%s","status":"%s","conclusion":%s}' "$1" "${3:-completed}" "$2"; }
# jobs <count> <job>...
jobs_() {
  local n="$1" IFS=,
  shift
  printf '{"total_count":%s,"jobs":[%s]}' "$n" "$*" >"$tmp/jobs"
}
fine() {
  runs 1 "$(run_ 7 3 '"success"')"
  jobs_ 3 "$(job_ merged '"skipped"')" "$(job_ rust '"success"')" "$(job_ images '"success"')"
}

# says <yes|no> <label> <part of the reason> <commit>: what the script prints, and that it ends well.
says() {
  local want="$1" label="$2" part="$3" rc=0 got
  : >"$tmp/log"
  got="$(cd "$repo" && FAKE="$tmp" FAKE_TIP="$tip" REPO=o/r GH_TOKEN=x PATH="${path:-$tmp/bin:$PATH}" \
    bash "$script" "$4" "${5:-ci.yml}" 2>"$tmp/err")" || rc=$?
  [ "$rc" -eq 0 ] || bad "$label: exit $rc: $(cat "$tmp/err")"
  [ "$got" = "same=$want" ] || bad "$label: prints '$got', want same=$want: $(cat "$tmp/err")"
  grep -qF -- "$part" "$tmp/err" || bad "$label: no reason '$part': $(cat "$tmp/err")"
}

# The control: a merge that left the tested tree, tested whole.
fine
says yes "a merge of a tested branch" "every job of run 7" "$good"

# The commit.
says no "a merge with another tree" "not its second parent's tree" "$odd_tree"
says no "a merge whose branch lacks main's commit" "does not hold its first parent" "$not_in"
says no "no merge" "no merge of two" "$tip"
says no "the first commit" "no merge of two" "$old"
says no "a merge of three" "no merge of two" "$three"
says no "no such commit" "cannot be read" 0123456789012345678901234567890123456789
[ ! -s "$tmp/log" ] || bad "GitHub is asked about a commit that cannot be the same"

# The run.
runs 0
says no "a parent that was never tested" "no run" "$good"
runs 1 "$(run_ 7 3 '"failure"')"
says no "a run that failed" "ended with failure" "$good"
runs 1 "$(run_ 7 3 null in_progress)"
says no "a run that has not ended" "in_progress" "$good"
runs 1 "$(run_ 7 3 '"success"' completed push)"
says no "a run of another event" "no run" "$good"
runs 1 "$(run_ 7 3 '"success"' completed pull_request .github/workflows/other.yml)"
says no "a run of another workflow" "no run" "$good"
runs 1 "$(run_ 7 3 '"success"' completed pull_request .github/workflows/ci.yml "$other")"
says no "a run of another commit" "no run" "$good"
runs 2 "$(run_ 7 3 '"success"')"
says no "a run that was not read" "2 runs" "$good"
# Which branch it was into. The title is this repository's own `run-name`; any other says nothing.
for title in "pull request 5 into other" "pull request 5 into main2" "pull request 5 into other/main" \
  "x pull request 5 into main" 'pull request 5 into other\npull request 5 into main' \
  'pull request 5 into main\n' "Fix the thing"; do
  runs 1 "$(run_ 7 3 '"success"' completed pull_request .github/workflows/ci.yml "$tip" "$title")"
  says no "a run with the title '$title'" "into main" "$good"
done
runs 2 "$(run_ 7 3 '"success"')" \
  "$(run_ 8 4 '"success"' completed pull_request .github/workflows/ci.yml "$tip" "pull request 6 into other")"
says no "a later run into another branch" "run 8 does not say" "$good"
echo '{"total_count":1,"workflow_runs":[{"id":7,"run_number":3,"conclusion":"success","status":"completed","event":"pull_request","path":".github/workflows/ci.yml","head_sha":"'"$tip"'"}]}' >"$tmp/runs"
says no "a run without a title" "cannot be read" "$good"
runs 2 "$(run_ 7 3 '"success"')" "$(run_ 8 4 '"failure"')"
says no "a later run that failed" "run 8 ended with failure" "$good"
runs 2 "$(run_ 8 2 '"failure"')" "$(run_ 7 3 '"success"')"
says yes "an earlier run that failed" "every job of run 7" "$good"

# The jobs: every one, the image job too, though the run says success.
for how in failure cancelled skipped timed_out neutral; do
  fine
  jobs_ 3 "$(job_ merged '"skipped"')" "$(job_ rust '"success"')" "$(job_ images "\"$how\"")"
  says no "an image job that ended with $how" "images" "$good"
done
fine
jobs_ 2 "$(job_ rust '"success"')" "$(job_ images null in_progress)"
says no "a job that has not ended" "images" "$good"
jobs_ 1 "$(job_ merged '"skipped"')"
says no "no job but the one that asks" "no job" "$good"
jobs_ 0
says no "no job" "no job" "$good"
jobs_ 3 "$(job_ rust '"success"')" "$(job_ images '"success"')"
says no "a job that was not read" "3 jobs" "$good"
jobs_ 2 "$(job_ merged '"failure"')" "$(job_ rust '"success"')"
says no "the job that asks, failed" "merged" "$good"

# An error in reading.
fine
echo 'not json' >"$tmp/runs"
says no "runs that cannot be read" "cannot be read" "$good"
fine
echo '{"total_count":1,"jobs":"x"}' >"$tmp/jobs"
says no "jobs that cannot be read" "cannot be read" "$good"
fine
rm "$tmp/jobs"
says no "GitHub answers with an error" "cannot be read" "$good"
fine
mkdir "$tmp/empty"
printf '#!/bin/sh\nexit 1\n' >"$tmp/empty/jq"
chmod +x "$tmp/empty/jq"
path="$tmp/empty:$tmp/bin:$PATH" says no "a reader that fails" "cannot be read" "$good"
says yes "the control again" "every job of run 7" "$good"

# Usage: a workflow's name is a plain file name.
for args in "" "$good" "$good ../ci.yml" "$good ci.yml x" "main ci.yml"; do
  # shellcheck disable=SC2086 # the words are the arguments
  if out="$(cd "$repo" && REPO=o/r bash "$script" $args 2>&1)"; then bad "usage '$args': passes: $out"; fi
  ! grep -q 'same=yes' <<<"$out" || bad "usage '$args': says same"
done

# The workflows. Each asks for its own file, on a push alone; every other job runs unless the event is
# a push and the answer is "yes", also when the job that asks was skipped or failed.
# job <file> <name>: the lines of that job.
job() { awk -v j="  $2:" '/^jobs:/ { in_jobs = 1; next } in_jobs && /^  [A-Za-z_"]/ { on = ($0 == j) } on' "$1"; }
# The expressions are GitHub's, not the shell's.
# shellcheck disable=SC2016
{
  runs_if="github.event_name != 'push' || needs.merged.outputs.same != 'yes'"
  plain="    if: \${{ !cancelled() && ($runs_if) }}"
  last="    if: \${{ always() && ($runs_if) }}"
  title='run-name: "${{ github.event_name == '"'pull_request'"' && format('"'pull request {0} into {1}'"', github.event.pull_request.number, github.base_ref) || '"''"' }}"'
}
# A push must not end the weekly run, which it then may not replace.
# shellcheck disable=SC2016 # the expression is GitHub's
grep -qxF -- '  group: images-${{ github.event_name }}-${{ github.ref }}' "$root/.github/workflows/images.yml" ||
  bad "images.yml: runs of two events are in one group"
# A target that is no phony one does nothing once a file has its name.
phony="$(grep '^\.PHONY:' "$root/Makefile")"
for target in redteam redteam-lists redteam-names redteam-part redteam-joined shim fuzz fuzz-part fuzz-joined nextest nextest-rest coverage deny zizmor \
  test-scripts test-harness fmt clippy forbid-unsafe mutants-paths shim-check images images-gpu engine-rows; do
  [[ " ${phony#*:} " == *" $target "* ]] || bad "Makefile: $target is not phony"
done
for name in ci images; do
  file="$root/.github/workflows/$name.yml"
  asks="$(job "$file" merged)"
  for line in "    if: github.event_name == 'push'" "      contents: read" "      actions: read" \
    '      same: ${{ steps.tree.outputs.same }}' '          fetch-depth: 0' \
    "        run: bash scripts/tested-tree.sh \"\$GITHUB_SHA\" $name.yml >>\"\$GITHUB_OUTPUT\""; do
    grep -qxF -- "$line" <<<"$asks" || bad "$name.yml, job merged: no line '$line'"
  done
  may="$(awk '/^    permissions:/ { on = 1; print; next } on && /^      / { print; next } { on = 0 }' <<<"$asks")"
  [ "$may" = $'    permissions:\n      contents: read\n      actions: read' ] ||
    bad "$name.yml, job merged: it may do other than read the runs: $may"
  [ "$(grep -c ': write' "$file")" -eq 0 ] || bad "$name.yml: a job may write"
  grep -qxF -- "$title" "$file" || bad "$name.yml: a run's title does not say which branch it is into"
  # Every key of the jobs, in whatever form, so none is passed over.
  names="$(awk '/^jobs:/ { on = 1; next } on && /^  [^ #]/ { sub(/^  /, ""); sub(/:.*$/, ""); print }' "$file")"
  [ "$(wc -l <<<"$names")" -ge 2 ] || bad "$name.yml: the jobs are not found"
  while IFS= read -r n; do
    [ "$n" != merged ] || continue
    own="$(job "$file" "$n" | grep -E '^    (if|needs):' || true)"
    case "$n" in
      redteam | fuzz) want="$last"$'\n'"    needs: [merged, $n-part]" ;;
      *) want="$plain"$'\n'"    needs: merged" ;;
    esac
    [ "$own" = "$want" ] || bad "$name.yml, job $n: when it runs is not as expected: $own"
  done <<<"$names"
done

[ "$fail" -eq 0 ] && echo "tested_tree_test: ok"
exit "$fail"
