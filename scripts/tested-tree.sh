#!/usr/bin/env bash
# scripts/tested-tree.sh <commit> <workflow file name>: was exactly this tree tested already, whole,
# by the pull request that the commit merges? Prints `same=yes` or `same=no`, and why on stderr.
# ci.yml and images.yml ask on a push to main and leave their other jobs out after a "yes".
#
# "yes" needs all of these:
#   - the commit is a merge of two, its tree is its second parent's, and the second parent holds the
#     first. A pull request's run tests the branch merged with main as main is then; a branch that
#     holds the main it was merged into gives its own tree with every earlier main too.
#   - the newest run of this same workflow file for a pull request on that second parent was for one
#     into main: a run into another branch tested the branch merged with that one. Its title says
#     so, by the `run-name` of both workflows; a target changed later changes no run's title.
#   - that run has ended with success, and so has every job of it: the job `merged`, which asks this
#     and runs on a push alone, was skipped there. The required checks would not be enough: the
#     image job is none.
#
# Anything else is a "no", an error in reading too: then everything runs, as it always did. So the
# exit status is 0 for both; 2 is a usage error, which prints no answer.
#
# Reads GitHub with `gh` ($GH_TOKEN, read-only; $REPO is owner/name). Tested by
# tests/scripts/tested_tree_test.sh, which also checks the two workflows.
export LC_ALL=C
set -euo pipefail

[ "$#" -eq 2 ] && [[ "$1" =~ ^[0-9a-f]{40}$ ]] && [[ "$2" =~ ^[a-z]+\.yml$ ]] || {
  echo "usage: REPO=owner/name tested-tree.sh <commit> <workflow>.yml" >&2
  exit 2
}
commit="$1" workflow="$2"
: "${REPO?}"

no() {
  echo "tested-tree: $1: everything runs" >&2
  echo "same=no"
  exit 0
}

line="$(git rev-list --parents -n 1 "$commit" -- 2>/dev/null)" || no "$commit cannot be read"
read -r -a all <<<"$line"
[ "${#all[@]}" -eq 3 ] || no "$commit is no merge of two"
first="${all[1]}" second="${all[2]}"
tree="$(git rev-parse --verify --quiet "$commit^{tree}")" || no "$commit's tree cannot be read"
tested="$(git rev-parse --verify --quiet "$second^{tree}")" || no "$second's tree cannot be read"
[ "$tree" = "$tested" ] || no "$commit has not its second parent's tree"
git merge-base --is-ancestor "$first" "$second" || no "$second does not hold its first parent $first"

# ask <path> <jq program>: what GitHub answers there, through jq, which fails on an answer of
# another form.
ask() {
  local got
  got="$(gh api "$1")" || return 1
  jq -er --arg path ".github/workflows/$workflow" --arg head "$second" "$2" <<<"$got"
}

# The newest run, as "<id> <what it ended with>", or "<id> elsewhere" if it was not into main.
run="$(ask "repos/$REPO/actions/workflows/$workflow/runs?head_sha=$second&event=pull_request&per_page=100" '
  .total_count as $n
  | if (.workflow_runs | length) != $n then "many \($n) runs"
    else [.workflow_runs[] | select(.event == "pull_request" and .path == $path and .head_sha == $head)]
      | if length == 0 then "none" else max_by(.run_number)
        | "\(.id) \(if .display_title | test("\\Apull request [0-9]+ into main\\z") | not then "elsewhere"
            elif .status == "completed" then .conclusion else .status end)" end
    end')" || no "the runs on $second cannot be read"
case "$run" in
  none) no "no run of $workflow for a pull request on $second" ;;
  many\ *) no "$second has ${run#many }, and not all were read" ;;
esac
read -r id ended <<<"$run"
[[ "$id" =~ ^[0-9]+$ ]] || no "the runs on $second cannot be read"
[ "$ended" != elsewhere ] || no "run $id does not say that it was for a pull request into main"
[ "$ended" = success ] || no "run $id ended with $ended"

jobs="$(ask "repos/$REPO/actions/runs/$id/jobs?filter=latest&per_page=100" '
  .total_count as $n
  | if (.jobs | length) != $n then "of \($n) jobs not all were read"
    else [.jobs[] | select((.name == "merged" and .conclusion == "skipped") | not)]
      | if length == 0 then "no job ran"
        else map(select(.status != "completed" or .conclusion != "success") | "\(.name) (\(.conclusion // .status))")
          | if length == 0 then "all" else "not with success: " + join(", ") end
        end
    end')" || no "the jobs of run $id cannot be read"
[ "$jobs" = all ] || no "run $id, $jobs"

echo "tested-tree: every job of run $id ended with success on this same tree ($second)" >&2
echo "same=yes"
