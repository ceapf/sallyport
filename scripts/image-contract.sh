#!/usr/bin/env bash
# scripts/image-contract.sh — a change to what goes into a bundled image is not merged without a
# word on the images' contract number (images/contract), which decides whether sallyd still starts
# an installed image built before the change. The number goes up when what sallyd expects of an image
# changes, and when a security fix changes what goes into one.
#   check <base> <head> <description file>
#            fails when <head> changes a watched file since its merge base with <base>, unless the
#            number is higher than there or the description has the line
#              Image contract: not raised, no security fix here: <why>
#            A lower number, or one not in the form the image build reads, always fails: images that
#            sallyd refuses would start again.
#   files    the files that the check watches, as they are in the index
# The number is compared with the merge base's, so two changes that each raise it once need a base
# that is up to date before they merge (the ruleset asks for that). The description is untrusted
# text: it is read with grep and never printed.
# Runs in CI (doctor-syntax job) on every pull request; tested by tests/scripts/image_contract_test.sh.
set -euo pipefail

usage="usage: image-contract.sh check <base> <head> <description file> | files"
here="$(cd "$(dirname "$0")" && pwd)"

# What goes into a bundled image: images/ (its files, its pins and the build itself), the relay's
# crate without its tests, what decides how cargo builds the relay, and the part of the build's
# podman helper that only the image build uses (crates/sallyd: examples/build_podman.rs,
# daemon/helper.rs and sandbox/hermetic.rs). Not Cargo.lock: the relay has no dependency (make
# shim-check). The relay's own command in the Makefile is held by the test.
# Not watched: the rest of what the helper gives a build step, mainly sandbox/podman.rs. sallyd's
# launches use it too, so most changes there are not about an image. A security fix there that changes
# what a step sees or leaves in an image raises the number by hand. The number is part of each
# image's build key and the helper is not (#437), so without a raise `make images` takes the old
# image again.
paths=(
  ':(top)images'
  ':(top)crates/sally-shim'
  ':(top)Cargo.toml'
  ':(top)rust-toolchain.toml'
  ':(top).cargo/config.toml'
  ':(top).cargo/config'
  ':(top)crates/sallyd/examples/build_podman.rs'
  ':(top)crates/sallyd/src/daemon/helper.rs'
  ':(top)crates/sallyd/src/sandbox/hermetic.rs'
  ':(top,exclude)crates/sally-shim/tests'
  ':(top,exclude)crates/sally-shim/examples'
  ':(top,exclude)crates/sally-shim/src/*_tests.rs'
)

# number <commit> <file>: images/contract of that commit, copied to <file> and read as the image
# build reads it (images/build.sh, read_contract).
number() (
  if ! git show "$1:images/contract" >"$2"; then
    echo "image-contract: $1 has no images/contract" >&2
    exit 1
  fi
  # shellcheck source=images/build.sh
  source "$here/../images/build.sh"
  if ! read_contract "$2"; then
    echo "image-contract: images/contract of $1 is not a contract number" >&2
    exit 1
  fi
)

# said <description file>: the fixed line is there, with a reason in words that is not the
# placeholder. A carriage return at a line's end, as GitHub's own form sends it, is white space.
said() {
  local reason='[[:space:]]*([A-Za-z]|[^[:space:]<].*[A-Za-z])'
  LC_ALL=C grep -aqE "^Image contract: not raised, no security fix here: $reason" "$1"
}

check() {
  local base="$1" head="$2" text="$3" from was is
  if [ ! -f "$text" ] || [ ! -r "$text" ]; then
    echo "image-contract: the description cannot be read: $text" >&2
    exit 1
  fi
  # Plain assignments and a file, so that an unknown commit or a failed git ends the script here
  # instead of passing as "nothing changed".
  from="$(git merge-base "$base" "$head")"
  was="$(number "$from" "$tmp/was")"
  is="$(number "$head" "$tmp/is")"
  if [ "$is" -lt "$was" ]; then
    echo "image-contract: images/contract is lower than before ($was, now $is): images that sallyd" \
      "refuses would start again" >&2
    exit 1
  fi
  git diff --name-only --no-renames "$from" "$head" -- "${paths[@]}" >"$tmp/changed"
  if [ ! -s "$tmp/changed" ]; then
    echo "image-contract: ok, none of the files it watches changed"
  elif [ "$is" -gt "$was" ]; then
    echo "image-contract: ok, raised from $was to $is"
  elif said "$text"; then
    echo "image-contract: ok, the description says why the number stays $is. The review judges the"
    echo "reason; it stands for all of these files, which go into the images or decide how they are"
    echo "built:"
    sed 's/^/  /' "$tmp/changed"
  else
    {
      echo "image-contract: these files go into the images or decide how they are built, and" \
        "images/contract is still $is:"
      sed 's/^/  /' "$tmp/changed"
      echo "If one of the changes is a security fix, or sallyd now expects something else of an"
      echo "image, raise images/contract by one. If not, write this line into the pull request's"
      echo "description, with the reason in words, and run this job again:"
      echo "Image contract: not raised, no security fix here: <why>"
    } >&2
    exit 1
  fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
case "${1:-}" in
  check)
    [ "$#" -eq 4 ] || { echo "$usage" >&2; exit 2; }
    check "$2" "$3" "$4"
    ;;
  files) git ls-files -- "${paths[@]}" ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
