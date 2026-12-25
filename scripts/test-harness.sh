#!/usr/bin/env bash
# scripts/test-harness.sh (`make test-harness`): the tests, the lint and the type check of the
# reference harness (images/harness/harness, harness/python). No container is involved.
#
# The harness runs with the packages images/pins names for its image and no others: they are fetched
# with the image build's own fetcher, hashed again here at every run, and unpacked at every run the
# way the image unpacks them. Its interpreter is an empty environment, made at every run without pip,
# so that no package of the host can stand in for one that is missing. pytest, ruff and mypy live in
# an environment of their own, from harness/python/requirements-dev.txt, wheels only and by hash.
#
# The wheels, the tools and what mypy knows of the packages are kept in target/harness, so the
# network is needed once for each set of them. One run at a time works there; a second waits. Third-
# party code runs here, as this user and outside any sandbox: the pinned packages and the tools.
# Each step has a cleared environment and a home folder under target/harness. The harness has only
# the variables its test names, but for the tests that load it into pytest's own process.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=images/fetch.sh
source images/fetch.sh

PYTHON=/usr/bin/python3
root="$PWD"
work="$root/target/harness"
dev="harness/python/requirements-dev.txt"
mkdir -p "$work/wheels" "$work/home"
exec 9>"$work/lock"
flock -n 9 || { echo "test-harness: waiting for another run in target/harness" >&2; flock 9; }
# What this run alone uses. pytest empties the folder it is given, so it only gets one below this.
# Under the lock, any such folder found here is one a killed run left.
rm -rf -- "$work"/.run.*
run="$(mktemp -d "$work/.run.XXXXXX")"
# An interrupt does not reach the tests in the background, and they use the folder to their end.
trap 'wait; rm -rf -- "${run:?}"' EXIT

# clean <command>...: the command with a cleared environment.
clean() {
  env -i PATH=/usr/bin:/bin HOME="$work/home" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 "$@"
}

# hash_of: the hash of its input, without the name.
hash_of() {
  local h
  h="$(sha256sum)"
  printf '%s' "${h%% *}"
}

version="$(clean "$PYTHON" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
if [[ "$version" != 3.12 ]]; then
  echo "test-harness: $PYTHON is Python $version; the harness image's is 3.12" >&2
  exit 1
fi

# The wheels, by the pins: fetched when they are not there, and hashed at every run.
read_pins images/pins
names=()
for i in "${!PIN_FILE_NAMES[@]}"; do
  [[ "${PIN_FILE_IMAGES[$i]}" == harness ]] || continue
  name="${PIN_FILE_NAMES[$i]}" sha="${PIN_FILE_SHAS[$i]}"
  if [[ ! -f "$work/wheels/$name" || "$(hash_of <"$work/wheels/$name")" != "$sha" ]]; then
    fetch_file "$FETCH_CURL" "$FETCH_MAX_BYTES" "$FETCH_TIMEOUT" "$name" "${PIN_FILE_URLS[$i]}" \
      "$sha" "${PIN_FILE_BYTES[$i]}" "$work/wheels"
  fi
  if [[ "$(hash_of <"$work/wheels/$name")" != "$sha" ]]; then
    echo "test-harness: $name differs from images/pins" >&2
    exit 1
  fi
  names+=("$name")
done
if [[ ${#names[@]} -eq 0 ]]; then
  echo "test-harness: images/pins names no file for the harness image" >&2
  exit 1
fi

# The packages, unpacked as images/harness/Containerfile does it. Never those of an earlier run: the
# bytecode is not compared with its source, so nobody would see that one of them had changed. The
# folder's name stays the same, which is what lets mypy keep what it knows of them.
packages="$work/packages"
[[ ! -e "$packages" ]] || mv -T -- "$packages" "$run/packages-before"
for name in "${names[@]}"; do
  clean "$PYTHON" -I -m zipfile -e "$work/wheels/$name" "$packages"
done
clean "$PYTHON" -I -m compileall -q --invalidation-mode unchecked-hash "$packages"
clean "$PYTHON" -I -m venv --without-pip "$run/bare"

# The tools' environment is named by its list and gets that name once it is whole. Called through
# its python only: the scripts in it hold the path it was made under. The .pth file is what lets
# mypy see the pinned packages.
tools="$work/tools-$(hash_of <"$dev")"
if [[ ! -d "$tools" ]]; then
  clean "$PYTHON" -I -m venv "$run/tools"
  clean "$run/tools/bin/python" -I -m pip install --isolated --quiet --disable-pip-version-check \
    --index-url https://pypi.org/simple --no-deps --only-binary=:all: --require-hashes -r "$dev"
  printf '%s\n' "$packages" >"$run/tools/lib/python3.12/site-packages/pinned.pth"
  mv -T -- "$run/tools" "$tools"
fi

program=images/harness/harness
sources=("$program" harness/python)
clean "$tools/bin/python" -I -m ruff check --no-cache --config harness/python/ruff.toml "${sources[@]}"
clean "$tools/bin/python" -I -m ruff format --no-cache --check --config harness/python/ruff.toml \
  "${sources[@]}"
clean MYPYPATH="$root/harness/python/tests" "$tools/bin/python" -I -m mypy --strict \
  --python-version 3.12 --cache-dir "$work/mypy" --scripts-are-modules "$program" \
  harness/python/tests/*.py

# tests <name> <pytest option>...: one run of the tests; its log is shown when it is over.
tests() {
  local name="$1" log="$work/$1.log" rc=0
  shift
  clean HARNESS_WHEELS="$work/wheels" HARNESS_PACKAGES="$packages" \
    HARNESS_PYTHON="$run/bare/bin/python" "$tools/bin/python" -m pytest -q -rs \
    -p no:cacheprovider --basetemp="${run:?}/tests-$name" harness/python/tests "$@" \
    >"$log" 2>&1 || rc=$?
  cat "$log"
  # A test that was skipped did not run, and pytest itself fails when it selected none.
  if grep -qE '[0-9]+ (skipped|xfailed|xpassed)' "$log"; then
    echo "test-harness: a test was skipped" >&2
    rc=1
  fi
  return "$rc"
}

# The call that waits two minutes runs beside the rest: the two runs share nothing.
tests long -k two_minutes &
long=$!
rc=0
tests short -k "not two_minutes" || rc=1
wait "$long" || rc=1
exit "$rc"
