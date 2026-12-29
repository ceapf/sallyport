#!/usr/bin/env bash
# tests/scripts/image_card_options_test.sh — the two engines are compiled with the same options but
# for the lines named here. images/engine-gpu/compile.sh is a file of its own, so an option changed
# in images/engine/compile.sh alone, or in the card's alone, would part the two engines unseen. The
# two lists of options are read as text, and so is each step's bound on compilers at once. Each kind
# of difference alone is refused, in copies: an option left out, one added, one changed, on either
# side. The card's list names one generation of cards. Runs via `make test-scripts`.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# What the processor's list has and the card's has not, and the other way round, as the files have
# them. A static program cannot load the driver, so the link differs; the rest is CUDA's.
# shellcheck disable=SC2016 # the two files' own text
plain_only='  -DCMAKE_EXE_LINKER_FLAGS=-static-pie'
# shellcheck disable=SC2016
card_only='  "-DCMAKE_EXE_LINKER_FLAGS=-pie -static-libstdc++ -static-libgcc"
  -DGGML_CUDA=ON
  -DGGML_CUDA_NCCL=OFF
  "-DCUDAToolkit_ROOT=$cuda"
  "-DCMAKE_CUDA_COMPILER=$cuda/bin/nvcc"
  -DCMAKE_CUDA_ARCHITECTURES=120a-real
  "-DCMAKE_CUDA_FLAGS=-I$header"
  "-DCUDA_cudart_LIBRARY=$cuda/lib/libcudart_static.a"
  "-DCUDA_cublas_LIBRARY=$cuda/lib/libcublas_static.a"
  "-DCUDA_cublasLt_LIBRARY=$cuda/lib/libcublasLt_static.a"
  "-DCMAKE_CXX_STANDARD_LIBRARIES=$cuda/lib/libcublasLt_static.a $cuda/lib/libculibos.a $cuda/lib/libcudart_static.a -lpthread -ldl -lrt"
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON'

# options <file>: the lines of its one list of options, sorted; fails unless it has exactly one that
# is closed and used by one call of cmake.
options() {
  [ "$(grep -c '^options=($' "$1")" -eq 1 ] || return 1
  # shellcheck disable=SC2016 # the file's own text
  [ "$(grep -Fc '"${options[@]}"' "$1")" -eq 1 ] || return 1
  # shellcheck disable=SC2016
  [ "$(grep -Fxc '/opt/cmake/bin/cmake -S "$src" -B "$build" "${options[@]}"' "$1")" -eq 1 ] || return 1
  # Added to later, or set again, the list would not be what is read here.
  [ "$(grep -Ec '(^|[^[:alnum:]_])options(\[[^]]*\])?\+?=' "$1")" -eq 1 ] || return 1
  sed -n '/^options=($/,/^)$/p' "$1" >"$tmp/block"
  [ "$(tail -n 1 "$tmp/block")" = ')' ] || return 1
  sed '1d;$d' "$tmp/block" | LC_ALL=C sort
}

# bound <file>: its lines on how many compilers run at once, and its calls of cmake whole: an option
# written beside the list would come after it and win.
bound() {
  grep -E '^(\(\()?jobs|/opt/cmake/bin/cmake' "$1"
}

# same <processor's> <card's>: they differ in the named lines and in nothing else. Else what differs.
same() {
  options "$1" >"$tmp/plain" || { echo "no one list of options in $1" && return 1; }
  options "$2" >"$tmp/card" || { echo "no one list of options in $2" && return 1; }
  LC_ALL=C sort <<<"$plain_only" >"$tmp/plain.want"
  LC_ALL=C sort <<<"$card_only" >"$tmp/card.want"
  LC_ALL=C comm -23 "$tmp/plain" "$tmp/card" | diff "$tmp/plain.want" - || return 1
  LC_ALL=C comm -13 "$tmp/plain" "$tmp/card" | diff "$tmp/card.want" - || return 1
  diff <(bound "$1") <(bound "$2") || return 1
  [ -n "$(bound "$1")" ] || { echo "no bound on compilers at once" && return 1; }
}

fail=0
plain="$root/images/engine/compile.sh"
card="$root/images/engine-gpu/compile.sh"
if ! said="$(same "$plain" "$card" 2>&1)"; then
  echo "FAIL: the two committed files differ in more than the named lines: $said" >&2
  fail=1
fi

# refused <label> <plain|card> <sed expression>: the one change in a copy, which must change
# something, is refused.
refused() {
  cp "$plain" "$tmp/plain.sh"
  cp "$card" "$tmp/card.sh"
  sed -E "$3" "$tmp/$2.sh" >"$tmp/new"
  if cmp -s "$tmp/$2.sh" "$tmp/new"; then
    echo "FAIL: $1: the change '$3' changed nothing" >&2
    fail=1
  fi
  mv "$tmp/new" "$tmp/$2.sh"
  if same "$tmp/plain.sh" "$tmp/card.sh" >/dev/null 2>&1; then
    echo "FAIL: $1: not refused" >&2
    fail=1
  fi
}

for side in plain card; do
  refused "$side: an option left out" "$side" '/^  -DLLAMA_OPENSSL=OFF$/d'
  refused "$side: an option changed" "$side" 's/^  -DGGML_NATIVE=OFF$/  -DGGML_NATIVE=ON/'
  refused "$side: an option added" "$side" 's/^options=\($/&\n  -DGGML_BLAS=ON/'
  refused "$side: an option added later" "$side" 's/^jobs="\$\(nproc\)"$/options+=(-DGGML_BLAS=ON)\n&/'
  refused "$side: another bound" "$side" 's/jobs=14$/jobs=32/'
  refused "$side: an option beside the list" "$side" 's/^.*"\$\{options\[@\]\}"$/& -DLLAMA_OPENSSL=ON/'
  refused "$side: one more call of cmake" "$side" \
    's|^/opt/cmake/bin/cmake --build|/opt/cmake/bin/cmake -DLLAMA_OPENSSL=ON "$build"\n&|'
  refused "$side: another target" "$side" 's/--target llama-server/--target all/'
done
refused "card: another card's code" card 's/^  -DCMAKE_CUDA_ARCHITECTURES=120a-real$/  -DCMAKE_CUDA_ARCHITECTURES=native/'
refused "card: the whole program static" card 's/-pie -static-libstdc\+\+/-static-pie/'
refused "card: the named lines in the processor's" plain 's/^options=\($/&\n  -DGGML_CUDA=ON/'

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "image_card_options_test: ok"
