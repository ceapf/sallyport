#!/bin/bash
# images/engine-gpu/compile.sh: the one build step of the card's compile image, run inside it with no
# network and no capability. It is images/engine/compile.sh with CUDA beside it, and leaves in
# /opt/out:
#   llama-server   the engine, a position-independent program that needs the C library, the loader
#                  and the graphics driver's libcuda.so.1; NVIDIA's other libraries are inside it
#   ld-linux-x86-64.so.2, libc.so.6, libm.so.6, libdl.so.2, libpthread.so.0, librt.so.1
#                  from this base, for the image that holds the engine
#   flags, key-names, value-types   as images/engine makes them; images/engine.sh compares them with
#                  the processor's snapshots
#   help-stderr    what its help writes to stderr where there is no driver
#
# The engine runs here once, to print its help text. It is given no model, there is no card, and in
# the driver's place stands the stand-in that NVIDIA gives for linking, which goes with this step.
set -euo pipefail

in=/opt/in
src=/opt/src
build=/opt/build
out=/opt/out
cuda=/opt/cuda
header=/opt/header
mkdir "$src" "$build" "$out" "$cuda" /opt/cmake
mkdir -p "$header/bits"

# As in images/engine/compile.sh: the commit that the source archive names in its first header.
commit="$(set +o pipefail && gzip -dc "$in/engine-source" 2>/dev/null | git get-tar-commit-id)" ||
  commit=""
if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "compile: the source archive names no commit" >&2
  exit 1
fi

tar -xzf "$in/engine-source" -C "$src" --strip-components=1 --no-same-owner
tar -xzf "$in/cmake" -C /opt/cmake --strip-components=1 --no-same-owner
for a in cuda-nvcc cuda-cudart cuda-cccl cuda-cublas; do
  tar -xJf "$in/$a" -C "$cuda" --strip-components=1 --no-same-owner
done
# The compiler looks for its libraries in lib64, and the archives hold them in lib.
ln -s lib "$cuda/lib64"
cp "$in/libc-header-start.h" "$header/bits/"

# One small file shows that the header of ours is needed, for the four names it is there for and no
# other reason, and that it is enough.
probe="$build/probe.cu"
printf '#include <math.h>\n__global__ void nothing() {}\n' >"$probe"
nvcc=("$cuda/bin/nvcc" "--generate-code=arch=compute_120a,code=[sm_120a]" -std=c++17 -c -o
  "$build/probe.o" "$probe")
if "${nvcc[@]}" >"$build/probe.log" 2>&1; then
  echo "compile: libc-header-start.h is no longer needed, remove it" >&2
  exit 1
fi
errors="$(grep -E '(^|[ :])error([ :]|$)' "$build/probe.log" || true)"
for f in sinpi sinpif cospi cospif; do
  if ! grep -Eq "\\b$f\\b" <<<"$errors"; then
    echo "compile: without libc-header-start.h no error names $f:" >&2
    head -c 4096 "$build/probe.log" >&2
    exit 1
  fi
done
if other="$(grep -Ev '\b(sinpi|sinpif|cospi|cospif)\b' <<<"$errors")"; then
  echo "compile: an error that libc-header-start.h is not for: $other" >&2
  exit 1
fi
if ! "${nvcc[@]}" "-I$header" >"$build/probe.log" 2>&1; then
  echo "compile: libc-header-start.h does not help:" >&2
  head -c 4096 "$build/probe.log" >&2
  exit 1
fi

# The options of images/engine/compile.sh, but for the lines that image_card_options_test.sh names.
# The engine's own GGML_STATIC would take NVIDIA's static libraries, but it links the whole program
# with -static too, and such a program cannot load the driver. So the static libraries stand here
# under the names of the shared ones, and once more at the end of the link, since they need each
# other. The C++ library goes inside as well; the C library stays outside, as the driver needs it.
options=(
  -DCMAKE_BUILD_TYPE=Release
  -DBUILD_SHARED_LIBS=OFF
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON
  "-DCMAKE_EXE_LINKER_FLAGS=-pie -static-libstdc++ -static-libgcc"
  -DGGML_NATIVE=OFF
  -DGGML_SSE42=ON
  -DGGML_AVX=ON
  -DGGML_AVX2=ON
  -DGGML_FMA=ON
  -DGGML_F16C=ON
  -DGGML_BMI2=ON
  -DGGML_OPENMP=OFF
  -DGGML_CCACHE=OFF
  -DLLAMA_OPENSSL=OFF
  -DLLAMA_BUILD_UI=OFF
  -DLLAMA_USE_PREBUILT_UI=OFF
  -DLLAMA_BUILD_TESTS=OFF
  -DLLAMA_BUILD_EXAMPLES=OFF
  -DLLAMA_BUILD_APP=OFF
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
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
)
# At most 14 compilers at once, as for the processor's engine.
jobs="$(nproc)"
((jobs <= 14)) || jobs=14
/opt/cmake/bin/cmake -S "$src" -B "$build" "${options[@]}"

# The header of ours reaches the files that NVIDIA's compiler reads, every one, and no other: by
# CMake's own list of the commands, one entry of three lines for each file.
cu=0
while IFS= read -r line; do
  case "$line" in
    *'"command": '*) command="$line" ;;
    *'"file": '*)
      has=no
      [[ "$command" != *"-I$header "* ]] || has=yes
      want=no
      [[ "$line" != *'.cu"'* ]] || want=yes cu=$((cu + 1))
      if [[ "$has" != "$want" ]]; then
        echo "compile: libc-header-start.h: want $want, have $has: $line" >&2
        exit 1
      fi
      ;;
  esac
done <"$build/compile_commands.json"
if ((cu == 0)); then
  echo "compile: CMake's list names no CUDA file" >&2
  exit 1
fi

/opt/cmake/bin/cmake --build "$build" --target llama-server -j "$jobs"
strip -o "$out/llama-server" "$build/bin/llama-server"
chmod 755 "$out/llama-server"
for f in ld-linux-x86-64.so.2 libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1; do
  cp -L "/lib/x86_64-linux-gnu/$f" "$out/$f"
done

# table <name> <command>...: as in images/engine/compile.sh, but what a command says on stderr is
# kept in $build/stderr for the caller to judge.
table() {
  local name="$1" rc=0
  shift
  printf '# engine commit %s\n' "$commit" >"$out/$name"
  env -i PATH=/usr/bin:/bin HOME=/nonexistent "$@" >>"$out/$name" 2>"$build/stderr" || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    echo "compile: $name: the program ended with status $rc and wrote to stderr:" >&2
    head -c 4096 "$build/stderr" | LC_ALL=C tr -c '\n\040-\176' '?' >&2
    return 1
  fi
}
quiet() {
  table "$@"
  if [[ -s "$build/stderr" ]]; then
    echo "compile: $1: the program wrote to stderr" >&2
    return 1
  fi
}

mkdir "$build/driver"
cp "$cuda/lib/stubs/libcuda.so" "$build/driver/libcuda.so.1"
table flags LD_LIBRARY_PATH="$build/driver" "$out/llama-server" --help
# One line first, so that a help that says nothing on stderr leaves a file too.
{ echo '# stderr of --help, with no driver' && cat "$build/stderr"; } >"$out/help-stderr"
g++ -std=c++17 -O1 -I"$src/src" -I"$src/include" -I"$src/ggml/include" -o "$build/tables" \
  "$in/tables.cpp" "$build/src/libllama.a" "$build/ggml/src/libggml-base.a" -lpthread -lm
quiet key-names "$build/tables" key-names
quiet value-types "$build/tables" value-types

# The step's own files leave the image; the outputs stay.
rm -r "$in" "$src" "$build" "$cuda" "$header" /opt/cmake
