#!/bin/bash
# images/engine/compile.sh: the engine image's one build step, run inside it with no network and
# no capability (so it works under /opt: `/` itself cannot be written). Leaves in /opt/out:
#   llama-server   the engine, one static position-independent executable
#   flags          its whole help text
#   key-names      the metadata keys it names, one per line (tables.cpp)
#   value-types    its tensor and metadata types (tables.cpp)
# The three tables each start with `# engine commit <40 hex>`, the commit the source archive names
# in its own header, so a source that is not the one committed beside the snapshots fails there.
#
# The engine runs here once, to print its help text; it is given no model. tables.cpp is our own
# program over the engine's own tables, compiled by the same compiler and linked with the engine's
# own libraries. It opens nothing.
set -euo pipefail

in=/opt/in
src=/opt/src
build=/opt/build
out=/opt/out
mkdir "$src" "$build" "$out" /opt/cmake

# `git archive` writes the commit into the archive's first header. Only that block is read, so
# gzip may end on a closed pipe.
commit="$(set +o pipefail && gzip -dc "$in/engine-source" 2>/dev/null | git get-tar-commit-id)" ||
  commit=""
if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "compile: the source archive names no commit" >&2
  exit 1
fi

tar -xzf "$in/engine-source" -C "$src" --strip-components=1 --no-same-owner
tar -xzf "$in/cmake" -C /opt/cmake --strip-components=1 --no-same-owner

# The processor features are named one by one: with GGML_NATIVE=OFF alone they are on only while
# SOURCE_DATE_EPOCH is unset. LLAMA_OPENSSL=OFF: the HTTP client cannot be left out at this
# commit, so it is built without TLS. No web page is built in, and none is fetched for it.
options=(
  -DCMAKE_BUILD_TYPE=Release
  -DBUILD_SHARED_LIBS=OFF
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON
  -DCMAKE_EXE_LINKER_FLAGS=-static-pie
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
)
# At most 14 compilers at once: each takes memory of its own, and a host may have many more
# processors than memory for them.
jobs="$(nproc)"
((jobs <= 14)) || jobs=14
/opt/cmake/bin/cmake -S "$src" -B "$build" "${options[@]}"
/opt/cmake/bin/cmake --build "$build" --target llama-server -j "$jobs"
strip -o "$out/llama-server" "$build/bin/llama-server"

# table <name> <command>...: the stamp, then what the command prints. It must end 0 and say
# nothing on stderr; what it said there is shown as printable text, cut.
table() {
  local name="$1" rc=0
  shift
  printf '# engine commit %s\n' "$commit" >"$out/$name"
  env -i PATH=/usr/bin:/bin HOME=/nonexistent "$@" >>"$out/$name" 2>"$build/stderr" || rc=$?
  if [[ "$rc" -ne 0 || -s "$build/stderr" ]]; then
    echo "compile: $name: the program ended with status $rc and wrote to stderr:" >&2
    head -c 4096 "$build/stderr" | LC_ALL=C tr -c '\n\040-\176' '?' >&2
    return 1
  fi
}

g++ -std=c++17 -O1 -I"$src/src" -I"$src/include" -I"$src/ggml/include" -o "$build/tables" \
  "$in/tables.cpp" "$build/src/libllama.a" "$build/ggml/src/libggml-base.a" -lpthread -lm
table flags "$out/llama-server" --help
table key-names "$build/tables" key-names
table value-types "$build/tables" value-types

# The step's own files leave the image; the outputs stay.
rm -r "$in" "$src" "$build" /opt/cmake
chmod 755 "$out/llama-server"
