// images/engine/tables.cpp: prints the engine's own tables as its compiler sees them, for the
// snapshots beside this file (images/engine/compile.sh builds and runs it). It loads no model and
// opens no file.
//
//   tables key-names    every metadata key in the engine's LLM_KV_NAMES, `%s` standing for the
//                       architecture (a key the engine reads by another literal is not there)
//   tables value-types  `tensor <id> <elements per block> <bytes per block> <name>` for every
//                       tensor type id, removed ones included (some of their names hold spaces,
//                       so the name comes last), then `metadata <id> <name>` for every metadata
//                       type
//
// LLM_KV_NAMES is private to this source file of the engine, so the file itself is included.
#include "llama-arch.cpp"

#include "gguf.h"

#include <cstdio>
#include <cstring>

int main(int argc, char ** argv) {
    const char * what = argc == 2 ? argv[1] : "";
    if (std::strcmp(what, "key-names") == 0) {
        for (const auto & entry : LLM_KV_NAMES) {
            std::printf("%s\n", entry.second);
        }
    } else if (std::strcmp(what, "value-types") == 0) {
        for (int id = 0; id < GGML_TYPE_COUNT; id++) {
            const auto type = static_cast<ggml_type>(id);
            std::printf("tensor %d %lld %zu %s\n", id, static_cast<long long>(ggml_blck_size(type)),
                        ggml_type_size(type), ggml_type_name(type));
        }
        for (int id = 0; id < GGUF_TYPE_COUNT; id++) {
            std::printf("metadata %d %s\n", id, gguf_type_name(static_cast<gguf_type>(id)));
        }
    } else {
        return 2;
    }
    return std::fflush(stdout) == 0 ? 0 : 1;
}
