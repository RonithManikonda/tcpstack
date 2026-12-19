#!/usr/bin/env bash
# Build the libFuzzer targets and run each one for a while. Linux clang only.
#
#   scripts/fuzz.sh          # 60 seconds per target
#   scripts/fuzz.sh 600      # ten minutes each
#
# The corpus grows in build-fuzz/corpus/<target>/ and is reused next time. A
# crashing input lands in build-fuzz/artifacts/; replay it with
#   build-fuzz/fuzz/<target> build-fuzz/artifacts/<file>
# Exits non-zero if any target finds a crash.
set -u

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

SECONDS_EACH="${1:-60}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"
export CC="${CC:-clang}" CXX="${CXX:-clang++}"
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_stack_use_after_return=1}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-print_stacktrace=1}"

cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Debug -DTCPSTACK_FUZZ=ON \
    -DTCPSTACK_BUILD_TESTS=OFF -DTCPSTACK_SANITIZER=address,undefined >/dev/null &&
    cmake --build build-fuzz -j "$JOBS" || exit 1

mkdir -p build-fuzz/artifacts
failed=()
for fuzzer in build-fuzz/fuzz/fuzz_*; do
    [[ -x "$fuzzer" ]] || continue
    name="$(basename "$fuzzer")"
    mkdir -p "build-fuzz/corpus/$name"
    echo "==> $name for ${SECONDS_EACH}s"
    if ! "$fuzzer" -max_total_time="$SECONDS_EACH" -print_final_stats=1 \
            -artifact_prefix=build-fuzz/artifacts/"$name"- "build-fuzz/corpus/$name"; then
        failed+=("$name")
    fi
done

if [[ ${#failed[@]} -gt 0 ]]; then
    echo "crashed: ${failed[*]}" >&2
    exit 1
fi
echo "no crashes"
