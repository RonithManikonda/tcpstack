#!/usr/bin/env bash
# Build and test the verification configs.
#
#   scripts/check.sh                  # default and asan-ubsan
#   scripts/check.sh release tsan     # just these
#
#   default     Debug
#   asan-ubsan  Debug with AddressSanitizer and UndefinedBehaviorSanitizer
#   tsan        Debug with ThreadSanitizer
#   release     optimized, asserts off
#
# Each config has its own build-<name>/ directory (default uses build/), so
# reruns are incremental. The remaining configs still run after a failure, and
# the exit status is non-zero if any config failed to build or test.
#
# Env: JOBS (parallelism, default: CPU count), TEST_TIMEOUT (seconds per test,
# default 120).
set -u

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}"
TEST_TIMEOUT="${TEST_TIMEOUT:-120}"

export ASAN_OPTIONS="${ASAN_OPTIONS:-strict_string_checks=1:detect_stack_use_after_return=1}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-print_stacktrace=1}"
export TSAN_OPTIONS="${TSAN_OPTIONS:-halt_on_error=1:second_deadlock_stack=1}"

# Sets `dir` and `args` for a config; fails if there is no such config.
select_config() {
    dir="build-$1"
    case "$1" in
        default)    dir=build
                    args=(-DCMAKE_BUILD_TYPE=Debug -DTCPSTACK_SANITIZER=none) ;;
        asan-ubsan) args=(-DCMAKE_BUILD_TYPE=Debug -DTCPSTACK_SANITIZER=address,undefined) ;;
        tsan)       args=(-DCMAKE_BUILD_TYPE=Debug -DTCPSTACK_SANITIZER=thread) ;;
        release)    args=(-DCMAKE_BUILD_TYPE=Release -DTCPSTACK_SANITIZER=none) ;;
        *)          return 1 ;;
    esac
}

# --no-tests=error: ctest otherwise reports success when it finds nothing to run.
run_config() {
    cmake -S . -B "$dir" "${args[@]}" >/dev/null &&
        cmake --build "$dir" -j "$JOBS" &&
        ctest --test-dir "$dir" --output-on-failure --no-tests=error \
            -j "$JOBS" --timeout "$TEST_TIMEOUT"
}

if [[ $# -eq 0 ]]; then
    set -- default asan-ubsan
fi

# Check every name first, so a typo in the last one doesn't cost a full build.
for config in "$@"; do
    if ! select_config "$config"; then
        echo "check.sh: unknown config '$config' (expected default, asan-ubsan, tsan or release)" >&2
        exit 2
    fi
done

passed=()
failed=()
for config in "$@"; do
    select_config "$config"
    echo "==> [$config] $dir"
    if run_config; then
        passed+=("$config")
    else
        echo "==> [$config] FAILED" >&2
        failed+=("$config")
    fi
done

echo
echo "passed: ${passed[*]:-none}"
if [[ ${#failed[@]} -gt 0 ]]; then
    echo "failed: ${failed[*]}" >&2
    exit 1
fi
