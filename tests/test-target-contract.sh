#!/usr/bin/env bash
# Las expresiones bash -c se expanden deliberadamente en el shell hijo.
# shellcheck disable=SC2016
set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
FRAMEWORK_ROOT="$(cd "${TEST_DIR}/.." && pwd -P)"
TARGET_LIB="${FRAMEWORK_ROOT}/scripts/lib/target.sh"
FIXTURE="contract-fixture-$$"
OVERRIDE="contract-override-$$"
CREATED="contract-created-$$"
SYMLINK="contract-symlink-$$"
COUNT=0

cleanup_files() {
    rm -rf -- \
        "${FRAMEWORK_ROOT}/targets/${FIXTURE}" \
        "${FRAMEWORK_ROOT}/targets/${OVERRIDE}" \
        "${FRAMEWORK_ROOT}/targets/${CREATED}"
    rm -f -- "${FRAMEWORK_ROOT}/targets/${SYMLINK}"
}
on_exit() {
    local status=$?
    cleanup_files
    exit "$status"
}
trap on_exit EXIT
cleanup_files
mkdir -p "${FRAMEWORK_ROOT}/targets/${FIXTURE}" "${FRAMEWORK_ROOT}/targets/${OVERRIDE}"
ln -s /tmp "${FRAMEWORK_ROOT}/targets/${SYMLINK}"

pass() {
    COUNT=$((COUNT + 1))
    printf 'ok %d - %s\n' "$COUNT" "$1"
}

expect_success() {
    local description="$1"
    shift
    if "$@"; then
        pass "$description"
    else
        printf 'not ok %d - %s\n' "$((COUNT + 1))" "$description" >&2
        exit 1
    fi
}

expect_status() {
    local expected="$1" description="$2"
    shift 2
    local status
    set +e
    "$@" >/dev/null 2>&1
    status=$?
    set -e
    if [ "$status" -eq "$expected" ]; then
        pass "$description"
    else
        printf 'not ok %d - %s (status=%d, expected=%d)\n' "$((COUNT + 1))" "$description" "$status" "$expected" >&2
        exit 1
    fi
}

parse_spaced() {
    local output
    output="$(bash -c 'source "$1"; target_context_parse alpha --engagement demo beta; printf "%s|%s|%s" "$_TC_ENGAGEMENT_FLAG" "${TARGET_ARGS[0]}" "${TARGET_ARGS[1]}"' _ "$TARGET_LIB")"
    [ "$output" = 'demo|alpha|beta' ]
}

parse_equals() {
    local output
    output="$(bash -c 'source "$1"; target_context_parse --engagement=demo --validate; printf "%s|%s" "$_TC_ENGAGEMENT_FLAG" "${TARGET_ARGS[0]}"' _ "$TARGET_LIB")"
    [ "$output" = 'demo|--validate' ]
}

resolve_env() {
    MOBILE_SECURITY_ENGAGEMENT="$FIXTURE" bash -c 'source "$1"; target_context_parse; target_context_resolve require_existing allow_env; [ "$ENGAGEMENT" = "$2" ]' _ "$TARGET_LIB" "$FIXTURE"
}

explicit_overrides_env() {
    MOBILE_SECURITY_ENGAGEMENT="$FIXTURE" bash -c 'source "$1"; target_context_parse --engagement "$2"; target_context_resolve require_existing allow_env; [ "$ENGAGEMENT" = "$2" ]' _ "$TARGET_LIB" "$OVERRIDE"
}

verify_created() {
    bash -c 'source "$1"; target_context_parse --engagement "$2"; target_context_resolve allow_missing require_flag; mkdir -p "$TARGET_ROOT"; target_context_verify_created; [ "$TARGET_ROOT" = "$(realpath -e "$FRAMEWORK_ROOT/targets/$2")" ]' _ "$TARGET_LIB" "$CREATED"
}

expect_success 'parsea --engagement separado y conserva argumentos' parse_spaced
expect_success 'parsea --engagement=<name>' parse_equals
expect_status 2 'rechaza --engagement sin valor' bash -c 'source "$1"; target_context_parse --engagement' _ "$TARGET_LIB"
expect_status 2 'require_flag ignora la variable de entorno' env MOBILE_SECURITY_ENGAGEMENT="$FIXTURE" bash -c 'source "$1"; target_context_parse; target_context_resolve require_existing require_flag' _ "$TARGET_LIB"
expect_success 'allow_env acepta MOBILE_SECURITY_ENGAGEMENT' resolve_env
expect_success 'el flag explícito prevalece sobre el entorno' explicit_overrides_env
expect_status 3 'require_existing distingue engagement inexistente' bash -c 'source "$1"; target_context_parse --engagement missing-contract; target_context_resolve require_existing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza punto' bash -c 'source "$1"; target_context_parse --engagement .; target_context_resolve allow_missing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza punto-punto' bash -c 'source "$1"; target_context_parse --engagement ..; target_context_resolve allow_missing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza traversal relativo' bash -c 'source "$1"; target_context_parse --engagement ../x; target_context_resolve allow_missing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza path absoluto' bash -c 'source "$1"; target_context_parse --engagement /tmp/x; target_context_resolve allow_missing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza backslash' bash -c 'source "$1"; target_context_parse --engagement "x\\y"; target_context_resolve allow_missing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza mayúsculas' bash -c 'source "$1"; target_context_parse --engagement Demo; target_context_resolve allow_missing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza prefijo guion' bash -c 'source "$1"; target_context_parse --engagement=-demo; target_context_resolve allow_missing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza espacios' bash -c 'source "$1"; target_context_parse --engagement "demo one"; target_context_resolve allow_missing require_flag' _ "$TARGET_LIB"
expect_status 2 'rechaza symlink aunque apunte fuera' bash -c 'source "$1"; target_context_parse --engagement "$2"; target_context_resolve require_existing require_flag' _ "$TARGET_LIB" "$SYMLINK"
expect_success 'verify_created canonicaliza y confina el directorio nuevo' verify_created

[ "$COUNT" -eq 17 ]
printf '1..%d\n' "$COUNT"
