#!/usr/bin/env bash
# Los filtros jq usan variables jq ($value), no variables del shell.
# shellcheck disable=SC2016
set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
FRAMEWORK_ROOT="$(cd "${TEST_DIR}/.." && pwd -P)"
ENGAGEMENT_A="integration-a-$$"
ENGAGEMENT_B="integration-b-$$"
ROOT_A="${FRAMEWORK_ROOT}/targets/${ENGAGEMENT_A}"
ROOT_B="${FRAMEWORK_ROOT}/targets/${ENGAGEMENT_B}"
COUNT=0

cleanup_files() {
    rm -rf -- "$ROOT_A" "$ROOT_B"
}
on_exit() {
    local status=$?
    cleanup_files
    exit "$status"
}
trap on_exit EXIT
cleanup_files

pass() {
    COUNT=$((COUNT + 1))
    printf 'ok %d - %s\n' "$COUNT" "$1"
}

check() {
    local description="$1"
    shift
    if "$@"; then
        pass "$description"
    else
        printf 'not ok %d - %s\n' "$((COUNT + 1))" "$description" >&2
        exit 1
    fi
}

json_valid() { jq empty "$1" >/dev/null 2>&1; }
all_derived_json_valid() {
    local file
    for file in target-intelligence.json attack-surface-priority.json context-model.json attack-plan.json; do
        jq empty "${ROOT_A}/results/${file}" >/dev/null 2>&1 || return 1
    done
}
knowledge_schema_valid() {
    sqlite3 "${ROOT_A}/data/knowledge.db" ".tables" | grep -q 'candidate_findings'
}
roots_are_distinct() { [ "$(realpath -e "$ROOT_A")" != "$(realpath -e "$ROOT_B")" ]; }
root_layout_clean() {
    local flat
    for flat in results reports data scope target; do
        [ ! -e "${FRAMEWORK_ROOT}/${flat}" ] || return 1
    done
}

check 'inicializa engagement A' "${FRAMEWORK_ROOT}/scripts/init-target.sh" --engagement "$ENGAGEMENT_A"
check 'inicializa engagement B' "${FRAMEWORK_ROOT}/scripts/init-target.sh" --engagement "$ENGAGEMENT_B"
check 'crea scope de A' test -f "${ROOT_A}/scope/target-info.md"
check 'crea target de A' test -d "${ROOT_A}/target"
check 'crea results de A' test -d "${ROOT_A}/results/09-business-logic"
check 'crea reports/evidence de A' test -d "${ROOT_A}/reports/evidence"
check 'crea knowledge.db de A' test -f "${ROOT_A}/data/knowledge.db"
check 'crea checklist de A' test -f "${ROOT_A}/results/checklist-tracker.json"
check 'crea knowledge.db de B' test -f "${ROOT_B}/data/knowledge.db"
check 'crea checklist de B' test -f "${ROOT_B}/results/checklist-tracker.json"
check 'metadata identifica A' jq -e --arg value "$ENGAGEMENT_A" '.engagement == $value' "${ROOT_A}/data/project-meta.json"
check 'metadata identifica B' jq -e --arg value "$ENGAGEMENT_B" '.engagement == $value' "${ROOT_B}/data/project-meta.json"
check 'knowledge.db contiene el esquema esperado' knowledge_schema_valid
check 'checklist es JSON válido' json_valid "${ROOT_A}/results/checklist-tracker.json"
check 'los cuatro JSON derivados son válidos' all_derived_json_valid
check 'las raíces de engagements son distintas' roots_are_distinct

printf 'solo-a\n' > "${ROOT_A}/results/01-recon/isolation-sentinel.txt"
check 'un artefacto escrito en A existe en A' grep -q solo-a "${ROOT_A}/results/01-recon/isolation-sentinel.txt"
check 'el artefacto de A no aparece en B' test ! -e "${ROOT_B}/results/01-recon/isolation-sentinel.txt"

printf 'scope-preserved\n' >> "${ROOT_A}/scope/target-info.md"
printf 'evidence-preserved\n' > "${ROOT_A}/reports/evidence/sentinel.txt"
printf 'target-preserved\n' > "${ROOT_A}/target/sentinel.txt"
printf 'poc-preserved\n' > "${ROOT_A}/poc/sentinel.txt"
printf 'frida-preserved\n' > "${ROOT_A}/frida-scripts/sentinel.js"
printf '{"sentinel":true}\n' > "${ROOT_A}/results/target-intelligence.json"
DB_HASH_BEFORE="$(sha256sum "${ROOT_A}/data/knowledge.db" | cut -d' ' -f1)"

check '--force completa correctamente' "${FRAMEWORK_ROOT}/scripts/init-target.sh" --engagement "$ENGAGEMENT_A" --force
check '--force preserva scope' grep -q scope-preserved "${ROOT_A}/scope/target-info.md"
check '--force preserva evidencia' grep -q evidence-preserved "${ROOT_A}/reports/evidence/sentinel.txt"
check '--force preserva target' grep -q target-preserved "${ROOT_A}/target/sentinel.txt"
check '--force preserva poc' grep -q poc-preserved "${ROOT_A}/poc/sentinel.txt"
check '--force preserva scripts Frida del engagement' grep -q frida-preserved "${ROOT_A}/frida-scripts/sentinel.js"
check '--force preserva knowledge.db' test "$DB_HASH_BEFORE" = "$(sha256sum "${ROOT_A}/data/knowledge.db" | cut -d' ' -f1)"
check '--force regenera estado derivado' jq -e '.hosts == {} and (has("sentinel") | not)' "${ROOT_A}/results/target-intelligence.json"

check 'inicializa runtime DB solo en A' "${FRAMEWORK_ROOT}/scripts/runtime-sync.sh" --engagement "$ENGAGEMENT_A" --init
check 'runtime DB existe en A' test -f "${ROOT_A}/data/runtime-artifacts.db"
check 'runtime DB no aparece en B' test ! -e "${ROOT_B}/data/runtime-artifacts.db"
check 'inicializa Burp DB solo en B' "${FRAMEWORK_ROOT}/scripts/burp-sync.sh" --engagement "$ENGAGEMENT_B" --init
check 'Burp DB existe en B' test -f "${ROOT_B}/data/burp-requests.db"
check 'Burp DB no aparece en A' test ! -e "${ROOT_A}/data/burp-requests.db"
check 'no crea layouts planos en la raíz' root_layout_clean

[ "$COUNT" -eq 33 ]
printf '1..%d\n' "$COUNT"
