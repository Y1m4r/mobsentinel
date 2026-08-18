#!/bin/bash
# validate-phase-output.sh — Mobile single-target phase output validation

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=../lib/target.sh
source "${SCRIPT_DIR}/../lib/target.sh"

ERRORS=0
WARNINGS=0

log_error() { echo "ERROR: $1" >&2; ERRORS=$((ERRORS + 1)); }
log_warn() { echo "WARN:  $1" >&2; WARNINGS=$((WARNINGS + 1)); }
log_ok() { echo "OK:    $1" >&2; }

require_file() {
    local rel="$1"
    local full="${TARGET_ROOT}/results/${rel}"
    local min_lines="${2:-1}"
    if [ ! -f "$full" ]; then
        log_error "Required file missing: results/${rel}"
        return
    fi
    local lines
    lines=$(wc -l < "$full" 2>/dev/null || echo 0)
    if [ "$lines" -lt "$min_lines" ]; then
        log_error "results/${rel} has ${lines} lines (minimum ${min_lines})"
        return
    fi
    log_ok "results/${rel} (${lines} lines)"
}

require_json() {
    local rel="$1"
    local full="${TARGET_ROOT}/results/${rel}"
    if [ ! -f "$full" ]; then
        log_error "Required JSON missing: results/${rel}"
        return
    fi
    if ! jq empty "$full" >/dev/null 2>&1; then
        log_error "results/${rel} is not valid JSON"
        return
    fi
    log_ok "results/${rel} is valid JSON"
}

run_validator() {
    local script="$1"
    shift
    if ! "${FRAMEWORK_ROOT}/${script}" "$@" 2>&1; then
        log_error "Validator ${script} failed"
    fi
}

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing allow_env

# Phase 1
if find "${TARGET_ROOT}/results/01-recon" -mmin -10 -type f 2>/dev/null | grep -q .; then
    echo "--- Validating Phase 1 (Recon) ---" >&2
    require_file "01-recon/package-info.txt" 1
    require_file "01-recon/permissions.txt" 1
    require_file "01-recon/app-architecture.md" 1
fi

# Phase 2
if find "${TARGET_ROOT}/results/02-static" -mmin -10 -type f 2>/dev/null | grep -q .; then
    echo "--- Validating Phase 2 (Static) ---" >&2
    require_file "02-static/mobsf-summary.md" 1
fi

# Phase 3
if find "${TARGET_ROOT}/results/03-dynamic" -mmin -10 -type f 2>/dev/null | grep -q .; then
    echo "--- Validating Phase 3 (Dynamic) ---" >&2
    require_file "03-dynamic/data-storage-findings.md" 1
fi

# Phase 4
if find "${TARGET_ROOT}/results/04-network" -mmin -10 -type f 2>/dev/null | grep -q .; then
    echo "--- Validating Phase 4 (Network) ---" >&2
    require_file "04-network/traffic-findings.md" 1
    require_file "04-network/api-endpoints.txt" 0
fi

# Phase 7 gate
if find "${TARGET_ROOT}/results/07-input-backend" -mmin -10 -type f 2>/dev/null | grep -q .; then
    echo "--- Validating Phase 7 (Input/Backend) ---" >&2
    if [ ! -f "${TARGET_ROOT}/results/attack-plan.json" ]; then
        log_error "attack-plan.json missing — Phase 7 is BLOCKED. Generate it first."
    else
        if [ -x "${FRAMEWORK_ROOT}/scripts/generate-attack-plan.sh" ]; then
            if ! "${FRAMEWORK_ROOT}/scripts/generate-attack-plan.sh" --engagement "$ENGAGEMENT" --validate >/tmp/mobile-attack-plan.log 2>&1; then
                log_error "attack-plan.json failed validation: $(tr '\n' ' ' < /tmp/mobile-attack-plan.log)"
            else
                log_ok "attack-plan.json (full schema validated)"
            fi
        else
            log_warn "scripts/generate-attack-plan.sh not found yet; attack-plan schema validation skipped"
        fi
    fi

    require_json "target-intelligence.json"
    if [ -f "${TARGET_ROOT}/results/target-intelligence.json" ]; then
        HOST_COUNT=$(jq '.hosts | length' "${TARGET_ROOT}/results/target-intelligence.json" 2>/dev/null || echo 0)
        ENDPOINT_COUNT=$(jq '[.hosts[].endpoints // [] | length] | add // 0' "${TARGET_ROOT}/results/target-intelligence.json" 2>/dev/null || echo 0)
        if [ "$HOST_COUNT" -eq 0 ] || [ "$ENDPOINT_COUNT" -eq 0 ]; then
            log_error "target-intelligence.json is incomplete (hosts=${HOST_COUNT}, endpoints=${ENDPOINT_COUNT})"
        else
            log_ok "target-intelligence.json: ${HOST_COUNT} hosts, ${ENDPOINT_COUNT} endpoints"
        fi
    fi

    require_json "attack-surface-priority.json"

    if [ -f "${TARGET_ROOT}/results/context-model.json" ] && jq empty "${TARGET_ROOT}/results/context-model.json" >/dev/null 2>&1; then
        FLOW_COUNT=$(jq '[.flows[]? | select(.detected == true)] | length' "${TARGET_ROOT}/results/context-model.json" 2>/dev/null || echo 0)
        if [ "$FLOW_COUNT" -eq 0 ]; then
            log_warn "context-model.json has no detected flows"
        else
            log_ok "context-model.json: ${FLOW_COUNT} detected flows"
        fi
    else
        log_warn "context-model.json missing or invalid. Deep testing will lack business context."
    fi

    if [ -f "${TARGET_ROOT}/data/burp-requests.db" ]; then
        REQ_COUNT=$(sqlite3 "${TARGET_ROOT}/data/burp-requests.db" "SELECT COUNT(*) FROM requests WHERE is_static=0 AND is_duplicate=0;" 2>/dev/null || echo 0)
        if [ "$REQ_COUNT" -eq 0 ]; then
            log_warn "burp-requests.db exists but has no useful requests"
        else
            log_ok "burp-requests.db: ${REQ_COUNT} useful requests indexed"
        fi
    else
        log_warn "burp-requests.db not found. Burp triage unavailable."
    fi

    if [ -f "${TARGET_ROOT}/data/runtime-artifacts.db" ]; then
        ART_COUNT=$(sqlite3 "${TARGET_ROOT}/data/runtime-artifacts.db" "SELECT COUNT(*) FROM artifacts WHERE is_duplicate=0 AND triage_status != 'DISCARDED';" 2>/dev/null || echo 0)
        if [ "$ART_COUNT" -eq 0 ]; then
            log_warn "runtime-artifacts.db exists but has no useful artifacts"
        else
            log_ok "runtime-artifacts.db: ${ART_COUNT} useful artifacts indexed"
        fi
    else
        log_warn "runtime-artifacts.db not found. Runtime triage unavailable."
    fi
fi

# Phase 8
if find "${TARGET_ROOT}/results/08-auth" -mmin -10 -type f 2>/dev/null | grep -q .; then
    echo "--- Validating Phase 8 (Auth) ---" >&2
    require_file "08-auth/auth-flows.md" 1
fi

# Phase 9
if find "${TARGET_ROOT}/results/09-business-logic" -mmin -10 -type f 2>/dev/null | grep -q .; then
    echo "--- Validating Phase 9 (Business Logic) ---" >&2
    require_file "09-business-logic/flow-maps.md" 1
    require_file "09-business-logic/hypotheses.md" 1
fi

# Phase 10 draft
if [ -f "${TARGET_ROOT}/results/findings-draft.md" ] && \
   find "${TARGET_ROOT}/results/findings-draft.md" -mmin -10 2>/dev/null | grep -q . && \
   grep -qE '^## ' "${TARGET_ROOT}/results/findings-draft.md"; then
    echo "--- Validating Phase 10 (Findings Draft) ---" >&2
    run_validator "scripts/hooks/validate-finding-format.sh" --engagement "$ENGAGEMENT"
    if [ -f "${TARGET_ROOT}/results/attack-plan.json" ]; then
        UNCLOSED=$(jq '[.hypotheses[]? | select(.status == "PENDING" or .status == "TESTING")] | length' "${TARGET_ROOT}/results/attack-plan.json" 2>/dev/null || echo 0)
        if [ "$UNCLOSED" -gt 0 ]; then
            log_error "Phase 10: ${UNCLOSED} hypotheses still PENDING or TESTING"
        else
            log_ok "attack-plan.json hypothesis closure check passed"
        fi
    fi
fi

# Phase 10 final
if [ -f "${TARGET_ROOT}/reports/findings.md" ] && \
   find "${TARGET_ROOT}/reports/findings.md" -mmin -10 2>/dev/null | grep -q . && \
   grep -qE '^## ' "${TARGET_ROOT}/reports/findings.md"; then
    echo "--- Validating Phase 10 (Final Findings) ---" >&2
    run_validator "scripts/hooks/validate-finding-format.sh" --engagement "$ENGAGEMENT" "findings.md"
    if [ -x "${FRAMEWORK_ROOT}/scripts/knowledge-db.sh" ] && [ -f "${TARGET_ROOT}/data/knowledge.db" ]; then
        if "${FRAMEWORK_ROOT}/scripts/knowledge-db.sh" --engagement "$ENGAGEMENT" learnings auto-extract >/tmp/mobile-learnings-autoextract.log 2>&1; then
            log_ok "knowledge.db tactical learnings auto-extracted"
        else
            log_warn "knowledge.db learnings auto-extract failed: $(tr '\n' ' ' < /tmp/mobile-learnings-autoextract.log)"
        fi
    fi
fi

# Coverage
if [ -f "${TARGET_ROOT}/results/checklist-tracker.json" ]; then
    run_validator "scripts/hooks/validate-checklist-coverage.sh" --engagement "$ENGAGEMENT"
fi

if [ "$ERRORS" -gt 0 ]; then
    echo "" >&2
    echo "========================================" >&2
    echo "PHASE OUTPUT VALIDATION FAILED" >&2
    echo "  Errors: ${ERRORS}" >&2
    echo "  Warnings: ${WARNINGS}" >&2
    echo "========================================" >&2
    exit 1
fi

if [ "$WARNINGS" -gt 0 ]; then
    echo "Phase validation passed with ${WARNINGS} warning(s)." >&2
fi

exit 0
