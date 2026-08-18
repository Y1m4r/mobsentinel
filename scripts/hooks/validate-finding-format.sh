#!/bin/bash
# Validates that findings in findings-draft.md meet minimum quality standards.
# Supports multiple report formats: H (default) and W.
# Can be run manually or as a hook before Phase 10 verification.
# Exit 0 = all findings valid, Exit 1 = issues found
#
# Usage: ./scripts/hooks/validate-finding-format.sh --engagement <name> [findings.md]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=../lib/target.sh
source "${SCRIPT_DIR}/../lib/target.sh"

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing allow_env
PROJECT="$ENGAGEMENT"

# Accept optional first remaining positional (after --engagement is stripped)
# to specify which file to validate (draft or final)
REPORT_TYPE="${1:-draft}"
if [ "$REPORT_TYPE" = "final" ] || [ "$REPORT_TYPE" = "findings.md" ]; then
    FINDINGS_FILE="${TARGET_ROOT}/reports/findings.md"
else
    FINDINGS_FILE="${TARGET_ROOT}/results/findings-draft.md"
fi
ENGAGEMENT_SPEC="${TARGET_ROOT}/engagement-spec.md"

if [ ! -f "$FINDINGS_FILE" ]; then
    echo "No $(basename "$FINDINGS_FILE") found for project ${PROJECT}. Nothing to validate."
    exit 0
fi

# Detect report format from engagement-spec.md
FORMAT="h"
if [ -f "$ENGAGEMENT_SPEC" ]; then
    detected=$(grep -oP '^\*\*Report Format:\*\*\s*\K\S+' "$ENGAGEMENT_SPEC" 2>/dev/null || true)
    if [ -n "$detected" ]; then
        FORMAT=$(echo "$detected" | tr '[:upper:]' '[:lower:]')
    fi
fi

echo "Format detected: $(echo "$FORMAT" | tr '[:lower:]' '[:upper:]')"
echo ""

ERRORS=0
WARNINGS=0
FINDING_COUNT=0

# ---------------------------------------------------------------------------
# Determine whether we are validating a draft or the final report (needed early)
# ---------------------------------------------------------------------------
IS_FINAL="false"
if [[ "$FINDINGS_FILE" == */findings.md ]]; then
    IS_FINAL="true"
fi

# ---------------------------------------------------------------------------
# Knowledge DB availability check (done once, used by validate_reportability)
# ---------------------------------------------------------------------------
KB_SCRIPT="${FRAMEWORK_ROOT}/scripts/knowledge-db.sh"
KB_DB="${TARGET_ROOT}/data/knowledge.db"
RUNTIME_DB="${TARGET_ROOT}/data/runtime-artifacts.db"
KB_AVAILABLE=false
if [ -f "$KB_SCRIPT" ] && [ -f "$KB_DB" ]; then
    KB_AVAILABLE=true
fi

# ---------------------------------------------------------------------------
# Engagement spec out-of-scope section (loaded once)
# ---------------------------------------------------------------------------
RULES_FILE="${TARGET_ROOT}/scope/rules.md"
OUT_OF_SCOPE_SECTION=""
if [ -f "$RULES_FILE" ]; then
    # Extract everything after "Out-of-scope" or "Out of scope" section header until next header or EOF
    OUT_OF_SCOPE_SECTION=$(awk '/^#.*[Oo]ut[- ][Oo]f[- ][Ss]cope/{found=1; next} found && /^#/{exit} found{print}' "$RULES_FILE")
fi

# ---------------------------------------------------------------------------
# validate_reportability — runs per-finding after format checks
# ---------------------------------------------------------------------------
validate_reportability() {
    local finding_id="$1"
    local block="$2"
    local target_url="$3"
    local severity_val="$4"
    local type_val="$5"
    local finding_num
    finding_num=$(echo "$finding_id" | grep -oP '\d+' || echo "")

    evidence_has_content() {
        local num="$1"
        local evidence_dir="${TARGET_ROOT}/reports/evidence"
        [ -n "$num" ] || return 1
        [ -d "$evidence_dir" ] || return 1
        local evidence_files
        evidence_files=$(ls "${evidence_dir}/finding-${num}-"* 2>/dev/null || true)
        [ -n "$evidence_files" ] || return 1
        while IFS= read -r ev_file; do
            if [ -f "$ev_file" ] && [ "$(wc -c < "$ev_file")" -ge 10 ]; then
                return 0
            fi
        done <<< "$evidence_files"
        return 1
    }

    # -----------------------------------------------------------------------
    # Check 1: Knowledge DB state validation
    # -----------------------------------------------------------------------
    if [ "$KB_AVAILABLE" = false ]; then
        echo "WARN  [${finding_id}]: knowledge.db not found — skipping KB state validation" >&2
        WARNINGS=$((WARNINGS + 1))
    else
        CANDIDATES=$(bash "${KB_SCRIPT}" --engagement "${ENGAGEMENT}" query --candidates --target "${target_url}" --state CONFIRMED 2>/dev/null || true)
        if [ -z "$CANDIDATES" ]; then
            if [ "$IS_FINAL" = true ]; then
                echo "ERROR [${finding_id}]: Finding has no CONFIRMED candidate in knowledge.db for target: ${target_url}" >&2
                ERRORS=$((ERRORS + 1))
            else
                echo "WARN  [${finding_id}]: Finding should be backed by a CONFIRMED candidate in knowledge.db for target: ${target_url}" >&2
                WARNINGS=$((WARNINGS + 1))
            fi
        else
            # -----------------------------------------------------------------------
            # Check 2: Evidence count validation (final report only)
            # -----------------------------------------------------------------------
            if [ "$IS_FINAL" = true ]; then
                # Query evidence count via SQLite directly (knowledge-db.sh query doesn't
                # expose evidence_count, so we use a targeted Python call against the DB)
                FIRST_CANDIDATE_ID=$(echo "$CANDIDATES" | python3 -c "
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        obj = json.loads(line)
        cid = obj.get('candidate_id')
        if cid is not None:
            print(cid)
            break
    except Exception:
        pass
" 2>/dev/null || true)

                if [ -n "$FIRST_CANDIDATE_ID" ]; then
                    if ! EV_COUNT=$(python3 - "${KB_DB}" "${FIRST_CANDIDATE_ID}" <<'PYEOF' 2>/dev/null
import sqlite3, sys
db_path = sys.argv[1]
cid = int(sys.argv[2])
conn = sqlite3.connect(db_path)
row = conn.execute(
    "SELECT COUNT(*) FROM evidence WHERE candidate_id = ?", (cid,)
).fetchone()
print(row[0] if row else 0)
PYEOF
); then
                        EV_COUNT=0
                    fi
                    if [ "${EV_COUNT:-0}" -eq 0 ]; then
                        echo "ERROR [${finding_id}]: Finding has CONFIRMED state but 0 evidence records in knowledge.db" >&2
                        ERRORS=$((ERRORS + 1))
                    fi
                fi

                # -----------------------------------------------------------------------
                # Check 2b: Passed exploitability gate required for final CONFIRMED findings
                # -----------------------------------------------------------------------
                if ! GATE_PASSED_COUNT=$(CANDIDATE_JSON="$CANDIDATES" python3 - "${KB_DB}" <<'PYEOF' 2>/dev/null
import json, os, sqlite3, sys
db_path = sys.argv[1]
raw = os.environ.get("CANDIDATE_JSON", "")
candidate_ids = []
for line in raw.splitlines():
    line = line.strip()
    if not line:
        continue
    try:
        obj = json.loads(line)
    except Exception:
        continue
    cid = obj.get("candidate_id")
    if cid is not None:
        candidate_ids.append(int(cid))
if not candidate_ids:
    print(0)
    raise SystemExit
conn = sqlite3.connect(db_path)
placeholders = ",".join("?" for _ in candidate_ids)
row = conn.execute(
    f"SELECT COUNT(*) FROM exploitability_gates WHERE candidate_id IN ({placeholders}) AND target_state='CONFIRMED' AND passed=1",
    candidate_ids
).fetchone()
print(row[0] if row else 0)
PYEOF
); then
                    GATE_PASSED_COUNT=0
                fi
                if [ "${GATE_PASSED_COUNT:-0}" -eq 0 ]; then
                    echo "ERROR [${finding_id}]: Finding has CONFIRMED backing candidate(s) but none has a passed exploitability gate for CONFIRMED" >&2
                    ERRORS=$((ERRORS + 1))
                fi
            fi
        fi
    fi

    # -----------------------------------------------------------------------
    # Check 3: Engagement spec out-of-scope type check
    # -----------------------------------------------------------------------
    if [ -n "$type_val" ] && [ -n "$OUT_OF_SCOPE_SECTION" ]; then
        # Case-insensitive substring match of the finding type against the out-of-scope section
        if echo "$OUT_OF_SCOPE_SECTION" | grep -qi "$type_val"; then
            echo "WARN  [${finding_id}]: Type '${type_val}' appears in Out-of-scope list in rules.md. Verify this is an in-scope variant." >&2
            WARNINGS=$((WARNINGS + 1))
        fi
    fi

    # -----------------------------------------------------------------------
    # Check 4: Severity vs demonstrated impact (Critical/High)
    # -----------------------------------------------------------------------
    if echo "$severity_val" | grep -qiE '^(Critical|High)$'; then
        # Check Impacto section has content beyond just the header
        impacto_content=$(echo "$block" | grep -A 10 '^### Impacto\b' \
            | grep -v '^### Impacto$' \
            | grep -v '^### \|^## ' \
            | grep -v '^\s*$' \
            | head -1 || true)

        # Check Evidencia section has content beyond just the header
        evidencia_content=$(echo "$block" | grep -A 20 '^### Evidencia\b\|^### Evidence\b' \
            | grep -v '^### Evidencia$\|^### Evidence$' \
            | grep -v '^### \|^## ' \
            | grep -v '^\s*$' \
            | head -1 || true)

        if [ -z "$impacto_content" ] || [ -z "$evidencia_content" ]; then
            echo "WARN  [${finding_id}]: Claims ${severity_val} severity but Impacto/Evidencia sections appear thin — demonstrated impact required" >&2
            WARNINGS=$((WARNINGS + 1))
        fi
    fi

    # -----------------------------------------------------------------------
    # Check 5: Burp request backing for HTTP-based findings
    # -----------------------------------------------------------------------
    # Exception types that don't require request backing
    NON_HTTP_TYPES="subdomain-takeover|dns-zone-transfer|tls-certificate|tls-protocol|missing-header|information-exposure-static|oob-callback|dns-rebinding|hardcoded-secret|insecure-storage|privacy-leak|exported-component|debuggable-build|weak-crypto|keychain-exposure|sharedprefs-exposure|biometric-bypass|component-abuse"
    RUNTIME_BACKED_TYPES="insecure-storage|privacy-leak|exported-component|keychain-exposure|sharedprefs-exposure|biometric-bypass|component-abuse"

    if echo "$target_url" | grep -qiE '^https?://' && [ -n "$type_val" ] && ! echo "$type_val" | grep -qiE "^(${NON_HTTP_TYPES})$"; then
        # This is an HTTP-based finding — check for request backing
        local has_request_backing=false
        local burp_db="${TARGET_ROOT}/data/burp-requests.db"
        local evidence_dir="${TARGET_ROOT}/reports/evidence"

        # Check 1: Does the finding reference a Request ID?
        if echo "$block" | grep -q '\*\*Request ID:\*\*'; then
            local request_id
            request_id=$(echo "$block" | grep -oP '^\*\*Request ID:\*\*\s*\K\d+' | head -1 || true)
            if [ -n "$request_id" ] && [ -f "$burp_db" ]; then
                local id_exists
                id_exists=$(python3 - "${burp_db}" "${request_id}" <<'PYEOF' 2>/dev/null || echo "0"
import sqlite3, sys
db_path = sys.argv[1]
rid = int(sys.argv[2])
conn = sqlite3.connect(db_path)
row = conn.execute(
    "SELECT COUNT(*) FROM requests WHERE request_id = ?", (rid,)
).fetchone()
print(row[0] if row else 0)
PYEOF
)
                if [ "${id_exists:-0}" -eq 0 ]; then
                    if [ "$IS_FINAL" = true ]; then
                        echo "ERROR [${finding_id}]: Finding #${finding_num} references Request ID ${request_id} but it does not exist in burp-requests.db" >&2
                        ERRORS=$((ERRORS + 1))
                    else
                        echo "WARN  [${finding_id}]: Finding #${finding_num} references Request ID ${request_id} but it does not exist in burp-requests.db" >&2
                        WARNINGS=$((WARNINGS + 1))
                    fi
                else
                    has_request_backing=true
                fi
            elif [ -n "$request_id" ] && [ ! -f "$burp_db" ]; then
                # burp-requests.db doesn't exist — accept Request ID but warn on final
                has_request_backing=true
                if [ "$IS_FINAL" = true ]; then
                    echo "WARN  [${finding_id}]: Request ID ${request_id} present but burp-requests.db not available for verification. Consider providing raw evidence as backup." >&2
                    WARNINGS=$((WARNINGS + 1))
                fi
            fi
        fi

        # Check 2: Is there raw evidence in reports/evidence/?
        if [ "$has_request_backing" = false ] && evidence_has_content "$finding_num"; then
            has_request_backing=true
        fi

        if [ "$has_request_backing" = false ]; then
            if [ "$IS_FINAL" = true ]; then
                echo "ERROR [${finding_id}]: Finding is HTTP-based but has no request_id in burp-requests.db and no raw evidence in reports/evidence/" >&2
                ERRORS=$((ERRORS + 1))
            else
                echo "WARN  [${finding_id}]: Finding is HTTP-based but has no request_id in burp-requests.db and no raw evidence in reports/evidence/" >&2
                WARNINGS=$((WARNINGS + 1))
            fi
        fi
    elif [ -n "$type_val" ] && echo "$type_val" | grep -qiE "^(${RUNTIME_BACKED_TYPES})$"; then
        local has_runtime_backing=false
        local trace_id=""
        if echo "$block" | grep -q '\*\*\(Trace ID\|Artifact ID\):\*\*'; then
            trace_id=$(echo "$block" | grep -oP '^\*\*(Trace ID|Artifact ID):\*\*\s*\K\d+' | head -1 || true)
        fi

        if [ -n "$trace_id" ] && [ -f "$RUNTIME_DB" ]; then
            local trace_exists
            trace_exists=$(python3 - "${RUNTIME_DB}" "${trace_id}" <<'PYEOF' 2>/dev/null || echo "0"
import sqlite3, sys
db_path = sys.argv[1]
aid = int(sys.argv[2])
conn = sqlite3.connect(db_path)
row = conn.execute("SELECT COUNT(*) FROM artifacts WHERE artifact_id = ?", (aid,)).fetchone()
print(row[0] if row else 0)
PYEOF
)
            if [ "${trace_exists:-0}" -eq 0 ]; then
                if [ "$IS_FINAL" = true ]; then
                    echo "ERROR [${finding_id}]: References Trace/Artifact ID ${trace_id} but it does not exist in runtime-artifacts.db" >&2
                    ERRORS=$((ERRORS + 1))
                else
                    echo "WARN  [${finding_id}]: References Trace/Artifact ID ${trace_id} but it does not exist in runtime-artifacts.db" >&2
                    WARNINGS=$((WARNINGS + 1))
                fi
            else
                has_runtime_backing=true
            fi
        elif [ -n "$trace_id" ] && [ ! -f "$RUNTIME_DB" ]; then
            has_runtime_backing=true
            if [ "$IS_FINAL" = true ]; then
                echo "WARN  [${finding_id}]: Trace/Artifact ID ${trace_id} present but runtime-artifacts.db not available for verification. Consider raw evidence as backup." >&2
                WARNINGS=$((WARNINGS + 1))
            fi
        fi

        if [ "$has_runtime_backing" = false ] && evidence_has_content "$finding_num"; then
            has_runtime_backing=true
        fi

        if [ "$has_runtime_backing" = false ]; then
            if [ "$IS_FINAL" = true ]; then
                echo "ERROR [${finding_id}]: Runtime/storage/component finding lacks verified Trace/Artifact ID and has no non-empty raw evidence" >&2
                ERRORS=$((ERRORS + 1))
            else
                echo "WARN  [${finding_id}]: Runtime/storage/component finding lacks verified Trace/Artifact ID and has no non-empty raw evidence" >&2
                WARNINGS=$((WARNINGS + 1))
            fi
        fi
    fi
}

# ---------------------------------------------------------------------------
# Format H validation
# ---------------------------------------------------------------------------
validate_format_h() {
    while IFS= read -r line_num; do
        FINDING_COUNT=$((FINDING_COUNT + 1))
        finding_line=$(sed -n "${line_num}p" "$FINDINGS_FILE")
        finding_id=$(echo "$finding_line" | grep -oP '#\d+' || echo "#?")

        # Check required fields in the next 60 lines after the finding header
        end_line=$((line_num + 60))
        block=$(sed -n "${line_num},${end_line}p" "$FINDINGS_FILE")

        # BLOCKING: Must have severity
        if ! echo "$block" | grep -q '\*\*Severidad:\*\*\|Severity:'; then
            echo "ERROR [${finding_id}]: Missing **Severidad:** field" >&2
            ERRORS=$((ERRORS + 1))
        fi

        # BLOCKING: Must have target URL
        if ! echo "$block" | grep -q '\*\*Target:\*\*'; then
            echo "ERROR [${finding_id}]: Missing **Target:** field" >&2
            ERRORS=$((ERRORS + 1))
        fi

        # BLOCKING: Must have evidence section
        if ! echo "$block" | grep -q '### Evidencia\|### Evidence'; then
            echo "ERROR [${finding_id}]: Missing ### Evidencia section (no PoC)" >&2
            ERRORS=$((ERRORS + 1))
        fi

        # BLOCKING: Must have details or steps to reproduce (backward compat)
        if ! echo "$block" | grep -q '### Detalles\|### Pasos para reproducir\|### Steps to Reproduce'; then
            echo "ERROR [${finding_id}]: Missing ### Detalles (or ### Pasos para reproducir)" >&2
            ERRORS=$((ERRORS + 1))
        fi

        # WARNING: Should have CVSS
        if ! echo "$block" | grep -q 'CVSS'; then
            echo "WARN  [${finding_id}]: Missing CVSS Score" >&2
            WARNINGS=$((WARNINGS + 1))
        fi

        # WARNING: Should have Checklist cross-reference
        if ! echo "$block" | grep -q '\*\*Checklist:\*\*'; then
            echo "WARN  [${finding_id}]: Missing **Checklist:** cross-reference (e.g., **Checklist:** INP-06)" >&2
            WARNINGS=$((WARNINGS + 1))
        fi

        # -----------------------------------------------------------------------
        # Reportability gate — extract fields for the reportability checks
        # -----------------------------------------------------------------------
        severity_val=$(echo "$block" | grep -oP '^\*\*Severidad:\*\*\s*\K\S+' | head -1 || true)
        target_url=$(echo "$block" | grep -oP '^\*\*Target:\*\*\s*\K\S+' | head -1 || true)
        type_val=$(echo "$block" | grep -oP '^\*\*Type:\*\*\s*\K.+' | head -1 | tr -d '[:space:]' || true)

        validate_reportability "$finding_id" "$block" "$target_url" "$severity_val" "$type_val"

    done < <(grep -n '^## Finding #' "$FINDINGS_FILE" | cut -d: -f1)
}

# ---------------------------------------------------------------------------
# Format W validation
# ---------------------------------------------------------------------------
validate_format_w() {
    # Collect all finding header line numbers
    local finding_lines=()
    while IFS= read -r ln; do
        finding_lines+=("$ln")
    done < <(grep -n '^## [A-Z]\+_[0-9]' "$FINDINGS_FILE" | cut -d: -f1)

    local total_lines
    total_lines=$(wc -l < "$FINDINGS_FILE")

    for i in "${!finding_lines[@]}"; do
        FINDING_COUNT=$((FINDING_COUNT + 1))
        local line_num="${finding_lines[$i]}"
        local finding_line
        finding_line=$(sed -n "${line_num}p" "$FINDINGS_FILE")
        local finding_id
        finding_id=$(echo "$finding_line" | grep -oP '## \K[A-Z]+_[0-9]+' || echo "?")

        # Determine end of this finding block (next finding header or EOF)
        local end_line
        if [ $((i + 1)) -lt ${#finding_lines[@]} ]; then
            end_line=$(( ${finding_lines[$((i + 1))]} - 1 ))
        else
            end_line=$total_lines
        fi

        local block
        block=$(sed -n "${line_num},${end_line}p" "$FINDINGS_FILE")

        # BLOCKING: Required fields
        local required_fields=(
            '**Activo de información:**|\*\*Activo de información:\*\*'
            '**CVSS 4.0:**|\*\*CVSS 4\.0:\*\*'
            '### Descripción'
            '### Reproducción'
            '### Impacto'
            '### Probabilidad'
            '### Complejidad'
            '### Severidad general'
            '### Requisitos previos'
            '### Recomendaciones'
            '### Evidencia'
        )
        local required_labels=(
            '**Activo de información:**'
            '**CVSS 4.0:**'
            '### Descripción'
            '### Reproducción'
            '### Impacto'
            '### Probabilidad'
            '### Complejidad'
            '### Severidad general'
            '### Requisitos previos'
            '### Recomendaciones'
            '### Evidencia'
        )

        for j in "${!required_fields[@]}"; do
            local pattern="${required_fields[$j]}"
            if ! echo "$block" | grep -qE "$pattern"; then
                echo "ERROR [${finding_id}]: Missing ${required_labels[$j]}" >&2
                ERRORS=$((ERRORS + 1))
            fi
        done

        # WARNING: Title should start with "Falta de"
        local title_part
        title_part=$(echo "$finding_line" | sed 's/^## [A-Z_0-9]* — //' | sed 's/^## [A-Z_0-9]* //')
        if ! echo "$title_part" | grep -q '^Falta de'; then
            echo "WARN  [${finding_id}]: Title does not start with 'Falta de'" >&2
            WARNINGS=$((WARNINGS + 1))
        fi

        # WARNING: Minimum 3 evidence items per finding
        # Count lines starting with "- " or numbered list items within the Evidencia sub-section
        local evidence_section
        evidence_section=$(echo "$block" | sed -n '/^### Evidencia/,/^### /p' | head -n -1)
        if [ -z "$evidence_section" ]; then
            # If Evidencia is the last section, grab until end of block
            evidence_section=$(echo "$block" | sed -n '/^### Evidencia/,$p')
        fi
        local evidence_count
        evidence_count=$(echo "$evidence_section" | grep -cE '^\s*[-*]\s|^\s*[0-9]+\.\s|!\[' || true)
        if [ "$evidence_count" -lt 3 ]; then
            echo "WARN  [${finding_id}]: Fewer than 3 evidence items (found ${evidence_count})" >&2
            WARNINGS=$((WARNINGS + 1))
        fi

        # -----------------------------------------------------------------------
        # Reportability gate — extract fields for the reportability checks
        # -----------------------------------------------------------------------
        local severity_val
        severity_val=$(echo "$block" | grep -oP '^\*\*CVSS 4\.0:\*\*\s*\K[0-9.]+' | head -1 || true)
        # Map CVSS score to severity label for reportability checks
        local severity_label=""
        if [ -n "$severity_val" ]; then
            local cvss_int
            cvss_int=$(echo "$severity_val" | cut -d. -f1)
            if [ "$cvss_int" -ge 9 ]; then severity_label="Critical"
            elif [ "$cvss_int" -ge 7 ]; then severity_label="High"
            elif [ "$cvss_int" -ge 4 ]; then severity_label="Medium"
            else severity_label="Low"; fi
        fi
        local target_url
        target_url=$(echo "$block" | grep -oP '^\*\*Activo de información:\*\*\s*\K\S+' | head -1 || true)
        local type_val
        type_val=$(echo "$block" | grep -oP '^\*\*Type:\*\*\s*\K.+' | head -1 | tr -d '[:space:]' || true)

        validate_reportability "$finding_id" "$block" "$target_url" "$severity_label" "$type_val"

    done

    # WARNING: Report-level conclusion sections at end of file
    local conclusion_sections=('### Lógica del negocio' '### Nivel de riesgo' '### Riesgos' '### Conclusiones')
    for section in "${conclusion_sections[@]}"; do
        if ! grep -q "^${section}" "$FINDINGS_FILE"; then
            echo "WARN  [report]: Missing conclusion section: ${section}" >&2
            WARNINGS=$((WARNINGS + 1))
        fi
    done
}

# ---------------------------------------------------------------------------
# State validation (runs after format validation, for both formats)
# ---------------------------------------------------------------------------
# Valid states (Estado:/State: field on a finding)
VALID_STATES="HYPOTHESIS|REPRODUCED|PARTIAL|REJECTED|OBSERVATION|CONFIRMED"
# States allowed in the final report without a warning
FINAL_OK_STATES="CONFIRMED"
# States that trigger a warning (not block) in finals
FINAL_WARN_STATES="OBSERVATION|REPRODUCED"

validate_state() {
    local target_file="$1"   # path to the file being validated
    local is_final="$2"      # "true" if this is findings.md (final), "false" for draft

    # Collect finding header line numbers — support both Format H and Format W headers
    local finding_lines=()
    while IFS= read -r ln; do
        finding_lines+=("$ln")
    done < <(grep -nE '^## (Finding #|[A-Z]+_[0-9])' "$target_file" | cut -d: -f1)

    [ ${#finding_lines[@]} -eq 0 ] && return

    local total_lines
    total_lines=$(wc -l < "$target_file")

    for i in "${!finding_lines[@]}"; do
        local line_num="${finding_lines[$i]}"
        local finding_line
        finding_line=$(sed -n "${line_num}p" "$target_file")

        # Extract finding ID (works for both ## Finding #N and ## CAT_001 — Title)
        local finding_id
        finding_id=$(echo "$finding_line" | grep -oP '(Finding #\d+|[A-Z]+_[0-9]+)' || echo "?")

        # Determine end of this finding block
        local end_line
        if [ $((i + 1)) -lt ${#finding_lines[@]} ]; then
            end_line=$(( ${finding_lines[$((i + 1))]} - 1 ))
        else
            end_line=$total_lines
        fi

        local block
        block=$(sed -n "${line_num},${end_line}p" "$target_file")

        # Extract state value from **Estado:** or **State:** field
        local state
        state=$(echo "$block" | grep -oP '^\*\*(Estado|State):\*\*\s*\K\S+' | head -1 || true)

        # 1. Every finding MUST have a state field
        if [ -z "$state" ]; then
            if [ "$is_final" = "true" ]; then
                echo "ERROR [${finding_id}]: Missing **Estado:** (or **State:**) field" >&2
                ERRORS=$((ERRORS + 1))
            else
                echo "WARN  [${finding_id}]: Missing **Estado:** (or **State:**) field" >&2
                WARNINGS=$((WARNINGS + 1))
            fi
            continue
        fi

        # 2. State must be one of the valid values
        if ! echo "$state" | grep -qE "^(${VALID_STATES})$"; then
            echo "ERROR [${finding_id}]: Invalid state '${state}'. Valid: HYPOTHESIS, REPRODUCED, PARTIAL, REJECTED, OBSERVATION, CONFIRMED" >&2
            ERRORS=$((ERRORS + 1))
            continue
        fi

        if [ "$is_final" = "true" ]; then
            # 3a. Final report: only CONFIRMED should be present
            if ! echo "$state" | grep -qE "^(${FINAL_OK_STATES})$"; then
                if echo "$state" | grep -qE "^(${FINAL_WARN_STATES})$"; then
                    echo "WARN  [${finding_id}]: State '${state}' in final report — only CONFIRMED findings should be in findings.md" >&2
                    WARNINGS=$((WARNINGS + 1))
                else
                    echo "ERROR [${finding_id}]: State '${state}' is not allowed in the final report (findings.md). Only CONFIRMED findings may appear here." >&2
                    ERRORS=$((ERRORS + 1))
                fi
            fi

            # 3b. CONFIRMED findings MUST have a non-empty Evidencia section
            if [ "$state" = "CONFIRMED" ]; then
                local evidence_content
                # Match either **Evidencia:** inline field or ### Evidencia section
                evidence_content=$(echo "$block" | grep -A 20 '\*\*Evidencia:\*\*\|^### Evidencia\b' \
                    | grep -v '^\*\*Evidencia:\*\*$\|^### Evidencia$' \
                    | grep -v '^### \|^## ' \
                    | grep -v '^\s*$' \
                    | head -1 || true)
                if [ -z "$evidence_content" ]; then
                    echo "ERROR [${finding_id}]: State is CONFIRMED but **Evidencia:** / ### Evidencia section is empty or missing" >&2
                    ERRORS=$((ERRORS + 1))
                fi
            fi

        else
            # 3c. Draft: any state is acceptable — warn if HYPOTHESIS findings still present
            if [ "$state" = "HYPOTHESIS" ]; then
                echo "WARN  [${finding_id}]: State is still HYPOTHESIS — consider advancing to REPRODUCED or CONFIRMED before final report" >&2
                WARNINGS=$((WARNINGS + 1))
            fi
        fi
    done
}

# ---------------------------------------------------------------------------
# Run the appropriate validator
# ---------------------------------------------------------------------------
case "$FORMAT" in
    h)
        validate_format_h
        ;;
    w)
        validate_format_w
        ;;
    *)
        echo "ERROR: Unknown report format '${FORMAT}'. Supported: H, W." >&2
        exit 2
        ;;
esac

echo ""
echo "--- State Validation ---"
validate_state "$FINDINGS_FILE" "$IS_FINAL"

echo ""
echo "=================================="
if [ "$IS_FINAL" = true ]; then
    echo "Finding Reportability Gate Results (FINAL)"
else
    echo "Finding Format Validation Results (DRAFT)"
fi
echo "  Format: $(echo "$FORMAT" | tr '[:lower:]' '[:upper:]')"
echo "  Findings checked: ${FINDING_COUNT}"
echo "  Errors (blocking): ${ERRORS}"
echo "  Warnings: ${WARNINGS}"
echo "=================================="

if [ $ERRORS -gt 0 ]; then
    echo "FAILED: ${ERRORS} blocking issue(s) found (missing required fields or reportability gates)." >&2
    exit 1
fi

if [ $WARNINGS -gt 0 ]; then
    echo "PASSED with warnings: ${WARNINGS} finding(s) have non-blocking issues."
    exit 0
fi

echo "PASSED: All findings meet quality standards."
exit 0
