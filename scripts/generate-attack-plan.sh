#!/bin/bash
# generate-attack-plan.sh — Generate mobile attack plan skeleton after recon fusion

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

FORCE=false
VALIDATE=false

log_info() { echo "INFO:  $1" >&2; }
log_warn() { echo "WARN:  $1" >&2; }
log_error() { echo "ERROR: $1" >&2; }
log_ok() { echo "OK:    $1" >&2; }

usage() {
    cat >&2 <<'EOF'
Usage: ./scripts/generate-attack-plan.sh --engagement <name> [--force] [--validate]
EOF
    exit 1
}

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing require_flag

while [[ $# -gt 0 ]]; do
    case "$1" in
        --force) FORCE=true; shift ;;
        --validate) VALIDATE=true; shift ;;
        -h|--help) usage ;;
        -*|*) log_error "Unknown arg: $1"; exit 1 ;;
    esac
done

ATTACK_PLAN="${TARGET_ROOT}/results/attack-plan.json"
INTEL_FILE="${TARGET_ROOT}/results/target-intelligence.json"
SPEC_FILE="${TARGET_ROOT}/engagement-spec.md"

if [ "$VALIDATE" = true ]; then
    ERRORS=0
    [ -f "$ATTACK_PLAN" ] || { log_error "attack-plan.json does not exist"; exit 1; }
    jq empty "$ATTACK_PLAN" >/dev/null 2>&1 || { log_error "attack-plan.json is not valid JSON"; exit 1; }
    HYPOTHESIS_COUNT=$(jq '.hypotheses | length' "$ATTACK_PLAN")
    [ "$HYPOTHESIS_COUNT" -ge 3 ] || { log_error "Minimum 3 hypotheses required"; ERRORS=$((ERRORS + 1)); }
    REQUIRED_FIELDS='["id","title","category","target","why_likely","required_artifacts","cheapest_validation","stop_conditions","engagement_relevance","checklist_items","assigned_phase","status"]'
    INVALID_HYPOTHESES=$(jq --argjson req "$REQUIRED_FIELDS" '.hypotheses | to_entries[] | select((($req - (.value | keys)) | length) > 0) | {id: .value.id, missing: ($req - (.value | keys))}' "$ATTACK_PLAN" 2>/dev/null)
    [ -z "$INVALID_HYPOTHESES" ] || { log_error "Hypotheses with missing fields:"; echo "$INVALID_HYPOTHESES" | jq -c '.' >&2; ERRORS=$((ERRORS + 1)); }
    BAD_STATUSES=$(jq --argjson valid '["PENDING","TESTING","VALIDATED","INVALIDATED"]' '.hypotheses[] | select(.status as $s | $valid | index($s) | not) | {id, status}' "$ATTACK_PLAN" 2>/dev/null)
    [ -z "$BAD_STATUSES" ] || { log_error "Hypotheses with invalid status"; echo "$BAD_STATUSES" | jq -c '.' >&2; ERRORS=$((ERRORS + 1)); }
    BAD_FITS=$(jq --argjson valid '["high","medium","low"]' '.hypotheses[] | select(.engagement_relevance as $s | $valid | index($s) | not) | {id, engagement_relevance}' "$ATTACK_PLAN" 2>/dev/null)
    [ -z "$BAD_FITS" ] || { log_error "Hypotheses with invalid engagement_relevance"; echo "$BAD_FITS" | jq -c '.' >&2; ERRORS=$((ERRORS + 1)); }
    BAD_PHASES=$(jq '.hypotheses[] | select(.assigned_phase < 7 or .assigned_phase > 9) | {id, assigned_phase}' "$ATTACK_PLAN" 2>/dev/null)
    [ -z "$BAD_PHASES" ] || { log_error "Hypotheses with invalid assigned_phase"; echo "$BAD_PHASES" | jq -c '.' >&2; ERRORS=$((ERRORS + 1)); }
    BAD_OPTIONAL=$(jq '.hypotheses[] | ((if .candidate_request_queries != null and (.candidate_request_queries | type) != "array" then {id,field:"candidate_request_queries"} else empty end),(if .required_request_shape != null and (.required_request_shape | type) != "object" then {id,field:"required_request_shape"} else empty end),(if .candidate_request_ids != null and (.candidate_request_ids | type) != "array" then {id,field:"candidate_request_ids"} else empty end),(if .best_request_id != null and (.best_request_id | type) != "number" then {id,field:"best_request_id"} else empty end),(if .candidate_trace_queries != null and (.candidate_trace_queries | type) != "array" then {id,field:"candidate_trace_queries"} else empty end),(if .required_trace_shape != null and (.required_trace_shape | type) != "object" then {id,field:"required_trace_shape"} else empty end),(if .candidate_artifact_ids != null and (.candidate_artifact_ids | type) != "array" then {id,field:"candidate_artifact_ids"} else empty end),(if .best_trace_id != null and (.best_trace_id | type) != "number" then {id,field:"best_trace_id"} else empty end))' "$ATTACK_PLAN" 2>/dev/null)
    [ -z "$BAD_OPTIONAL" ] || { log_error "Hypotheses with malformed optional fields"; echo "$BAD_OPTIONAL" | jq -c '.' >&2; ERRORS=$((ERRORS + 1)); }
    if [ "$ERRORS" -gt 0 ]; then
        log_error "Validation FAILED with ${ERRORS} error(s)"
        exit 1
    fi
    log_ok "attack-plan.json is valid (${HYPOTHESIS_COUNT} hypotheses)"
    exit 0
fi

[ -f "$SPEC_FILE" ] || { log_error "engagement-spec.md missing. Run generate-engagement-spec.sh first."; exit 1; }
[ -f "$INTEL_FILE" ] || { log_error "target-intelligence.json missing. Run recon-fusion.sh first."; exit 1; }

if [ -f "$ATTACK_PLAN" ] && [ "$FORCE" = false ]; then
    log_warn "attack-plan.json already exists. Use --force to overwrite."
    exit 0
fi

python3 - "$SPEC_FILE" "$INTEL_FILE" "$ATTACK_PLAN" <<'PYEOF'
import json, sys, re
from pathlib import Path
from datetime import datetime, timezone

spec = Path(sys.argv[1]).read_text(errors='ignore')
intel = json.loads(Path(sys.argv[2]).read_text())
out = Path(sys.argv[3])

hosts = list(intel.get("hosts", {}).keys())
target = hosts[0] if hosts else "[COMPLETAR]"
all_endpoints = []
for host, data in intel.get("hosts", {}).items():
    for ep in data.get("endpoints", []):
        all_endpoints.append((host, ep.get("path", "/"), ep.get("feature")))

def pick(feature, default_target):
    for host, path, feat in all_endpoints:
        if feat == feature:
            return f"{host}{path}"
    return default_target

payment_detected = any(ep[2] == "payment" for ep in all_endpoints)
auth_target = pick("auth", target)
payment_target = pick("payment", target)
generic_target = target

data = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "scope_type": "mobile-single-target",
    "intelligence_summary": {
        "hosts": len(intel.get("hosts", {})),
        "endpoints": sum(len(v.get("endpoints", [])) for v in intel.get("hosts", {}).values()),
        "components": len(intel.get("components", [])),
        "storage_targets": len(intel.get("storage_targets", []))
    },
    "hypotheses": [
        {
            "id": "H-01",
            "title": "[COMPLETAR] Input/backend abuse through mobile traffic or deep links",
            "category": "injection",
            "target": generic_target,
            "why_likely": "Recon fusion detected reachable backend endpoints and mobile entry points.",
            "required_artifacts": ["Burp traffic or raw request", "relevant runtime trace if needed"],
            "cheapest_validation": "Replay the smallest authenticated or unauthenticated request with controlled input and observe server/client effect.",
            "stop_conditions": ["Input is fully server-side validated", "No controllable request or deep-link entry exists"],
            "engagement_relevance": "high",
            "checklist_items": ["API-01", "API-04"],
            "assigned_phase": 7,
            "status": "PENDING",
            "validation_result": None,
            "candidate_request_queries": ["Requests touching input-bearing endpoints", "Requests with body/query params on top targets"],
            "required_request_shape": {"flow": None, "methods": [], "features": [], "body_keys_any": [], "status_codes_any": []},
            "candidate_trace_queries": ["Runtime traces around deeplink handlers, WebView bridges, content providers"],
            "required_trace_shape": {"artifact_types": [], "components_any": [], "flows_any": []},
            "candidate_request_ids": [],
            "candidate_artifact_ids": [],
            "best_request_id": None,
            "best_trace_id": None
        },
        {
            "id": "H-02",
            "title": "[COMPLETAR] Authentication/session/token weakness across mobile and backend",
            "category": "auth-bypass",
            "target": auth_target,
            "why_likely": "Auth flows, token surfaces or session artifacts were detected in recon fusion/context.",
            "required_artifacts": ["Auth request/response pair", "local storage evidence if tokens persist"],
            "cheapest_validation": "Capture one login/session flow, mutate token/session state, verify privilege or expiration behavior with minimum steps.",
            "stop_conditions": ["No auth surface is reachable", "Token/session artifacts cannot be captured or persisted"],
            "engagement_relevance": "high",
            "checklist_items": ["AUTH-01", "SESS-01", "AUTHZ-01"],
            "assigned_phase": 8,
            "status": "PENDING",
            "validation_result": None,
            "candidate_request_queries": ["Login/token/session/refresh requests", "401/403 requests on auth surfaces"],
            "required_request_shape": {"flow": "login", "methods": [], "features": ["auth"], "body_keys_any": ["token", "password", "refresh"], "status_codes_any": [200, 401, 403]},
            "candidate_trace_queries": ["Storage traces for session/token persistence", "biometric/auth callback traces"],
            "required_trace_shape": {"artifact_types": ["storage", "hook"], "components_any": [], "flows_any": ["login"]},
            "candidate_request_ids": [],
            "candidate_artifact_ids": [],
            "best_request_id": None,
            "best_trace_id": None
        },
        {
            "id": "H-03",
            "title": "[COMPLETAR] Business logic, storage or component abuse from mobile entry points",
            "category": "business-logic",
            "target": payment_target if payment_detected else generic_target,
            "why_likely": "Recon fusion detected storage targets, exported components, deep links or business-sensitive flows.",
            "required_artifacts": ["Relevant component/deeplink/storage artifact", "supporting request or runtime evidence"],
            "cheapest_validation": "Take the highest-value component or flow and attempt the shortest abuse path: deeplink -> component -> storage -> backend action.",
            "stop_conditions": ["No sensitive flow/component remains after validation", "Local artifact has no impact or cannot cross a boundary"],
            "engagement_relevance": "high" if payment_detected else "medium",
            "checklist_items": ["LOGIC-01", "STOR-01", "COMP-01"],
            "assigned_phase": 9,
            "status": "PENDING",
            "validation_result": None,
            "candidate_request_queries": ["Payment/profile/sync requests", "Requests linked to business-sensitive mutations"],
            "required_request_shape": {"flow": "checkout" if payment_detected else None, "methods": [], "features": [], "body_keys_any": [], "status_codes_any": []},
            "candidate_trace_queries": ["Exported component invocations", "deeplink launches", "storage reads/writes around sensitive flows"],
            "required_trace_shape": {"artifact_types": ["component", "deeplink", "storage"], "components_any": [], "flows_any": []},
            "candidate_request_ids": [],
            "candidate_artifact_ids": [],
            "best_request_id": None,
            "best_trace_id": None
        }
    ],
    "non_goals": ["Out-of-scope infrastructure testing unless explicitly authorized", "DoS/DDoS by default"],
    "priority_order": ["H-01", "H-02", "H-03"]
}

out.write_text(json.dumps(data, indent=2, ensure_ascii=False))
PYEOF

log_ok "Generated attack-plan.json"
