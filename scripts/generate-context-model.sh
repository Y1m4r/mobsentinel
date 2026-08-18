#!/bin/bash
# generate-context-model.sh — Build structured mobile business/runtime context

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
Usage: ./scripts/generate-context-model.sh --engagement <name> [--force] [--validate]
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

CONTEXT_FILE="${TARGET_ROOT}/results/context-model.json"
SPEC_FILE="${TARGET_ROOT}/engagement-spec.md"
INTEL_FILE="${TARGET_ROOT}/results/target-intelligence.json"
PRIORITY_FILE="${TARGET_ROOT}/results/attack-surface-priority.json"
TARGET_INFO="${TARGET_ROOT}/scope/target-info.md"

if [ "$VALIDATE" = true ]; then
    ERRORS=0
    [ -f "$CONTEXT_FILE" ] || { log_error "context-model.json does not exist"; exit 1; }
    jq empty "$CONTEXT_FILE" >/dev/null 2>&1 || { log_error "context-model.json is not valid JSON"; exit 1; }
    PLATFORM=$(jq -r '.program.platform // empty' "$CONTEXT_FILE")
    BUSINESS_TYPE=$(jq -r '.program.business_type // empty' "$CONTEXT_FILE")
    DETECTED_ACTORS=$(jq '[.actors[]? | select(.detected == true)] | length' "$CONTEXT_FILE")
    FLOW_COUNT=$(jq '.flows | length' "$CONTEXT_FILE")
    jq -e 'has("human_reviewed")' "$CONTEXT_FILE" >/dev/null 2>&1 || { log_error "human_reviewed field is missing"; ERRORS=$((ERRORS + 1)); }
    [ -n "$PLATFORM" ] || { log_error "program.platform is missing"; ERRORS=$((ERRORS + 1)); }
    [ -n "$BUSINESS_TYPE" ] || { log_error "program.business_type is missing"; ERRORS=$((ERRORS + 1)); }
    [ "$DETECTED_ACTORS" -ge 2 ] || { log_error "At least 2 actors must be detected"; ERRORS=$((ERRORS + 1)); }
    [ "$FLOW_COUNT" -ge 1 ] || { log_error "At least 1 flow required"; ERRORS=$((ERRORS + 1)); }
    if [ "$ERRORS" -gt 0 ]; then
        log_error "Validation FAILED with ${ERRORS} error(s)"
        exit 1
    fi
    COMPLETAR_COUNT=$(jq -r '.. | strings | select(test("\\[COMPLETAR\\]"))' "$CONTEXT_FILE" | wc -l || echo 0)
    log_ok "context-model.json is valid (${DETECTED_ACTORS} actors detected, ${FLOW_COUNT} flows, ${COMPLETAR_COUNT} [COMPLETAR] fields remaining)"
    exit 0
fi

[ -f "$TARGET_INFO" ] || { log_error "scope/target-info.md missing"; exit 1; }
[ -f "$INTEL_FILE" ] || { log_error "results/target-intelligence.json missing. Run recon-fusion first."; exit 1; }
[ -f "$PRIORITY_FILE" ] || { log_error "results/attack-surface-priority.json missing. Run recon-fusion first."; exit 1; }

if [ -f "$CONTEXT_FILE" ] && [ "$FORCE" = false ]; then
    log_warn "context-model.json already exists. Use --force to overwrite."
    exit 0
fi

python3 - "$TARGET_INFO" "$SPEC_FILE" "$INTEL_FILE" "$PRIORITY_FILE" "$CONTEXT_FILE" <<'PYEOF'
import json, re, sys
from pathlib import Path
from datetime import datetime, timezone

target_info = Path(sys.argv[1]).read_text(errors='ignore')
spec_text = Path(sys.argv[2]).read_text(errors='ignore') if Path(sys.argv[2]).exists() else ""
intel = json.loads(Path(sys.argv[3]).read_text())
priority = json.loads(Path(sys.argv[4]).read_text())
out = Path(sys.argv[5])

def field(label, text):
    m = re.search(rf'\*\*{re.escape(label)}\*\*:\s*(.+)', text)
    return m.group(1).strip() if m else "[COMPLETAR]"

platform = field("Plataforma", target_info)
backend_scope = re.search(r'^- Backend API:\s*(.+)', target_info, re.M)
backend_scope = backend_scope.group(1).strip() if backend_scope else "[COMPLETAR]"
root_status = field("Rooteado/Jailbroken", target_info)
device_model = field("Modelo", target_info)
device_version = field("Versión Android", target_info)
frida_server = field("Frida server", target_info)

feature_flags = priority.get("feature_flags", {})
components = intel.get("components", [])
storage_targets = intel.get("storage_targets", [])
flows = priority.get("top_flows", [])
permissions = intel.get("permissions", [])

def business_type():
    joined = " ".join([f["name"] for f in flows]).lower()
    if feature_flags.get("payment_detected"):
        return "payments"
    if "profile" in joined:
        return "consumer-app"
    if "sync" in joined:
        return "saas"
    return "mobile-app"

crown_jewels = []
if any("token" in f["reason"].lower() or f["name"] == "login" for f in flows):
    crown_jewels += ["sessions", "tokens", "accounts"]
if storage_targets:
    crown_jewels += ["local_storage"]
if feature_flags.get("payment_detected"):
    crown_jewels += ["transactions", "pricing_data"]
if any("customer" in p.lower() or "contact" in p.lower() for p in permissions):
    crown_jewels += ["customer_data"]
crown_jewels = sorted(set(crown_jewels)) or ["[COMPLETAR]"]

abuse_goals = ["auth bypass", "sensitive data access", "component abuse"]
if feature_flags.get("payment_detected"):
    abuse_goals += ["payment manipulation", "discount abuse"]
if feature_flags.get("ai_bot_detected"):
    abuse_goals += ["prompt injection", "LLM data exposure"]
if components:
    abuse_goals += ["exported component abuse"]
abuse_goals = sorted(set(abuse_goals))

actors = [
    {"name": "anonymous", "detected": True, "source": "default"},
    {"name": "device_owner", "detected": True, "source": "mobile-runtime"},
    {"name": "authenticated_user", "detected": any(f["name"] == "login" for f in flows), "source": "flow-detection"},
    {"name": "admin_support", "detected": any("admin" in c.lower() for c in components), "source": "component-scan"},
    {"name": "third_party_sdk", "detected": True, "source": "supply-chain"},
]

entities = [
    {"name": "account", "detected": True},
    {"name": "session", "detected": any(f["name"] == "login" for f in flows)},
    {"name": "token", "detected": any(f["name"] == "login" for f in flows)},
    {"name": "local_database", "detected": "SQLite" in storage_targets},
    {"name": "file_cache", "detected": "Cache" in storage_targets},
    {"name": "deep_link_route", "detected": len(intel.get("deep_links", [])) > 0},
    {"name": "exported_component", "detected": len(components) > 0},
]

flow_entries = []
for flow in flows:
    flow_entries.append({
        "name": flow["name"],
        "detected": True,
        "reason": flow["reason"],
        "expected_invariants": ["[COMPLETAR]"],
        "sensitive_parameters": ["[COMPLETAR]"],
    })
if not flow_entries:
    flow_entries = [{"name": "core-app", "detected": True, "reason": "fallback", "expected_invariants": ["[COMPLETAR]"], "sensitive_parameters": ["[COMPLETAR]"]}]

runtime = {
    "device_model": device_model,
    "device_os": device_version,
    "root_or_jailbreak": root_status,
    "frida_server": frida_server,
    "burp_proxy": "[COMPLETAR]",
    "ssl_bypass_status": "[COMPLETAR]",
    "anti_debug_bypass": "[COMPLETAR]"
}

data = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "auto_populated": True,
    "human_reviewed": False,
    "program": {
        "platform": platform,
        "business_type": business_type(),
        "backend_scope": backend_scope,
        "constraints": {
            "root_or_jailbreak": root_status,
            "frida_available": frida_server != "[COMPLETAR]",
            "device_model": device_model,
        }
    },
    "business": {
        "crown_jewels": crown_jewels,
        "abuse_goals": abuse_goals,
        "non_reportable_patterns": ["[COMPLETAR]"]
    },
    "actors": actors,
    "entities": entities,
    "flows": flow_entries,
    "runtime": runtime
}

out.write_text(json.dumps(data, indent=2, ensure_ascii=False))
PYEOF

log_ok "Generated context-model.json"
