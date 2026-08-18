#!/bin/bash
# runtime-triage.sh — Classify and score runtime artifacts for mobile testing

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

die() { echo "ERROR: $*" >&2; exit 1; }
log_warn() { echo "WARN:  $1" >&2; }
log_ok() { echo "OK:    $1" >&2; }

usage() {
    cat >&2 <<'EOF'
Usage: ./scripts/runtime-triage.sh --engagement <name> [--rescore] [--reclassify] [--full]
EOF
    exit 1
}

require_tools() {
    for tool in python3 flock; do
        command -v "$tool" >/dev/null 2>&1 || die "Required tool not found: ${tool}"
    done
}

db_path() { echo "${TARGET_ROOT}/data/runtime-artifacts.db"; }
lock_path() { echo "$(db_path).lock"; }
run_locked_python() {
    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"
    [ -f "$dp" ] || die "Database not found at ${dp}. Run runtime-sync.sh first."
    (
        exec 9>"$lp"
        flock -w 30 9 || die "Could not acquire lock on ${dp}"
        DB_PATH="$dp" python3 "$@"
    )
}

RESCORE=false
RECLASSIFY=false

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing require_flag

while [[ $# -gt 0 ]]; do
    case "$1" in
        --rescore) RESCORE=true; shift ;;
        --reclassify) RECLASSIFY=true; shift ;;
        --full) RESCORE=true; RECLASSIFY=true; shift ;;
        -h|--help) usage ;;
        -*|*) die "Unknown arg: $1" ;;
    esac
done
require_tools

ATTACK_SURFACE_FILE="${TARGET_ROOT}/results/attack-surface-priority.json"
CONTEXT_MODEL_FILE="${TARGET_ROOT}/results/context-model.json"
ATTACK_PLAN_FILE="${TARGET_ROOT}/results/attack-plan.json"
for f in "$ATTACK_SURFACE_FILE" "$CONTEXT_MODEL_FILE" "$ATTACK_PLAN_FILE"; do
    [ -f "$f" ] || log_warn "Optional context file not found: ${f}"
done

RESCORE_FLAG="$RESCORE" RECLASSIFY_FLAG="$RECLASSIFY" ATTACK_SURFACE_FILE="$ATTACK_SURFACE_FILE" \
CONTEXT_MODEL_FILE="$CONTEXT_MODEL_FILE" ATTACK_PLAN_FILE="$ATTACK_PLAN_FILE" run_locked_python /dev/stdin <<'PYEOF'
import json, os, sqlite3

db = os.environ["DB_PATH"]
rescore = os.environ.get("RESCORE_FLAG") == "true"
reclassify = os.environ.get("RECLASSIFY_FLAG") == "true"

def load_json(path):
    if not path or not os.path.isfile(path):
        return {}
    try:
        return json.load(open(path))
    except Exception:
        return {}

attack_surface = load_json(os.environ.get("ATTACK_SURFACE_FILE"))
context_model = load_json(os.environ.get("CONTEXT_MODEL_FILE"))
attack_plan = load_json(os.environ.get("ATTACK_PLAN_FILE"))
top_flows = {f.get("name","").lower() for f in attack_surface.get("top_flows", [])}
hypotheses = attack_plan.get("hypotheses", [])
crown_jewels = {x.lower() for x in context_model.get("business", {}).get("crown_jewels", [])}

conn = sqlite3.connect(db)
conn.row_factory = sqlite3.Row
conn.execute("UPDATE artifacts SET is_duplicate=0")
for row in conn.execute("SELECT fingerprint, COUNT(*) c FROM artifacts GROUP BY fingerprint HAVING c > 1").fetchall():
    ids = conn.execute("SELECT artifact_id FROM artifacts WHERE fingerprint=? ORDER BY artifact_id DESC", (row["fingerprint"],)).fetchall()
    for dup in ids[1:]:
        conn.execute("UPDATE artifacts SET is_duplicate=1 WHERE artifact_id=?", (dup["artifact_id"],))

if reclassify:
    rows = conn.execute("SELECT * FROM artifacts").fetchall()
else:
    rows = conn.execute("SELECT * FROM artifacts WHERE flow_guess IS NULL OR feature_guess IS NULL").fetchall()

for row in rows:
    combined = " ".join([row["artifact_type"] or "", row["component"] or "", row["path_or_class"] or "", row["summary"] or ""]).lower()
    flow = row["flow_guess"]
    feature = row["feature_guess"]
    if not flow:
        if any(k in combined for k in ["login","token","session","biometric","auth"]):
            flow = "auth"
        elif any(k in combined for k in ["checkout","payment","invoice","subscription"]):
            flow = "checkout"
        elif any(k in combined for k in ["profile","account","settings"]):
            flow = "profile"
        elif any(k in combined for k in ["deeplink","intent","scheme","activity"]):
            flow = "deeplink"
        elif any(k in combined for k in ["sync","upload","download","provider"]):
            flow = "sync"
        elif top_flows:
            for candidate in top_flows:
                if candidate and candidate in combined:
                    flow = candidate
                    break
    if not feature:
        if any(k in combined for k in ["database","sqlite","sharedpref","keychain","keystore","cache","file"]):
            feature = "storage"
        elif any(k in combined for k in ["webview","javascriptinterface","bridge"]):
            feature = "webview"
        elif any(k in combined for k in ["deeplink","intent","exported","provider","receiver","activity","service"]):
            feature = "component"
        elif any(k in combined for k in ["pinning","ssl","tls","certificate"]):
            feature = "network"
        elif any(k in combined for k in ["openai","anthropic","assistant","chat","llm","prompt"]):
            feature = "ai_bot"
        elif any(k in combined for k in ["token","auth","biometric"]):
            feature = "auth"
    conn.execute("UPDATE artifacts SET flow_guess=?, feature_guess=? WHERE artifact_id=?", (flow, feature, row["artifact_id"]))

score_rows = conn.execute("SELECT * FROM artifacts" if rescore else "SELECT * FROM artifacts WHERE priority_score=0 OR triage_status='PENDING'").fetchall()
for row in score_rows:
    combined = " ".join([row["artifact_type"] or "", row["component"] or "", row["path_or_class"] or "", row["summary"] or ""]).lower()
    score = 0
    if row["is_duplicate"]:
        score -= 20
    if row["artifact_type"] in ("storage","component","deeplink","hook","auth","log","screenshot"):
        score += 12
    if any(k in combined for k in ["token","session","password","secret","key","auth","otp","biometric"]):
        score += 20
    if any(k in combined for k in ["exported","provider","activity","receiver","service","deeplink","javascriptinterface"]):
        score += 18
    if any(k in combined for k in ["sqlite","sharedpref","keychain","keystore","cache","database"]):
        score += 15
    if any(k in combined for k in ["payment","checkout","amount","price","coupon","discount"]):
        score += 14
    if any(cj in combined for cj in crown_jewels):
        score += 6
    score = max(0, min(100, score))
    matched = []
    for hyp in hypotheses:
        hid = hyp.get("id")
        payload = json.dumps(hyp).lower()
        if any(token in payload for token in [row["flow_guess"] or "", row["feature_guess"] or "", row["artifact_type"] or ""] if token):
            matched.append(hid)
    triage = "TRIAGED" if score >= 25 else "DISCARDED"
    conn.execute("UPDATE artifacts SET priority_score=?, hypothesis_ids=?, triage_status=? WHERE artifact_id=?", (score, json.dumps(sorted(set(matched))), triage, row["artifact_id"]))

conn.commit()
print(json.dumps({
    "total": conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0],
    "useful": conn.execute("SELECT COUNT(*) FROM artifacts WHERE is_duplicate=0").fetchone()[0],
    "triaged": conn.execute("SELECT COUNT(*) FROM artifacts WHERE triage_status='TRIAGED'").fetchone()[0],
    "selected_candidates": conn.execute("SELECT COUNT(*) FROM artifacts WHERE priority_score >= 35").fetchone()[0],
}, indent=2))
conn.close()
PYEOF

log_ok "Runtime triage complete"
