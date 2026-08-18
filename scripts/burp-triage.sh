#!/bin/bash
# burp-triage.sh — Classify, score, and map Burp requests in mobile-agent

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

die() { echo "ERROR: $*" >&2; exit 1; }
log_info() { echo "INFO:  $1" >&2; }
log_warn() { echo "WARN:  $1" >&2; }
log_ok() { echo "OK:    $1" >&2; }

usage() {
    cat >&2 <<'EOF'
Usage: ./scripts/burp-triage.sh --engagement <name> [--rescore] [--reclassify] [--full]
EOF
    exit 1
}

require_tools() {
    for tool in python3 flock; do
        command -v "$tool" >/dev/null 2>&1 || die "Required tool not found: ${tool}"
    done
}

db_path() { echo "${TARGET_ROOT}/data/burp-requests.db"; }
lock_path() { echo "$(db_path).lock"; }

run_locked_python() {
    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"
    [ -f "$dp" ] || die "Database not found at ${dp}. Run burp-sync.sh first."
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

RESCORE_FLAG="$RESCORE" RECLASSIFY_FLAG="$RECLASSIFY" \
ATTACK_SURFACE_FILE="$ATTACK_SURFACE_FILE" CONTEXT_MODEL_FILE="$CONTEXT_MODEL_FILE" \
ATTACK_PLAN_FILE="$ATTACK_PLAN_FILE" run_locked_python /dev/stdin <<'PYEOF'
import json, os, re, sqlite3, sys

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

top_flow_names = {f.get("name","").lower() for f in attack_surface.get("top_flows", [])}
crown_jewels = {x.lower() for x in context_model.get("business", {}).get("crown_jewels", [])}
hypotheses = attack_plan.get("hypotheses", [])

conn = sqlite3.connect(db)
conn.row_factory = sqlite3.Row

STATIC_EXTENSIONS = {'.js','.css','.png','.jpg','.jpeg','.gif','.svg','.woff','.woff2','.ttf','.ico','.map','.eot','.webp','.avif','.bmp'}
for row in conn.execute("SELECT request_id, method, path, raw_response_headers FROM requests").fetchall():
    path_lower = (row["path"] or "").lower().split("?")[0]
    method = (row["method"] or "").upper()
    resp_headers = (row["raw_response_headers"] or "").lower()
    is_static = 1 if any(path_lower.endswith(ext) for ext in STATIC_EXTENSIONS) else 0
    is_preflight = 1 if method == "OPTIONS" and "access-control-allow-methods" in resp_headers else 0
    conn.execute("UPDATE requests SET is_static=?, is_preflight=? WHERE request_id=?", (is_static, is_preflight, row["request_id"]))

conn.execute("UPDATE requests SET is_duplicate=0")
for row in conn.execute("SELECT fingerprint, COUNT(*) c FROM requests GROUP BY fingerprint HAVING c > 1").fetchall():
    ids = conn.execute("SELECT request_id FROM requests WHERE fingerprint=? ORDER BY request_id DESC", (row["fingerprint"],)).fetchall()
    for dup in ids[1:]:
        conn.execute("UPDATE requests SET is_duplicate=1 WHERE request_id=?", (dup["request_id"],))

FLOW_PATTERNS = {
    "auth": ["login","signin","signup","register","reset","password","oauth","token","session","logout"],
    "checkout": ["checkout","payment","billing","cart","order","invoice","subscription"],
    "profile": ["profile","account","user","settings"],
    "deeplink": ["redirect","link","scheme","callback","open"],
    "sync": ["sync","upload","download","refresh","backup"],
    "api": ["/api/","/v1/","/v2/","/graphql"],
}

rows = conn.execute("SELECT request_id, normalized_path, path FROM requests" if reclassify else "SELECT request_id, normalized_path, path FROM requests WHERE flow_guess IS NULL").fetchall()
for row in rows:
    check_path = ((row["normalized_path"] or row["path"]) or "").lower()
    flow = None
    for flow_name, keywords in FLOW_PATTERNS.items():
        if any(kw in check_path for kw in keywords):
            flow = flow_name
            break
    if not flow and top_flow_names:
        for candidate in top_flow_names:
            if candidate and candidate in check_path:
                flow = candidate
                break
    if flow:
        conn.execute("UPDATE requests SET flow_guess=? WHERE request_id=?", (flow, row["request_id"]))

rows = conn.execute("SELECT request_id, flow_guess, normalized_path, path, content_type, param_names, body_keys, status_code, has_auth_cookie, has_bearer_token FROM requests" if reclassify else "SELECT request_id, flow_guess, normalized_path, path, content_type, param_names, body_keys, status_code, has_auth_cookie, has_bearer_token FROM requests WHERE feature_guess IS NULL OR priority_score=0").fetchall()
for row in rows:
    rid = row["request_id"]
    check_path = ((row["normalized_path"] or row["path"]) or "").lower()
    ct = (row["content_type"] or "").lower()
    params = (row["param_names"] or "").lower()
    body_keys = (row["body_keys"] or "").lower()
    feature = None
    if any(k in check_path for k in ["graphql"]):
        feature = "graphql"
    elif any(k in check_path for k in ["ws","websocket"]):
        feature = "websocket"
    elif re.search(r'(^|[/_-])(upload|avatar|image|attachment|media)([/_-]|$)', check_path) or "multipart" in ct:
        feature = "file_upload"
    elif any(k in check_path for k in ["payment","checkout","billing","card","invoice","subscription","coupon"]):
        feature = "payment"
    elif re.search(r'(^|[^a-z])ai([^a-z]|$)|/ai/|ai-|llm|assistant|chat', check_path):
        feature = "ai_bot"
    elif any(k in params + body_keys for k in ["token","password","otp","session","refresh"]):
        feature = "auth"
    conn.execute("UPDATE requests SET feature_guess=? WHERE request_id=?", (feature, rid))

score_rows = conn.execute("SELECT * FROM requests" if rescore else "SELECT * FROM requests WHERE priority_score=0 OR triage_status='PENDING'").fetchall()
for row in score_rows:
    score = 0
    method = (row["method"] or "").upper()
    flow = (row["flow_guess"] or "").lower()
    feature = (row["feature_guess"] or "").lower()
    path = ((row["normalized_path"] or row["path"]) or "").lower()
    status = row["status_code"] or 0
    params = (row["param_names"] or "").lower()
    body_keys = (row["body_keys"] or "").lower()

    if row["is_static"] or row["is_preflight"] or row["is_duplicate"]:
        score -= 25
    if method in {"POST","PUT","PATCH","DELETE"}:
        score += 25
    if row["has_auth_cookie"] or row["has_bearer_token"]:
        score += 15
    if status in (401,403,405,429,500):
        score += 10
    if flow in {"auth","checkout","profile","sync","deeplink"}:
        score += 12
    if flow in top_flow_names:
        score += 8
    if feature in {"payment","file_upload","graphql","websocket","ai_bot"}:
        score += 15
    if any(k in params + body_keys for k in ["token","password","otp","discount","coupon","amount","price","user","id","url","file","path"]):
        score += 10
    if any(k in path for k in ["admin","internal","private","config"]):
        score += 8
    if any(cj in path + params + body_keys for cj in crown_jewels):
        score += 5
    score = max(0, min(100, score))

    matched = []
    for hyp in hypotheses:
        hid = hyp.get("id")
        title = json.dumps(hyp).lower()
        if flow and flow in title:
            matched.append(hid)
            continue
        if feature and feature in title:
            matched.append(hid)
            continue
        if any(token in title for token in [path, feature, flow] if token):
            matched.append(hid)
    triage = "TRIAGED" if score >= 25 else "DISCARDED"
    conn.execute(
        "UPDATE requests SET priority_score=?, hypothesis_ids=?, triage_status=? WHERE request_id=?",
        (score, json.dumps(sorted(set(matched))), triage, row["request_id"])
    )

conn.commit()
stats = {
    "total": conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0],
    "useful": conn.execute("SELECT COUNT(*) FROM requests WHERE is_static=0 AND is_preflight=0 AND is_duplicate=0").fetchone()[0],
    "triaged": conn.execute("SELECT COUNT(*) FROM requests WHERE triage_status='TRIAGED'").fetchone()[0],
    "selected_candidates": conn.execute("SELECT COUNT(*) FROM requests WHERE priority_score >= 40").fetchone()[0],
}
print(json.dumps(stats, indent=2))
conn.close()
PYEOF

log_ok "Burp triage complete"
