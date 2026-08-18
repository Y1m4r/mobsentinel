#!/bin/bash
# burp-query.sh — Query Burp request index for hypothesis-driven testing (mobile)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

die() { echo "ERROR: $*" >&2; exit 1; }

usage() {
    cat >&2 <<'EOF'
Usage: ./scripts/burp-query.sh --engagement <name> <query-type> [args...] [filters...]

Query types:
  by-flow <flow>
  by-hypothesis <H-ID>
  by-method <METHOD>
  by-status <code>
  by-params <p1,p2,...>
  by-feature <feature>
  by-host <host>
  top [N]
  candidates <H-ID>
  for-checklist <item-id>
  raw <request_id>
  stats

Global filters:
  --min-score N
  --exclude-noise
  --auth-only
  --mutating-only
  --limit N
  --format json|table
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
        flock -w 10 9 || die "Could not acquire lock on ${dp}"
        DB_PATH="$dp" python3 "$@"
    )
}

QUERY_TYPE=""
QUERY_ARG=""
MIN_SCORE=0
EXCLUDE_NOISE=false
AUTH_ONLY=false
MUTATING_ONLY=false
LIMIT=20
FORMAT=table
POSITIONAL=()

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing require_flag

while [[ $# -gt 0 ]]; do
    case "$1" in
        --min-score) MIN_SCORE="${2:-0}"; shift 2 ;;
        --exclude-noise) EXCLUDE_NOISE=true; shift ;;
        --auth-only) AUTH_ONLY=true; shift ;;
        --mutating-only) MUTATING_ONLY=true; shift ;;
        --limit) LIMIT="${2:-20}"; shift 2 ;;
        --format) FORMAT="${2:-table}"; shift 2 ;;
        -h|--help) usage ;;
        -*) die "Unknown flag: $1" ;;
        *) POSITIONAL+=("$1"); shift ;;
    esac
done

[ ${#POSITIONAL[@]} -ge 1 ] || usage
QUERY_TYPE="${POSITIONAL[0]}"
QUERY_ARG="${POSITIONAL[1]:-}"
require_tools

QUERY_TYPE_ENV="$QUERY_TYPE" QUERY_ARG_ENV="$QUERY_ARG" MIN_SCORE_ENV="$MIN_SCORE" \
EXCLUDE_NOISE_ENV="$EXCLUDE_NOISE" AUTH_ONLY_ENV="$AUTH_ONLY" MUTATING_ONLY_ENV="$MUTATING_ONLY" \
LIMIT_ENV="$LIMIT" FORMAT_ENV="$FORMAT" run_locked_python /dev/stdin <<'PYEOF'
import json, os, sqlite3, sys

db = os.environ["DB_PATH"]
query_type = os.environ["QUERY_TYPE_ENV"]
query_arg = os.environ.get("QUERY_ARG_ENV", "")
min_score = int(os.environ.get("MIN_SCORE_ENV", "0"))
exclude_noise = os.environ.get("EXCLUDE_NOISE_ENV") == "True"
auth_only = os.environ.get("AUTH_ONLY_ENV") == "True"
mutating_only = os.environ.get("MUTATING_ONLY_ENV") == "True"
limit = int(os.environ.get("LIMIT_ENV", "20"))
fmt = os.environ.get("FORMAT_ENV", "table")

conn = sqlite3.connect(db)
conn.row_factory = sqlite3.Row

def build_where(extra=None, params=None):
    conds, values = [], []
    if extra:
        conds.extend(extra)
    if params:
        values.extend(params)
    if min_score > 0:
        conds.append("priority_score >= ?")
        values.append(min_score)
    if exclude_noise:
        conds.extend(["is_static=0","is_preflight=0","is_duplicate=0"])
    if auth_only:
        conds.append("(has_auth_cookie=1 OR has_bearer_token=1)")
    if mutating_only:
        conds.append("method IN ('POST','PUT','PATCH','DELETE')")
    return ("WHERE " + " AND ".join(conds)) if conds else "", values

def out(rows, columns=None):
    columns = columns or ["request_id","method","host","path","status_code","priority_score","flow_guess","feature_guess","hypothesis_ids"]
    if fmt == "json":
        print(json.dumps([{c: row[c] if c in row.keys() else None for c in columns} for row in rows], indent=2))
        return
    widths = {"request_id":6,"method":7,"host":28,"path":42,"status_code":6,"priority_score":5,"flow_guess":10,"feature_guess":12,"hypothesis_ids":16}
    header = " | ".join(f"{c.upper():<{widths.get(c,15)}}" for c in columns)
    sep = "-+-".join("-" * widths.get(c,15) for c in columns)
    print(header)
    print(sep)
    for row in rows:
        vals = []
        for c in columns:
            v = row[c] if c in row.keys() else ""
            v = "-" if v is None else str(v)
            if len(v) > widths.get(c,15):
                v = v[:widths.get(c,15)-2] + ".."
            vals.append(f"{v:<{widths.get(c,15)}}")
        print(" | ".join(vals))

def run(sql, params=(), columns=None):
    rows = conn.execute(sql, params).fetchall()
    out(rows, columns)

CHECKLIST_MAP = {
    "AUTH": {"flow_guess":"auth"},
    "SESS": {"flow_guess":"auth"},
    "AUTHZ": {"mutating": True},
    "NET": {"feature_guess":"auth"},
    "API": {"flow_guess":"api"},
    "LOGIC": {"flow_guess":"checkout"},
    "AI": {"feature_guess":"ai_bot"},
    "WEBV": {"flow_guess":"deeplink"},
}

if query_type == "stats":
    stats = {
        "total": conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0],
        "useful": conn.execute("SELECT COUNT(*) FROM requests WHERE is_static=0 AND is_preflight=0 AND is_duplicate=0").fetchone()[0],
        "top_by_score": [dict(r) for r in conn.execute("SELECT request_id, method, path, priority_score FROM requests ORDER BY priority_score DESC LIMIT 5").fetchall()],
    }
    print(json.dumps(stats, indent=2))
elif query_type == "raw":
    row = conn.execute("SELECT request_id, raw_request, raw_response_headers FROM requests WHERE request_id=?", (int(query_arg),)).fetchone()
    print(json.dumps(dict(row) if row else {}, indent=2))
else:
    extra = []
    params = []
    if query_type == "by-flow":
        extra.append("flow_guess = ?"); params.append(query_arg)
    elif query_type == "by-hypothesis":
        extra.append("hypothesis_ids LIKE ?"); params.append(f"%{query_arg}%")
    elif query_type == "by-method":
        extra.append("method = ?"); params.append(query_arg.upper())
    elif query_type == "by-status":
        extra.append("status_code = ?"); params.append(int(query_arg))
    elif query_type == "by-params":
        needles = [x.strip() for x in query_arg.split(",") if x.strip()]
        extra.append("(" + " OR ".join(["param_names LIKE ?" for _ in needles]) + ")")
        params.extend([f"%{n}%" for n in needles])
    elif query_type == "by-feature":
        extra.append("feature_guess = ?"); params.append(query_arg)
    elif query_type == "by-host":
        extra.append("host = ?"); params.append(query_arg)
    elif query_type == "candidates":
        extra.append("hypothesis_ids LIKE ?"); params.append(f"%{query_arg}%")
        extra.append("priority_score >= 30")
        limit = min(limit, 5)
    elif query_type == "for-checklist":
        prefix = query_arg.split("-",1)[0]
        rule = CHECKLIST_MAP.get(prefix, {})
        if rule.get("flow_guess"):
            extra.append("flow_guess = ?"); params.append(rule["flow_guess"])
        if rule.get("feature_guess"):
            extra.append("feature_guess = ?"); params.append(rule["feature_guess"])
        if rule.get("mutating"):
            extra.append("method IN ('POST','PUT','PATCH','DELETE')")
    elif query_type == "top":
        if query_arg:
            limit = int(query_arg)
    else:
        raise SystemExit(f"Unknown query type: {query_type}")
    where, wparams = build_where(extra, params)
    run(f"SELECT request_id, method, host, path, status_code, priority_score, flow_guess, feature_guess, hypothesis_ids FROM requests {where} ORDER BY priority_score DESC, request_id DESC LIMIT {limit}", wparams)
conn.close()
PYEOF
