#!/bin/bash
# runtime-query.sh — Query runtime artifact index for hypothesis-driven testing

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

die() { echo "ERROR: $*" >&2; exit 1; }

usage() {
    cat >&2 <<'EOF'
Usage: ./scripts/runtime-query.sh --engagement <name> <query-type> [args...] [filters...]

Query types:
  by-flow <flow>
  by-hypothesis <H-ID>
  by-component <component>
  by-storage <keyword>
  by-class <class-or-method>
  by-deeplink <keyword>
  by-auth-artifact <keyword>
  top [N]
  candidates <H-ID>
  raw <artifact_id>
  stats

Global filters:
  --min-score N
  --exclude-noise
  --platform android|ios
  --artifact-type TYPE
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

db_path() { echo "${TARGET_ROOT}/data/runtime-artifacts.db"; }
lock_path() { echo "$(db_path).lock"; }
run_locked_python() {
    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"
    [ -f "$dp" ] || die "Database not found at ${dp}. Run runtime-sync.sh first."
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
PLATFORM_FILTER=""
ARTIFACT_TYPE_FILTER=""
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
        --platform) PLATFORM_FILTER="${2:-}"; shift 2 ;;
        --artifact-type) ARTIFACT_TYPE_FILTER="${2:-}"; shift 2 ;;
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

QUERY_TYPE_ENV="$QUERY_TYPE" QUERY_ARG_ENV="$QUERY_ARG" MIN_SCORE_ENV="$MIN_SCORE" EXCLUDE_NOISE_ENV="$EXCLUDE_NOISE" \
PLATFORM_FILTER_ENV="$PLATFORM_FILTER" ARTIFACT_TYPE_FILTER_ENV="$ARTIFACT_TYPE_FILTER" LIMIT_ENV="$LIMIT" FORMAT_ENV="$FORMAT" \
run_locked_python /dev/stdin <<'PYEOF'
import json, os, sqlite3

db = os.environ["DB_PATH"]
query_type = os.environ["QUERY_TYPE_ENV"]
query_arg = os.environ.get("QUERY_ARG_ENV", "")
min_score = int(os.environ.get("MIN_SCORE_ENV", "0"))
exclude_noise = os.environ.get("EXCLUDE_NOISE_ENV") == "True"
platform_filter = os.environ.get("PLATFORM_FILTER_ENV", "")
artifact_type_filter = os.environ.get("ARTIFACT_TYPE_FILTER_ENV", "")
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
        conds.append("is_duplicate = 0")
        conds.append("triage_status != 'DISCARDED'")
    if platform_filter:
        conds.append("platform = ?")
        values.append(platform_filter)
    if artifact_type_filter:
        conds.append("artifact_type = ?")
        values.append(artifact_type_filter)
    return ("WHERE " + " AND ".join(conds)) if conds else "", values

def out(rows, columns=None):
    columns = columns or ["artifact_id","platform","artifact_type","component","path_or_class","priority_score","flow_guess","feature_guess","hypothesis_ids"]
    if fmt == "json":
        print(json.dumps([{c: row[c] if c in row.keys() else None for c in columns} for row in rows], indent=2))
        return
    widths = {"artifact_id":8,"platform":8,"artifact_type":12,"component":24,"path_or_class":36,"priority_score":5,"flow_guess":10,"feature_guess":12,"hypothesis_ids":14}
    print(" | ".join(f"{c.upper():<{widths.get(c,15)}}" for c in columns))
    print("-+-".join("-" * widths.get(c,15) for c in columns))
    for row in rows:
        vals = []
        for c in columns:
            v = row[c] if c in row.keys() else ""
            v = "-" if v is None else str(v)
            if len(v) > widths.get(c,15):
                v = v[:widths.get(c,15)-2] + ".."
            vals.append(f"{v:<{widths.get(c,15)}}")
        print(" | ".join(vals))

if query_type == "stats":
    stats = {
        "total": conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0],
        "useful": conn.execute("SELECT COUNT(*) FROM artifacts WHERE is_duplicate=0 AND triage_status!='DISCARDED'").fetchone()[0],
        "top_by_score": [dict(r) for r in conn.execute("SELECT artifact_id, artifact_type, component, priority_score FROM artifacts ORDER BY priority_score DESC LIMIT 5").fetchall()],
    }
    print(json.dumps(stats, indent=2))
elif query_type == "raw":
    row = conn.execute("SELECT artifact_id, raw_payload, raw_payload_ref FROM artifacts WHERE artifact_id=?", (int(query_arg),)).fetchone()
    print(json.dumps(dict(row) if row else {}, indent=2))
else:
    extra = []
    params = []
    if query_type == "by-flow":
        extra.append("flow_guess = ?"); params.append(query_arg)
    elif query_type == "by-hypothesis":
        extra.append("hypothesis_ids LIKE ?"); params.append(f"%{query_arg}%")
    elif query_type == "by-component":
        extra.append("component LIKE ?"); params.append(f"%{query_arg}%")
    elif query_type == "by-storage":
        extra.append("(artifact_type='storage' OR summary LIKE ? OR path_or_class LIKE ?)"); params.extend([f"%{query_arg}%", f"%{query_arg}%"])
    elif query_type == "by-class":
        extra.append("path_or_class LIKE ?"); params.append(f"%{query_arg}%")
    elif query_type == "by-deeplink":
        extra.append("(artifact_type='deeplink' OR summary LIKE ? OR component LIKE ?)"); params.extend([f"%{query_arg}%", f"%{query_arg}%"])
    elif query_type == "by-auth-artifact":
        extra.append("(feature_guess='auth' OR summary LIKE ? OR path_or_class LIKE ?)"); params.extend([f"%{query_arg}%", f"%{query_arg}%"])
    elif query_type == "candidates":
        extra.append("hypothesis_ids LIKE ?"); params.append(f"%{query_arg}%")
        extra.append("priority_score >= 30")
        limit = min(limit, 5)
    elif query_type == "top":
        if query_arg:
            limit = int(query_arg)
    else:
        raise SystemExit(f"Unknown query type: {query_type}")
    where, wparams = build_where(extra, params)
    rows = conn.execute(f"SELECT artifact_id, platform, artifact_type, component, path_or_class, priority_score, flow_guess, feature_guess, hypothesis_ids FROM artifacts {where} ORDER BY priority_score DESC, artifact_id DESC LIMIT {limit}", wparams).fetchall()
    out(rows)
conn.close()
PYEOF
