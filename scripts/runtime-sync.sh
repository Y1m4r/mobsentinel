#!/bin/bash
# runtime-sync.sh — Sync mobile runtime artifacts into local SQLite index

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

die() { echo "ERROR: $*" >&2; exit 1; }
log_info() { echo "INFO:  $1" >&2; }
log_ok() { echo "OK:    $1" >&2; }

usage() {
    cat >&2 <<'EOF'
Usage:
  ./scripts/runtime-sync.sh --engagement <name> --init
  ./scripts/runtime-sync.sh --engagement <name> --stats
  ./scripts/runtime-sync.sh --engagement <name> [--input FILE] [--source SOURCE] [--platform android|ios] [--artifact-type TYPE]

Reads JSON arrays/JSONL/plain text from stdin or --input and writes data/runtime-artifacts.db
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
    mkdir -p "$(dirname "$dp")"
    (
        exec 9>"$lp"
        flock -w 30 9 || die "Could not acquire lock on ${dp}"
        DB_PATH="$dp" python3 "$@"
    )
}

INPUT_FILE=""
SOURCE="${SOURCE:-unknown}"
PLATFORM="${PLATFORM:-android}"
ARTIFACT_TYPE="${ARTIFACT_TYPE:-generic}"
INIT_ONLY=false
STATS_ONLY=false

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing require_flag

while [[ $# -gt 0 ]]; do
    case "$1" in
        --input) INPUT_FILE="${2:-}"; shift 2 ;;
        --source) SOURCE="${2:-unknown}"; shift 2 ;;
        --platform) PLATFORM="${2:-android}"; shift 2 ;;
        --artifact-type) ARTIFACT_TYPE="${2:-generic}"; shift 2 ;;
        --init) INIT_ONLY=true; shift ;;
        --stats) STATS_ONLY=true; shift ;;
        -h|--help) usage ;;
        -*|*) die "Unknown arg: $1" ;;
    esac
done

require_tools

cmd_init() {
    run_locked_python /dev/stdin <<'PYEOF'
import os, sqlite3
db = os.environ["DB_PATH"]
conn = sqlite3.connect(db)
conn.executescript("""
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    source TEXT NOT NULL,
    platform TEXT NOT NULL,
    flow_guess TEXT,
    feature_guess TEXT,
    component TEXT,
    path_or_class TEXT,
    artifact_type TEXT NOT NULL,
    summary TEXT,
    fingerprint TEXT NOT NULL,
    raw_payload TEXT,
    raw_payload_ref TEXT,
    priority_score INTEGER DEFAULT 0,
    hypothesis_ids TEXT,
    triage_status TEXT DEFAULT 'PENDING' CHECK(triage_status IN ('PENDING','TRIAGED','SELECTED','USED','DISCARDED')),
    is_duplicate INTEGER DEFAULT 0,
    notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_artifacts_fingerprint ON artifacts(fingerprint);
CREATE INDEX IF NOT EXISTS idx_artifacts_flow ON artifacts(flow_guess);
CREATE INDEX IF NOT EXISTS idx_artifacts_type ON artifacts(artifact_type);
CREATE INDEX IF NOT EXISTS idx_artifacts_component ON artifacts(component);
CREATE INDEX IF NOT EXISTS idx_artifacts_priority ON artifacts(priority_score DESC);
""")
conn.close()
PYEOF
    log_ok "Database initialized: $(db_path)"
}

cmd_stats() {
    [ -f "$(db_path)" ] || die "Database not found: $(db_path)"
    run_locked_python /dev/stdin <<'PYEOF'
import json, os, sqlite3
db = os.environ["DB_PATH"]
conn = sqlite3.connect(db)
stats = {
    "total_artifacts": conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0],
    "useful_artifacts": conn.execute("SELECT COUNT(*) FROM artifacts WHERE is_duplicate=0 AND triage_status != 'DISCARDED'").fetchone()[0],
    "by_type": {r[0] or "unknown": r[1] for r in conn.execute("SELECT artifact_type, COUNT(*) FROM artifacts GROUP BY artifact_type")},
    "by_flow": {r[0] or "unclassified": r[1] for r in conn.execute("SELECT flow_guess, COUNT(*) FROM artifacts GROUP BY flow_guess")},
}
print(json.dumps(stats, indent=2))
conn.close()
PYEOF
}

cmd_sync() {
    [ -f "$(db_path)" ] || cmd_init
    local tmp_input
    tmp_input="$(mktemp)"
    RUNTIME_SYNC_TMP_INPUT="$tmp_input"
    trap 'rm -f -- "${RUNTIME_SYNC_TMP_INPUT:-}"' EXIT
    if [ -n "$INPUT_FILE" ]; then
        [ -f "$INPUT_FILE" ] || die "Input file not found: ${INPUT_FILE}"
        cp "$INPUT_FILE" "$tmp_input"
    elif [ ! -t 0 ]; then
        cat > "$tmp_input"
    else
        die "No input provided"
    fi
    [ -s "$tmp_input" ] || die "Empty input"
    RUNTIME_INPUT_FILE="$tmp_input" RUNTIME_SOURCE="$SOURCE" RUNTIME_PLATFORM="$PLATFORM" RUNTIME_ARTIFACT_TYPE="$ARTIFACT_TYPE" \
      run_locked_python /dev/stdin <<'PYEOF'
import hashlib, json, os, sqlite3, sys

db = os.environ["DB_PATH"]
source = os.environ["RUNTIME_SOURCE"]
platform = os.environ["RUNTIME_PLATFORM"]
default_type = os.environ["RUNTIME_ARTIFACT_TYPE"]
raw_input = open(os.environ["RUNTIME_INPUT_FILE"], errors="ignore").read()

def fp(parts):
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]

entries = []
try:
    data = json.loads(raw_input)
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        for key in ("items","entries","artifacts","data","messages"):
            if isinstance(data.get(key), list):
                entries = data[key]
                break
        if not entries:
            entries = [data]
except Exception:
    pass

if not entries:
    for line in raw_input.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except Exception:
            entries.append({"summary": line})

conn = sqlite3.connect(db)
new_count = 0
dup_count = 0
for entry in entries:
    summary = entry.get("summary") or entry.get("message") or entry.get("text") or entry.get("event") or ""
    component = entry.get("component") or entry.get("class") or entry.get("activity") or entry.get("screen") or ""
    path_or_class = entry.get("path") or entry.get("path_or_class") or entry.get("method") or entry.get("file") or component
    artifact_type = entry.get("artifact_type") or entry.get("type") or default_type
    flow_guess = entry.get("flow_guess")
    feature_guess = entry.get("feature_guess")
    raw_payload = json.dumps(entry, ensure_ascii=False)
    raw_payload_ref = entry.get("raw_payload_ref") or entry.get("file") or ""
    fingerprint = fp([platform, source, artifact_type or "", component or "", path_or_class or "", summary or ""])
    try:
        conn.execute("""
            INSERT INTO artifacts (
                source, platform, flow_guess, feature_guess, component, path_or_class,
                artifact_type, summary, fingerprint, raw_payload, raw_payload_ref
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            source, platform, flow_guess, feature_guess, component, path_or_class,
            artifact_type, summary, fingerprint, raw_payload, raw_payload_ref
        ))
        new_count += 1
    except sqlite3.IntegrityError:
        dup_count += 1
conn.commit()
conn.close()
print(f"OK:    Runtime sync complete. Inserted {new_count}, skipped {dup_count} duplicates.", file=sys.stderr)
PYEOF
}

if [ "$INIT_ONLY" = true ]; then
    cmd_init
elif [ "$STATS_ONLY" = true ]; then
    cmd_stats
else
    cmd_sync
fi
