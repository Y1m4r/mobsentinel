#!/bin/bash
# knowledge-db.sh — Unified CLI for structured per-engagement knowledge operations
# Self-initializing SQLite DB with flock-based concurrent access safety.
#
# Usage: ./scripts/knowledge-db.sh --engagement <name> <command> [args...]
#
# Commands:
#   init                                       Create/verify the knowledge DB
#   reject         [opts]                      Record negative evidence
#   check-rejected --hypothesis KEY --target URL
#   candidate      [opts]                      Create a candidate finding
#   evidence       [opts]                      Attach evidence to a candidate
#   promote        [opts]                      Advance candidate state
#   gate           [opts]                      Validate exploitability gate before promotion
#   degrade        [opts]                      Degrade candidate state
#   decide         [opts]                      Append to decision log
#   query          [filters]                   Query the knowledge DB
#   learnings      <sub-command> [opts]        Tactical learnings (add|list|auto-extract|summary)
#   help                                       Print usage

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
COMMAND="${1:-}"
PROJECT=""

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

usage() {
    cat >&2 <<'EOF'
knowledge-db.sh — Unified CLI for per-engagement structured knowledge

Usage: ./scripts/knowledge-db.sh --engagement <name> <command> [args...]

  --engagement <name>   Required. Selects targets/<name>/ as the working directory.

Commands:

  init [--force]
      Create targets/{engagement}/data/knowledge.db with schema. Idempotent.
      --force: delete existing DB and recreate from scratch.

  reject \
      --hypothesis KEY --target URL \
      [--phase N] [--context TEXT] [--variants JSON_ARRAY] \
      [--defense TEXT] [--result TEXT] [--confidence low|medium|high] \
      [--checklist-item ID] [--candidate-id N]
      Record negative evidence. UPSERTs on (hypothesis_key, target).
      Expiration policy:
        confidence=low|medium       -> expires in 30 days
        confidence=high + --defense -> never expires (NULL)
        confidence=high (no defense)-> expires in 90 days

  check-rejected --hypothesis KEY --target URL
      Returns JSON: {"status":"REJECTED"|"NOT_FOUND"|"EXPIRED", ...}

  candidate \
      --title TEXT --target URL \
      [--phase N] [--severity TEXT] [--category TEXT] \
      [--description TEXT] [--checklist-item ID]
      Create a candidate finding (HYPOTHESIS state). Prints candidate_id.

  evidence \
      --candidate-id N --type TYPE --description TEXT \
      [--file PATH] [--content TEXT]
      Attach evidence to a candidate.
      Types: request_response | screenshot | log | script | other
      Prints evidence_id.

  promote \
      --candidate-id N --to STATE \
      [--evidence-id N] [--reason TEXT]
      Advance candidate state. Valid transitions:
        HYPOTHESIS  -> SIGNAL | REPRODUCED | PARTIAL | REJECTED | OBSERVATION
        SIGNAL      -> REPRODUCED | PARTIAL | REJECTED | OBSERVATION
        REPRODUCED  -> CONFIRMED | OBSERVATION
        PARTIAL     -> REPRODUCED | REJECTED | OBSERVATION
      REPRODUCED requires a previously passed gate for REPRODUCED.
      CONFIRMED requires a previously passed gate for CONFIRMED,
      at least 1 evidence record, and a --reason.

  gate \
      --candidate-id N --to STATE \
      --repeatable yes|no \
      --input-causes-effect yes|no \
      --server-side yes|no \
      --crosses-boundary yes|no \
      --in-scope yes|no \
      --poc-steps N
      Validate exploitability gate before promotion.
      All 6 answers must pass for the promotion to proceed.
      Gate rules:
        To REPRODUCED: repeatable=yes AND input-causes-effect=yes
        To CONFIRMED: ALL 6 must be yes (poc-steps <= 5)
      If gate passes, automatically calls promote and records the passed gate.
      If gate fails, prints which questions failed and exits 2.
      Backward compatibility: --program-pays yes|no is accepted as an alias of --in-scope.

  degrade \
      --candidate-id N --to STATE --reason TEXT
      Degrade candidate. Any state -> REJECTED | OBSERVATION.
      --reason is mandatory.

  decide \
      --action TEXT --reason TEXT \
      [--phase N] [--inputs TEXT]
      Append a decision to the log. Prints decision_id.

  query [filters]
      One filter group at a time:
        --rejected                       List active (non-expired) negative evidence
        --rejected --include-expired     Include expired records too
        --rejected --target URL          Filter by target URL
        --candidates                     List all candidate findings
        --candidates --state STATE       Filter by state
        --candidates --target URL        Filter by target
        --decisions                      List decision log (newest first)
        --decisions --phase N            Filter by phase
        --stats                          Summary counts across all tables
      Output: JSON (one object per line for lists; single object for --stats)

  learnings <sub-command> [opts]
      Sub-commands:

      add --category CAT --title TEXT --detail TEXT \
          [--target URL] [--phase N] [--source SOURCE] [--candidate-id N]
          Record a tactical learning. Prints learning_id.

      list [--category CAT] [--target URL] [--reusable-only]
          List learnings. Output: JSON one-per-line.

      auto-extract
          Automatically extract learnings from existing knowledge DB:
          - REJECTED candidates -> rejected_pattern
          - OBSERVATION candidates -> dead_end
          - CONFIRMED candidates -> successful_test
          - Negative evidence with confidence=high -> rejected_pattern
          Skips if learning already exists for that candidate.

      summary
          Print human-readable summary of learnings by category.

  help | --help | -h
      Print this usage.

Exit codes: 0=success  1=error  2=validation failure (invalid transition, bad input)
EOF
    exit 1
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

die_validation() {
    echo "VALIDATION_ERROR: $*" >&2
    exit 2
}

require_project() {
    if [ -z "$PROJECT" ]; then
        die "Engagement is required: pass --engagement <name>."
    fi
}

require_tools() {
    for tool in python3 flock; do
        if ! command -v "$tool" &>/dev/null; then
            die "Required tool not found: ${tool}. Install it before continuing."
        fi
    done
}

db_path() {
    echo "${TARGET_ROOT}/data/knowledge.db"
}

lock_path() {
    echo "$(db_path).lock"
}

require_db() {
    local dp
    dp="$(db_path)"
    if [ ! -f "$dp" ]; then
        die "Knowledge DB not found at ${dp}. Run: $(basename "$0") --engagement ${PROJECT} init"
    fi
}

ensure_schema() {
    local dp
    dp="$(db_path)"
    [ -f "$dp" ] || return 0
    run_locked_python - <<'PYEOF' >/dev/null
import os, sqlite3
db = os.environ["DB_PATH"]
conn = sqlite3.connect(db)
conn.executescript("""
CREATE TABLE IF NOT EXISTS exploitability_gates (
    gate_id                INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id           INTEGER NOT NULL REFERENCES candidate_findings(candidate_id),
    target_state           TEXT NOT NULL CHECK(target_state IN ('REPRODUCED','CONFIRMED')),
    repeatable             INTEGER NOT NULL,
    input_causes_effect    INTEGER NOT NULL,
    server_side            INTEGER NOT NULL,
    crosses_boundary       INTEGER NOT NULL,
    in_scope               INTEGER NOT NULL,
    poc_steps              INTEGER NOT NULL,
    passed                 INTEGER NOT NULL CHECK(passed IN (0,1)),
    notes                  TEXT,
    created_at             DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_gates_candidate_state ON exploitability_gates(candidate_id, target_state, passed);
""")
conn.close()
PYEOF
}

# Run Python3 inside an exclusive flock on the DB lock file.
# All arguments after the first are passed as sys.argv to Python.
# DB_PATH is injected via environment.
# The Python script is read from a heredoc in each caller.
run_locked_python() {
    local dp
    dp="$(db_path)"
    local lp
    lp="$(lock_path)"

    mkdir -p "$(dirname "$dp")"
    mkdir -p "$(dirname "$lp")"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock on ${dp} after 30s. Another process may be stuck." >&2
            exit 1
        fi
        DB_PATH="$dp" python3 "$@"
    )
}

# ---------------------------------------------------------------------------
# Command: init
# ---------------------------------------------------------------------------

cmd_init() {
    require_project
    require_tools

    # Parse --force flag (passed after project name)
    local force=false
    local i=2
    while [ $i -le $# ]; do
        case "${!i}" in
            --force) force=true ;;
        esac
        i=$((i+1))
    done

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    mkdir -p "$(dirname "$dp")"
    mkdir -p "$(dirname "$lp")"

    # --force: delete existing DB before reinitializing
    if [ "$force" = true ] && [ -f "$dp" ]; then
        rm -f "$dp" "${dp}-wal" "${dp}-shm"
        echo "INFO: Removed existing knowledge DB (--force)" >&2
    fi

    # Migration check: verify existing DB supports SIGNAL state
    if [ "$force" != true ] && [ -f "$dp" ]; then
        if ! python3 -c "
import sqlite3, os, sys
conn = sqlite3.connect('${dp}')
try:
    conn.execute(\"INSERT INTO candidate_findings (title, target, state) VALUES ('__signal_test__', '__test__', 'SIGNAL')\")
    conn.execute(\"DELETE FROM candidate_findings WHERE title='__signal_test__'\")
    conn.commit()
except sqlite3.IntegrityError:
    print('WARNING: Existing DB does not support the SIGNAL state. Run with --force to recreate.', file=sys.stderr)
    print('WARNING: This will DELETE the existing DB. Back it up first if needed.', file=sys.stderr)
    sys.exit(2)
except sqlite3.OperationalError:
    pass  # Table doesn't exist yet — will be created below
finally:
    conn.close()
" 2>&1; then
            exit 2
        fi
    fi

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - <<'PYEOF'
import sqlite3, os, sys

DB_PATH = os.environ["DB_PATH"]
conn = sqlite3.connect(DB_PATH)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")

stmts = [
    """CREATE TABLE IF NOT EXISTS negative_evidence (
        rejection_id          INTEGER PRIMARY KEY AUTOINCREMENT,
        hypothesis_key        TEXT    NOT NULL,
        target                TEXT    NOT NULL,
        phase                 INTEGER,
        context               TEXT,
        attempted_variants    TEXT,
        observed_defense      TEXT,
        result                TEXT    NOT NULL,
        confidence            TEXT    NOT NULL CHECK(confidence IN ('low','medium','high')),
        expires_at            TEXT,
        linked_checklist_item TEXT,
        linked_candidate_id   INTEGER REFERENCES candidate_findings(candidate_id),
        created_at            TEXT    NOT NULL DEFAULT (datetime('now')),
        UNIQUE(hypothesis_key, target)
    )""",

    """CREATE TABLE IF NOT EXISTS candidate_findings (
        candidate_id          INTEGER PRIMARY KEY AUTOINCREMENT,
        title                 TEXT    NOT NULL,
        target                TEXT    NOT NULL,
        phase                 INTEGER,
        severity              TEXT,
        category              TEXT,
        description           TEXT,
        state                 TEXT    NOT NULL DEFAULT 'HYPOTHESIS'
                                      CHECK(state IN ('HYPOTHESIS','SIGNAL','REPRODUCED','PARTIAL',
                                                      'REJECTED','OBSERVATION','CONFIRMED')),
        linked_checklist_item TEXT,
        linked_flow           TEXT,
        created_at            TEXT    NOT NULL DEFAULT (datetime('now')),
        updated_at            TEXT    NOT NULL DEFAULT (datetime('now'))
    )""",

    """CREATE TABLE IF NOT EXISTS evidence (
        evidence_id   INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id  INTEGER NOT NULL REFERENCES candidate_findings(candidate_id),
        type          TEXT    NOT NULL CHECK(type IN ('request_response','screenshot',
                                                     'log','script','other')),
        description   TEXT    NOT NULL,
        file_path     TEXT,
        content       TEXT,
        created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
    )""",

    """CREATE TABLE IF NOT EXISTS state_transitions (
        transition_id INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id  INTEGER NOT NULL REFERENCES candidate_findings(candidate_id),
        from_state    TEXT    NOT NULL,
        to_state      TEXT    NOT NULL,
        reason        TEXT,
        evidence_id   INTEGER REFERENCES evidence(evidence_id),
        created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
    )""",

    """CREATE TABLE IF NOT EXISTS exploitability_gates (
        gate_id                INTEGER PRIMARY KEY AUTOINCREMENT,
        candidate_id           INTEGER NOT NULL REFERENCES candidate_findings(candidate_id),
        target_state           TEXT NOT NULL CHECK(target_state IN ('REPRODUCED','CONFIRMED')),
        repeatable             INTEGER NOT NULL,
        input_causes_effect    INTEGER NOT NULL,
        server_side            INTEGER NOT NULL,
        crosses_boundary       INTEGER NOT NULL,
        in_scope               INTEGER NOT NULL,
        poc_steps              INTEGER NOT NULL,
        passed                 INTEGER NOT NULL CHECK(passed IN (0,1)),
        notes                  TEXT,
        created_at             DATETIME DEFAULT CURRENT_TIMESTAMP
    )""",

    """CREATE TABLE IF NOT EXISTS decision_log (
        decision_id       INTEGER PRIMARY KEY AUTOINCREMENT,
        phase             INTEGER,
        action            TEXT    NOT NULL,
        reason            TEXT    NOT NULL,
        inputs_considered TEXT,
        outcome           TEXT,
        created_at        TEXT    NOT NULL DEFAULT (datetime('now'))
    )""",

    """CREATE TABLE IF NOT EXISTS tactical_learnings (
        learning_id        INTEGER PRIMARY KEY AUTOINCREMENT,
        category           TEXT NOT NULL CHECK(category IN (
                               'rejected_pattern',
                               'false_positive',
                               'successful_test',
                               'dead_end',
                               'program_constraint',
                               'high_signal_area',
                               'best_artifact'
                           )),
        target             TEXT,
        phase              INTEGER,
        title              TEXT NOT NULL,
        detail             TEXT NOT NULL,
        source             TEXT CHECK(source IN ('negative_evidence', 'observation', 'confirmed', 'manual')),
        linked_candidate_id INTEGER REFERENCES candidate_findings(candidate_id),
        reusable           INTEGER NOT NULL DEFAULT 1,
        created_at         DATETIME DEFAULT CURRENT_TIMESTAMP
    )""",

    "CREATE INDEX IF NOT EXISTS idx_learnings_category ON tactical_learnings(category)",
    "CREATE INDEX IF NOT EXISTS idx_learnings_target ON tactical_learnings(target)",
    "CREATE INDEX IF NOT EXISTS idx_gates_candidate_state ON exploitability_gates(candidate_id, target_state, passed)",
]

for stmt in stmts:
    conn.execute(stmt)
conn.commit()
conn.close()

print(f"OK: Knowledge DB ready at {DB_PATH}", file=sys.stderr)
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Command: reject
# ---------------------------------------------------------------------------

cmd_reject() {
    require_project
    require_tools
    require_db

    local hypothesis="" target="" phase="" context="" variants=""
    local defense="" result="rejected" confidence="medium"
    local checklist_item="" candidate_id=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --hypothesis)    i=$((i+1)); hypothesis="${!i:-}" ;;
            --target)        i=$((i+1)); target="${!i:-}" ;;
            --phase)         i=$((i+1)); phase="${!i:-}" ;;
            --context)       i=$((i+1)); context="${!i:-}" ;;
            --variants)      i=$((i+1)); variants="${!i:-}" ;;
            --defense)       i=$((i+1)); defense="${!i:-}" ;;
            --result)        i=$((i+1)); result="${!i:-}" ;;
            --confidence)    i=$((i+1)); confidence="${!i:-}" ;;
            --checklist-item) i=$((i+1)); checklist_item="${!i:-}" ;;
            --candidate-id)  i=$((i+1)); candidate_id="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    [ -z "$hypothesis" ] && die_validation "--hypothesis KEY is required"
    [ -z "$target"     ] && die_validation "--target URL is required"

    case "$confidence" in
        low|medium|high) ;;
        *) die_validation "--confidence must be: low, medium, or high (got: '${confidence}')" ;;
    esac

    if [ -n "$variants" ]; then
        if ! python3 -c "import json,sys; v=json.loads(sys.argv[1]); assert isinstance(v,list)" "$variants" 2>/dev/null; then
            die_validation "--variants must be a valid JSON array (e.g. '[\"reflected\",\"stored\"]')"
        fi
    fi

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - \
            "$hypothesis" "$target" "$phase" "$context" "$variants" \
            "$defense" "$result" "$confidence" "$checklist_item" "$candidate_id" <<'PYEOF'
import sqlite3, os, sys, json
from datetime import datetime, timedelta, timezone

DB_PATH     = os.environ["DB_PATH"]
hypothesis  = sys.argv[1]
target      = sys.argv[2]
phase       = int(sys.argv[3]) if sys.argv[3] else None
context     = sys.argv[4] or None
variants    = sys.argv[5] or None
defense     = sys.argv[6] or None
result      = sys.argv[7]
confidence  = sys.argv[8]
checklist_item = sys.argv[9] or None

import re
from urllib.parse import urlparse

def normalize_hypothesis_key(raw):
    """Canonical normalization for hypothesis keys.
    Deterministic: lowercase, collapse whitespace, normalize path separators,
    strip path params/fragments, remove trailing slashes from paths.
    Examples:
      'XSS:/api/v1/edit/'    -> 'xss:/api/v1/edit'
      'sqli: /API/Search '   -> 'sqli:/api/search'
      'IDOR:/api/users/{id}' -> 'idor:/api/users/{id}'
    """
    s = raw.strip().lower()
    s = re.sub(r'\s+', '', s)  # remove all whitespace
    # If format is TYPE:PATH, normalize the path part
    if ':' in s:
        parts = s.split(':', 1)
        vuln_type = parts[0].strip()
        path = parts[1].strip()
        # Remove trailing slash(es) from path
        path = path.rstrip('/')
        # Collapse multiple slashes
        path = re.sub(r'/{2,}', '/', path)
        s = f"{vuln_type}:{path}"
    return s

def normalize_target(raw):
    """Canonical normalization for target URLs.
    Lowercase scheme+host, remove default ports, strip trailing slash.
    """
    s = raw.strip()
    try:
        parsed = urlparse(s)
        scheme = (parsed.scheme or 'https').lower()
        host = (parsed.hostname or '').lower()
        port = parsed.port
        # Remove default ports
        if (scheme == 'https' and port == 443) or (scheme == 'http' and port == 80):
            port = None
        netloc = f"{host}:{port}" if port else host
        path = (parsed.path or '/').rstrip('/') or ''
        return f"{scheme}://{netloc}{path}"
    except Exception:
        return s.lower().rstrip('/')

hypothesis = normalize_hypothesis_key(hypothesis)
target = normalize_target(target)
candidate_id   = int(sys.argv[10]) if sys.argv[10] else None

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")

now = datetime.now(timezone.utc)
if confidence in ('low', 'medium'):
    expires_at = (now + timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%SZ')
elif confidence == 'high' and defense:
    expires_at = None
else:
    expires_at = (now + timedelta(days=90)).strftime('%Y-%m-%dT%H:%M:%SZ')

CONFIDENCE_RANK = {'low': 0, 'medium': 1, 'high': 2}

existing = conn.execute(
    'SELECT rejection_id, confidence FROM negative_evidence WHERE hypothesis_key=? AND target=?',
    (hypothesis, target)
).fetchone()

if existing:
    old_rank = CONFIDENCE_RANK.get(existing['confidence'], 0)
    new_rank = CONFIDENCE_RANK.get(confidence, 0)
    rid = existing['rejection_id']
    if new_rank >= old_rank:
        conn.execute('''
            UPDATE negative_evidence
            SET phase=?, context=?, attempted_variants=?, observed_defense=?,
                result=?, confidence=?, expires_at=?,
                linked_checklist_item=?, linked_candidate_id=?
            WHERE hypothesis_key=? AND target=?
        ''', (phase, context, variants, defense, result, confidence, expires_at,
              checklist_item, candidate_id, hypothesis, target))
        action = 'UPSERTED'
    else:
        conn.execute(
            'UPDATE negative_evidence SET context=?, result=? WHERE hypothesis_key=? AND target=?',
            (context, result, hypothesis, target)
        )
        action = 'PARTIAL_UPDATE (existing confidence is higher — kept)'
else:
    cur = conn.execute('''
        INSERT INTO negative_evidence
          (hypothesis_key, target, phase, context, attempted_variants, observed_defense,
           result, confidence, expires_at, linked_checklist_item, linked_candidate_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)
    ''', (hypothesis, target, phase, context, variants, defense,
          result, confidence, expires_at, checklist_item, candidate_id))
    rid = cur.lastrowid
    action = 'INSERTED'

conn.commit()
conn.close()

out = {'rejection_id': rid, 'action': action, 'hypothesis_key': hypothesis,
       'target': target, 'confidence': confidence, 'expires_at': expires_at}
print(json.dumps(out))
print(f"OK: Negative evidence {action} (rejection_id={rid})", file=sys.stderr)
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Command: check-rejected
# ---------------------------------------------------------------------------

cmd_check_rejected() {
    require_project
    require_tools
    require_db

    local hypothesis="" target=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --hypothesis) i=$((i+1)); hypothesis="${!i:-}" ;;
            --target)     i=$((i+1)); target="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    [ -z "$hypothesis" ] && die_validation "--hypothesis KEY is required"
    [ -z "$target"     ] && die_validation "--target URL is required"

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - "$hypothesis" "$target" <<'PYEOF'
import sqlite3, os, sys, json, re
from datetime import datetime, timezone
from urllib.parse import urlparse

def normalize_hypothesis_key(raw):
    s = raw.strip().lower()
    s = re.sub(r'\s+', '', s)
    if ':' in s:
        parts = s.split(':', 1)
        vuln_type = parts[0].strip()
        path = parts[1].strip().rstrip('/')
        path = re.sub(r'/{2,}', '/', path)
        s = f"{vuln_type}:{path}"
    return s

def normalize_target(raw):
    s = raw.strip()
    try:
        parsed = urlparse(s)
        scheme = (parsed.scheme or 'https').lower()
        host = (parsed.hostname or '').lower()
        port = parsed.port
        if (scheme == 'https' and port == 443) or (scheme == 'http' and port == 80):
            port = None
        netloc = f"{host}:{port}" if port else host
        path = (parsed.path or '/').rstrip('/') or ''
        return f"{scheme}://{netloc}{path}"
    except Exception:
        return s.lower().rstrip('/')

DB_PATH    = os.environ["DB_PATH"]
hypothesis = normalize_hypothesis_key(sys.argv[1])
target     = normalize_target(sys.argv[2])

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")

row = conn.execute('''
    SELECT rejection_id, confidence, observed_defense, expires_at,
           attempted_variants, created_at
    FROM negative_evidence
    WHERE hypothesis_key=? AND target=?
''', (hypothesis, target)).fetchone()
conn.close()

if row is None:
    print(json.dumps({'status': 'NOT_FOUND'}))
    sys.exit(0)

now = datetime.now(timezone.utc)
expires_at = row['expires_at']

if expires_at is not None:
    try:
        exp_dt = datetime.fromisoformat(expires_at.replace('Z', '+00:00'))
        if exp_dt < now:
            expired_days_ago = (now - exp_dt).days
            print(json.dumps({'status': 'EXPIRED',
                              'original_confidence': row['confidence'],
                              'expired_days_ago': expired_days_ago}))
            sys.exit(0)
    except ValueError:
        pass

created_at = row['created_at']
try:
    # SQLite datetime('now') returns naive UTC — strip any TZ marker and compare naive
    created_dt = datetime.fromisoformat(created_at.replace('Z', ''))
    now_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    age_days = (now_naive - created_dt).days
except ValueError:
    age_days = None

variants_raw = row['attempted_variants']
try:
    variants_list = json.loads(variants_raw) if variants_raw else []
except (json.JSONDecodeError, TypeError):
    variants_list = [variants_raw] if variants_raw else []

print(json.dumps({
    'status': 'REJECTED',
    'confidence': row['confidence'],
    'defense': row['observed_defense'],
    'expires_at': expires_at,
    'variants_tried': variants_list,
    'age_days': age_days
}))
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Command: candidate
# ---------------------------------------------------------------------------

cmd_candidate() {
    require_project
    require_tools
    require_db

    local title="" target="" phase="" severity="" category="" description="" checklist_item=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --title)          i=$((i+1)); title="${!i:-}" ;;
            --target)         i=$((i+1)); target="${!i:-}" ;;
            --phase)          i=$((i+1)); phase="${!i:-}" ;;
            --severity)       i=$((i+1)); severity="${!i:-}" ;;
            --category)       i=$((i+1)); category="${!i:-}" ;;
            --description)    i=$((i+1)); description="${!i:-}" ;;
            --checklist-item) i=$((i+1)); checklist_item="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    [ -z "$title"  ] && die_validation "--title TEXT is required"
    [ -z "$target" ] && die_validation "--target URL is required"

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - \
            "$title" "$target" "$phase" "$severity" "$category" \
            "$description" "$checklist_item" <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH       = os.environ["DB_PATH"]
title         = sys.argv[1]
target        = sys.argv[2]
phase         = int(sys.argv[3]) if sys.argv[3] else None
severity      = sys.argv[4] or None
category      = sys.argv[5] or None
description   = sys.argv[6] or None
checklist_item = sys.argv[7] or None

conn = sqlite3.connect(DB_PATH)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")

cur = conn.execute('''
    INSERT INTO candidate_findings
      (title, target, phase, severity, category, description, linked_checklist_item)
    VALUES (?,?,?,?,?,?,?)
''', (title, target, phase, severity, category, description, checklist_item))
conn.commit()
cid = cur.lastrowid
conn.close()

print(json.dumps({'candidate_id': cid, 'state': 'HYPOTHESIS', 'title': title, 'target': target}))
print(f"OK: Candidate created (candidate_id={cid}, state=HYPOTHESIS)", file=sys.stderr)
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Command: evidence
# ---------------------------------------------------------------------------

cmd_evidence() {
    require_project
    require_tools
    require_db

    local candidate_id="" type="" description="" file_path="" content=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --candidate-id) i=$((i+1)); candidate_id="${!i:-}" ;;
            --type)         i=$((i+1)); type="${!i:-}" ;;
            --description)  i=$((i+1)); description="${!i:-}" ;;
            --file)         i=$((i+1)); file_path="${!i:-}" ;;
            --content)      i=$((i+1)); content="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    [ -z "$candidate_id" ] && die_validation "--candidate-id N is required"
    [ -z "$type"         ] && die_validation "--type TYPE is required"
    [ -z "$description"  ] && die_validation "--description TEXT is required"

    case "$type" in
        request_response|screenshot|log|script|other) ;;
        *) die_validation "--type must be one of: request_response, screenshot, log, script, other (got: '${type}')" ;;
    esac

    if ! [[ "$candidate_id" =~ ^[0-9]+$ ]]; then
        die_validation "--candidate-id must be a positive integer"
    fi

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - \
            "$candidate_id" "$type" "$description" "$file_path" "$content" <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH      = os.environ["DB_PATH"]
candidate_id = int(sys.argv[1])
ev_type      = sys.argv[2]
description  = sys.argv[3]
file_path    = sys.argv[4] or None
content      = sys.argv[5] or None

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")

row = conn.execute(
    'SELECT candidate_id FROM candidate_findings WHERE candidate_id=?', (candidate_id,)
).fetchone()
if row is None:
    print(f"ERROR: candidate_id={candidate_id} not found in candidate_findings.", file=sys.stderr)
    sys.exit(1)

cur = conn.execute('''
    INSERT INTO evidence (candidate_id, type, description, file_path, content)
    VALUES (?,?,?,?,?)
''', (candidate_id, ev_type, description, file_path, content))
conn.commit()
eid = cur.lastrowid
conn.close()

print(json.dumps({'evidence_id': eid, 'candidate_id': candidate_id, 'type': ev_type}))
print(f"OK: Evidence attached (evidence_id={eid}, candidate_id={candidate_id})", file=sys.stderr)
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Command: promote
# ---------------------------------------------------------------------------

cmd_promote() {
    require_project
    require_tools
    require_db

    local candidate_id="" to_state="" evidence_id="" reason=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --candidate-id) i=$((i+1)); candidate_id="${!i:-}" ;;
            --to)           i=$((i+1)); to_state="${!i:-}" ;;
            --evidence-id)  i=$((i+1)); evidence_id="${!i:-}" ;;
            --reason)       i=$((i+1)); reason="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    [ -z "$candidate_id" ] && die_validation "--candidate-id N is required"
    [ -z "$to_state"     ] && die_validation "--to STATE is required"

    if ! [[ "$candidate_id" =~ ^[0-9]+$ ]]; then
        die_validation "--candidate-id must be a positive integer"
    fi

    case "$to_state" in
        SIGNAL|REPRODUCED|PARTIAL|REJECTED|OBSERVATION|CONFIRMED) ;;
        *) die_validation "--to must be one of: SIGNAL, REPRODUCED, PARTIAL, REJECTED, OBSERVATION, CONFIRMED (got: '${to_state}')" ;;
    esac

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - \
            "$candidate_id" "$to_state" "$evidence_id" "$reason" <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH      = os.environ["DB_PATH"]
candidate_id = int(sys.argv[1])
to_state     = sys.argv[2]
evidence_id  = int(sys.argv[3]) if sys.argv[3] else None
reason       = sys.argv[4] or None

VALID_PROMOTIONS = {
    'HYPOTHESIS': {'SIGNAL', 'REPRODUCED', 'PARTIAL', 'REJECTED', 'OBSERVATION'},
    'SIGNAL':     {'REPRODUCED', 'PARTIAL', 'REJECTED', 'OBSERVATION'},
    'REPRODUCED': {'CONFIRMED', 'OBSERVATION'},
    'PARTIAL':    {'REPRODUCED', 'REJECTED', 'OBSERVATION'},
}

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")

row = conn.execute(
    'SELECT candidate_id, state, title FROM candidate_findings WHERE candidate_id=?',
    (candidate_id,)
).fetchone()

if row is None:
    print(f"ERROR: candidate_id={candidate_id} not found.", file=sys.stderr)
    sys.exit(1)

from_state = row['state']
title      = row['title']

allowed = VALID_PROMOTIONS.get(from_state, set())
if to_state not in allowed:
    allowed_str = ', '.join(sorted(allowed)) if allowed else 'none'
    print(f"VALIDATION_ERROR: Cannot promote from {from_state} to {to_state}. "
          f"Allowed from {from_state}: [{allowed_str}]. "
          f"Use the degrade command to move to REJECTED or OBSERVATION from non-HYPOTHESIS states.",
          file=sys.stderr)
    sys.exit(2)

# Validate evidence_id belongs to this candidate (if provided)
if evidence_id is not None:
    ev_row = conn.execute(
        'SELECT evidence_id, candidate_id FROM evidence WHERE evidence_id=?', (evidence_id,)
    ).fetchone()
    if ev_row is None:
        print(f"VALIDATION_ERROR: evidence_id={evidence_id} does not exist.", file=sys.stderr)
        sys.exit(2)
    if ev_row['candidate_id'] != candidate_id:
        print(f"VALIDATION_ERROR: evidence_id={evidence_id} belongs to candidate_id={ev_row['candidate_id']}, "
              f"not candidate_id={candidate_id}.", file=sys.stderr)
        sys.exit(2)

if to_state == 'CONFIRMED':
    gate_count = conn.execute(
        "SELECT COUNT(*) AS c FROM exploitability_gates WHERE candidate_id=? AND target_state='CONFIRMED' AND passed=1",
        (candidate_id,)
    ).fetchone()['c']
    if gate_count == 0:
        print("VALIDATION_ERROR: CONFIRMED state requires a previously passed exploitability gate for CONFIRMED. "
              "Run: knowledge-db.sh gate ... --to CONFIRMED ...", file=sys.stderr)
        sys.exit(2)
    ev_count = conn.execute(
        'SELECT COUNT(*) AS c FROM evidence WHERE candidate_id=?', (candidate_id,)
    ).fetchone()['c']
    if ev_count == 0:
        print(f"VALIDATION_ERROR: CONFIRMED state requires at least 1 evidence record linked to this candidate. "
              f"Add evidence first: knowledge-db.sh evidence {candidate_id} --candidate-id {candidate_id} ...",
              file=sys.stderr)
        sys.exit(2)
    if not reason:
        print("VALIDATION_ERROR: CONFIRMED state requires a --reason justification.", file=sys.stderr)
        sys.exit(2)

if to_state == 'REPRODUCED':
    gate_count = conn.execute(
        "SELECT COUNT(*) AS c FROM exploitability_gates WHERE candidate_id=? AND target_state='REPRODUCED' AND passed=1",
        (candidate_id,)
    ).fetchone()['c']
    if gate_count == 0:
        print("VALIDATION_ERROR: REPRODUCED state requires a previously passed exploitability gate for REPRODUCED. "
              "Run: knowledge-db.sh gate ... --to REPRODUCED ...", file=sys.stderr)
        sys.exit(2)

conn.execute('''
    UPDATE candidate_findings SET state=?, updated_at=datetime('now') WHERE candidate_id=?
''', (to_state, candidate_id))
conn.execute('''
    INSERT INTO state_transitions (candidate_id, from_state, to_state, reason, evidence_id)
    VALUES (?,?,?,?,?)
''', (candidate_id, from_state, to_state, reason, evidence_id))
conn.commit()
conn.close()

out = {'candidate_id': candidate_id, 'title': title, 'from_state': from_state,
       'to_state': to_state, 'reason': reason, 'evidence_id': evidence_id}
print(json.dumps(out))
print(f"OK: candidate_id={candidate_id} promoted {from_state} -> {to_state}", file=sys.stderr)
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Command: gate
# ---------------------------------------------------------------------------

cmd_gate() {
    require_project
    require_tools
    require_db

    local candidate_id="" to_state="" evidence_id="" reason=""
    local repeatable="" input_causes_effect="" server_side=""
    local crosses_boundary="" in_scope="" poc_steps=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --candidate-id)        i=$((i+1)); candidate_id="${!i:-}" ;;
            --to)                  i=$((i+1)); to_state="${!i:-}" ;;
            --evidence-id)         i=$((i+1)); evidence_id="${!i:-}" ;;
            --reason)              i=$((i+1)); reason="${!i:-}" ;;
            --repeatable)          i=$((i+1)); repeatable="${!i:-}" ;;
            --input-causes-effect) i=$((i+1)); input_causes_effect="${!i:-}" ;;
            --server-side)         i=$((i+1)); server_side="${!i:-}" ;;
            --crosses-boundary)    i=$((i+1)); crosses_boundary="${!i:-}" ;;
            --in-scope|--program-pays) i=$((i+1)); in_scope="${!i:-}" ;;
            --poc-steps)           i=$((i+1)); poc_steps="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    [ -z "$candidate_id" ]        && die_validation "--candidate-id N is required"
    [ -z "$to_state" ]            && die_validation "--to STATE is required"
    [ -z "$repeatable" ]          && die_validation "--repeatable yes|no is required"
    [ -z "$input_causes_effect" ] && die_validation "--input-causes-effect yes|no is required"
    [ -z "$server_side" ]         && die_validation "--server-side yes|no is required"
    [ -z "$crosses_boundary" ]    && die_validation "--crosses-boundary yes|no is required"
    [ -z "$in_scope" ]            && die_validation "--in-scope yes|no is required"
    [ -z "$poc_steps" ]           && die_validation "--poc-steps N is required"

    if ! [[ "$candidate_id" =~ ^[0-9]+$ ]]; then
        die_validation "--candidate-id must be a positive integer"
    fi

    if ! [[ "$poc_steps" =~ ^[0-9]+$ ]]; then
        die_validation "--poc-steps must be a positive integer"
    fi

    case "$to_state" in
        REPRODUCED|CONFIRMED) ;;
        *) die_validation "gate only supports --to REPRODUCED or CONFIRMED (got: '${to_state}')" ;;
    esac

    local -a gate_flag_names=(repeatable input_causes_effect server_side crosses_boundary in_scope)
    local -a gate_flag_values=("$repeatable" "$input_causes_effect" "$server_side" "$crosses_boundary" "$in_scope")
    local flag_name flag_val
    for i in "${!gate_flag_names[@]}"; do
        flag_name="${gate_flag_names[$i]}"
        flag_val="${gate_flag_values[$i]}"
        case "$flag_val" in
            yes|no) ;;
            *) die_validation "--${flag_name//_/-} must be yes or no (got: '${flag_val}')" ;;
        esac
    done

    # Validate gate questions based on target state
    local failures=""
    local fail_count=0

    if [ "$to_state" = "REPRODUCED" ]; then
        if [ "$repeatable" != "yes" ]; then
            failures="${failures}  FAIL: --repeatable must be yes (got: ${repeatable})\n"
            fail_count=$((fail_count + 1))
        fi
        if [ "$input_causes_effect" != "yes" ]; then
            failures="${failures}  FAIL: --input-causes-effect must be yes (got: ${input_causes_effect})\n"
            fail_count=$((fail_count + 1))
        fi
    elif [ "$to_state" = "CONFIRMED" ]; then
        if [ "$repeatable" != "yes" ]; then
            failures="${failures}  FAIL: --repeatable must be yes (got: ${repeatable})\n"
            fail_count=$((fail_count + 1))
        fi
        if [ "$input_causes_effect" != "yes" ]; then
            failures="${failures}  FAIL: --input-causes-effect must be yes (got: ${input_causes_effect})\n"
            fail_count=$((fail_count + 1))
        fi
        if [ "$server_side" != "yes" ]; then
            failures="${failures}  FAIL: --server-side must be yes (got: ${server_side})\n"
            fail_count=$((fail_count + 1))
        fi
        if [ "$crosses_boundary" != "yes" ]; then
            failures="${failures}  FAIL: --crosses-boundary must be yes (got: ${crosses_boundary})\n"
            fail_count=$((fail_count + 1))
        fi
        if [ "$in_scope" != "yes" ]; then
            failures="${failures}  FAIL: --in-scope must be yes (got: ${in_scope})\n"
            fail_count=$((fail_count + 1))
        fi
        if [ "$poc_steps" -gt 5 ]; then
            failures="${failures}  FAIL: --poc-steps must be <= 5 (got: ${poc_steps})\n"
            fail_count=$((fail_count + 1))
        fi
    fi

    local passed=1
    [ $fail_count -gt 0 ] && passed=0

    run_locked_python - \
        "$candidate_id" "$to_state" "$repeatable" "$input_causes_effect" "$server_side" \
        "$crosses_boundary" "$in_scope" "$poc_steps" "$passed" <<'PYEOF'
import os, sqlite3, sys
db = os.environ["DB_PATH"]
candidate_id = int(sys.argv[1])
target_state = sys.argv[2]
def yn(v): return 1 if v == 'yes' else 0
repeatable = yn(sys.argv[3])
input_causes_effect = yn(sys.argv[4])
server_side = yn(sys.argv[5])
crosses_boundary = yn(sys.argv[6])
in_scope = yn(sys.argv[7])
poc_steps = int(sys.argv[8])
passed = int(sys.argv[9])
notes = f"Gate {'passed' if passed else 'failed'} for {target_state}"
conn = sqlite3.connect(db)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")
conn.execute("""
    INSERT INTO exploitability_gates (
        candidate_id, target_state, repeatable, input_causes_effect, server_side,
        crosses_boundary, in_scope, poc_steps, passed, notes
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
""", (candidate_id, target_state, repeatable, input_causes_effect, server_side,
      crosses_boundary, in_scope, poc_steps, passed, notes))
conn.commit()
conn.close()
PYEOF

    if [ $fail_count -gt 0 ]; then
        echo "GATE_FAILED: ${fail_count} question(s) did not pass for promotion to ${to_state}:" >&2
        printf "%b" "$failures" >&2
        echo "Promotion to ${to_state} blocked. Fix the failing conditions or choose a different target state." >&2
        exit 2
    fi

    echo "GATE_PASSED: All questions passed for ${to_state}. Proceeding with promotion." >&2

    # Build promote args — delegate to cmd_promote
    # We need to reconstruct $@ with the promote-relevant flags
    local promote_args=("$0" "--candidate-id" "$candidate_id" "--to" "$to_state")
    if [ -n "$evidence_id" ]; then
        promote_args+=("--evidence-id" "$evidence_id")
    fi
    if [ -n "$reason" ]; then
        promote_args+=("--reason" "$reason")
    fi

    # Re-invoke promote by setting positional parameters
    set -- "${promote_args[@]}"
    cmd_promote "$@"
}

# ---------------------------------------------------------------------------
# Command: degrade
# ---------------------------------------------------------------------------

cmd_degrade() {
    require_project
    require_tools
    require_db

    local candidate_id="" to_state="" reason=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --candidate-id) i=$((i+1)); candidate_id="${!i:-}" ;;
            --to)           i=$((i+1)); to_state="${!i:-}" ;;
            --reason)       i=$((i+1)); reason="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    [ -z "$candidate_id" ] && die_validation "--candidate-id N is required"
    [ -z "$to_state"     ] && die_validation "--to STATE is required"
    [ -z "$reason"       ] && die_validation "--reason TEXT is required (document why)"

    if ! [[ "$candidate_id" =~ ^[0-9]+$ ]]; then
        die_validation "--candidate-id must be a positive integer"
    fi

    case "$to_state" in
        REJECTED|OBSERVATION) ;;
        *) die_validation "--to for degrade must be: REJECTED or OBSERVATION (got: '${to_state}')" ;;
    esac

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - "$candidate_id" "$to_state" "$reason" <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH      = os.environ["DB_PATH"]
candidate_id = int(sys.argv[1])
to_state     = sys.argv[2]
reason       = sys.argv[3]

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")

row = conn.execute(
    'SELECT candidate_id, state, title FROM candidate_findings WHERE candidate_id=?',
    (candidate_id,)
).fetchone()

if row is None:
    print(f"ERROR: candidate_id={candidate_id} not found.", file=sys.stderr)
    sys.exit(1)

from_state = row['state']
title      = row['title']

if from_state == to_state:
    print(f"VALIDATION_ERROR: candidate_id={candidate_id} is already in state {from_state}.", file=sys.stderr)
    sys.exit(2)

conn.execute('''
    UPDATE candidate_findings SET state=?, updated_at=datetime('now') WHERE candidate_id=?
''', (to_state, candidate_id))
conn.execute('''
    INSERT INTO state_transitions (candidate_id, from_state, to_state, reason)
    VALUES (?,?,?,?)
''', (candidate_id, from_state, to_state, reason))
conn.commit()
conn.close()

out = {'candidate_id': candidate_id, 'title': title, 'from_state': from_state,
       'to_state': to_state, 'reason': reason}
print(json.dumps(out))
print(f"OK: candidate_id={candidate_id} degraded {from_state} -> {to_state}", file=sys.stderr)
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Command: decide
# ---------------------------------------------------------------------------

cmd_decide() {
    require_project
    require_tools
    require_db

    local action="" reason="" phase="" inputs=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --action) i=$((i+1)); action="${!i:-}" ;;
            --reason) i=$((i+1)); reason="${!i:-}" ;;
            --phase)  i=$((i+1)); phase="${!i:-}" ;;
            --inputs) i=$((i+1)); inputs="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    [ -z "$action" ] && die_validation "--action TEXT is required"
    [ -z "$reason" ] && die_validation "--reason TEXT is required"

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - "$action" "$reason" "$phase" "$inputs" <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH = os.environ["DB_PATH"]
action  = sys.argv[1]
reason  = sys.argv[2]
phase   = int(sys.argv[3]) if sys.argv[3] else None
inputs  = sys.argv[4] or None

conn = sqlite3.connect(DB_PATH)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")

cur = conn.execute('''
    INSERT INTO decision_log (phase, action, reason, inputs_considered)
    VALUES (?,?,?,?)
''', (phase, action, reason, inputs))
conn.commit()
did = cur.lastrowid
conn.close()

print(json.dumps({'decision_id': did, 'phase': phase, 'action': action}))
print(f"OK: Decision logged (decision_id={did})", file=sys.stderr)
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Command: query
# ---------------------------------------------------------------------------

cmd_query() {
    require_project
    require_tools
    require_db

    local mode="" include_expired="0" filter_target="" filter_state="" filter_phase=""

    local i=2
    while [ $i -le $# ]; do
        local key="${!i}"
        case "$key" in
            --rejected)       mode="rejected" ;;
            --candidates)     mode="candidates" ;;
            --decisions)      mode="decisions" ;;
            --stats)          mode="stats" ;;
            --include-expired) include_expired="1" ;;
            --target)         i=$((i+1)); filter_target="${!i:-}" ;;
            --state)          i=$((i+1)); filter_state="${!i:-}" ;;
            --phase)          i=$((i+1)); filter_phase="${!i:-}" ;;
        esac
        i=$((i+1))
    done

    if [ -z "$mode" ]; then
        die_validation "Specify a query mode: --rejected, --candidates, --decisions, or --stats"
    fi

    local dp lp
    dp="$(db_path)"
    lp="$(lock_path)"

    (
        exec 9>"$lp"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock after 30s." >&2
            exit 1
        fi

        DB_PATH="$dp" python3 - \
            "$mode" "$include_expired" "$filter_target" "$filter_state" "$filter_phase" <<'PYEOF'
import sqlite3, os, sys, json
from datetime import datetime, timezone

DB_PATH         = os.environ["DB_PATH"]
mode            = sys.argv[1]
include_expired = sys.argv[2] == '1'
filter_target   = sys.argv[3] or None
filter_state    = sys.argv[4] or None
filter_phase    = int(sys.argv[5]) if sys.argv[5] else None

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")

now_str = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

if mode == 'rejected':
    conditions = []
    params = []
    if not include_expired:
        conditions.append('(expires_at IS NULL OR expires_at > ?)')
        params.append(now_str)
    if filter_target:
        conditions.append('target = ?')
        params.append(filter_target)
    where = ('WHERE ' + ' AND '.join(conditions)) if conditions else ''
    rows = conn.execute(
        f'''SELECT rejection_id, hypothesis_key, target, phase, confidence,
                   observed_defense, result, expires_at, attempted_variants,
                   linked_checklist_item, created_at
            FROM negative_evidence {where}
            ORDER BY created_at DESC''',
        params
    ).fetchall()
    for r in rows:
        variants_raw = r['attempted_variants']
        try:
            variants = json.loads(variants_raw) if variants_raw else []
        except (json.JSONDecodeError, TypeError):
            variants = [variants_raw] if variants_raw else []
        print(json.dumps({
            'rejection_id': r['rejection_id'],
            'hypothesis_key': r['hypothesis_key'],
            'target': r['target'],
            'phase': r['phase'],
            'confidence': r['confidence'],
            'defense': r['observed_defense'],
            'result': r['result'],
            'expires_at': r['expires_at'],
            'variants_tried': variants,
            'linked_checklist_item': r['linked_checklist_item'],
            'created_at': r['created_at'],
        }))

elif mode == 'candidates':
    conditions = []
    params = []
    if filter_state:
        conditions.append('state = ?')
        params.append(filter_state)
    if filter_target:
        conditions.append('target = ?')
        params.append(filter_target)
    where = ('WHERE ' + ' AND '.join(conditions)) if conditions else ''
    rows = conn.execute(
        f'''SELECT candidate_id, title, target, phase, severity, category,
                   state, linked_checklist_item, created_at, updated_at
            FROM candidate_findings {where}
            ORDER BY updated_at DESC''',
        params
    ).fetchall()
    for r in rows:
        print(json.dumps({
            'candidate_id': r['candidate_id'],
            'title': r['title'],
            'target': r['target'],
            'phase': r['phase'],
            'severity': r['severity'],
            'category': r['category'],
            'state': r['state'],
            'linked_checklist_item': r['linked_checklist_item'],
            'created_at': r['created_at'],
            'updated_at': r['updated_at'],
        }))

elif mode == 'decisions':
    conditions = []
    params = []
    if filter_phase is not None:
        conditions.append('phase = ?')
        params.append(filter_phase)
    where = ('WHERE ' + ' AND '.join(conditions)) if conditions else ''
    rows = conn.execute(
        f'''SELECT decision_id, phase, action, reason, inputs_considered, outcome, created_at
            FROM decision_log {where}
            ORDER BY created_at DESC''',
        params
    ).fetchall()
    for r in rows:
        print(json.dumps({
            'decision_id': r['decision_id'],
            'phase': r['phase'],
            'action': r['action'],
            'reason': r['reason'],
            'inputs_considered': r['inputs_considered'],
            'outcome': r['outcome'],
            'created_at': r['created_at'],
        }))

elif mode == 'stats':
    neg_total  = conn.execute('SELECT COUNT(*) AS c FROM negative_evidence').fetchone()['c']
    neg_active = conn.execute(
        'SELECT COUNT(*) AS c FROM negative_evidence WHERE expires_at IS NULL OR expires_at > ?',
        (now_str,)
    ).fetchone()['c']
    cand_total = conn.execute('SELECT COUNT(*) AS c FROM candidate_findings').fetchone()['c']
    cand_by_state = {}
    for row in conn.execute('SELECT state, COUNT(*) AS c FROM candidate_findings GROUP BY state'):
        cand_by_state[row['state']] = row['c']
    ev_total    = conn.execute('SELECT COUNT(*) AS c FROM evidence').fetchone()['c']
    trans_total = conn.execute('SELECT COUNT(*) AS c FROM state_transitions').fetchone()['c']
    gate_total  = conn.execute('SELECT COUNT(*) AS c FROM exploitability_gates').fetchone()['c']
    gate_passed = conn.execute('SELECT COUNT(*) AS c FROM exploitability_gates WHERE passed=1').fetchone()['c']
    dec_total   = conn.execute('SELECT COUNT(*) AS c FROM decision_log').fetchone()['c']
    print(json.dumps({
        'negative_evidence':  {'total': neg_total, 'active': neg_active, 'expired': neg_total - neg_active},
        'candidate_findings': {'total': cand_total, 'by_state': cand_by_state},
        'evidence':           {'total': ev_total},
        'state_transitions':  {'total': trans_total},
        'exploitability_gates': {'total': gate_total, 'passed': gate_passed, 'failed': gate_total - gate_passed},
        'decision_log':       {'total': dec_total},
    }, indent=2))

conn.close()
PYEOF
    )
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Command: learnings
# ---------------------------------------------------------------------------

learnings_add() {
    local category="" title="" detail="" target="" phase="" source="" candidate_id=""

    while [ $# -gt 0 ]; do
        case "$1" in
            --category)      shift; category="${1:-}" ;;
            --title)         shift; title="${1:-}" ;;
            --detail)        shift; detail="${1:-}" ;;
            --target)        shift; target="${1:-}" ;;
            --phase)         shift; phase="${1:-}" ;;
            --source)        shift; source="${1:-}" ;;
            --candidate-id)  shift; candidate_id="${1:-}" ;;
        esac
        shift
    done

    [ -z "$category" ] && die_validation "--category is required"
    [ -z "$title"    ] && die_validation "--title is required"
    [ -z "$detail"   ] && die_validation "--detail is required"

    run_locked_python - \
        "$category" "$title" "$detail" "$target" "$phase" "$source" "$candidate_id" <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH      = os.environ["DB_PATH"]
category     = sys.argv[1]
title        = sys.argv[2]
detail       = sys.argv[3]
target       = sys.argv[4] or None
phase        = int(sys.argv[5]) if sys.argv[5] else None
source       = sys.argv[6] or None
candidate_id = int(sys.argv[7]) if sys.argv[7] else None

VALID_CATEGORIES = {
    'rejected_pattern', 'false_positive', 'successful_test',
    'dead_end', 'program_constraint', 'high_signal_area', 'best_artifact'
}
if category not in VALID_CATEGORIES:
    print(f"ERROR: Invalid category '{category}'. Valid: {', '.join(sorted(VALID_CATEGORIES))}", file=sys.stderr)
    sys.exit(2)

VALID_SOURCES = {'negative_evidence', 'observation', 'confirmed', 'manual', None}
if source not in VALID_SOURCES:
    print(f"ERROR: Invalid source '{source}'. Valid: negative_evidence, observation, confirmed, manual", file=sys.stderr)
    sys.exit(2)

conn = sqlite3.connect(DB_PATH)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")

cur = conn.execute("""
    INSERT INTO tactical_learnings (category, target, phase, title, detail, source, linked_candidate_id)
    VALUES (?, ?, ?, ?, ?, ?, ?)
""", (category, target, phase, title, detail, source, candidate_id))
conn.commit()
lid = cur.lastrowid
conn.close()

print(json.dumps({'learning_id': lid, 'category': category, 'title': title}))
print(f"OK: Learning recorded (learning_id={lid})", file=sys.stderr)
PYEOF
}

learnings_list() {
    local category="" target="" reusable_only=false

    while [ $# -gt 0 ]; do
        case "$1" in
            --category)      shift; category="${1:-}" ;;
            --target)        shift; target="${1:-}" ;;
            --reusable-only) reusable_only=true ;;
        esac
        shift
    done

    run_locked_python - "$category" "$target" "$reusable_only" <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH       = os.environ["DB_PATH"]
category      = sys.argv[1] or None
target        = sys.argv[2] or None
reusable_only = sys.argv[3] == 'true'

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")

query = "SELECT * FROM tactical_learnings WHERE 1=1"
params = []

if category:
    query += " AND category = ?"
    params.append(category)
if target:
    query += " AND target = ?"
    params.append(target)
if reusable_only:
    query += " AND reusable = 1"

query += " ORDER BY created_at DESC"

for row in conn.execute(query, params):
    print(json.dumps({
        'learning_id': row['learning_id'],
        'category': row['category'],
        'target': row['target'],
        'phase': row['phase'],
        'title': row['title'],
        'detail': row['detail'],
        'source': row['source'],
        'linked_candidate_id': row['linked_candidate_id'],
        'reusable': row['reusable'],
        'created_at': row['created_at'],
    }))

conn.close()
PYEOF
}

learnings_auto_extract() {
    run_locked_python - <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH = os.environ["DB_PATH"]
conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")
conn.execute("PRAGMA foreign_keys=ON")

inserted = 0

# Extract from REJECTED candidates
for row in conn.execute("""
    SELECT candidate_id, title, target, phase, category, description
    FROM candidate_findings WHERE state = 'REJECTED'
"""):
    existing = conn.execute(
        "SELECT 1 FROM tactical_learnings WHERE linked_candidate_id = ?",
        (row['candidate_id'],)
    ).fetchone()
    if existing:
        continue
    conn.execute("""
        INSERT INTO tactical_learnings (category, target, phase, title, detail, source, linked_candidate_id)
        VALUES ('rejected_pattern', ?, ?, ?, ?, 'observation', ?)
    """, (row['target'], row['phase'],
          f"REJECTED: {row['title']}",
          row['description'] or f"Candidate {row['candidate_id']} was rejected",
          row['candidate_id']))
    inserted += 1

# Extract from OBSERVATION candidates
for row in conn.execute("""
    SELECT candidate_id, title, target, phase, description
    FROM candidate_findings WHERE state = 'OBSERVATION'
"""):
    existing = conn.execute(
        "SELECT 1 FROM tactical_learnings WHERE linked_candidate_id = ?",
        (row['candidate_id'],)
    ).fetchone()
    if existing:
        continue
    conn.execute("""
        INSERT INTO tactical_learnings (category, target, phase, title, detail, source, linked_candidate_id)
        VALUES ('dead_end', ?, ?, ?, ?, 'observation', ?)
    """, (row['target'], row['phase'],
          f"OBSERVATION: {row['title']}",
          row['description'] or f"Candidate {row['candidate_id']} is an observation only",
          row['candidate_id']))
    inserted += 1

# Extract from CONFIRMED candidates
for row in conn.execute("""
    SELECT candidate_id, title, target, phase, category, severity, description
    FROM candidate_findings WHERE state = 'CONFIRMED'
"""):
    existing = conn.execute(
        "SELECT 1 FROM tactical_learnings WHERE linked_candidate_id = ?",
        (row['candidate_id'],)
    ).fetchone()
    if existing:
        continue
    conn.execute("""
        INSERT INTO tactical_learnings (category, target, phase, title, detail, source, linked_candidate_id)
        VALUES ('successful_test', ?, ?, ?, ?, 'confirmed', ?)
    """, (row['target'], row['phase'],
          f"CONFIRMED: {row['title']} [{row['severity']}]",
          row['description'] or f"Confirmed finding in {row['category']}",
          row['candidate_id']))
    inserted += 1

# Extract from high-confidence negative evidence
for row in conn.execute("""
    SELECT hypothesis_key, target, phase, context, observed_defense, result, confidence
    FROM negative_evidence WHERE confidence = 'high'
"""):
    existing = conn.execute(
        "SELECT 1 FROM tactical_learnings WHERE title = ? AND target = ?",
        (f"HIGH-CONF REJECT: {row['hypothesis_key']}", row['target'])
    ).fetchone()
    if existing:
        continue
    detail = f"Hypothesis: {row['hypothesis_key']}\nResult: {row['result']}"
    if row['observed_defense']:
        detail += f"\nDefense: {row['observed_defense']}"
    conn.execute("""
        INSERT INTO tactical_learnings (category, target, phase, title, detail, source)
        VALUES ('rejected_pattern', ?, ?, ?, ?, 'negative_evidence')
    """, (row['target'], row['phase'],
          f"HIGH-CONF REJECT: {row['hypothesis_key']}", detail))
    inserted += 1

conn.commit()
total = conn.execute("SELECT COUNT(*) FROM tactical_learnings").fetchone()[0]
conn.close()

print(json.dumps({"status": "ok", "inserted": inserted, "total_learnings": total}))
print(f"OK: Auto-extracted {inserted} learnings ({total} total)", file=sys.stderr)
PYEOF
}

learnings_summary() {
    run_locked_python - <<'PYEOF'
import sqlite3, os, sys, json

DB_PATH = os.environ["DB_PATH"]
conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=5000")

total = conn.execute("SELECT COUNT(*) FROM tactical_learnings").fetchone()[0]
if total == 0:
    print("No tactical learnings recorded yet.")
    conn.close()
    sys.exit(0)

print(f"=== Tactical Learnings Summary ({total} total) ===\n")

for row in conn.execute("""
    SELECT category, COUNT(*) as cnt
    FROM tactical_learnings
    GROUP BY category
    ORDER BY cnt DESC
"""):
    cat = row['category']
    cnt = row['cnt']
    print(f"[{cat}] ({cnt})")
    for item in conn.execute("""
        SELECT learning_id, title, target, reusable, created_at
        FROM tactical_learnings
        WHERE category = ?
        ORDER BY created_at DESC
        LIMIT 10
    """, (cat,)):
        reuse = "reusable" if item['reusable'] else "one-time"
        tgt = f" @ {item['target']}" if item['target'] else ""
        print(f"  #{item['learning_id']} {item['title']}{tgt} [{reuse}]")
    print()

conn.close()
PYEOF
}

cmd_learnings() {
    require_project
    require_tools
    require_db

    local sub="${2:-}"
    shift 2 2>/dev/null || true

    case "$sub" in
        add)          learnings_add "$@" ;;
        list)         learnings_list "$@" ;;
        auto-extract) learnings_auto_extract ;;
        summary)      learnings_summary ;;
        *)            die "learnings sub-command required: add | list | auto-extract | summary" ;;
    esac
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

if [ -z "$COMMAND" ]; then
    usage
fi

case "$COMMAND" in
    init|reject|check-rejected|candidate|evidence|promote|gate|degrade|decide|query|learnings)
        target_context_resolve require_existing require_flag
        PROJECT="$ENGAGEMENT"
        ;;
    help|--help|-h)
        usage
        ;;
    *)
        die "Unknown command: '${COMMAND}'. Run: $(basename "$0") help"
        ;;
esac

require_tools
if [ "$COMMAND" != "init" ] && [ -f "$(db_path)" ]; then
    ensure_schema
fi

case "$COMMAND" in
    init)            require_project; cmd_init "$@" ;;
    reject)          require_project; cmd_reject "$@" ;;
    check-rejected)  require_project; cmd_check_rejected "$@" ;;
    candidate)       require_project; cmd_candidate "$@" ;;
    evidence)        require_project; cmd_evidence "$@" ;;
    promote)         require_project; cmd_promote "$@" ;;
    gate)            require_project; cmd_gate "$@" ;;
    degrade)         require_project; cmd_degrade "$@" ;;
    decide)          require_project; cmd_decide "$@" ;;
    query)           require_project; cmd_query "$@" ;;
    learnings)       require_project; cmd_learnings "$@" ;;
    help|--help|-h)  usage ;;
    *)               die "Unknown command: '${COMMAND}'. Run: $(basename "$0") help" ;;
esac
