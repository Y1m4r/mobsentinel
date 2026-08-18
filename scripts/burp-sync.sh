#!/bin/bash
# burp-sync.sh — Sync Burp proxy history to local SQLite index (mobile root layout)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

die() { echo "ERROR: $*" >&2; exit 1; }
log_info() { echo "INFO:  $1" >&2; }
log_ok() { echo "OK:    $1" >&2; }

usage() {
    cat >&2 <<'EOF'
burp-sync.sh — Sync Burp proxy history to local SQLite index

Usage:
  ./scripts/burp-sync.sh --engagement <name> --init
  ./scripts/burp-sync.sh --engagement <name> --stats
  ./scripts/burp-sync.sh --engagement <name> [--input FILE]

Modes:
  PIPE:  mcp_output | ./scripts/burp-sync.sh --engagement <name>
  FILE:  ./scripts/burp-sync.sh --engagement <name> --input burp-history.json

The input should be raw output from Burp MCP history tools.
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
    mkdir -p "$(dirname "$dp")"
    (
        exec 9>"$lp"
        flock -w 30 9 || die "Could not acquire lock on ${dp}"
        DB_PATH="$dp" python3 "$@"
    )
}

INPUT_FILE=""
INIT_ONLY=false
STATS_ONLY=false

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing require_flag

while [[ $# -gt 0 ]]; do
    case "$1" in
        --input) INPUT_FILE="${2:-}"; shift 2 ;;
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
CREATE TABLE IF NOT EXISTS requests (
    request_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    host TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    normalized_path TEXT,
    query_string TEXT,
    status_code INTEGER,
    content_type TEXT,
    content_length INTEGER,
    has_auth_cookie INTEGER DEFAULT 0,
    has_bearer_token INTEGER DEFAULT 0,
    param_names TEXT,
    body_keys TEXT,
    fingerprint TEXT NOT NULL,
    raw_request TEXT,
    raw_response_headers TEXT,
    flow_guess TEXT,
    feature_guess TEXT,
    is_static INTEGER DEFAULT 0,
    is_preflight INTEGER DEFAULT 0,
    is_duplicate INTEGER DEFAULT 0,
    priority_score INTEGER DEFAULT 0,
    hypothesis_ids TEXT,
    triage_status TEXT DEFAULT 'PENDING' CHECK(triage_status IN ('PENDING','TRIAGED','SELECTED','USED','DISCARDED')),
    notes TEXT,
    burp_index INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_requests_fingerprint ON requests(fingerprint);
CREATE INDEX IF NOT EXISTS idx_requests_host ON requests(host);
CREATE INDEX IF NOT EXISTS idx_requests_flow ON requests(flow_guess);
CREATE INDEX IF NOT EXISTS idx_requests_feature ON requests(feature_guess);
CREATE INDEX IF NOT EXISTS idx_requests_priority ON requests(priority_score DESC);
CREATE INDEX IF NOT EXISTS idx_requests_triage ON requests(triage_status);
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
    "total_requests": conn.execute("SELECT COUNT(*) FROM requests").fetchone()[0],
    "unique_hosts": conn.execute("SELECT COUNT(DISTINCT host) FROM requests").fetchone()[0],
    "useful_requests": conn.execute("SELECT COUNT(*) FROM requests WHERE is_static=0 AND is_preflight=0 AND is_duplicate=0").fetchone()[0],
    "by_flow": {r[0] or "unclassified": r[1] for r in conn.execute("SELECT flow_guess, COUNT(*) FROM requests GROUP BY flow_guess")},
    "by_feature": {r[0] or "unclassified": r[1] for r in conn.execute("SELECT feature_guess, COUNT(*) FROM requests GROUP BY feature_guess")},
}
print(json.dumps(stats, indent=2))
conn.close()
PYEOF
}

cmd_sync() {
    [ -f "$(db_path)" ] || cmd_init
    local tmp_input
    tmp_input="$(mktemp)"
    BURP_SYNC_TMP_INPUT="$tmp_input"
    trap 'rm -f -- "${BURP_SYNC_TMP_INPUT:-}"' EXIT
    if [ -n "$INPUT_FILE" ]; then
        [ -f "$INPUT_FILE" ] || die "Input file not found: ${INPUT_FILE}"
        cp "$INPUT_FILE" "$tmp_input"
    elif [ ! -t 0 ]; then
        cat > "$tmp_input"
    else
        die "No input provided. Pipe MCP output or use --input FILE."
    fi
    [ -s "$tmp_input" ] || die "Empty input"
    log_info "Parsing Burp history into $(db_path)"

    BURP_INPUT_FILE="$tmp_input" run_locked_python /dev/stdin <<'PYEOF'
import hashlib, json, os, re, sqlite3, sys
from urllib.parse import parse_qs, urlparse

db = os.environ["DB_PATH"]
raw_input = open(os.environ["BURP_INPUT_FILE"], errors="ignore").read()

UUID_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', re.I)
NUMERIC_RE = re.compile(r'/\d+(?=/|$)')
HASH_RE = re.compile(r'/[0-9a-f]{16,}(?=/|$)', re.I)
STATIC_EXT = {'.js','.css','.png','.jpg','.jpeg','.gif','.svg','.woff','.woff2','.ttf','.ico','.map','.eot','.webp','.avif','.bmp'}

def normalize_path(path):
    p = UUID_RE.sub('{uuid}', path or '/')
    p = HASH_RE.sub('/{hash}', p)
    p = NUMERIC_RE.sub('/{id}', p)
    return p or '/'

def compute_fp(host, method, normalized_path, param_names, body_keys, auth_class, content_type):
    raw = '|'.join([
        host or '', method or '', normalized_path or '',
        ','.join(sorted(param_names or [])),
        ','.join(sorted(body_keys or [])),
        auth_class or '', content_type or ''
    ])
    return hashlib.sha256(raw.encode()).hexdigest()[:32]

def classify_auth(headers_text):
    lower = (headers_text or '').lower()
    has_cookie = 'cookie:' in lower
    has_bearer = 'authorization: bearer' in lower or 'authorization:bearer' in lower
    if has_cookie and has_bearer:
        auth_class = 'cookie+bearer'
    elif has_bearer:
        auth_class = 'bearer'
    elif has_cookie:
        auth_class = 'cookie'
    else:
        auth_class = 'none'
    return has_cookie, has_bearer, auth_class

def extract_body_keys(body, content_type):
    if not body:
        return []
    ct = (content_type or '').lower()
    if 'json' in ct or body.strip().startswith('{'):
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                return list(parsed.keys())
        except Exception:
            pass
    return []

def is_static(path):
    lower = (path or '').lower().split('?')[0]
    return any(lower.endswith(ext) for ext in STATIC_EXT)

entries = []
try:
    data = json.loads(raw_input)
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        for key in ('items','entries','history','requests','data'):
            if isinstance(data.get(key), list):
                entries = data[key]
                break
        if not entries:
            entries = [data]
except Exception:
    pass

if not entries:
    for line in raw_input.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except Exception:
            pass

if not entries:
    blocks = re.split(r'\n(?=(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD) /)', raw_input)
    for block in blocks:
        block = block.strip()
        if not block:
            continue
        req = re.search(r'^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+(\S+)\s+HTTP/', block, re.M)
        if not req:
            continue
        host = re.search(r'^Host:\s*(\S+)', block, re.M | re.I)
        status = re.search(r'HTTP/[\d.]+\s+(\d{3})', block)
        ctype = re.search(r'^Content-Type:\s*([^\r\n]+)', block, re.M | re.I)
        clen = re.search(r'^Content-Length:\s*(\d+)', block, re.M | re.I)
        entries.append({
            "method": req.group(1),
            "url": req.group(2),
            "host": host.group(1) if host else "",
            "status_code": int(status.group(1)) if status else None,
            "content_type": ctype.group(1).strip() if ctype else "",
            "content_length": int(clen.group(1)) if clen else None,
            "raw": block,
        })

print(f"INFO:  Parsed {len(entries)} Burp entries.", file=sys.stderr)

conn = sqlite3.connect(db)
new_count = 0
dup_count = 0
for idx, entry in enumerate(entries):
    method = (entry.get('method') or '').upper()
    raw_url = entry.get('url') or entry.get('path') or ''
    host = entry.get('host') or ''
    status_code = entry.get('status_code') or entry.get('status') or entry.get('statusCode')
    content_type = entry.get('content_type') or entry.get('contentType') or entry.get('mimeType') or ''
    content_length = entry.get('content_length') or entry.get('contentLength')
    raw_request = entry.get('raw') or entry.get('request') or entry.get('raw_request') or ''
    raw_response_headers = entry.get('response_headers') or entry.get('responseHeaders') or ''
    request_headers = entry.get('headers') or entry.get('request_headers') or raw_request or ''
    body = entry.get('body') or entry.get('request_body') or ''
    burp_index = entry.get('index') or entry.get('burp_index') or idx
    if not method and not raw_url:
        continue
    if raw_url.startswith('http'):
        parsed = urlparse(raw_url)
        host = host or parsed.netloc
        path = parsed.path or '/'
        query_string = parsed.query
    else:
        path = raw_url.split('?', 1)[0] if raw_url else '/'
        query_string = raw_url.split('?', 1)[1] if '?' in raw_url else ''
    normalized = normalize_path(path)
    param_names = sorted(parse_qs(query_string).keys()) if query_string else []
    headers_text = request_headers if isinstance(request_headers, str) else json.dumps(request_headers)
    has_cookie, has_bearer, auth_class = classify_auth(headers_text)
    body_keys = extract_body_keys(body, content_type)
    fp = compute_fp(host, method, normalized, param_names, body_keys, auth_class, content_type)
    preflight = 1 if method == 'OPTIONS' and 'access-control-allow-methods' in ((raw_response_headers or '') + (raw_request or '')).lower() else 0
    static = 1 if is_static(path) else 0
    try:
        conn.execute("""
            INSERT INTO requests (
                host, method, path, normalized_path, query_string, status_code,
                content_type, content_length, has_auth_cookie, has_bearer_token,
                param_names, body_keys, fingerprint, raw_request, raw_response_headers,
                is_static, is_preflight, burp_index
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            host, method or 'GET', path or '/', normalized, query_string, status_code,
            content_type, content_length, 1 if has_cookie else 0, 1 if has_bearer else 0,
            json.dumps(param_names), json.dumps(body_keys), fp, raw_request, raw_response_headers,
            static, preflight, burp_index
        ))
        new_count += 1
    except sqlite3.IntegrityError:
        dup_count += 1
conn.commit()
conn.close()
print(f"OK:    Sync complete. Inserted {new_count}, skipped {dup_count} duplicates.", file=sys.stderr)
PYEOF
}

if [ "$INIT_ONLY" = true ]; then
    cmd_init
elif [ "$STATS_ONLY" = true ]; then
    cmd_stats
else
    cmd_sync
fi
