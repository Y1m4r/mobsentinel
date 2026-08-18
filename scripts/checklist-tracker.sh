#!/bin/bash
# Checklist Tracker — Atomic per-engagement security checklist tracking
# Uses flock for concurrent-safe writes, same pattern as update-target-intel.sh
#
# Usage: ./scripts/checklist-tracker.sh --engagement <name> <command> [args...]
#
# Commands:
#   init                                                      Initialize tracker from master-checklist.md
#   mark    <item-id> <status> <result> <note> [opts...]      Mark an item
#   skip    <item-id> <note> [opts...]                        Skip an item (shorthand)
#   report                                                     Print coverage table
#   gap     <phase-name>                                       Show pending items for a phase
#   coverage                                                   Recalculate and print coverage

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"
PHASE_MAPPING="${FRAMEWORK_ROOT}/docs/checklists/phase-mapping.json"
MASTER_CHECKLIST="${FRAMEWORK_ROOT}/docs/checklists/master-checklist.md"

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
COMMAND="${1:-}"
PROJECT=""

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") --engagement <name> <command> [args...]

  --engagement <name>   Required. Selects targets/<name>/ as the working directory.

Commands:
  init                                                      Initialize tracker from master-checklist.md
  mark    <item-id> <status> <result> <note>                Mark item (status: TESTED|NOT_APPLICABLE)
          [--phase <phase>] [--agent <agent>] [--finding <ref>]
  skip    <item-id> <note>                                  Skip item (SKIPPED status)
          [--phase <phase>] [--agent <agent>]
  report                                                     Print coverage summary table
  gap     <phase-name>                                       Show pending items for a phase
  coverage                                                   Recalculate coverage stats

Statuses for mark: TESTED | NOT_APPLICABLE
Results for mark:  VULNERABLE | NOT_VULNERABLE | INCONCLUSIVE | "" (empty for NOT_APPLICABLE)
EOF
    exit 1
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

warn() {
    echo "WARN: $*" >&2
}

require_project() {
    if [ -z "$PROJECT" ]; then
        die "Engagement is required: pass --engagement <name>."
    fi
}

tracker_file() {
    echo "${TARGET_ROOT}/results/checklist-tracker.json"
}

lock_file() {
    echo "$(tracker_file).lock"
}

require_tracker() {
    local tf
    tf="$(tracker_file)"
    if [ ! -f "$tf" ]; then
        die "Tracker not found at ${tf}. Run: $(basename "$0") --engagement ${PROJECT} init"
    fi
}

require_tools() {
    for tool in python3 flock; do
        if ! command -v "$tool" &>/dev/null; then
            die "Required tool not found: ${tool}"
        fi
    done
}

validate_json_file() {
    local file="$1"
    if ! python3 -c "import json, sys; json.load(open('${file}'))" 2>/dev/null; then
        return 1
    fi
    return 0
}

# Acquire exclusive flock and run a python3 JSON update atomically.
# Args: tracker_file lock_file python_script [extra_env_vars...]
atomic_json_update() {
    local tf="$1"
    local lf="$2"
    local py_script="$3"

    mkdir -p "$(dirname "$lf")"
    local tmp_file="${tf}.tmp.$$"

    (
        exec 9>"$lf"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock on ${tf} after 30s. Another process may be stuck." >&2
            exit 1
        fi

        python3 - "$tf" "$tmp_file" <<PYEOF
${py_script}
PYEOF

        if ! python3 -c "import json, sys; json.load(open('${tmp_file}'))" 2>/dev/null; then
            rm -f "${tmp_file}"
            echo "ERROR: Updated JSON is invalid. Aborting write." >&2
            exit 1
        fi

        mv "${tmp_file}" "${tf}"
    )
}

# ---------------------------------------------------------------------------
# Command: init
# ---------------------------------------------------------------------------

cmd_init() {
    local force=0
    local args=("${@}")
    local parsed_args=()

    for arg in "${args[@]}"; do
        case "$arg" in
            --force) force=1 ;;
            *) parsed_args+=("$arg") ;;
        esac
    done

    require_project
    require_tools

    if [ ! -f "$MASTER_CHECKLIST" ]; then
        die "Master checklist not found at ${MASTER_CHECKLIST}"
    fi

    local tf
    tf="$(tracker_file)"
    local results_dir
    results_dir="$(dirname "$tf")"

    if [ -f "$tf" ] && [ "$force" -eq 0 ]; then
        warn "Tracker already exists at ${tf}"
        warn "Use --force to overwrite: $(basename "$0") --engagement ${PROJECT} init --force"
        exit 1
    fi

    mkdir -p "$results_dir"

    local timestamp
    timestamp="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

    # Extract all items from master-checklist.md using python3
    python3 - "$MASTER_CHECKLIST" "$tf" "$PROJECT" "$timestamp" <<'PYEOF'
import json
import re
import sys
from datetime import datetime, timezone

checklist_path = sys.argv[1]
output_path    = sys.argv[2]
project        = sys.argv[3]
timestamp      = sys.argv[4]

items = {}
current_id = None
current_title = None
current_tier = None
current_phases = []

with open(checklist_path, 'r', encoding='utf-8') as f:
    for line in f:
        line = line.rstrip('\n')

        # Match item header: ### ID | Title | TIER
        # ID format: PREFIX-NN where PREFIX is uppercase letters/digits/hyphens (e.g. RW-01, ADV-PROTO-01, H5-01)
        m = re.match(r'^### ([A-Z][A-Z0-9-]*-\d+)\s*\|([^|]+)\|', line)
        if m:
            current_id    = m.group(1).strip()
            current_title = m.group(2).strip()
            current_tier  = None
            current_phases = []
            continue

        if current_id is None:
            continue

        # Match Tier
        m = re.match(r'^- \*\*Tier\*\*:\s*(\S+)', line)
        if m:
            current_tier = m.group(1).strip()
            # Save item when we have enough info
            items[current_id] = {
                "id":       current_id,
                "title":    current_title,
                "tier":     current_tier if current_tier else "NORMAL",
                "phases":   current_phases,
                "status":   "PENDING",
                "result":   "",
                "note":     "",
                "phase":    "",
                "agent":    "",
                "finding":  "",
                "updated_at": ""
            }
            continue

        # Match Phases
        m = re.match(r'^- \*\*Phases\*\*:\s*(.+)', line)
        if m:
            raw = m.group(1).strip()
            current_phases = [p.strip() for p in raw.split(',') if p.strip()]
            # Update phases if item already saved
            if current_id in items:
                items[current_id]["phases"] = current_phases
            continue

# Build coverage skeleton (per-category counts)
# Extract category: everything before the final -NN (handles ADV-PROTO-01, H5-01, etc.)
def extract_cat(iid):
    m = re.match(r'^(.+)-\d+$', iid)
    return m.group(1) if m else iid

categories = {}
for iid, item in items.items():
    cat = extract_cat(iid)
    if cat not in categories:
        categories[cat] = {"total": 0, "tested": 0, "not_applicable": 0,
                           "skipped": 0, "pending": 0, "vulnerable": 0}
    categories[cat]["total"] += 1
    categories[cat]["pending"] += 1

total = len(items)
coverage_obj = {
    "total": total,
    "tested": 0,
    "not_applicable": 0,
    "skipped": 0,
    "pending": total,
    "vulnerable": 0,
    "percent": 0.0,
    "by_category": categories
}

tracker = {
    "engagement":   project,
    "created":      timestamp,
    "last_updated": timestamp,
    "coverage":     coverage_obj,
    "items":        items
}

with open(output_path, 'w', encoding='utf-8') as f:
    json.dump(tracker, f, indent=2, ensure_ascii=False)

print(f"OK: Tracker initialized with {total} items for project '{project}'", file=sys.stderr)
print(f"    Output: {output_path}", file=sys.stderr)
PYEOF
}

# ---------------------------------------------------------------------------
# Command: mark
# ---------------------------------------------------------------------------

cmd_mark() {
    # mark <item-id> <status> <result> <note> [--phase X] [--agent Y] [--finding Z]
    local item_id="${2:-}"
    local status="${3:-}"
    local result="${4:-}"
    local note="${5:-}"
    local opt_phase=""
    local opt_agent=""
    local opt_finding=""

    # Parse optional flags (everything after positional args)
    local i=6
    while [ $i -le $# ]; do
        local val="${!i}"
        case "$val" in
            --phase)
                i=$((i + 1))
                opt_phase="${!i:-}"
                ;;
            --agent)
                i=$((i + 1))
                opt_agent="${!i:-}"
                ;;
            --finding)
                i=$((i + 1))
                opt_finding="${!i:-}"
                ;;
        esac
        i=$((i + 1))
    done

    require_project
    require_tools
    require_tracker

    [ -z "$item_id" ] && die "item-id is required"
    [ -z "$status"  ] && die "status is required (TESTED|NOT_APPLICABLE)"

    # Validate status
    case "$status" in
        TESTED|NOT_APPLICABLE) ;;
        *) die "Invalid status '${status}'. Must be: TESTED | NOT_APPLICABLE" ;;
    esac

    # Validate result
    case "$result" in
        VULNERABLE|NOT_VULNERABLE|INCONCLUSIVE|"") ;;
        *) die "Invalid result '${result}'. Must be: VULNERABLE | NOT_VULNERABLE | INCONCLUSIVE | \"\"" ;;
    esac

    local tf
    tf="$(tracker_file)"
    local lf
    lf="$(lock_file)"
    local timestamp
    timestamp="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    local tmp_file="${tf}.tmp.$$"

    mkdir -p "$(dirname "$lf")"

    (
        exec 9>"$lf"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock on ${tf} after 30s." >&2
            exit 1
        fi

        python3 - "$tf" "$tmp_file" "$item_id" "$status" "$result" \
                         "$note" "$opt_phase" "$opt_agent" "$opt_finding" "$timestamp" <<'PYEOF'
import json
import re
import sys

tf         = sys.argv[1]
tmp_file   = sys.argv[2]
item_id    = sys.argv[3]
status     = sys.argv[4]
result     = sys.argv[5]
note       = sys.argv[6]
opt_phase  = sys.argv[7]
opt_agent  = sys.argv[8]
opt_finding = sys.argv[9]
timestamp  = sys.argv[10]

with open(tf, 'r', encoding='utf-8') as f:
    tracker = json.load(f)

items = tracker.get("items", {})
if item_id not in items:
    print(f"ERROR: Item '{item_id}' not found in tracker.", file=sys.stderr)
    sys.exit(1)

old_status = items[item_id]["status"]

items[item_id]["status"]     = status
items[item_id]["result"]     = result
items[item_id]["note"]       = note
items[item_id]["updated_at"] = timestamp
if opt_phase:
    items[item_id]["phase"]  = opt_phase
if opt_agent:
    items[item_id]["agent"]  = opt_agent
if opt_finding:
    items[item_id]["finding"] = opt_finding

tracker["last_updated"] = timestamp

# Recalculate coverage
def recalc_coverage(tracker):
    items = tracker["items"]
    total = len(items)
    tested  = sum(1 for i in items.values() if i["status"] == "TESTED")
    na      = sum(1 for i in items.values() if i["status"] == "NOT_APPLICABLE")
    skipped = sum(1 for i in items.values() if i["status"] == "SKIPPED")
    pending = sum(1 for i in items.values() if i["status"] == "PENDING")
    vuln    = sum(1 for i in items.values() if i.get("result") == "VULNERABLE")

    resolved = tested + na + skipped
    pct = round((resolved / total * 100), 1) if total > 0 else 0.0

    by_cat = {}
    for iid, item in items.items():
        m = re.match(r'^(.+)-\d+$', iid)
        if not m:
            continue
        cat = m.group(1)
        if cat not in by_cat:
            by_cat[cat] = {"total": 0, "tested": 0, "not_applicable": 0,
                           "skipped": 0, "pending": 0, "vulnerable": 0}
        by_cat[cat]["total"] += 1
        st = item["status"]
        if st == "TESTED":
            by_cat[cat]["tested"] += 1
        elif st == "NOT_APPLICABLE":
            by_cat[cat]["not_applicable"] += 1
        elif st == "SKIPPED":
            by_cat[cat]["skipped"] += 1
        else:
            by_cat[cat]["pending"] += 1
        if item.get("result") == "VULNERABLE":
            by_cat[cat]["vulnerable"] += 1

    tracker["coverage"] = {
        "total": total,
        "tested": tested,
        "not_applicable": na,
        "skipped": skipped,
        "pending": pending,
        "vulnerable": vuln,
        "percent": pct,
        "by_category": by_cat
    }

recalc_coverage(tracker)

with open(tmp_file, 'w', encoding='utf-8') as f:
    json.dump(tracker, f, indent=2, ensure_ascii=False)

print(f"OK: {item_id} → {status}/{result if result else 'N/A'} (was {old_status})", file=sys.stderr)
PYEOF

        if ! python3 -c "import json, sys; json.load(open('${tmp_file}'))" 2>/dev/null; then
            rm -f "${tmp_file}"
            echo "ERROR: Updated JSON is invalid. Aborting write." >&2
            exit 1
        fi

        mv "${tmp_file}" "${tf}"
    )
}

# ---------------------------------------------------------------------------
# Command: skip
# ---------------------------------------------------------------------------

cmd_skip() {
    # skip <item-id> <note> [--phase X] [--agent Y]
    local item_id="${2:-}"
    local note="${3:-}"
    local opt_phase=""
    local opt_agent=""

    local i=4
    while [ $i -le $# ]; do
        local val="${!i}"
        case "$val" in
            --phase)
                i=$((i + 1))
                opt_phase="${!i:-}"
                ;;
            --agent)
                i=$((i + 1))
                opt_agent="${!i:-}"
                ;;
        esac
        i=$((i + 1))
    done

    require_project
    require_tools
    require_tracker

    [ -z "$item_id" ] && die "item-id is required"
    [ -z "$note"    ] && die "note is MANDATORY for SKIPPED items (explain why it's being skipped)"

    local tf
    tf="$(tracker_file)"
    local lf
    lf="$(lock_file)"
    local timestamp
    timestamp="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    local tmp_file="${tf}.tmp.$$"

    mkdir -p "$(dirname "$lf")"

    (
        exec 9>"$lf"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock on ${tf} after 30s." >&2
            exit 1
        fi

        python3 - "$tf" "$tmp_file" "$item_id" "$note" \
                         "$opt_phase" "$opt_agent" "$timestamp" <<'PYEOF'
import json
import re
import sys

tf         = sys.argv[1]
tmp_file   = sys.argv[2]
item_id    = sys.argv[3]
note       = sys.argv[4]
opt_phase  = sys.argv[5]
opt_agent  = sys.argv[6]
timestamp  = sys.argv[7]

with open(tf, 'r', encoding='utf-8') as f:
    tracker = json.load(f)

items = tracker.get("items", {})
if item_id not in items:
    print(f"ERROR: Item '{item_id}' not found in tracker.", file=sys.stderr)
    sys.exit(1)

old_status = items[item_id]["status"]

items[item_id]["status"]     = "SKIPPED"
items[item_id]["result"]     = ""
items[item_id]["note"]       = note
items[item_id]["updated_at"] = timestamp
if opt_phase:
    items[item_id]["phase"]  = opt_phase
if opt_agent:
    items[item_id]["agent"]  = opt_agent

tracker["last_updated"] = timestamp

def recalc_coverage(tracker):
    items = tracker["items"]
    total = len(items)
    tested  = sum(1 for i in items.values() if i["status"] == "TESTED")
    na      = sum(1 for i in items.values() if i["status"] == "NOT_APPLICABLE")
    skipped = sum(1 for i in items.values() if i["status"] == "SKIPPED")
    pending = sum(1 for i in items.values() if i["status"] == "PENDING")
    vuln    = sum(1 for i in items.values() if i.get("result") == "VULNERABLE")

    resolved = tested + na + skipped
    pct = round((resolved / total * 100), 1) if total > 0 else 0.0

    by_cat = {}
    for iid, item in items.items():
        m = re.match(r'^(.+)-\d+$', iid)
        if not m:
            continue
        cat = m.group(1)
        if cat not in by_cat:
            by_cat[cat] = {"total": 0, "tested": 0, "not_applicable": 0,
                           "skipped": 0, "pending": 0, "vulnerable": 0}
        by_cat[cat]["total"] += 1
        st = item["status"]
        if st == "TESTED":
            by_cat[cat]["tested"] += 1
        elif st == "NOT_APPLICABLE":
            by_cat[cat]["not_applicable"] += 1
        elif st == "SKIPPED":
            by_cat[cat]["skipped"] += 1
        else:
            by_cat[cat]["pending"] += 1
        if item.get("result") == "VULNERABLE":
            by_cat[cat]["vulnerable"] += 1

    tracker["coverage"] = {
        "total": total,
        "tested": tested,
        "not_applicable": na,
        "skipped": skipped,
        "pending": pending,
        "vulnerable": vuln,
        "percent": pct,
        "by_category": by_cat
    }

recalc_coverage(tracker)

with open(tmp_file, 'w', encoding='utf-8') as f:
    json.dump(tracker, f, indent=2, ensure_ascii=False)

print(f"OK: {item_id} → SKIPPED (was {old_status}) — {note}", file=sys.stderr)
PYEOF

        if ! python3 -c "import json, sys; json.load(open('${tmp_file}'))" 2>/dev/null; then
            rm -f "${tmp_file}"
            echo "ERROR: Updated JSON is invalid. Aborting write." >&2
            exit 1
        fi

        mv "${tmp_file}" "${tf}"
    )
}

# ---------------------------------------------------------------------------
# Command: report
# ---------------------------------------------------------------------------

cmd_report() {
    require_project
    require_tools
    require_tracker

    local tf
    tf="$(tracker_file)"

    python3 - "$tf" "$PROJECT" <<'PYEOF'
import json
import re
import sys

tf      = sys.argv[1]
project = sys.argv[2]

with open(tf, 'r', encoding='utf-8') as f:
    tracker = json.load(f)

items      = tracker.get("items", {})
coverage   = tracker.get("coverage", {})
last_upd   = tracker.get("last_updated", "N/A")

# Gather per-category stats directly from items (live recalc for accuracy)
by_cat = {}
for iid, item in items.items():
    m = re.match(r'^(.+)-\d+$', iid)
    if not m:
        continue
    cat = m.group(1)
    if cat not in by_cat:
        by_cat[cat] = {"total": 0, "tested": 0, "na": 0, "skipped": 0, "pending": 0}
    by_cat[cat]["total"] += 1
    st = item["status"]
    if st == "TESTED":
        by_cat[cat]["tested"] += 1
    elif st == "NOT_APPLICABLE":
        by_cat[cat]["na"] += 1
    elif st == "SKIPPED":
        by_cat[cat]["skipped"] += 1
    else:
        by_cat[cat]["pending"] += 1

total_total   = sum(c["total"]   for c in by_cat.values())
total_tested  = sum(c["tested"]  for c in by_cat.values())
total_na      = sum(c["na"]      for c in by_cat.values())
total_skipped = sum(c["skipped"] for c in by_cat.values())
total_pending = sum(c["pending"] for c in by_cat.values())
total_resolved = total_tested + total_na + total_skipped
total_pct = (total_resolved / total_total * 100) if total_total > 0 else 0.0

print(f"=== Checklist Coverage Report: {project} ===")
print(f"Last updated: {last_upd}")
print()

# Header
hdr = f"{'Category':<12} | {'Total':>5} | {'Tested':>6} | {'N/A':>3} | {'Skipped':>7} | {'Pending':>7} | {'Coverage':>8}"
sep = "-" * len(hdr)
print(hdr)
print(sep)

for cat in sorted(by_cat.keys()):
    c   = by_cat[cat]
    res = c["tested"] + c["na"] + c["skipped"]
    pct = (res / c["total"] * 100) if c["total"] > 0 else 0.0
    print(f"{cat:<12} | {c['total']:>5} | {c['tested']:>6} | {c['na']:>3} | {c['skipped']:>7} | {c['pending']:>7} | {pct:>7.1f}%")

print(sep)
overall_pct = (total_resolved / total_total * 100) if total_total > 0 else 0.0
print(f"{'TOTAL':<12} | {total_total:>5} | {total_tested:>6} | {total_na:>3} | {total_skipped:>7} | {total_pending:>7} | {overall_pct:>7.1f}%")
print()

# VULNERABLE items
vuln_items = [
    (iid, item) for iid, item in items.items()
    if item.get("result") == "VULNERABLE"
]

if vuln_items:
    print("VULNERABLE items:")
    for iid, item in sorted(vuln_items, key=lambda x: x[0]):
        phase   = item.get("phase", "")
        agent   = item.get("agent", "")
        finding = item.get("finding", "")
        note    = item.get("note", "")
        meta    = []
        if phase: meta.append(f"Phase {phase}")
        if agent: meta.append(agent)
        meta_str = f"({', '.join(meta)})" if meta else ""
        finding_str = f" → Finding {finding}" if finding else ""
        print(f"  {iid} {meta_str}: {note}{finding_str}")
else:
    print("VULNERABLE items: none")
PYEOF
}

# ---------------------------------------------------------------------------
# Command: gap
# ---------------------------------------------------------------------------

cmd_gap() {
    local phase_name="${2:-}"

    require_project
    require_tools
    require_tracker

    [ -z "$phase_name" ] && die "phase-name is required (e.g. phase-8-auth)"

    if [ ! -f "$PHASE_MAPPING" ]; then
        die "Phase mapping not found at ${PHASE_MAPPING}"
    fi

    local tf
    tf="$(tracker_file)"

    python3 - "$tf" "$PHASE_MAPPING" "$phase_name" "$PROJECT" <<'PYEOF'
import json
import sys

tf           = sys.argv[1]
mapping_path = sys.argv[2]
phase_name   = sys.argv[3]
project      = sys.argv[4]

with open(tf, 'r', encoding='utf-8') as f:
    tracker = json.load(f)

with open(mapping_path, 'r', encoding='utf-8') as f:
    mapping = json.load(f)

items = tracker.get("items", {})

# Resolve phase items
if phase_name not in mapping:
    # List available phases
    available = [k for k in mapping.keys() if not k.startswith('_')]
    print(f"ERROR: Phase '{phase_name}' not found in phase-mapping.json", file=sys.stderr)
    print(f"Available phases: {', '.join(sorted(available))}", file=sys.stderr)
    sys.exit(1)

phase_items_spec = mapping[phase_name]

if phase_items_spec == "ALL":
    # All items across every phase
    phase_item_ids = list(items.keys())
else:
    phase_item_ids = phase_items_spec

# Filter to those that exist in tracker (guard against mapping/checklist drift)
phase_item_ids = [iid for iid in phase_item_ids if iid in items]

total_phase = len(phase_item_ids)
pending_items = [
    (iid, items[iid]) for iid in phase_item_ids
    if items[iid]["status"] == "PENDING"
]
resolved = total_phase - len(pending_items)
pct = (resolved / total_phase * 100) if total_phase > 0 else 0.0

print(f"=== Gap Analysis: {phase_name} for {project} ===")
if pending_items:
    print(f"Pending items ({len(pending_items)} of {total_phase}):")
    for iid, item in sorted(pending_items, key=lambda x: x[0]):
        tier  = item.get("tier", "NORMAL")
        title = item.get("title", "")
        print(f"  {iid}: {title} [{tier}]")
else:
    print(f"No pending items — all {total_phase} items resolved.")
print()
print(f"Coverage: {pct:.1f}% ({resolved}/{total_phase} resolved)")
PYEOF
}

# ---------------------------------------------------------------------------
# Command: coverage
# ---------------------------------------------------------------------------

cmd_coverage() {
    require_project
    require_tools
    require_tracker

    local tf
    tf="$(tracker_file)"
    local lf
    lf="$(lock_file)"
    local timestamp
    timestamp="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    local tmp_file="${tf}.tmp.$$"

    mkdir -p "$(dirname "$lf")"

    (
        exec 9>"$lf"
        if ! flock -w 30 9; then
            echo "ERROR: Could not acquire lock on ${tf} after 30s." >&2
            exit 1
        fi

        python3 - "$tf" "$tmp_file" "$timestamp" <<'PYEOF'
import json
import re
import sys

tf         = sys.argv[1]
tmp_file   = sys.argv[2]
timestamp  = sys.argv[3]

with open(tf, 'r', encoding='utf-8') as f:
    tracker = json.load(f)

items = tracker.get("items", {})
total   = len(items)
tested  = sum(1 for i in items.values() if i["status"] == "TESTED")
na      = sum(1 for i in items.values() if i["status"] == "NOT_APPLICABLE")
skipped = sum(1 for i in items.values() if i["status"] == "SKIPPED")
pending = sum(1 for i in items.values() if i["status"] == "PENDING")
vuln    = sum(1 for i in items.values() if i.get("result") == "VULNERABLE")

resolved = tested + na + skipped
pct = round((resolved / total * 100), 1) if total > 0 else 0.0

by_cat = {}
for iid, item in items.items():
    m = re.match(r'^(.+)-\d+$', iid)
    if not m:
        continue
    cat = m.group(1)
    if cat not in by_cat:
        by_cat[cat] = {"total": 0, "tested": 0, "not_applicable": 0,
                       "skipped": 0, "pending": 0, "vulnerable": 0}
    by_cat[cat]["total"] += 1
    st = item["status"]
    if st == "TESTED":
        by_cat[cat]["tested"] += 1
    elif st == "NOT_APPLICABLE":
        by_cat[cat]["not_applicable"] += 1
    elif st == "SKIPPED":
        by_cat[cat]["skipped"] += 1
    else:
        by_cat[cat]["pending"] += 1
    if item.get("result") == "VULNERABLE":
        by_cat[cat]["vulnerable"] += 1

tracker["coverage"] = {
    "total": total,
    "tested": tested,
    "not_applicable": na,
    "skipped": skipped,
    "pending": pending,
    "vulnerable": vuln,
    "percent": pct,
    "by_category": by_cat
}
tracker["last_updated"] = timestamp

with open(tmp_file, 'w', encoding='utf-8') as f:
    json.dump(tracker, f, indent=2, ensure_ascii=False)

print(f"Coverage: {pct}% ({resolved}/{total} resolved)", file=sys.stdout)
print(f"  Tested: {tested} | N/A: {na} | Skipped: {skipped} | Pending: {pending} | Vulnerable: {vuln}", file=sys.stdout)
PYEOF

        if ! python3 -c "import json, sys; json.load(open('${tmp_file}'))" 2>/dev/null; then
            rm -f "${tmp_file}"
            echo "ERROR: Updated JSON is invalid. Aborting write." >&2
            exit 1
        fi

        mv "${tmp_file}" "${tf}"
    )
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

if [ -z "$COMMAND" ]; then
    usage
fi

case "$COMMAND" in
    init|mark|skip|report|gap|coverage)
        target_context_resolve require_existing require_flag
        PROJECT="$ENGAGEMENT"
        ;;
    help|--help|-h)
        usage
        ;;
    *)
        die "Unknown command: '${COMMAND}'. Run with --help for usage."
        ;;
esac

case "$COMMAND" in
    init)
        cmd_init "$@"
        ;;
    mark)
        cmd_mark "$@"
        ;;
    skip)
        cmd_skip "$@"
        ;;
    report)
        cmd_report
        ;;
    gap)
        cmd_gap "$@"
        ;;
    coverage)
        cmd_coverage
        ;;
    help|--help|-h)
        usage
        ;;
    *)
        die "Unknown command: '${COMMAND}'. Run with --help for usage."
        ;;
esac
