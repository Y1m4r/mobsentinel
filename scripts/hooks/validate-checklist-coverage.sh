#!/bin/bash
# SubagentStop Hook: Validates checklist coverage per phase.
# Called by validate-phase-output.sh after structural validation.
#
# Arguments: --engagement <name> (required flag, or MOBILE_SECURITY_ENGAGEMENT env var)
# Exit 0 = OK/WARN, Exit 1 = Coverage below minimum (blocks agent)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=../lib/target.sh
source "${SCRIPT_DIR}/../lib/target.sh"

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing allow_env
PROJECT="$ENGAGEMENT"

TARGET_DIR="${TARGET_ROOT}"
TRACKER_FILE="${TARGET_DIR}/results/checklist-tracker.json"
PHASE_MAPPING_FILE="${FRAMEWORK_ROOT}/docs/checklists/phase-mapping.json"

# --- Tracker existence check ---

if [ ! -f "$TRACKER_FILE" ]; then
    echo "WARN:  Checklist tracker not initialized (${TRACKER_FILE} not found) — skipping coverage check" >&2
    exit 0
fi

if [ ! -f "$PHASE_MAPPING_FILE" ]; then
    echo "WARN:  Phase mapping file not found (${PHASE_MAPPING_FILE}) — skipping coverage check" >&2
    exit 0
fi

# --- Detect which phase(s) just completed (10-minute mtime window) ---

DETECTED_PHASES=()

# Phase 1: Recon
if find "${TARGET_DIR}/results/01-recon" -mmin -10 -type f 2>/dev/null | grep -q .; then
    DETECTED_PHASES+=("phase-1-recon")
fi

# Phase 2: Static
if find "${TARGET_DIR}/results/02-static" -mmin -10 -type f 2>/dev/null | grep -q .; then
    DETECTED_PHASES+=("phase-2-static")
fi

# Phase 3: Dynamic
if find "${TARGET_DIR}/results/03-dynamic" -mmin -10 -type f 2>/dev/null | grep -q .; then
    DETECTED_PHASES+=("phase-3-dynamic")
fi

# Phase 4: Network
if find "${TARGET_DIR}/results/04-network" -mmin -10 -type f 2>/dev/null | grep -q .; then
    DETECTED_PHASES+=("phase-4-network")
fi

# Phase 7: Input/Backend
if find "${TARGET_DIR}/results/07-input-backend" -mmin -10 -type f 2>/dev/null | grep -q .; then
    DETECTED_PHASES+=("phase-7-input-backend")
fi

# Phase 8: Auth
if find "${TARGET_DIR}/results/08-auth" -mmin -10 -type f 2>/dev/null | grep -q .; then
    DETECTED_PHASES+=("phase-8-auth")
fi

# Phase 9: Business Logic
if find "${TARGET_DIR}/results/09-business-logic" -mmin -10 -type f 2>/dev/null | grep -q .; then
    DETECTED_PHASES+=("phase-9-business-logic")
fi

# Phase 10: Verification (findings-draft.md in reports/)
if { find "${TARGET_DIR}/results" -name "findings-draft.md" -mmin -10 -type f 2>/dev/null | grep -q . && \
     grep -qE '^## ' "${TARGET_DIR}/results/findings-draft.md" 2>/dev/null; } || \
   { find "${TARGET_DIR}/reports" -name "findings.md" -mmin -10 -type f 2>/dev/null | grep -q . && \
     grep -qE '^## ' "${TARGET_DIR}/reports/findings.md" 2>/dev/null; }; then
    DETECTED_PHASES+=("phase-10-verify")
fi

if [ ${#DETECTED_PHASES[@]} -eq 0 ]; then
    # No relevant phase directories modified recently — nothing to validate
    exit 0
fi

# --- Python-based coverage calculation ---
# Uses python3 for all JSON parsing; robust against missing/invalid files.

OVERALL_EXIT=0

for PHASE in "${DETECTED_PHASES[@]}"; do

python3 - "$PHASE" "$PROJECT" "$TRACKER_FILE" "$PHASE_MAPPING_FILE" <<'PYEOF'
import sys
import json
import os

phase = sys.argv[1]
project = sys.argv[2]
tracker_path = sys.argv[3]
mapping_path = sys.argv[4]

# ---- Load files ----

def load_json(path, label):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"WARN:  {label} not found: {path}", file=sys.stderr)
        return None
    except json.JSONDecodeError as e:
        print(f"WARN:  {label} contains invalid JSON ({e}) — skipping coverage check", file=sys.stderr)
        return None

tracker = load_json(tracker_path, "checklist-tracker.json")
mapping = load_json(mapping_path, "phase-mapping.json")

if tracker is None or mapping is None:
    sys.exit(0)

# ---- Unwrap tracker items (schema: {"items": {...}, ...}) ----
tracker_items = tracker.get("items", tracker)

# ---- Determine item IDs for this phase ----

phase_entry = mapping.get(phase)

if phase_entry is None:
    # Phase not in mapping — no checklist items to validate
    sys.exit(0)

if phase_entry == "ALL":
    # Phase 10: every item in the tracker
    item_ids = list(tracker_items.keys())
    is_phase_10 = True
else:
    if not isinstance(phase_entry, list):
        print(f"WARN:  Unexpected mapping format for {phase}: {type(phase_entry).__name__} — skipping", file=sys.stderr)
        sys.exit(0)
    item_ids = phase_entry
    is_phase_10 = False

if not item_ids:
    print(f"OK:    {phase} — no checklist items mapped, skipping coverage check", file=sys.stderr)
    sys.exit(0)

total = len(item_ids)

# ---- Calculate coverage ----
# Resolved statuses: TESTED, NOT_APPLICABLE, SKIPPED
# Pending: anything else (typically PENDING or missing from tracker)

RESOLVED_STATUSES = {"TESTED", "NOT_APPLICABLE", "SKIPPED"}

resolved = []
pending = []
skipped_no_note = []

for item_id in item_ids:
    entry = tracker_items.get(item_id)
    if entry is None:
        # Item not in tracker at all — treat as PENDING
        pending.append({"id": item_id, "tier": "UNKNOWN", "note": ""})
        continue

    if not isinstance(entry, dict):
        # Unexpected format — treat as PENDING
        pending.append({"id": item_id, "tier": "UNKNOWN", "note": ""})
        continue

    status = entry.get("status", "PENDING").upper()
    note = entry.get("note", "") or ""
    tier = entry.get("tier", entry.get("priority", "UNKNOWN"))

    if status in RESOLVED_STATUSES:
        resolved.append({"id": item_id, "status": status, "tier": tier, "note": note})
        if status == "SKIPPED" and not note.strip():
            skipped_no_note.append(item_id)
    else:
        pending.append({"id": item_id, "tier": tier, "note": note})

resolved_count = len(resolved)
coverage_pct = (resolved_count / total * 100) if total > 0 else 100.0

# ---- Tier ordering for display ----
TIER_ORDER = {"CRITICAL": 0, "IMPORTANT": 1, "INFORMATIONAL": 2, "UNKNOWN": 3}

def sort_by_tier(items):
    return sorted(items, key=lambda x: TIER_ORDER.get(str(x.get("tier", "UNKNOWN")).upper(), 3))

pending_sorted = sort_by_tier(pending)
critical_pending = [p for p in pending_sorted if str(p.get("tier", "")).upper() == "CRITICAL"]
other_pending = [p for p in pending_sorted if str(p.get("tier", "")).upper() != "CRITICAL"]

# ---- Output header ----
print(f"--- Checklist Coverage: {phase} for {project} ---", file=sys.stderr)

# ---- Phase 10: special logic — warn but never block ----
if is_phase_10:
    if coverage_pct < 100.0:
        remaining_count = len(pending)
        print(
            f"WARN:  Coverage {coverage_pct:.1f}% ({resolved_count}/{total} items resolved)"
            f" — {remaining_count} item(s) still pending (manual decision may be required)",
            file=sys.stderr
        )
        if pending_sorted:
            print("  Remaining items:", file=sys.stderr)
            for p in pending_sorted[:20]:  # Cap display at 20 for readability
                tier_label = str(p.get("tier", "UNKNOWN")).upper()
                print(f"  - {p['id']}: [{tier_label}]", file=sys.stderr)
            if len(pending_sorted) > 20:
                print(f"  ... and {len(pending_sorted) - 20} more", file=sys.stderr)
    else:
        print(f"OK:    Coverage 100% ({total}/{total} items resolved)", file=sys.stderr)

    # SKIPPED-without-note warnings apply to Phase 10 too
    if skipped_no_note:
        print(
            f"WARN:  {len(skipped_no_note)} SKIPPED item(s) have no note (add reason):",
            file=sys.stderr
        )
        for item_id in skipped_no_note:
            print(f"  - {item_id}", file=sys.stderr)

    sys.exit(0)

# ---- Standard phases ----
if coverage_pct >= 80.0:
    print(
        f"OK:    Coverage {coverage_pct:.1f}% ({resolved_count}/{total} items resolved)",
        file=sys.stderr
    )
    exit_code = 0

elif coverage_pct >= 60.0:
    print(
        f"WARN:  Coverage {coverage_pct:.1f}% ({resolved_count}/{total} items resolved)"
        f" — minimum 80% recommended",
        file=sys.stderr
    )
    if pending_sorted:
        print(f"WARN:  {len(pending_sorted)} items still PENDING:", file=sys.stderr)
        for p in pending_sorted:
            tier_label = str(p.get("tier", "UNKNOWN")).upper()
            print(f"  - {p['id']}: [{tier_label}]", file=sys.stderr)
    exit_code = 0

else:
    print(
        f"ERROR: Coverage {coverage_pct:.1f}% ({resolved_count}/{total} items resolved)"
        f" — minimum 60% required",
        file=sys.stderr
    )
    if critical_pending:
        print(f"  Pending CRITICAL items:", file=sys.stderr)
        for p in critical_pending:
            print(f"  - {p['id']}: [{str(p.get('tier','UNKNOWN')).upper()}]", file=sys.stderr)
    if other_pending:
        print(f"  Pending other items:", file=sys.stderr)
        for p in other_pending:
            tier_label = str(p.get("tier", "UNKNOWN")).upper()
            print(f"  - {p['id']}: [{tier_label}]", file=sys.stderr)
    exit_code = 1

# ---- SKIPPED-without-note warnings ----
if skipped_no_note:
    print(
        f"WARN:  {len(skipped_no_note)} SKIPPED item(s) have no note (add reason):",
        file=sys.stderr
    )
    for item_id in skipped_no_note:
        print(f"  - {item_id}", file=sys.stderr)

sys.exit(exit_code)
PYEOF

    PY_EXIT=$?
    if [ "$PY_EXIT" -ne 0 ]; then
        OVERALL_EXIT=1
    fi

done

exit $OVERALL_EXIT
