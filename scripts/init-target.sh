#!/usr/bin/env bash
# init-target.sh — Crea/inicializa el workspace de un engagement bajo targets/<name>/.
#
# Uso:
#   ./scripts/init-target.sh --engagement <name> [--force]
#   ./scripts/init-target.sh --engagement <name> --reinitialize [--yes]
#
# --force        : regenera SOLO estado derivado seguro (los JSON de inteligencia).
#                  NUNCA toca scope/, target/, poc/, frida-scripts/, reports/,
#                  data/knowledge.db ni results/checklist-tracker.json.
# --reinitialize : reinicio destructivo. Archiva results/ a results/archive/<ts>/
#                  preservando knowledge.db y scope/. Pide confirmación si hay TTY;
#                  en modo no interactivo exige --yes.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

FORCE=false
REINIT=false
ASSUME_YES=false

log_info() { echo "INFO:  $1" >&2; }
log_ok()   { echo "OK:    $1" >&2; }
log_warn() { echo "WARN:  $1" >&2; }
die()      { echo "ERROR: $*" >&2; exit 1; }

usage() {
    cat >&2 <<'EOF'
Usage:
  ./scripts/init-target.sh --engagement <name> [--force]
  ./scripts/init-target.sh --engagement <name> --reinitialize [--yes]

Crea targets/<name>/ con results/, reports/, data/, scope/, target/, poc/, frida-scripts/,
data/knowledge.db y results/checklist-tracker.json.

  --force         Regenera solo placeholders derivados seguros (JSON de inteligencia).
  --reinitialize  Reset destructivo: archiva results/ (preserva knowledge.db y scope/).
  --yes           Confirma --reinitialize en modo no interactivo.
EOF
    exit 2
}

# 1) Selector explícito; el engagement puede NO existir todavía (scaffolder).
target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
while [ $# -gt 0 ]; do
    case "$1" in
        --force)        FORCE=true; shift ;;
        --reinitialize) REINIT=true; shift ;;
        --yes)          ASSUME_YES=true; shift ;;
        -h|--help)      usage ;;
        *)              die "Argumento inesperado: $1 (¿faltó --engagement?)" ;;
    esac
done
target_context_resolve allow_missing require_flag

# 2) Estructura de directorios del engagement.
mkdir -p \
    "${TARGET_ROOT}/scope" \
    "${TARGET_ROOT}/target" \
    "${TARGET_ROOT}/poc" \
    "${TARGET_ROOT}/frida-scripts" \
    "${TARGET_ROOT}/reports/evidence" \
    "${TARGET_ROOT}/data" \
    "${TARGET_ROOT}/results/01-recon" \
    "${TARGET_ROOT}/results/02-static" \
    "${TARGET_ROOT}/results/03-dynamic" \
    "${TARGET_ROOT}/results/04-network" \
    "${TARGET_ROOT}/results/07-input-backend" \
    "${TARGET_ROOT}/results/08-auth" \
    "${TARGET_ROOT}/results/09-business-logic"

# 3) Verificación de confinamiento POST-mkdir (anti-symlink / anti-escape).
target_context_verify_created

# 4) Reset destructivo opcional (preserva knowledge.db y scope/).
if [ "$REINIT" = true ]; then
    if [ -t 0 ] && [ "$ASSUME_YES" = false ]; then
        printf 'Vas a REINICIAR el engagement "%s" (se archiva results/). ¿Seguro? [y/N] ' "$ENGAGEMENT" >&2
        read -r ans
        case "$ans" in y|Y|yes|YES) ;; *) die "Cancelado" ;; esac
    elif [ "$ASSUME_YES" = false ]; then
        die "--reinitialize en modo no interactivo requiere --yes"
    fi
    TS="$(date -u +"%Y%m%dT%H%M%SZ")"
    ARCHIVE_DIR="${TARGET_ROOT}/results/archive/${TS}"
    mkdir -p "$ARCHIVE_DIR"
    find "${TARGET_ROOT}/results" -mindepth 1 -maxdepth 1 ! -name archive \
        -exec mv {} "$ARCHIVE_DIR"/ \; 2>/dev/null || true
    mkdir -p \
        "${TARGET_ROOT}/results/01-recon" "${TARGET_ROOT}/results/02-static" \
        "${TARGET_ROOT}/results/03-dynamic" "${TARGET_ROOT}/results/04-network" \
        "${TARGET_ROOT}/results/07-input-backend" "${TARGET_ROOT}/results/08-auth" \
        "${TARGET_ROOT}/results/09-business-logic"
    log_ok "results/ archivado en ${ARCHIVE_DIR} (knowledge.db y scope/ preservados)"
fi

# 5) scope/target-info.md desde plantilla — NUNCA se sobrescribe (ni con --force).
SCOPE_FILE="${TARGET_ROOT}/scope/target-info.md"
if [ ! -f "$SCOPE_FILE" ]; then
    sed "s/{{ENGAGEMENT}}/${ENGAGEMENT}/g" "${FRAMEWORK_ROOT}/templates/target-info.md" > "$SCOPE_FILE"
    log_ok "Creado scope/target-info.md (completá los [COMPLETAR])"
else
    log_info "Preservado scope/target-info.md existente"
fi

# 6) project-meta.json (estado derivado — se regenera con --force).
META_FILE="${TARGET_ROOT}/data/project-meta.json"
if [ ! -f "$META_FILE" ] || [ "$FORCE" = true ]; then
    cat > "$META_FILE" <<EOF
{
  "engagement": "${ENGAGEMENT}",
  "initialized_at": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "layout": "multi-engagement"
}
EOF
    log_ok "Escrito data/project-meta.json"
fi

# 7) JSON de inteligencia (estado derivado seguro — se regenera con --force).
for f in target-intelligence.json attack-surface-priority.json context-model.json attack-plan.json; do
    path="${TARGET_ROOT}/results/${f}"
    if [ ! -f "$path" ] || [ "$FORCE" = true ]; then
        case "$f" in
            target-intelligence.json)     echo '{"hosts":{},"generated_at":"","last_updated":"","sources":[]}' > "$path" ;;
            attack-surface-priority.json) echo '{"top_flows":[],"top_targets":[],"feature_flags":{},"generated_at":""}' > "$path" ;;
            context-model.json)           echo '{"generated_at":"","auto_populated":false,"human_reviewed":false,"program":{},"business":{},"actors":[],"entities":[],"flows":[]}' > "$path" ;;
            attack-plan.json)             echo '{"generated_at":"","hypotheses":[],"priority_order":[],"non_goals":[]}' > "$path" ;;
        esac
        log_ok "Inicializado results/${f}"
    fi
done

# 8) Stubs de findings — solo si faltan (contenido humano: NUNCA se pisa con --force).
[ -f "${TARGET_ROOT}/results/findings-draft.md" ] || printf '# Findings Draft\n\n' > "${TARGET_ROOT}/results/findings-draft.md"
[ -f "${TARGET_ROOT}/reports/findings.md" ]        || printf '# Findings\n\n'       > "${TARGET_ROOT}/reports/findings.md"

# 9) knowledge.db — evidencia: solo se crea si falta (--force NO la destruye).
if [ ! -f "${TARGET_ROOT}/data/knowledge.db" ]; then
    "${FRAMEWORK_ROOT}/scripts/knowledge-db.sh" --engagement "$ENGAGEMENT" init >/dev/null
    log_ok "Inicializado data/knowledge.db"
else
    log_info "Preservado data/knowledge.db existente"
fi

# 10) checklist-tracker.json — progreso: solo se crea si falta.
if [ ! -f "${TARGET_ROOT}/results/checklist-tracker.json" ]; then
    "${FRAMEWORK_ROOT}/scripts/checklist-tracker.sh" --engagement "$ENGAGEMENT" init >/dev/null
    log_ok "Inicializado results/checklist-tracker.json"
else
    log_info "Preservado results/checklist-tracker.json existente"
fi

log_ok "Engagement '${ENGAGEMENT}' listo en ${TARGET_ROOT}"
