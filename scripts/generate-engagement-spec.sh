#!/bin/bash
# generate-engagement-spec.sh — Build a mobile engagement spec from target-info + available outputs

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

FORCE=false
VALIDATE=false

log_info() { echo "INFO:  $1" >&2; }
log_warn() { echo "WARN:  $1" >&2; }
log_error() { echo "ERROR: $1" >&2; }
log_ok() { echo "OK:    $1" >&2; }

usage() {
    cat >&2 <<'EOF'
Usage: ./scripts/generate-engagement-spec.sh --engagement <name> [--force] [--validate]

Generates engagement-spec.md from:
  - scope/target-info.md
  - results/01-recon/*
  - results/02-static/*

Options:
  --force      Overwrite existing engagement-spec.md
  --validate   Validate the existing engagement-spec.md
EOF
    exit 1
}

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing require_flag

while [[ $# -gt 0 ]]; do
    case "$1" in
        --force) FORCE=true; shift ;;
        --validate) VALIDATE=true; shift ;;
        -h|--help) usage ;;
        -*|*) log_error "Unknown arg: $1"; exit 1 ;;
    esac
done

SPEC_FILE="${TARGET_ROOT}/engagement-spec.md"
TARGET_INFO="${TARGET_ROOT}/scope/target-info.md"
ARCH_FILE="${TARGET_ROOT}/results/01-recon/app-architecture.md"
PERMS_FILE="${TARGET_ROOT}/results/01-recon/permissions.txt"
MOBSF_SUMMARY="${TARGET_ROOT}/results/02-static/mobsf-summary.md"
HTTP_URLS="${TARGET_ROOT}/results/02-static/http-urls.txt"

if [ "$VALIDATE" = true ]; then
    ERRORS=0
    [ -f "$SPEC_FILE" ] || { log_error "engagement-spec.md does not exist"; exit 1; }
    grep -q '^\*\*Platform:\*\*' "$SPEC_FILE" || { log_error "Missing **Platform:**"; ERRORS=$((ERRORS + 1)); }
    grep -q '^\*\*App ID:\*\*' "$SPEC_FILE" || { log_error "Missing **App ID:**"; ERRORS=$((ERRORS + 1)); }
    grep -q '^\*\*Backend Scope:\*\*' "$SPEC_FILE" || { log_error "Missing **Backend Scope:**"; ERRORS=$((ERRORS + 1)); }
    grep -q '^\*\*Report Format:\*\*' "$SPEC_FILE" || { log_error "Missing **Report Format:**"; ERRORS=$((ERRORS + 1)); }
    grep -q '^## Constraints' "$SPEC_FILE" || { log_error "Missing ## Constraints"; ERRORS=$((ERRORS + 1)); }
    grep -q '^## Auth Artifacts' "$SPEC_FILE" || { log_error "Missing ## Auth Artifacts"; ERRORS=$((ERRORS + 1)); }
    if [ "$ERRORS" -gt 0 ]; then
        log_error "Validation FAILED with ${ERRORS} error(s)"
        exit 1
    fi
    log_ok "engagement-spec.md is valid"
    exit 0
fi

[ -f "$TARGET_INFO" ] || { log_error "scope/target-info.md missing"; exit 1; }

if [ -f "$SPEC_FILE" ] && [ "$FORCE" = false ]; then
    log_warn "engagement-spec.md already exists. Use --force to overwrite."
    exit 0
fi

extract_field() {
    local label="$1"
    grep -oP "^- \\*\\*${label}\\*\\*:\\s*\\K.*" "$TARGET_INFO" 2>/dev/null | head -1 | sed 's/[[:space:]]*$//' || true
}

APP_NAME="$(extract_field 'Nombre de la app')"
APP_ID="$(extract_field 'Package name')"
PLATFORM="$(extract_field 'Plataforma')"
APP_VERSION="$(extract_field 'Versión a auditar')"
APK_SOURCE="$(extract_field 'Fuente del APK')"
DEVICE_MODEL="$(extract_field 'Modelo')"
DEVICE_VERSION="$(extract_field 'Versión Android')"
ROOT_STATUS="$(extract_field 'Rooteado/Jailbroken')"
FRIDA_SERVER="$(extract_field 'Frida server')"
BASE_API_URL="$(extract_field 'URL base del API')"
API_DOCS="$(extract_field 'Documentación API')"
TEST_USER="$(extract_field 'Usuario')"

APP_NAME="${APP_NAME:-[COMPLETAR]}"
APP_ID="${APP_ID:-[COMPLETAR]}"
PLATFORM="${PLATFORM:-[COMPLETAR]}"
APP_VERSION="${APP_VERSION:-[COMPLETAR]}"
APK_SOURCE="${APK_SOURCE:-[COMPLETAR]}"
DEVICE_MODEL="${DEVICE_MODEL:-[COMPLETAR]}"
DEVICE_VERSION="${DEVICE_VERSION:-[COMPLETAR]}"
ROOT_STATUS="${ROOT_STATUS:-[COMPLETAR]}"
FRIDA_SERVER="${FRIDA_SERVER:-[COMPLETAR]}"
BASE_API_URL="${BASE_API_URL:-[COMPLETAR]}"
API_DOCS="${API_DOCS:-[COMPLETAR]}"

BACKEND_SCOPE="$(grep -oP '^- Backend API:\s*\K.*' "$TARGET_INFO" 2>/dev/null | head -1 | sed 's/[[:space:]]*$//' || true)"
BACKEND_SCOPE="${BACKEND_SCOPE:-[COMPLETAR]}"

REGISTRATION_AVAILABLE="$(grep -oP '^- \\*\\*Registro disponible\\*\\*:\\s*\\K.*' "$TARGET_INFO" 2>/dev/null | head -1 | sed 's/[[:space:]]*$//' || true)"
[ -n "$REGISTRATION_AVAILABLE" ] || REGISTRATION_AVAILABLE="[COMPLETAR]"

ARCHITECTURE="[COMPLETAR]"
if [ -f "$ARCH_FILE" ]; then
    if grep -qi 'flutter' "$ARCH_FILE"; then
        ARCHITECTURE="Flutter"
    elif grep -qi 'react native' "$ARCH_FILE"; then
        ARCHITECTURE="React Native"
    elif grep -qi 'hybrid\|webview' "$ARCH_FILE"; then
        ARCHITECTURE="Hybrid/WebView"
    elif grep -qi 'native' "$ARCH_FILE"; then
        ARCHITECTURE="Native"
    fi
fi

AUTH_ARTIFACTS=()
if [ -n "${TEST_USER}" ] && [ "${TEST_USER}" != "[test@example.com]" ] && [ "${TEST_USER}" != "No proporcionadas" ]; then
    AUTH_ARTIFACTS+=("- Credenciales de prueba disponibles: \`${TEST_USER}\`")
fi
AUTH_ARTIFACTS+=("- Registro disponible: ${REGISTRATION_AVAILABLE}")
if [ "${ROOT_STATUS}" = "Sí" ] || [ "${ROOT_STATUS}" = "Yes" ]; then
    AUTH_ARTIFACTS+=("- Dispositivo privilegiado disponible para storage/runtime extraction")
fi
if [ "${FRIDA_SERVER}" != "[COMPLETAR]" ]; then
    AUTH_ARTIFACTS+=("- Frida server indicado en target-info")
fi

CONSTRAINTS=()
CONSTRAINTS+=("- Plataforma target: ${PLATFORM}")
CONSTRAINTS+=("- Backend API scope: ${BACKEND_SCOPE}")
CONSTRAINTS+=("- Device model: ${DEVICE_MODEL}")
CONSTRAINTS+=("- Device OS: ${DEVICE_VERSION}")
CONSTRAINTS+=("- Root/JB: ${ROOT_STATUS}")
CONSTRAINTS+=("- Architecture: ${ARCHITECTURE}")

if [ -f "$PERMS_FILE" ]; then
    if grep -qiE 'CAMERA|RECORD_AUDIO|ACCESS_FINE_LOCATION' "$PERMS_FILE"; then
        CONSTRAINTS+=("- App usa permisos sensibles; validar necesidad y runtime behavior")
    fi
fi
if [ -f "$HTTP_URLS" ] && [ -s "$HTTP_URLS" ]; then
    CONSTRAINTS+=("- Static analysis encontró URLs cleartext; priorizar revisión de comunicación")
fi
if [ -f "$MOBSF_SUMMARY" ] && grep -qi 'Security Score' "$MOBSF_SUMMARY"; then
    SCORE="$(grep -oP '\*\*Security Score\*\*:\s*\K.*' "$MOBSF_SUMMARY" 2>/dev/null | head -1 || true)"
    [ -n "$SCORE" ] && CONSTRAINTS+=("- MobSF baseline disponible: ${SCORE}")
fi

TMP_FILE="${SPEC_FILE}.tmp.$$"
{
    echo "# Engagement Spec"
    echo
    echo "**Project:** ${ENGAGEMENT}"
    echo "**Platform:** ${PLATFORM}"
    echo "**App Name:** ${APP_NAME}"
    echo "**App ID:** ${APP_ID}"
    echo "**Version:** ${APP_VERSION}"
    echo "**Source:** ${APK_SOURCE}"
    echo "**Backend Scope:** ${BACKEND_SCOPE}"
    echo "**Report Format:** H"
    echo
    echo "## Scope Summary"
    echo "- Mobile app: IN SCOPE"
    echo "- Backend API: ${BACKEND_SCOPE}"
    echo "- Infrastructure: OUT OF SCOPE unless explicitly stated"
    echo "- DoS/DDoS: OUT OF SCOPE by default"
    echo
    echo "## Auth Artifacts"
    if [ ${#AUTH_ARTIFACTS[@]} -gt 0 ]; then
        printf '%s\n' "${AUTH_ARTIFACTS[@]}"
    else
        echo "- [COMPLETAR]"
    fi
    echo
    echo "## Constraints"
    printf '%s\n' "${CONSTRAINTS[@]}"
    echo
    echo "## Backend & Docs"
    echo "- Base API URL: ${BASE_API_URL}"
    echo "- API documentation: ${API_DOCS}"
    echo
    echo "## Notes"
    echo "- Fields not inferable automatically remain as [COMPLETAR]."
    echo "- This file is auto-generated and should be refined by the orchestrator when needed."
} > "$TMP_FILE"

mv "$TMP_FILE" "$SPEC_FILE"
log_ok "Generated engagement-spec.md"
