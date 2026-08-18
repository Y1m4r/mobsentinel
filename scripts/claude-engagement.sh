#!/usr/bin/env bash
# claude-engagement.sh — Abre Claude Code con un engagement activo en el entorno.
#
# Uso:
#   ./scripts/claude-engagement.sh --engagement <name> [args-para-claude...]
#
# Exporta MOBILE_SECURITY_ENGAGEMENT para que los hooks/procesos lanzados por
# Claude resuelvan el engagement en modo `allow_env`. Los scripts invocados
# MANUALMENTE siguen exigiendo --engagement (modo require_flag): la variable de
# entorno NO los habilita a omitir el flag.
#
# Nunca usa `eval`: reemplaza el proceso con `exec`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
# Valida el nombre y que el engagement exista antes de abrir la sesión.
target_context_resolve require_existing require_flag

export MOBILE_SECURITY_ENGAGEMENT="$ENGAGEMENT"
echo "INFO:  engagement activo = ${ENGAGEMENT} (${TARGET_ROOT})" >&2

command -v claude >/dev/null 2>&1 || { echo "ERROR: 'claude' no está en PATH" >&2; exit 127; }
exec claude "$@"
