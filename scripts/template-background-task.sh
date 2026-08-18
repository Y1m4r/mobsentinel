#!/bin/bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=lib/target.sh
source "${SCRIPT_DIR}/lib/target.sh"

target_context_parse "$@"
set -- "${TARGET_ARGS[@]}"
target_context_resolve require_existing require_flag

TASK_NAME="mobsf-scan"
OUTPUT_DIR="${TARGET_ROOT}/results/02-static"
LOG_FILE="${OUTPUT_DIR}/${TASK_NAME}.log"
PID_FILE="${OUTPUT_DIR}/${TASK_NAME}.pid"
NOTIFICATIONS_LOG="${TARGET_ROOT}/results/notifications.log"

mkdir -p "$OUTPUT_DIR"
echo $$ > "$PID_FILE"
echo "[*] Inicio: ${TASK_NAME} — $(date)" >> "$LOG_FILE"

# === COMANDO PRINCIPAL ===
# Reemplazá el `:` dentro de esta función por el comando de la tarea.
run_task() {
    # Ejemplo: nuclei contra API endpoints descubiertos
    # nuclei -l "${TARGET_ROOT}/results/04-network/api-endpoints.txt" \
    #   -t mobile/ -rl 50 -o "${OUTPUT_DIR}/nuclei-results.txt"
    :
}

if run_task; then
    EXIT_CODE=0
else
    EXIT_CODE=$?
fi

if [ "$EXIT_CODE" -eq 0 ]; then
    echo "[*] COMPLETADO" >> "$LOG_FILE"
else
    echo "[*] ERROR ($EXIT_CODE)" >> "$LOG_FILE"
fi

echo "[*] Fin: $(date)" >> "$LOG_FILE"
echo "[$(date)] ${TASK_NAME}: EXIT_CODE=$EXIT_CODE" >> "$NOTIFICATIONS_LOG"

# Notificación
if command -v notify-send &> /dev/null; then
    notify-send "Mobile Pentest" "Tarea '${TASK_NAME}' terminó (exit: $EXIT_CODE)"
fi

rm -f "$PID_FILE"
