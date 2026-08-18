# shellcheck shell=bash
# target.sh — Resolución del engagement activo para el framework mobsentinel.
#
# Contrato (ver plan Fase 3):
#   - Los scripts se invocan SIEMPRE con --engagement <name>. No hay alias posicional.
#   - Este archivo se hace `source`; expone funciones, NO consume args al cargarse.
#
# Uso típico en un script:
#   source "$(dirname "${BASH_SOURCE[0]}")/lib/target.sh"
#   target_context_parse "$@"                 # separa --engagement del resto
#   set -- "${TARGET_ARGS[@]}"                # el script sigue con sus propios flags
#   target_context_resolve require_existing require_flag
#   # ... usa "$TARGET_ROOT" (data del engagement) y "$FRAMEWORK_ROOT" (core)
#
# Scaffolder (crea el directorio):
#   target_context_parse "$@"; set -- "${TARGET_ARGS[@]}"
#   target_context_resolve allow_missing require_flag
#   mkdir -p "$TARGET_ROOT"/...
#   target_context_verify_created            # confinamiento POST-mkdir
#
# Requiere bash >= 4.4 (arrays vacíos bajo `set -u`) y GNU realpath.
#
# Códigos de salida: 2 = uso inválido, 3 = engagement inexistente.

# Raíz del framework, relativa a ESTE archivo (scripts/lib/target.sh -> ../..).
FRAMEWORK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"

# Estado interno (no usar directamente desde los scripts).
TARGET_ARGS=()
_TC_ENGAGEMENT_FLAG=""
_TC_FLAG_SEEN=0

_tc_die() {
    # _tc_die <exit-code> <message...>
    local code="$1"; shift
    echo "ERROR: $*" >&2
    exit "$code"
}

_tc_valid_name() {
    # Nombre de engagement: token de directorio simple, sin traversal.
    local name="$1"
    case "$name" in
        -*)            return 1 ;;   # no puede empezar con '-'
        *..*)          return 1 ;;   # sin traversal
        */*|*\\*)      return 1 ;;   # sin separadores de path (/ ni \)
        *' '*|*$'\t'*) return 1 ;;   # sin espacios/tabs
    esac
    [[ "$name" =~ ^[a-z0-9][a-z0-9._-]*$ ]]
}

_tc_is_inside() {
    # _tc_is_inside <base-canonica> <path-canonico>  -> 0 si path == base o está adentro
    local base="$1" path="$2"
    [ "$path" = "$base" ] && return 0
    case "$path/" in
        "$base"/*) return 0 ;;
        *)         return 1 ;;
    esac
}

# target_context_parse "$@"
#   Extrae --engagement <name> | --engagement=<name>. Deja el resto en TARGET_ARGS.
target_context_parse() {
    TARGET_ARGS=()
    _TC_ENGAGEMENT_FLAG=""
    _TC_FLAG_SEEN=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --engagement)
                [ $# -ge 2 ] || _tc_die 2 "--engagement requiere un valor"
                _TC_ENGAGEMENT_FLAG="$2"; _TC_FLAG_SEEN=1
                shift 2 ;;
            --engagement=*)
                _TC_ENGAGEMENT_FLAG="${1#*=}"; _TC_FLAG_SEEN=1
                shift ;;
            *)
                TARGET_ARGS+=("$1"); shift ;;
        esac
    done
}

# target_context_resolve <existence> <selector-mode>
#   existence     : require_existing | allow_missing
#   selector-mode : require_flag | allow_env
# Exporta: ENGAGEMENT, TARGET_ROOT (y TARGETS_BASE interno).
target_context_resolve() {
    local existence="${1:-}" selector="${2:-}"
    case "$existence" in require_existing|allow_missing) ;; *) _tc_die 2 "existence inválido: '$existence'";; esac
    case "$selector"  in require_flag|allow_env) ;;         *) _tc_die 2 "selector inválido: '$selector'";; esac

    # 1) Determinar el nombre del engagement según el modo de selector.
    local name=""
    if [ "$_TC_FLAG_SEEN" -eq 1 ]; then
        name="$_TC_ENGAGEMENT_FLAG"
    elif [ "$selector" = "allow_env" ] && [ -n "${MOBILE_SECURITY_ENGAGEMENT:-}" ]; then
        name="$MOBILE_SECURITY_ENGAGEMENT"
    else
        _tc_die 2 "falta el engagement: pasá --engagement <name>"
    fi

    # 2) Validar el nombre sintácticamente ANTES de tocar el filesystem.
    _tc_valid_name "$name" || _tc_die 2 "nombre de engagement inválido: '$name' (permitido: [a-z0-9][a-z0-9._-]*, sin '..' ni '/')"

    # 3) Canonicalizar la base targets/ (debe existir siempre).
    local targets_base
    targets_base="$(realpath -e "${FRAMEWORK_ROOT}/targets" 2>/dev/null)" \
        || _tc_die 2 "no existe el directorio base: ${FRAMEWORK_ROOT}/targets"
    TARGETS_BASE="$targets_base"

    local target_dir="${targets_base}/${name}"

    if [ "$existence" = "require_existing" ]; then
        [ -e "$target_dir" ] || _tc_die 3 "el engagement '$name' no existe (creá con init-target.sh --engagement $name)"
        [ -L "$target_dir" ] && _tc_die 2 "el engagement '$name' es un symlink; rechazado por seguridad"
        local canonical
        canonical="$(realpath -e "$target_dir" 2>/dev/null)" || _tc_die 2 "no se pudo canonicalizar '$target_dir'"
        _tc_is_inside "$targets_base" "$canonical" || _tc_die 2 "el engagement '$name' escapa de targets/"
        TARGET_ROOT="$canonical"
    else
        # allow_missing: puede no existir todavía (scaffolder).
        [ -L "$target_dir" ] && _tc_die 2 "ya existe un symlink en targets/$name; rechazado por seguridad"
        # No usar `realpath -e` sobre algo inexistente; targets_base ya es canónico
        # y name está validado (sin '/'), así que el join es seguro.
        TARGET_ROOT="${targets_base}/${name}"
    fi

    ENGAGEMENT="$name"
    export ENGAGEMENT TARGET_ROOT
}

# target_context_verify_created
#   Verificación de confinamiento POSTERIOR al mkdir del scaffolder.
target_context_verify_created() {
    [ -n "${TARGET_ROOT:-}" ] || _tc_die 2 "target_context_verify_created llamado sin TARGET_ROOT"
    [ -d "$TARGET_ROOT" ] || _tc_die 2 "target_context_verify_created: $TARGET_ROOT no es un directorio"
    [ -L "$TARGET_ROOT" ] && _tc_die 2 "TARGET_ROOT es un symlink tras crearlo; abortado"
    local base canonical
    base="$(realpath -e "${TARGETS_BASE:-${FRAMEWORK_ROOT}/targets}")" || _tc_die 2 "no se pudo canonicalizar targets/"
    canonical="$(realpath -e "$TARGET_ROOT")" || _tc_die 2 "no se pudo canonicalizar $TARGET_ROOT"
    _tc_is_inside "$base" "$canonical" || _tc_die 2 "el engagement creado escapa de targets/"
    TARGET_ROOT="$canonical"
    export TARGET_ROOT
}
