#!/bin/sh
if [ -z "$1" ] || [ -z "$2" ]; then
    echo "Uso:"
    echo "  ./run_clean.sh import <archivo.kdbx> [--apply] [-r CARPETA] [-k keyfile]"
    echo "  ./run_clean.sh export <salida.kdbx>  [--apply] [-k keyfile]"
    exit 1
fi

MODE="$1"
FILE_PATH="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
shift 2

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TMP_VENV=$(mktemp -d "${TMPDIR:-/tmp}/kdbx_venv.XXXXXX")
trap 'rm -rf "$TMP_VENV"' EXIT INT TERM

python3 -m venv "$TMP_VENV"
"$TMP_VENV/bin/pip" install -q --upgrade pip pykeepass

case "$MODE" in
    import) "$TMP_VENV/bin/python" "$SCRIPT_DIR/kdbx2pass.py" "$FILE_PATH" "$@" ;;
    export) "$TMP_VENV/bin/python" "$SCRIPT_DIR/pass2kdbx.py" "$FILE_PATH" "$@" ;;
    *) echo "Modo no valido: $MODE (usa 'import' o 'export')"; exit 1 ;;
esac
