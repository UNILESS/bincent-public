#!/usr/bin/env bash
#
# Quick demo: run BinCENT detection on the bundled benchmark binaries.
#
# Bundled samples (from the EuroS&P benchmark):
#   examples/targetBin/controlblock.strip            (~ 700 KB stripped ELF, smallest case)
#   examples/targetBin/dosbox_core_libretro.so.strip (~ 9 MB stripped shared object)
#   examples/targetBin/TortoiseGitMerge.exe          (~ 6 MB PE)
#
# Requires:
#   * the centrised_db data set extracted under data/centrised_db
#     (or BINCENT_DB pointing at its location — see ../data/README.md)
#   * the Python deps from ../requirements.txt
#
# Usage:
#   ./run_demo.sh                       # run all three bundled samples
#   ./run_demo.sh path/to/your.bin ...  # run on user-supplied binaries
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

# Default DB location follows the artifact layout; override with BINCENT_DB.
export BINCENT_DB="${BINCENT_DB:-$ROOT/data/centrised_db}"

if [[ ! -d "$BINCENT_DB" ]]; then
    echo "[!] BINCENT_DB not found at $BINCENT_DB"
    echo "    Either run via the published Docker image (recommended), or"
    echo "    point BINCENT_DB at your own centrised_db tree."
    echo "    See $ROOT/data/README.md."
    exit 1
fi

if [[ $# -eq 0 ]]; then
    BINARIES=(
        "$HERE/targetBin/controlblock.strip"
        "$HERE/targetBin/dosbox_core_libretro.so.strip"
        "$HERE/targetBin/TortoiseGitMerge.exe"
    )
else
    BINARIES=("$@")
fi

OUT_DIR="${BINCENT_DEMO_OUT_DIR:-/tmp/bincent_demo}"
mkdir -p "$OUT_DIR"

cd "$ROOT"
for BIN in "${BINARIES[@]}"; do
    NAME="$(basename "$BIN")"
    OUT="$OUT_DIR/${NAME}_detection.json"
    echo
    echo "=== detect: $NAME ==="
    python3 -m bincent.detect "$BIN" --output "$OUT"
done
