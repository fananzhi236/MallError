#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: ./run.sh <path-to-mall> [output]" >&2
  exit 2
fi

MALL_REPO="$1"
OUT_DIR="${2:-output}"
ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

python3 "$ROOT_DIR/scripts/run_analysis.py" "$MALL_REPO" "$OUT_DIR"


