#!/usr/bin/env bash
# One command: point Verity at a project and it does the rest.
#   ./examples/run.sh /path/to/project
# The report lands in runs/duel-<timestamp>/report.html
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "$#" -lt 1 ]; then
  echo "usage: ./examples/run.sh /path/to/project [--rounds N] [--lang en]" >&2
  exit 2
fi
TARGET="$1"; shift
python3 -m verity duel --target "$TARGET" --rounds 2 "$@"
