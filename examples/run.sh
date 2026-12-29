#!/usr/bin/env bash
# One command: point Verity at a project and it does the rest.
#   ./examples/run.sh /path/to/project
# The report lands in runs/duel-<timestamp>/report.html
set -euo pipefail
cd "$(dirname "$0")/.."
TARGET="${1:-targets/lab}"
python3 -m verity duel --target "$TARGET" --rounds 2 --lang ar
