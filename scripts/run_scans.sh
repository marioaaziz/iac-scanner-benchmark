#!/usr/bin/env bash
# Runs Checkov, Trivy and KICS on a folder (default: corpus/) and saves their raw JSON,
# the exact image each one used, and how long each scan took.
# Usage: scripts/run_scans.sh [folder] [output-folder]
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="$(cd "${1:-$ROOT/corpus}" && pwd)"
OUT="${2:-$ROOT/results/raw}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

CHECKOV_IMG="${CHECKOV_IMG:-bridgecrew/checkov:latest}"
TRIVY_IMG="${TRIVY_IMG:-aquasec/trivy:latest}"
KICS_IMG="${KICS_IMG:-checkmarx/kics:latest}"

: > "$OUT/versions.txt"
: > "$OUT/timing.csv"; echo "tool,seconds" > "$OUT/timing.csv"

record() {  # tool image
  local digest
  digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$2" 2>/dev/null || echo "$2")"
  echo "$1 $digest" >> "$OUT/versions.txt"
}

run() {  # tool, then the command
  local tool="$1"; shift
  local start end
  start=$(python3 -c 'import time; print(time.time())')
  "$@"
  end=$(python3 -c 'import time; print(time.time())')
  python3 -c "print('$tool,' + format($end - $start, '.1f'))" >> "$OUT/timing.csv"
  echo "done: $tool"
}

record checkov "$CHECKOV_IMG"
run checkov sh -c "docker run --rm -v '$TARGET:/tf:ro' '$CHECKOV_IMG' -d /tf --framework terraform -o json --soft-fail --skip-download > '$OUT/checkov.json' 2> '$OUT/checkov.log'"

record trivy "$TRIVY_IMG"
run trivy sh -c "docker run --rm -v trivy-cache:/root/.cache -v '$TARGET:/tf:ro' '$TRIVY_IMG' config --format json --quiet /tf > '$OUT/trivy.json' 2> '$OUT/trivy.log'"

record kics "$KICS_IMG"
run kics sh -c "docker run --rm -v '$TARGET:/path:ro' -v '$OUT:/out' '$KICS_IMG' scan -p /path -o /out --report-formats json --output-name kics --ignore-on-exit results --no-progress > '$OUT/kics.log' 2>&1"

echo "Raw results are in $OUT"
cat "$OUT/versions.txt"
cat "$OUT/timing.csv"
