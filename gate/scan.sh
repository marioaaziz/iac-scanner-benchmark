#!/usr/bin/env bash
# Pull-request gate: scans infra/ with the chosen scanner (same pinned image as the
# benchmark), writes results.sarif, and exits non-zero if any finding is at or above
# MIN_SEVERITY. Env: SCANNER=trivy|kics|checkov (default trivy), MIN_SEVERITY=HIGH|MEDIUM.
set -uo pipefail
SCANNER="${SCANNER:-trivy}"
MIN_SEVERITY="${MIN_SEVERITY:-HIGH}"
DIR="${SCAN_DIR:-infra}"

CHECKOV_IMG="bridgecrew/checkov@sha256:a1953c4c33200d97bc71f740048cae5a5afa8a38fdd8f8fb82842e1e3071e3fb"
TRIVY_IMG="aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
KICS_IMG="checkmarx/kics@sha256:49ccc54b6ae7f5d5fc95e96f8f95c18c57f3bba047ab611a03d80792bdff6757"

case "$MIN_SEVERITY" in
  HIGH)   TRIVY_SEV="HIGH,CRITICAL";        KICS_FAIL="critical,high" ;;
  MEDIUM) TRIVY_SEV="MEDIUM,HIGH,CRITICAL"; KICS_FAIL="critical,high,medium" ;;
  *) echo "MIN_SEVERITY must be HIGH or MEDIUM"; exit 2 ;;
esac

rm -f results.sarif
case "$SCANNER" in
  trivy)
    docker run --rm -v "$PWD:/src" "$TRIVY_IMG" config --severity "$TRIVY_SEV" --exit-code 1 \
      --format sarif --output /src/results.sarif "/src/$DIR"
    status=$? ;;
  kics)
    docker run --rm -v "$PWD:/src" "$KICS_IMG" scan -p "/src/$DIR" -o /src --report-formats sarif \
      --output-name results --fail-on "$KICS_FAIL" --no-progress
    status=$? ;;
  checkov)
    # Checkov reports no severities without a Prisma Cloud API key, so instead of a severity
    # threshold the gate runs only the in-scope security rules listed in gate/checkov_checks.txt.
    docker run --rm -v "$PWD:/src" "$CHECKOV_IMG" -d "/src/$DIR" --framework terraform -o sarif \
      --output-file-path /src --check "$(tr -d '[:space:]' < gate/checkov_checks.txt)"
    status=$?
    [ -f results_sarif.sarif ] && mv results_sarif.sarif results.sarif ;;
  *) echo "Unknown SCANNER: $SCANNER"; exit 2 ;;
esac

RULE="threshold $MIN_SEVERITY"
[ "$SCANNER" = checkov ] && RULE="in-scope rules from gate/checkov_checks.txt"
if [ "$status" -ne 0 ]; then
  echo "GATE: BLOCKED ($SCANNER, $RULE)"
  exit 1
fi
echo "GATE: PASSED ($SCANNER, $RULE)"
