#!/usr/bin/env bash
# RQ4: records whether the gate blocked or passed each test PR, and how long it ran.
set -euo pipefail
CASES="${CASES:-C01 C04 C07 C10 C13}"
mkdir -p results
OUT=results/rq4_gate.csv
echo "kind,case_id,expected,conclusion,seconds,run_url" > "$OUT"
for case in $CASES; do
  for kind in mutants clean; do
    branch="rq4-$kind-$case"
    expected=$([ "$kind" = mutants ] && echo block || echo pass)
    gh run list --branch "$branch" --workflow iac-gate.yml -L 1 \
      --json conclusion,createdAt,updatedAt,url \
      --jq ".[0] | [\"$kind\", \"$case\", \"$expected\", .conclusion,
            ((.updatedAt|fromdateiso8601) - (.createdAt|fromdateiso8601)), .url] | @csv" >> "$OUT"
  done
done
cat "$OUT"
