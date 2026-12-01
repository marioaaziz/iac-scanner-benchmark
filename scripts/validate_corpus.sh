#!/usr/bin/env bash
# Checks that every test file is valid Terraform (no cloud account needed), then removes
# the .terraform folders so the scanners only see the test files.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export TF_PLUGIN_CACHE_DIR="$ROOT/.tf-plugin-cache"
mkdir -p "$TF_PLUGIN_CACHE_DIR"
fail=0
for dir in "$ROOT"/corpus/*/C*/; do
  rel="${dir#$ROOT/}"
  if (cd "$dir" && terraform init -backend=false -input=false -no-color >/dev/null && terraform validate -no-color >/dev/null); then
    echo "valid    $rel"
  else
    echo "INVALID  $rel"; (cd "$dir" && terraform validate -no-color) || true; fail=1
  fi
  rm -rf "$dir/.terraform" "$dir/.terraform.lock.hcl"
done
mkdir -p "$ROOT/results"
terraform version | head -1 > "$ROOT/results/terraform_version.txt"
exit $fail
