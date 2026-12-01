#!/usr/bin/env bash
# RQ4: opens one pull request per test case (one mutant and its clean twin per category).
# Each PR copies that case's main.tf into infra/, which triggers the iac-gate workflow.
# Run from the project root after the repo is pushed to GitHub with gh logged in.
set -euo pipefail
CASES="${CASES:-C01 C04 C07 C10 C13}"
git checkout main
git pull --ff-only
for case in $CASES; do
  for kind in mutants clean; do
    branch="rq4-$kind-$case"
    git checkout -B "$branch" main
    mkdir -p infra
    cp "corpus/$kind/$case/main.tf" infra/main.tf
    git add infra/main.tf
    git commit -m "RQ4 test: $kind $case"
    git push -f -u origin "$branch"
    gh pr create --base main --head "$branch" --title "RQ4 $kind $case" \
      --body "RQ4 gate test: copies corpus/$kind/$case/main.tf into infra/."
    git checkout main
  done
done
echo "PRs opened. Wait for the checks to finish, then run scripts/rq4_collect.sh"
