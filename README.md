# IaC Scanner Benchmark (CYBR 498 capstone, Mario Aziz)

Measures how well Checkov, Trivy and KICS catch planted Terraform misconfigurations, then
uses the best one as a GitHub Actions pull-request gate.

## Layout
- `corpus/mutants/Cxx/main.tf`: secure resource with exactly one unsafe setting
- `corpus/clean/Cxx/main.tf`: the clean twin (same file before the change)
- `labels.csv`: answer key (case, category, resource, what changed)
- `rule_map.csv`: which category each scanner rule belongs to (reviewed by hand)
- `fp_review.csv` (optional): hand verdicts for flags on clean twins (`false_alarm` or `real_weakness`)
- `scripts/`: build, validate, scan, normalize, score, RQ4 PR scripts
- `gate/scan.sh` + `.github/workflows/iac-gate.yml`: the pull-request gate
- `results/`: raw scanner output, findings table, scores, summary

## Run it
```bash
python3 scripts/build_corpus.py      # regenerate test files + labels.csv
scripts/validate_corpus.sh           # terraform validate on every file
scripts/run_scans.sh                 # Checkov, Trivy, KICS -> results/raw/ (+ image digests, timing)
python3 scripts/normalize.py         # -> results/findings.csv, results/rules_seen.csv
python3 scripts/score.py             # first run creates rule_map.csv: review it, set reviewed=yes, rerun
```

## Scoring rules (fixed before running)
- Detected: a rule in the planted category fires on the mutant but not on its clean twin.
- False alarm: a rule in the planted category fires on the clean twin (unless reviewed as a real weakness).
- Recall, precision, F1 per tool and category; winner = highest mean F1, ties -> fewer false alarms.
- Agreement: Jaccard overlap of the cases each pair of tools detected.

## Scope
15 case pairs (3 per category), AWS only, static analysis only. Nothing is deployed and no credentials are used.
