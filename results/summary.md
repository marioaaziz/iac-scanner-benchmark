# Results summary

## Recall / precision / F1 by tool and category

| Tool | Category | TP | FN | FP | Recall | Precision | F1 |
|---|---|---|---|---|---|---|---|
| checkov | iam_access | 3 | 0 | 1 | 1.00 | 0.75 | 0.86 |
| checkov | network_exposure | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| checkov | encryption_at_rest | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| checkov | encryption_in_transit | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| checkov | logging_monitoring | 3 | 0 | 2 | 1.00 | 0.60 | 0.75 |
| trivy | iam_access | 1 | 2 | 0 | 0.33 | 1.00 | 0.50 |
| trivy | network_exposure | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| trivy | encryption_at_rest | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| trivy | encryption_in_transit | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| trivy | logging_monitoring | 2 | 1 | 0 | 0.67 | 1.00 | 0.80 |
| kics | iam_access | 2 | 1 | 1 | 0.67 | 0.67 | 0.67 |
| kics | network_exposure | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| kics | encryption_at_rest | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| kics | encryption_in_transit | 2 | 1 | 0 | 0.67 | 1.00 | 0.80 |
| kics | logging_monitoring | 3 | 0 | 0 | 1.00 | 1.00 | 1.00 |

## Overall

| Tool | Detected (of 15) | False alarms on twins (of 15) | Mean F1 |
|---|---|---|---|
| checkov | 15 | 3 | 0.92 |
| trivy | 12 | 0 | 0.86 |
| kics | 13 | 1 | 0.89 |

Winner (highest mean F1, tie -> fewer false alarms): **checkov**

## Agreement (cases detected)

| Pair | Both | Either | Jaccard |
|---|---|---|---|
| checkov vs trivy | 12 | 15 | 0.80 |
| checkov vs kics | 13 | 15 | 0.87 |
| trivy vs kics | 11 | 14 | 0.79 |

Detected by all tools: 11 of 15. Missed by every tool: none

## Gate estimate (block if any finding >= threshold)

| Tool | Threshold | Mutants blocked | Clean twins blocked |
|---|---|---|---|
| checkov | HIGH | n/a/15 | n/a/15 |
| checkov | MEDIUM | n/a/15 | n/a/15 |
| trivy | HIGH | 10/15 | 2/15 |
| trivy | MEDIUM | 12/15 | 4/15 |
| kics | HIGH | 6/15 | 1/15 |
| kics | MEDIUM | 10/15 | 5/15 |
