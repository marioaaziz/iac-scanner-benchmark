"""Scores each scanner against labels.csv (the answer key) and writes the results tables.

Scoring rules (fixed before looking at results):
- A planted mistake is DETECTED (TP) when the tool fires a rule mapped to the planted
  category on the mutant that it does NOT also fire on the clean twin, i.e. the finding
  is caused by the one changed setting. Otherwise it is a MISS (FN).
- A clean twin is a FALSE ALARM (FP) when the tool fires any rule mapped to the planted
  category on it, unless fp_review.csv marks that rule as a real weakness in the twin.
- Recall, precision and F1 per tool and category; winner = highest mean F1 across the
  five categories, ties broken by fewer false alarms.
- Agreement (RQ3): Jaccard overlap of the sets of cases each pair of tools detected.
- Gate estimate (RQ4): a file is blocked if ANY finding on it is at or above the threshold.
Usage: python3 scripts/score.py
"""
import csv
from collections import defaultdict
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
CATS = ["iam_access", "network_exposure", "encryption_at_rest", "encryption_in_transit", "logging_monitoring"]
TOOLS = ["checkov", "trivy", "kics"]
SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def read(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def write(path, rows, fields):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def fmt(x):
    return "n/a" if x is None else f"{x:.2f}"


def main():
    labels = read(ROOT / "labels.csv")
    findings = read(RES / "findings.csv")

    map_path = ROOT / "rule_map.csv"
    preliminary = False
    if not map_path.exists():
        seen = read(RES / "rules_seen.csv")
        write(map_path, [dict(tool=r["tool"], rule_id=r["rule_id"], rule_title=r["rule_title"],
                              category=r["suggested_category"], reviewed="no") for r in seen],
              ["tool", "rule_id", "rule_title", "category", "reviewed"])
        print("rule_map.csv did not exist: created it from keyword suggestions. REVIEW IT, then rerun.")
    rmap = {}
    for r in read(map_path):
        rmap[(r["tool"], r["rule_id"])] = r["category"].strip()
        if r.get("reviewed", "yes").strip().lower() not in ("yes", "not_needed"):
            preliminary = True

    review = {}
    if (ROOT / "fp_review.csv").exists():
        for r in read(ROOT / "fp_review.csv"):
            review[(r["tool"], r["case_id"], r["rule_id"])] = r["verdict"].strip().lower()

    # rules per (tool, kind, case) -> {rule_id: (category, severity)}
    fired = defaultdict(dict)
    for f in findings:
        if f["kind"] in ("mutant", "clean"):
            fired[(f["tool"], f["kind"], f["case_id"])][f["rule_id"]] = (
                rmap.get((f["tool"], f["rule_id"]), "unmapped"), f["severity"].upper())

    tools = [t for t in TOOLS if any(f["tool"] == t for f in findings)]
    per_case, needs_fix = [], []
    counts = defaultdict(lambda: dict(TP=0, FN=0, FP=0))
    detected_sets = defaultdict(set)
    for t in tools:
        for lab in labels:
            k, c = lab["case_id"], lab["category"]
            m, w = fired[(t, "mutant", k)], fired[(t, "clean", k)]
            caused = {r for r in m if r not in w}
            hits = sorted(r for r in caused if m[r][0] == c)
            elsewhere = sorted(r for r in caused if m[r][0] in CATS and m[r][0] != c)
            twin_c = sorted(r for r in w if w[r][0] == c)
            real = [r for r in twin_c if review.get((t, k, r)) == "real_weakness"]
            false_alarms = [r for r in twin_c if r not in real]
            needs_fix += [dict(tool=t, case_id=k, rule_id=r) for r in real]
            counts[(t, c)]["TP" if hits else "FN"] += 1
            if false_alarms:
                counts[(t, c)]["FP"] += 1
            if hits:
                detected_sets[t].add(k)
            per_case.append(dict(tool=t, case_id=k, category=c, detected="yes" if hits else "no",
                                 detecting_rules=";".join(hits), caught_in_other_category=";".join(elsewhere),
                                 twin_flags=";".join(false_alarms), twin_real_weakness=";".join(real)))

    score_rows, mean_f1, total_fp = [], {}, {}
    for t in tools:
        f1s, fps = [], 0
        for c in CATS:
            tp, fn, fp = counts[(t, c)]["TP"], counts[(t, c)]["FN"], counts[(t, c)]["FP"]
            rec = tp / (tp + fn) if tp + fn else None
            prec = tp / (tp + fp) if tp + fp else None
            f1 = 2 * prec * rec / (prec + rec) if prec and rec else 0.0
            f1s.append(f1)
            fps += fp
            score_rows.append(dict(tool=t, category=c, TP=tp, FN=fn, FP=fp, recall=fmt(rec), precision=fmt(prec), F1=fmt(f1)))
        mean_f1[t], total_fp[t] = sum(f1s) / len(f1s), fps
    winner = sorted(tools, key=lambda t: (-mean_f1[t], total_fp[t]))[0] if tools else None

    agree = []
    for a, b in combinations(tools, 2):
        u = detected_sets[a] | detected_sets[b]
        j = len(detected_sets[a] & detected_sets[b]) / len(u) if u else None
        agree.append(dict(tool_a=a, tool_b=b, both=len(detected_sets[a] & detected_sets[b]),
                          either=len(u), jaccard=fmt(j)))
    allthree = set.intersection(*(detected_sets[t] for t in tools)) if tools else set()
    missed_by_all = [l["case_id"] for l in labels if not any(l["case_id"] in detected_sets[t] for t in tools)]

    gate = []
    for t in tools:
        for name, level in (("HIGH", 3), ("MEDIUM", 2)):
            def blocked(kind, k):
                return any(SEV.get(s, 0) >= level for _, s in fired[(t, kind, k)].values())
            has_sev = any(SEV.get(s, 0) for key, rules in fired.items() if key[0] == t for _, s in rules.values())
            mb = sum(blocked("mutant", l["case_id"]) for l in labels)
            cb = sum(blocked("clean", l["case_id"]) for l in labels)
            gate.append(dict(tool=t, threshold=name, mutants_blocked=mb if has_sev else "n/a",
                             clean_twins_blocked=cb if has_sev else "n/a", cases=len(labels)))

    write(RES / "scores.csv", score_rows, ["tool", "category", "TP", "FN", "FP", "recall", "precision", "F1"])
    write(RES / "per_case.csv", per_case, list(per_case[0]) if per_case else ["tool"])
    write(RES / "agreement.csv", agree, ["tool_a", "tool_b", "both", "either", "jaccard"])
    write(RES / "gate_thresholds.csv", gate, ["tool", "threshold", "mutants_blocked", "clean_twins_blocked", "cases"])
    if needs_fix:
        write(RES / "twins_to_fix.csv", needs_fix, ["tool", "case_id", "rule_id"])

    n = len(labels)
    lines = ["# Results summary", ""]
    if preliminary:
        lines += ["**PRELIMINARY: rule_map.csv has rows not marked reviewed=yes.**", ""]
    lines += ["## Recall / precision / F1 by tool and category", "",
              "| Tool | Category | TP | FN | FP | Recall | Precision | F1 |", "|---|---|---|---|---|---|---|---|"]
    lines += [f"| {r['tool']} | {r['category']} | {r['TP']} | {r['FN']} | {r['FP']} | {r['recall']} | {r['precision']} | {r['F1']} |" for r in score_rows]
    lines += ["", "## Overall", "", "| Tool | Detected (of %d) | False alarms on twins (of %d) | Mean F1 |" % (n, n), "|---|---|---|---|"]
    lines += [f"| {t} | {len(detected_sets[t])} | {total_fp[t]} | {mean_f1[t]:.2f} |" for t in tools]
    lines += ["", f"Winner (highest mean F1, tie -> fewer false alarms): **{winner}**", "",
              "## Agreement (cases detected)", "", "| Pair | Both | Either | Jaccard |", "|---|---|---|---|"]
    lines += [f"| {a['tool_a']} vs {a['tool_b']} | {a['both']} | {a['either']} | {a['jaccard']} |" for a in agree]
    lines += ["", f"Detected by all tools: {len(allthree)} of {n}. Missed by every tool: {', '.join(missed_by_all) or 'none'}", "",
              "## Gate estimate (block if any finding >= threshold)", "",
              "| Tool | Threshold | Mutants blocked | Clean twins blocked |", "|---|---|---|---|"]
    lines += [f"| {g['tool']} | {g['threshold']} | {g['mutants_blocked']}/{n} | {g['clean_twins_blocked']}/{n} |" for g in gate]
    (RES / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
