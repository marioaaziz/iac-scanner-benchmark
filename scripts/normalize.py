"""Converts the three scanners' raw JSON into one table: results/findings.csv.

One row per failed check: tool, rule_id, rule_title, severity, kind (mutant/clean),
case_id, file, resource. Also writes results/rules_seen.csv: every rule that fired,
with a keyword-based category suggestion that must be reviewed by hand before scoring.
Usage: python3 scripts/normalize.py [raw-folder] [output-folder]
"""
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results" / "raw"
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else ROOT / "results"
CASE_RE = re.compile(r"(mutants|clean)/(C\d{2})/")


def where(path):
    m = CASE_RE.search(path.replace("\\", "/"))
    return (("mutant" if m.group(1) == "mutants" else "clean"), m.group(2)) if m else ("other", "")


def load(name):
    p = RAW / name
    if not p.exists() or p.stat().st_size == 0:
        print(f"warning: {p} missing or empty, skipping")
        return None
    return json.loads(p.read_text())


def checkov():
    data = load("checkov.json")
    if data is None:
        return
    for report in data if isinstance(data, list) else [data]:
        for c in (report.get("results") or {}).get("failed_checks", []):
            kind, case = where(c.get("file_path", ""))
            yield dict(tool="checkov", rule_id=c.get("check_id"), rule_title=c.get("check_name"),
                       severity=c.get("severity") or "", kind=kind, case_id=case,
                       file=c.get("file_path"), resource=c.get("resource"), tool_category="")


def trivy():
    data = load("trivy.json")
    if data is None:
        return
    for r in data.get("Results") or []:
        for m in r.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            kind, case = where(r.get("Target", ""))
            yield dict(tool="trivy", rule_id=m.get("AVDID") or m.get("ID"), rule_title=m.get("Title"),
                       severity=m.get("Severity", ""), kind=kind, case_id=case, file=r.get("Target"),
                       resource=(m.get("CauseMetadata") or {}).get("Resource", ""), tool_category="")


def kics():
    data = load("kics.json")
    if data is None:
        return
    for q in data.get("queries") or []:
        for f in q.get("files") or []:
            kind, case = where(f.get("file_name", ""))
            res = f"{f.get('resource_type', '')}.{f.get('resource_name', '')}".strip(".")
            yield dict(tool="kics", rule_id=q.get("query_id"), rule_title=q.get("query_name"),
                       severity=q.get("severity", ""), kind=kind, case_id=case, file=f.get("file_name"),
                       resource=res, tool_category=q.get("category", ""))


# First match wins; order matters (in-transit before at-rest, so "TLS" is not read as storage encryption).
KEYWORDS = [
    ("encryption_in_transit", ["tls", "ssl", "https", "in transit", "in-transit", "protocol", "cipher", "plaintext"]),
    ("encryption_at_rest", ["encrypt", "kms", "cmk", "customer managed key"]),
    ("logging_monitoring", ["log", "trail", "monitor", "audit", "validation"]),
    ("network_exposure", ["public", "0.0.0.0", "ingress", "internet", "security group", "open to", "port", "exposed"]),
    ("iam_access", ["iam", "privilege", "password", "principal", "wildcard", "admin", "assume", "role", "policy", "mfa"]),
]


# Hygiene rules (descriptions, tags, unused resources, backups) are suggested as out of scope.
OUT_OF_SCOPE = ["description", "tag", "not used", "attached to another", "deletion protection", "versioning",
                "backup", "snapshot", "replication", "lifecycle", "event notification", "termination protection"]


def suggest(title, tool_category):
    t = f"{title} {tool_category}".lower()
    if any(w in t for w in OUT_OF_SCOPE):
        return "out_of_scope"
    for cat, words in KEYWORDS:
        if any(w in t for w in words):
            return cat
    return "out_of_scope"


def main():
    rows = [r for gen in (checkov(), trivy(), kics()) for r in gen]
    OUT.mkdir(parents=True, exist_ok=True)
    fields = ["tool", "rule_id", "rule_title", "severity", "kind", "case_id", "file", "resource", "tool_category"]
    with open(OUT / "findings.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    seen = {}
    for r in rows:
        key = (r["tool"], r["rule_id"])
        if key not in seen:
            seen[key] = dict(tool=r["tool"], rule_id=r["rule_id"], rule_title=r["rule_title"],
                             tool_category=r["tool_category"],
                             suggested_category=suggest(r["rule_title"] or "", r["tool_category"]), times_fired=0)
        seen[key]["times_fired"] += 1
    with open(OUT / "rules_seen.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["tool", "rule_id", "rule_title", "tool_category", "suggested_category", "times_fired"])
        w.writeheader()
        w.writerows(sorted(seen.values(), key=lambda x: (x["tool"], x["rule_id"] or "")))
    by_tool = {}
    for r in rows:
        by_tool[r["tool"]] = by_tool.get(r["tool"], 0) + 1
    print(f"{len(rows)} findings {by_tool}; {len(seen)} distinct rules -> {OUT / 'rules_seen.csv'}")
    unplaced = sum(1 for r in rows if r["kind"] == "other")
    if unplaced:
        print(f"warning: {unplaced} findings could not be matched to a case folder")


if __name__ == "__main__":
    main()
