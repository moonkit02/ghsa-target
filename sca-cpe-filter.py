#!/usr/bin/env python3
"""Temporary FP reducer for Dependency-Check output.
Drops vulnerabilities on dependencies whose package-identification confidence is
below a threshold (DC's confidence = how sure it is it identified the package/CPE).
Usage: python3 filter-dc-confidence.py <dc.json> [MIN_CONF] [out.json]
       MIN_CONF one of LOW MEDIUM HIGH HIGHEST (default HIGH)
"""
import json, sys

RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "HIGHEST": 3}

def dep_conf(dep):
    # top identifier confidence across the dependency's packages (PURL/CPE identifiers)
    return max((RANK.get(p.get("confidence", "LOW"), 0) for p in dep.get("packages", [])), default=0)

def filter_dc(doc, min_conf):
    thr = RANK[min_conf]
    kept = dropped = 0
    for dep in doc.get("dependencies", []):
        vulns = dep.get("vulnerabilities", [])
        if not vulns:
            continue
        if dep_conf(dep) < thr:
            dropped += len(vulns)
            dep["vulnerabilities"] = []          # drop low-confidence findings
        else:
            kept += len(vulns)
    return doc, kept, dropped

def _selfcheck():
    doc = {"dependencies": [
        {"packages": [{"confidence": "LOW"}],     "vulnerabilities": [{"name": "a"}]},
        {"packages": [{"confidence": "HIGHEST"}],  "vulnerabilities": [{"name": "b"}, {"name": "c"}]},
    ]}
    _, kept, dropped = filter_dc(json.loads(json.dumps(doc)), "HIGH")
    assert kept == 2 and dropped == 1

if __name__ == "__main__":
    _selfcheck()
    path = sys.argv[1]
    min_conf = sys.argv[2] if len(sys.argv) > 2 else "HIGH"
    doc, kept, dropped = filter_dc(json.load(open(path)), min_conf)
    if len(sys.argv) > 3:
        json.dump(doc, open(sys.argv[3], "w"), indent=2)
    print(f"min_confidence={min_conf}  kept={kept}  dropped={dropped}", file=sys.stderr)
    if len(sys.argv) <= 3:
        print(json.dumps(doc, indent=2))
