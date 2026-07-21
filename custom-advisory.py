#!/usr/bin/env python3
"""Custom pre-GHSA advisories: match a syft SBOM, then merge into grype's output.
grype is authoritative; a custom finding is kept only if grype has none for that
(package, version) -- so custom fills gaps, grype overrides on overlap.
Usage: python3 sca_custom.py <syft-sbom> <rules-json> <grype-json> [out-json]
"""
import json, re, sys

# syft package `type` -> ecosystem name used in the rule file
TYPE2ECO = {"npm":"npm","python":"pip","go-module":"go","java-archive":"maven",
            "gem":"rubygems","php-composer":"composer","rust-crate":"rust","dotnet":"nuget"}

def parse_ver(v):
    # ponytail: naive numeric semver; swap for `packaging`/`semver` if prereleases matter
    return [int(x) for x in re.findall(r"\d+", v)][:3] or [0]

def cmp(a, b):
    a, b = parse_ver(a), parse_ver(b)
    a += [0]*(3-len(a)); b += [0]*(3-len(b))
    return (a > b) - (a < b)

def in_range(version, spec):
    for c in spec.split():                       # "==2.3.0" or ">=1.0.0 <1.4.2"
        op, target = re.match(r"(==|>=|<=|>|<)(.+)", c).groups()
        r = cmp(version, target)
        if not {"==":r==0, ">=":r>=0, "<=":r<=0, ">":r>0, "<":r<0}[op]:
            return False
    return True

def custom_matches(sbom, rules):
    """grype-shaped match objects for every rule that hits an SBOM package."""
    out = []
    for art in sbom.get("artifacts", []):
        eco = TYPE2ECO.get(art.get("type"))
        for rule in rules:
            if rule["ecosystem"] == eco and rule["package"] == art.get("name") \
               and in_range(art.get("version",""), rule["affected"]):
                fixed = rule.get("fixed")
                out.append({"vulnerability": {
                    "id": rule["id"], "dataSource": rule.get("source",""),
                    "namespace": "custom-advisories", "severity": rule["severity"].capitalize(),
                    "description": rule.get("summary",""), "urls": rule.get("references", []),
                    "fix": {"versions": [fixed] if fixed else [], "state": "fixed" if fixed else "unknown"},
                    "cwes": [rule["cwe"]] if rule.get("cwe") else []},
                    "artifact": art})
    return out

def merge(grype, custom):
    covered = {(m["artifact"].get("name"), m["artifact"].get("version")) for m in grype.get("matches", [])}
    kept = [m for m in custom if (m["artifact"].get("name"), m["artifact"].get("version")) not in covered]
    out = dict(grype)
    out["matches"] = grype.get("matches", []) + kept
    out["descriptor"] = {"name": "merged", "grype": len(grype.get("matches", [])),
                         "custom_kept": len(kept), "custom_dropped_as_covered": len(custom) - len(kept)}
    return out

def _selfcheck():
    assert in_range("1.2.3", "==1.2.3") and not in_range("1.2.4", "==1.2.3")
    assert in_range("1.5.0", ">=1.0.0 <2.0.0") and not in_range("2.0.0", ">=1.0.0 <2.0.0")
    # overlap: grype covers (x,1) -> custom dupe dropped, gap (y,2) kept
    g = {"matches": [{"artifact": {"name": "x", "version": "1"}}]}
    c = [{"artifact": {"name": "x", "version": "1"}}, {"artifact": {"name": "y", "version": "2"}}]
    d = merge(g, c)["descriptor"]
    assert d["custom_kept"] == 1 and d["custom_dropped_as_covered"] == 1

if __name__ == "__main__":
    _selfcheck()
    sbom = json.load(open(sys.argv[1])); rules = json.load(open(sys.argv[2])); grype = json.load(open(sys.argv[3]))
    out = merge(grype, custom_matches(sbom, rules))
    if len(sys.argv) > 4:
        json.dump(out, open(sys.argv[4], "w"), indent=2)
    else:
        print(json.dumps(out, indent=2))
    print(out["descriptor"], file=sys.stderr)
