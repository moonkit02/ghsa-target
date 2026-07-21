# Vulnerable target — nuget

Ecosystem: `nuget`  ·  Input file syft reads: `packages.lock.json`  ·  Generated: 2026-07-16

**Headline:** Newtonsoft.Json 12.0.1 = DoS (GHSA-5crp-9r3c-p9vr); System.Net.Http 4.3.0 carries a known advisory.

## Inserted packages

| Package (PURL) |
|---|
| `pkg:nuget/Newtonsoft.Json@12.0.1` |
| `pkg:nuget/System.Net.Http@4.3.0` |

## Input file — `packages.lock.json`

```
{
  "version": 1,
  "dependencies": {
    "net6.0": {
      "Newtonsoft.Json": { "type": "Direct", "resolved": "12.0.1" },
      "System.Net.Http": { "type": "Direct", "resolved": "4.3.0" }
    }
  }
}
```

## Evidence — commands run

### 1. syft: input file → PURLs

```
$ syft scan dir:target/nuget -o purls
pkg:nuget/Newtonsoft.Json@12.0.1
pkg:nuget/System.Net.Http@4.3.0
```

### 2. grype: SBOM → GHSA findings

```
$ syft scan dir:target/nuget -o syft-json=target/nuget/nuget.syft.json
$ grype sbom:target/nuget/nuget.syft.json -o json=target/nuget/nuget.grype.json
```

**Result: 2 findings, 2 unique GHSA IDs.** Every finding carries a GHSA advisory. Sample:

| Package | Version | GHSA | Severity |
|---|---|---|---|
| Newtonsoft.Json | 12.0.1 | GHSA-5crp-9r3c-p9vr | High |
| System.Net.Http | 4.3.0 | GHSA-7jgj-8wvc-jh57 | High |

_grype DB schema v6.1.8, built 2026-07-15T18:14:40Z_
