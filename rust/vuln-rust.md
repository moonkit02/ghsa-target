# Vulnerable target — rust

Ecosystem: `rust`  ·  Input file syft reads: `Cargo.lock`  ·  Generated: 2026-07-16

**Headline:** smallvec 0.6.13 = buffer overflow (GHSA-43w2-9j62-hq99); time 0.1.43 = segfault advisory.

## Inserted packages

| Package (PURL) |
|---|
| `pkg:cargo/smallvec@0.6.13` |
| `pkg:cargo/time@0.1.43` |

## Input file — `Cargo.lock`

```
version = 3

[[package]]
name = "smallvec"
version = "0.6.13"

[[package]]
name = "time"
version = "0.1.43"
```

## Evidence — commands run

### 1. syft: input file → PURLs

```
$ syft scan dir:target/rust -o purls
pkg:cargo/smallvec@0.6.13
pkg:cargo/time@0.1.43
```

### 2. grype: SBOM → GHSA findings

```
$ syft scan dir:target/rust -o syft-json=target/rust/rust.syft.json
$ grype sbom:target/rust/rust.syft.json -o json=target/rust/rust.grype.json
```

**Result: 2 findings, 2 unique GHSA IDs.** Every finding carries a GHSA advisory. Sample:

| Package | Version | GHSA | Severity |
|---|---|---|---|
| smallvec | 0.6.13 | GHSA-43w2-9j62-hq99 | Critical |
| time | 0.1.43 | GHSA-wcg3-cvx6-7396 | Medium |

_grype DB schema v6.1.8, built 2026-07-15T18:14:40Z_
