# Vulnerable target — go

Ecosystem: `go`  ·  Input file syft reads: `go.mod`  ·  Generated: 2026-07-16

**Headline:** dgrijalva/jwt-go = auth bypass (GHSA-w73w-5m7g-f7qc); golang.org/x/text 0.3.0 has DoS advisories.

## Inserted packages

| Package (PURL) |
|---|
| `pkg:golang/github.com/dgrijalva/jwt-go@v3.2.0%2Bincompatible` |
| `pkg:golang/golang.org/x/text@v0.3.0` |

## Input file — `go.mod`

```
module example.com/vuln
go 1.20
require (
	github.com/dgrijalva/jwt-go v3.2.0+incompatible
	golang.org/x/text v0.3.0
)
```

## Evidence — commands run

### 1. syft: input file → PURLs

```
$ syft scan dir:target/go -o purls
pkg:golang/github.com/dgrijalva/jwt-go@v3.2.0%2Bincompatible
pkg:golang/golang.org/x/text@v0.3.0
```

### 2. grype: SBOM → GHSA findings

```
$ syft scan dir:target/go -o syft-json=target/go/go.syft.json
$ grype sbom:target/go/go.syft.json -o json=target/go/go.grype.json
```

**Result: 4 findings, 4 unique GHSA IDs.** Every finding carries a GHSA advisory. Sample:

| Package | Version | GHSA | Severity |
|---|---|---|---|
| github.com/dgrijalva/jwt-go | v3.2.0+incompatible | GHSA-w73w-5m7g-f7qc | High |
| golang.org/x/text | v0.3.0 | GHSA-5rcv-m4m3-hfh7 | High |
| golang.org/x/text | v0.3.0 | GHSA-69ch-w2m2-3vjp | High |
| golang.org/x/text | v0.3.0 | GHSA-ppp9-7jff-5vj2 | High |

_grype DB schema v6.1.8, built 2026-07-15T18:14:40Z_
