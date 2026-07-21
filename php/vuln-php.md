# Vulnerable target — php

Ecosystem: `php`  ·  Input file syft reads: `composer.lock`  ·  Generated: 2026-07-16

**Headline:** guzzlehttp/guzzle 6.5.5 (GHSA-f2wf-25xc-69c9) and symfony/http-kernel 4.4.0 carry known advisories.

## Inserted packages

| Package (PURL) |
|---|
| `pkg:composer/guzzlehttp/guzzle@6.5.5` |
| `pkg:composer/symfony/http-kernel@4.4.0` |

## Input file — `composer.lock`

```
{
  "packages": [
    { "name": "guzzlehttp/guzzle", "version": "6.5.5" },
    { "name": "symfony/http-kernel", "version": "4.4.0" }
  ]
}
```

## Evidence — commands run

### 1. syft: input file → PURLs

```
$ syft scan dir:target/php -o purls
pkg:composer/guzzlehttp/guzzle@6.5.5
pkg:composer/symfony/http-kernel@4.4.0
```

### 2. grype: SBOM → GHSA findings

```
$ syft scan dir:target/php -o syft-json=target/php/php.syft.json
$ grype sbom:target/php/php.syft.json -o json=target/php/php.grype.json
```

**Result: 9 findings, 9 unique GHSA IDs.** Every finding carries a GHSA advisory. Sample:

| Package | Version | GHSA | Severity |
|---|---|---|---|
| guzzlehttp/guzzle | 6.5.5 | GHSA-25mq-v84q-4j7r | High |
| guzzlehttp/guzzle | 6.5.5 | GHSA-cwmx-hcrq-mhc3 | High |
| guzzlehttp/guzzle | 6.5.5 | GHSA-cwxw-98qj-8qjx | Medium |
| guzzlehttp/guzzle | 6.5.5 | GHSA-f2wf-25xc-69c9 | High |
| guzzlehttp/guzzle | 6.5.5 | GHSA-q559-8m2m-g699 | High |
| guzzlehttp/guzzle | 6.5.5 | GHSA-w248-ffj2-4v5q | High |
| guzzlehttp/guzzle | 6.5.5 | GHSA-wpwq-4j6v-78m3 | Medium |
| symfony/http-kernel | 4.4.0 | GHSA-754h-5r27-7x3r | High |
| … | | +1 more | |

_grype DB schema v6.1.8, built 2026-07-15T18:14:40Z_
