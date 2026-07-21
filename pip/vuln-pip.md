# Vulnerable target — pip

Ecosystem: `pip`  ·  Input file syft reads: `requirements.txt`  ·  Generated: 2026-07-16

**Headline:** PyYAML 5.1 (yaml.load RCE) and Django 2.2.0 (many advisories) are the headline picks.

## Inserted packages

| Package (PURL) |
|---|
| `pkg:pypi/django@2.2.0` |
| `pkg:pypi/flask@0.12.2` |
| `pkg:pypi/jinja2@2.10` |
| `pkg:pypi/pyyaml@5.1` |
| `pkg:pypi/requests@2.19.1` |
| `pkg:pypi/urllib3@1.24.1` |

## Input file — `requirements.txt`

```
Django==2.2.0
Flask==0.12.2
requests==2.19.1
PyYAML==5.1
Jinja2==2.10
urllib3==1.24.1
```

## Evidence — commands run

### 1. syft: input file → PURLs

```
$ syft scan dir:target/pip -o purls
pkg:pypi/django@2.2.0
pkg:pypi/flask@0.12.2
pkg:pypi/jinja2@2.10
pkg:pypi/pyyaml@5.1
pkg:pypi/requests@2.19.1
pkg:pypi/urllib3@1.24.1
```

### 2. grype: SBOM → GHSA findings

```
$ syft scan dir:target/pip -o syft-json=target/pip/pip.syft.json
$ grype sbom:target/pip/pip.syft.json -o json=target/pip/pip.grype.json
```

**Result: 65 findings, 65 unique GHSA IDs.** Every finding carries a GHSA advisory. Sample:

| Package | Version | GHSA | Severity |
|---|---|---|---|
| django | 2.2.0 | GHSA-2gwj-7jmv-h26r | Critical |
| django | 2.2.0 | GHSA-2m34-jcjv-45xf | Medium |
| django | 2.2.0 | GHSA-3gh2-xw74-jmcw | High |
| django | 2.2.0 | GHSA-53qw-q765-4fww | High |
| django | 2.2.0 | GHSA-68w8-qjq3-2gfm | Medium |
| django | 2.2.0 | GHSA-6c3j-c64m-qhgq | Medium |
| django | 2.2.0 | GHSA-6c7v-2f49-8h26 | Medium |
| django | 2.2.0 | GHSA-6cw3-g6wv-c2xv | High |
| … | | +57 more | |

_grype DB schema v6.1.8, built 2026-07-15T18:14:40Z_
