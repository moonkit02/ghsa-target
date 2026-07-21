# Vulnerable target — ruby

Ecosystem: `ruby`  ·  Input file syft reads: `Gemfile.lock`  ·  Generated: 2026-07-16

**Headline:** rack 2.0.6 and nokogiri 1.10.4 both carry many known advisories.

## Inserted packages

| Package (PURL) |
|---|
| `pkg:gem/nokogiri@1.10.4` |
| `pkg:gem/rack@2.0.6` |

## Input file — `Gemfile.lock`

```
GEM
  remote: https://rubygems.org/
  specs:
    rack (2.0.6)
    nokogiri (1.10.4)

PLATFORMS
  ruby

DEPENDENCIES
  nokogiri (= 1.10.4)
  rack (= 2.0.6)
```

## Evidence — commands run

### 1. syft: input file → PURLs

```
$ syft scan dir:target/ruby -o purls
pkg:gem/nokogiri@1.10.4
pkg:gem/rack@2.0.6
```

### 2. grype: SBOM → GHSA findings

```
$ syft scan dir:target/ruby -o syft-json=target/ruby/ruby.syft.json
$ grype sbom:target/ruby/ruby.syft.json -o json=target/ruby/ruby.grype.json
```

**Result: 74 findings, 74 unique GHSA IDs.** Every finding carries a GHSA advisory. Sample:

| Package | Version | GHSA | Severity |
|---|---|---|---|
| nokogiri | 1.10.4 | GHSA-242x-7cm6-4w8j | High |
| nokogiri | 1.10.4 | GHSA-286v-pcf5-25rc | Medium |
| nokogiri | 1.10.4 | GHSA-2qc6-mcvw-92cw | Medium |
| nokogiri | 1.10.4 | GHSA-2rr5-8q37-2w7h | High |
| nokogiri | 1.10.4 | GHSA-353f-x4gh-cqq8 | Critical |
| nokogiri | 1.10.4 | GHSA-4hm9-844j-jmxp | Medium |
| nokogiri | 1.10.4 | GHSA-59gp-qqm7-cw4j | High |
| nokogiri | 1.10.4 | GHSA-5prr-v3j2-97mh | Medium |
| … | | +66 more | |

_grype DB schema v6.1.8, built 2026-07-15T18:14:40Z_
