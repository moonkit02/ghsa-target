# Vulnerable target — maven

Ecosystem: `maven`  ·  Input file syft reads: `pom.xml`  ·  Generated: 2026-07-16

**Headline:** log4j-core 2.14.1 = Log4Shell (GHSA-jfh8-c2jp-5v3q); jackson-databind 2.9.8 has many deserialization advisories.

## Inserted packages

| Package (PURL) |
|---|
| `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8` |
| `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1` |
| `pkg:maven/com.example/vuln@1.0` |

## Input file — `pom.xml`

```
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId><artifactId>vuln</artifactId><version>1.0</version>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
    <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.9.8</version></dependency>
  </dependencies>
</project>
```

## Evidence — commands run

### 1. syft: input file → PURLs

```
$ syft scan dir:target/maven -o purls
pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8
pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
pkg:maven/com.example/vuln@1.0
```

### 2. grype: SBOM → GHSA findings

```
$ syft scan dir:target/maven -o syft-json=target/maven/maven.syft.json
$ grype sbom:target/maven/maven.syft.json -o json=target/maven/maven.grype.json
```

**Result: 62 findings, 62 unique GHSA IDs.** Every finding carries a GHSA advisory. Sample:

| Package | Version | GHSA | Severity |
|---|---|---|---|
| jackson-databind | 2.9.8 | GHSA-27xj-rqx5-2255 | High |
| jackson-databind | 2.9.8 | GHSA-288c-cq4h-88gq | High |
| jackson-databind | 2.9.8 | GHSA-4w82-r329-3q67 | Critical |
| jackson-databind | 2.9.8 | GHSA-57j2-w4cx-62h2 | High |
| jackson-databind | 2.9.8 | GHSA-58pp-9c76-5625 | High |
| jackson-databind | 2.9.8 | GHSA-5949-rw7g-wx7w | High |
| jackson-databind | 2.9.8 | GHSA-5jmj-h7xm-6q6v | Medium |
| jackson-databind | 2.9.8 | GHSA-5p34-5m6p-p58g | Critical |
| … | | +54 more | |

_grype DB schema v6.1.8, built 2026-07-15T18:14:40Z_
