# Vulnerable target — npm

Ecosystem: `npm`  ·  Input file syft reads: `package-lock.json`  ·  Generated: 2026-07-16

**Headline:** The `@ctrl/*` set is the Sept-2025 npm supply-chain worm (CWE-506 malware). This lockfile was reconstructed from the existing Dependency-Check report to reproduce DC 1:1 (result: 58/58 GHSA IDs identical).

## Inserted packages

| Package (PURL) |
|---|
| `pkg:npm/%40ctrl/deluge@7.2.2` |
| `pkg:npm/%40ctrl/golang-template@1.4.3` |
| `pkg:npm/%40ctrl/magnet-link@4.0.4` |
| `pkg:npm/%40ctrl/ngx-codemirror@7.0.2` |
| `pkg:npm/%40ctrl/ngx-csv@6.0.2` |
| `pkg:npm/%40ctrl/ngx-emoji-mart@9.2.2` |
| `pkg:npm/%40ctrl/ngx-rightclick@4.0.2` |
| `pkg:npm/%40ctrl/qbittorrent@9.7.2` |
| `pkg:npm/%40ctrl/react-adsense@2.0.2` |
| `pkg:npm/%40ctrl/shared-torrent@6.3.2` |
| `pkg:npm/%40ctrl/tinycolor@4.1.1` |
| `pkg:npm/%40ctrl/torrent-file@4.1.2` |
| `pkg:npm/%40ctrl/transmission@7.3.1` |
| `pkg:npm/%40ctrl/ts-base32@4.0.2` |
| `pkg:npm/%40tanstack/history@1.161.12` |
| `pkg:npm/%40tanstack/react-router@1.169.8` |
| `pkg:npm/%40tanstack/router-core@1.169.5` |
| `pkg:npm/%40tanstack/solid-router@1.169.8` |
| `pkg:npm/%40tanstack/vue-router@1.169.8` |
| `pkg:npm/angulartics2@14.1.2` |
| `pkg:npm/ansi-regex@6.2.1` |
| `pkg:npm/ansi-styles@6.2.2` |
| `pkg:npm/backslash@0.2.1` |
| `pkg:npm/chalk@5.6.1` |
| `pkg:npm/chalk-template@1.1.1` |
| `pkg:npm/color@5.0.1` |
| `pkg:npm/color-convert@3.1.1` |
| `pkg:npm/color-name@2.0.1` |
| `pkg:npm/color-string@2.1.1` |
| `pkg:npm/debug@4.4.2` |
| `pkg:npm/error-ex@1.3.3` |
| `pkg:npm/has-ansi@6.0.1` |
| `pkg:npm/is-arrayish@0.3.3` |
| `pkg:npm/json-rules-engine-simplified@0.2.4` |
| `pkg:npm/koa2-swagger-ui@5.11.2` |
| `pkg:npm/lodash@4.17.20` |
| `pkg:npm/minimist@1.2.5` |
| `pkg:npm/node-forge@1.2.1` |
| `pkg:npm/npm-repro@1.0.0` |
| `pkg:npm/simple-swizzle@0.2.3` |
| `pkg:npm/slice-ansi@7.1.1` |
| `pkg:npm/strip-ansi@7.1.1` |
| `pkg:npm/supports-color@10.2.1` |
| `pkg:npm/supports-hyperlinks@4.1.1` |
| `pkg:npm/wrap-ansi@9.0.1` |

## Input file — `package-lock.json`

```
{
  "name": "npm-repro",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "npm-repro",
      "version": "1.0.0",
      "dependencies": {
        "@ctrl/deluge": "7.2.2",
        "@ctrl/golang-template": "1.4.3",
        "@ctrl/magnet-link": "4.0.4",
        "@ctrl/ngx-codemirror": "7.0.2",
        "@ctrl/ngx-csv": "6.0.2",
        "@ctrl/ngx-emoji-mart": "9.2.2",
        "@ctrl/ngx-rightclick": "4.0.2",
        "@ctrl/qbittorrent": "9.7.2",
        "@ctrl/react-adsense": "2.0.2",
        "@ctrl/shared-torrent": "6.3.2",
        "@ctrl/tinycolor": "4.1.1",
        "@ctrl/torrent-file": "4.1.2",
        "@ctrl/transmission": "7.3.1",
        "@ctrl/ts-base32": "4.0.2",
        "@tanstack/history": "1.161.12",
        "@tanstack/react-router": "1.169.8",
        "@tanstack/router-core": "1.169.5",
        "@tanstack/solid-router": "1.169.8",
        "@tanstack/vue-router": "1.169.8",
        "angulartics2": "14.1.2",
        "ansi-regex": "6.2.1",
        "ansi-styles": "6.2.2",
        "backslash": "0.2.1",
        "chalk-template": "1.1.1",
        "chalk": "5.6.1",
        "color-convert": "3.1.1",
        "color-name": "2.0.
... (truncated)
```

## Evidence — commands run

### 1. syft: input file → PURLs

```
$ syft scan dir:target/npm -o purls
pkg:npm/%40ctrl/deluge@7.2.2
pkg:npm/%40ctrl/golang-template@1.4.3
pkg:npm/%40ctrl/magnet-link@4.0.4
pkg:npm/%40ctrl/ngx-codemirror@7.0.2
pkg:npm/%40ctrl/ngx-csv@6.0.2
pkg:npm/%40ctrl/ngx-emoji-mart@9.2.2
pkg:npm/%40ctrl/ngx-rightclick@4.0.2
pkg:npm/%40ctrl/qbittorrent@9.7.2
pkg:npm/%40ctrl/react-adsense@2.0.2
pkg:npm/%40ctrl/shared-torrent@6.3.2
pkg:npm/%40ctrl/tinycolor@4.1.1
pkg:npm/%40ctrl/torrent-file@4.1.2
pkg:npm/%40ctrl/transmission@7.3.1
pkg:npm/%40ctrl/ts-base32@4.0.2
pkg:npm/%40tanstack/history@1.161.12
pkg:npm/%40tanstack/react-router@1.169.8
pkg:npm/%40tanstack/router-core@1.169.5
pkg:npm/%40tanstack/solid-router@1.169.8
pkg:npm/%40tanstack/vue-router@1.169.8
pkg:npm/angulartics2@14.1.2
pkg:npm/ansi-regex@6.2.1
pkg:npm/ansi-styles@6.2.2
pkg:npm/backslash@0.2.1
pkg:npm/chalk@5.6.1
pkg:npm/chalk-template@1.1.1
pkg:npm/color@5.0.1
pkg:npm/color-convert@3.1.1
pkg:npm/color-name@2.0.1
pkg:npm/color-string@2.1.1
pkg:npm/debug@4.4.2
pkg:npm/error-ex@1.3.3
pkg:npm/has-ansi@6.0.1
pkg:npm/is-arrayish@0.3.3
pkg:npm/json-rules-engine-simplified@0.2.4
pkg:npm/koa2-swagger-ui@5.11.2
pkg:npm/lodash@4.17.20
pkg:npm/minimist@1.2.5
pkg:npm/node-forge@1.2.1
pkg:npm/npm-repro@1.0.0
pkg:npm/simple-swizzle@0.2.3
pkg:npm/slice-ansi@7.1.1
pkg:npm/strip-ansi@7.1.1
pkg:npm/supports-color@10.2.1
pkg:npm/supports-hyperlinks@4.1.1
pkg:npm/wrap-ansi@9.0.1
```

### 2. grype: SBOM → GHSA findings

```
$ syft scan dir:target/npm -o syft-json=target/npm/npm.syft.json
$ grype sbom:target/npm/npm.syft.json -o json=target/npm/npm.grype.json
```

**Result: 62 findings, 58 unique GHSA IDs.** Every finding carries a GHSA advisory. Sample:

| Package | Version | GHSA | Severity |
|---|---|---|---|
| @ctrl/deluge | 7.2.2 | GHSA-wv45-cmjw-6456 | Critical |
| @ctrl/golang-template | 1.4.3 | GHSA-3xq6-jchq-ph3r | Critical |
| @ctrl/magnet-link | 4.0.4 | GHSA-487x-8rm3-h5j5 | Critical |
| @ctrl/ngx-codemirror | 7.0.2 | GHSA-5rr9-pf78-f78v | Critical |
| @ctrl/ngx-csv | 6.0.2 | GHSA-5c44-ff9h-4c48 | Critical |
| @ctrl/ngx-emoji-mart | 9.2.2 | GHSA-v863-pqmj-5g7j | Critical |
| @ctrl/ngx-rightclick | 4.0.2 | GHSA-vm28-3ghv-77vr | Critical |
| @ctrl/qbittorrent | 9.7.2 | GHSA-c4cx-7q75-vjq5 | Critical |
| … | | +54 more | |

_grype DB schema v6.1.8, built 2026-07-15T18:14:40Z_
