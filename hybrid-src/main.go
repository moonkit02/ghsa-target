// hybrid-scan: three sources, one standardized output.
//   1. grype (syft SBOM) — authoritative for package ecosystems (GHSA/PURL)
//   2. Dependency-Check — supplements ONLY files syft could not catalog (iOS/C++/Perl)
//   3. custom advisories — internal/pre-GHSA rules for packages GHSA has not published yet
// All normalized into one Finding schema; scanner-specific fields are null for others.
//
// Output: { "summary": {...}, "findings": [ <finding>... ] }
// Usage:  hybrid-scan <target-dir> [out.json]
// Env:    NVD_DATA=<dir with odc.mv.db>       (default <bin>/../../nvd-cache)
//         CUSTOM_ADVISORIES=<rules.json>       (default <bin>/custom-advisories.json; skipped if absent)
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// syft artifact `type` -> ecosystem name used in custom-advisories rules
var TYPE2ECO = map[string]string{
	"npm": "npm", "python": "pip", "go-module": "go", "java-archive": "maven",
	"gem": "rubygems", "php-composer": "composer", "rust-crate": "rust", "dotnet": "nuget",
}

type Finding struct {
	Scanner     string   `json:"scanner"` // "grype" | "dc" | "custom"
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Package     string   `json:"package"`
	Version     string   `json:"version"`
	Ecosystem   string   `json:"ecosystem"`
	Purl        string   `json:"purl"`
	Severity    string   `json:"severity"`
	CVSS        *float64 `json:"cvss"`
	CWE         []string `json:"cwe"`
	FixVersion  string   `json:"fix_version"`
	EPSS        *float64 `json:"epss"`
	KEV         bool     `json:"kev"`
	Confidence  string   `json:"confidence"`
	References  []string `json:"references"`
	File        string   `json:"file"`
	Description string   `json:"description"`
}

// SBOM artifact we care about
type artifact struct {
	Name, Version, Type, Purl string
	Locations                 []struct {
		Path string `json:"path"`
	} `json:"locations"`
}

// custom advisory rule
type rule struct {
	ID         string   `json:"id"`
	Ecosystem  string   `json:"ecosystem"`
	Package    string   `json:"package"`
	Affected   string   `json:"affected"`
	Severity   string   `json:"severity"`
	Summary    string   `json:"summary"`
	Source     string   `json:"source"`
	CWE        string   `json:"cwe"`
	Fixed      string   `json:"fixed"`
	References []string `json:"references"`
}

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
func run(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	return c.Run()
}
func tmp(tag string) string {
	f, err := os.CreateTemp("", tag+"-*.json")
	die(err)
	f.Close()
	return f.Name()
}
func fptr(v float64) *float64 {
	if v == 0 {
		return nil
	}
	return &v
}

var numRe = regexp.MustCompile(`\d+`)

// naive numeric semver compare (major.minor.patch)
func cmpVer(a, b string) int {
	pa, pb := numRe.FindAllString(a, 3), numRe.FindAllString(b, 3)
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// spec like "==2.3.0" or ">=1.0.0 <=2.8.3"
func inRange(version, spec string) bool {
	for _, c := range strings.Fields(spec) {
		m := regexp.MustCompile(`^(==|>=|<=|>|<)(.+)$`).FindStringSubmatch(c)
		if m == nil {
			return false
		}
		op, target := m[1], m[2]
		r := cmpVer(version, target)
		ok := map[string]bool{"==": r == 0, ">=": r >= 0, "<=": r <= 0, ">": r > 0, "<": r < 0}[op]
		if !ok {
			return false
		}
	}
	return true
}

func parsePurl(purl string) (eco, name, version string) {
	s := strings.TrimPrefix(purl, "pkg:")
	if i := strings.Index(s, "/"); i >= 0 {
		eco, s = s[:i], s[i+1:]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		version, s = s[i+1:], s[:i]
	}
	if i := strings.LastIndex(s, "/"); i >= 0 {
		name = s[i+1:]
	} else {
		name = s
	}
	return
}

func title(s string) string { return strings.Title(strings.ToLower(s)) }

func normalizeGrype(path string) []Finding {
	b, _ := os.ReadFile(path)
	var d struct {
		Matches []struct {
			Vulnerability struct {
				ID, DataSource, Namespace, Severity, Description string
				URLs                                            []string `json:"urls"`
				CVSS                                            []struct {
					Metrics struct{ BaseScore float64 `json:"baseScore"` } `json:"metrics"`
				} `json:"cvss"`
				CWEs []struct{ CWE string `json:"cwe"` } `json:"cwes"`
				Fix  struct{ Versions []string `json:"versions"` } `json:"fix"`
				EPSS []struct{ EPSS float64 `json:"epss"` } `json:"epss"`
				KnownExploited []json.RawMessage `json:"knownExploited"`
			} `json:"vulnerability"`
			Artifact struct {
				Name, Version, Type, Purl string
				Locations                 []struct{ Path string `json:"path"` } `json:"locations"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	json.Unmarshal(b, &d)
	out := []Finding{}
	for _, m := range d.Matches {
		v := m.Vulnerability
		src := "NVD"
		if strings.Contains(v.Namespace, "github") {
			src = "GHSA"
		}
		var cvss, epss *float64
		if len(v.CVSS) > 0 {
			cvss = fptr(v.CVSS[0].Metrics.BaseScore)
		}
		if len(v.EPSS) > 0 {
			epss = fptr(v.EPSS[0].EPSS)
		}
		cwe := []string{}
		for _, c := range v.CWEs {
			cwe = append(cwe, c.CWE)
		}
		fix := ""
		if len(v.Fix.Versions) > 0 {
			fix = v.Fix.Versions[0]
		}
		file := ""
		if len(m.Artifact.Locations) > 0 {
			file = m.Artifact.Locations[0].Path
		}
		urls := v.URLs
		if urls == nil {
			urls = []string{}
		}
		out = append(out, Finding{"grype", v.ID, src, m.Artifact.Name, m.Artifact.Version,
			m.Artifact.Type, m.Artifact.Purl, v.Severity, cvss, cwe, fix, epss,
			len(v.KnownExploited) > 0, "", urls, file, v.Description})
	}
	return out
}

func normalizeDC(path string, covered map[string]bool) []Finding {
	b, _ := os.ReadFile(path)
	var d struct {
		Dependencies []struct {
			FileName, FilePath string
			Packages           []struct{ ID, Confidence string } `json:"packages"`
			Vulnerabilities    []struct {
				Name, Source, Severity, Description string
				CWEs                                []string `json:"cwes"`
				CVSSv3                              struct{ BaseScore float64 `json:"baseScore"` } `json:"cvssv3"`
				CVSSv2                              struct{ Score float64 `json:"score"` } `json:"cvssv2"`
				References                          []struct{ URL string `json:"url"` } `json:"references"`
			} `json:"vulnerabilities"`
		} `json:"dependencies"`
	}
	json.Unmarshal(b, &d)
	out := []Finding{}
	for _, dep := range d.Dependencies {
		if len(dep.Vulnerabilities) == 0 {
			continue
		}
		skip := false
		for cf := range covered {
			if strings.Contains(dep.FilePath, cf) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		purl, conf := "", ""
		if len(dep.Packages) > 0 {
			purl, conf = dep.Packages[0].ID, dep.Packages[0].Confidence
		}
		eco, name, version := parsePurl(purl)
		for _, v := range dep.Vulnerabilities {
			var cvss *float64
			if v.CVSSv3.BaseScore > 0 {
				cvss = fptr(v.CVSSv3.BaseScore)
			} else if v.CVSSv2.Score > 0 {
				cvss = fptr(v.CVSSv2.Score)
			}
			cwe := v.CWEs
			if cwe == nil {
				cwe = []string{}
			}
			urls := []string{}
			for _, r := range v.References {
				if r.URL != "" {
					urls = append(urls, r.URL)
				}
			}
			out = append(out, Finding{"dc", v.Name, v.Source, name, version, eco, purl,
				title(v.Severity), cvss, cwe, "", nil, false, conf, urls, dep.FilePath, v.Description})
		}
	}
	return out
}

// custom pre-GHSA advisories: match SBOM artifacts; keep only pkgs grype did not already flag
func normalizeCustom(arts []artifact, rulesPath string, grypeKeys map[string]bool) []Finding {
	b, err := os.ReadFile(rulesPath)
	if err != nil {
		return nil // no rules file -> skip
	}
	var rules []rule
	if json.Unmarshal(b, &rules) != nil {
		return nil
	}
	out := []Finding{}
	for _, a := range arts {
		eco := TYPE2ECO[a.Type]
		for _, ru := range rules {
			if ru.Ecosystem != eco || ru.Package != a.Name || !inRange(a.Version, ru.Affected) {
				continue
			}
			if grypeKeys[a.Name+"@"+a.Version] {
				continue // grype already flagged this package+version
			}
			cwe := []string{}
			if ru.CWE != "" {
				cwe = []string{ru.CWE}
			}
			refs := ru.References
			if refs == nil {
				refs = []string{}
			}
			file := ""
			if len(a.Locations) > 0 {
				file = a.Locations[0].Path
			}
			out = append(out, Finding{"custom", ru.ID, ru.Source, a.Name, a.Version, eco, a.Purl,
				title(ru.Severity), nil, cwe, ru.Fixed, nil, false, "", refs, file, ru.Summary})
		}
	}
	return out
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: hybrid-scan <target-dir> [out.json]")
		os.Exit(2)
	}
	target := os.Args[1]
	out := "scan-result.json"
	if len(os.Args) > 2 {
		out = os.Args[2]
	}
	os.Setenv("GRYPE_DB_AUTO_UPDATE", "false")
	os.Setenv("GRYPE_DB_VALIDATE_AGE", "false")

	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	nvd := os.Getenv("NVD_DATA")
	if nvd == "" {
		nvd = filepath.Join(exeDir, "..", "..", "nvd-cache")
	}
	rulesPath := os.Getenv("CUSTOM_ADVISORIES")
	if rulesPath == "" {
		rulesPath = filepath.Join(exeDir, "custom-advisories.json")
	}

	sbomP, grypeP, dcP := tmp("sbom"), tmp("grype"), tmp("dc")
	defer os.Remove(sbomP)
	defer os.Remove(grypeP)
	defer os.Remove(dcP)

	// 1. syft -> SBOM (artifacts + cataloged files)
	die(run("syft", "scan", "dir:"+target, "-o", "syft-json="+sbomP, "-q"))
	var sb struct {
		Artifacts []artifact `json:"artifacts"`
	}
	b, _ := os.ReadFile(sbomP)
	json.Unmarshal(b, &sb)
	covered := map[string]bool{}
	for _, a := range sb.Artifacts {
		for _, l := range a.Locations {
			covered[filepath.Base(l.Path)] = true
		}
	}

	findings := []Finding{}

	// 2. grype
	if len(sb.Artifacts) > 0 {
		die(run("grype", "sbom:"+sbomP, "-o", "json="+grypeP, "-q"))
		findings = append(findings, normalizeGrype(grypeP)...)
	}
	grypeKeys := map[string]bool{}
	for _, f := range findings {
		grypeKeys[f.Package+"@"+f.Version] = true
	}
	gN := len(findings)

	// 3. DC supplement (uncovered files only). DC exits non-zero on non-fatal analyzer
	// issues (e.g. missing bundle-audit CLI) but still writes its report, so don't die on it.
	run("dependency-check", "--scan", target, "--data", nvd, "--noupdate",
		"--enableExperimental", "--format", "JSON", "--out", dcP)
	dcF := normalizeDC(dcP, covered)
	findings = append(findings, dcF...)

	// 4. custom pre-GHSA advisories (gaps grype missed)
	cF := normalizeCustom(sb.Artifacts, rulesPath, grypeKeys)
	findings = append(findings, cF...)

	result := map[string]interface{}{
		"summary":  map[string]int{"total": len(findings), "grype": gN, "dc": len(dcF), "custom": len(cF)},
		"findings": findings,
	}
	mb, _ := json.MarshalIndent(result, "", "  ")
	os.WriteFile(out, mb, 0644)
	fmt.Printf("hybrid: %d finding(s) [grype=%d, dc=%d, custom=%d] -> %s\n",
		len(findings), gN, len(dcF), len(cF), out)
}
