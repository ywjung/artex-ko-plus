// Package cvecheck reads what a vulnerability scanner (Trivy) says about a
// program and compares the program's scans over time: which known
// vulnerabilities went away, because of which change, and which came in.
//
// It works from library versions. It neither runs the program nor tries a
// vulnerability, and says nothing about flaws in the program's own code.
package cvecheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Severities, worst first. A scanner's "UNKNOWN" is an advisory nobody has
// rated yet, which is not the same as harmless.
var Severities = []string{"critical", "high", "medium", "low", "unknown"}

const (
	maxPackages = 50_000
	maxCVEs     = 20_000
	maxText     = 300
)

var (
	// ErrReport is a file that is not a Trivy JSON result.
	ErrReport = errors.New("Trivy의 JSON 결과가 아닙니다. --format json 으로 만든 파일을 넣어 주세요")
	// ErrNoPackages is a scan that looked at nothing: its zero vulnerabilities
	// would say nothing about the program.
	ErrNoPackages = errors.New("점검한 패키지가 하나도 없어 0건이라고 볼 수 없습니다. " +
		"폴더라면 package-lock.json 같은 잠금 파일이 있는지, 직접 만든 결과라면 --list-all-pkgs 를 넣었는지 확인하세요")
	ErrTooLarge = errors.New("점검 결과의 패키지나 취약점이 너무 많습니다")
)

// Package is a library the scan found, with every version of it.
type Package struct {
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Versions []string `json:"versions"`
}

// Affected is an installed library version a vulnerability applies to.
type Affected struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Installed string `json:"installed"`
	// Fixed is the version, or versions, that fix it; empty when none does yet.
	Fixed string `json:"fixed,omitempty"`
}

// Vulnerability is one advisory with everything it applies to. The same CVE in
// several libraries is one vulnerability.
type Vulnerability struct {
	ID       string     `json:"id"`
	Severity string     `json:"severity"`
	Title    string     `json:"title,omitempty"`
	URL      string     `json:"url,omitempty"`
	Affected []Affected `json:"affected"`
}

// Report is what is kept of a scan.
type Report struct {
	Scanner  string `json:"scanner"`
	Artifact string `json:"artifact"` // container_image, filesystem, ...
	// ScannedAt is zero when the result does not say.
	ScannedAt       time.Time       `json:"scanned_at"`
	Packages        []Package       `json:"packages"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

type trivyReport struct {
	SchemaVersion int
	Trivy         struct{ Version string }
	CreatedAt     string
	ArtifactType  string
	Results       []struct {
		Type     string
		Packages []struct {
			Name, Version, Release string
			Epoch                  int
		}
		Vulnerabilities []struct {
			VulnerabilityID, PkgName, InstalledVersion, FixedVersion string
			Severity, Title, PrimaryURL                              string
		}
	}
}

// Parse reads a Trivy JSON result.
func Parse(raw []byte) (*Report, error) {
	var in trivyReport
	if err := json.Unmarshal(raw, &in); err != nil || in.SchemaVersion == 0 || in.ArtifactType == "" {
		return nil, ErrReport
	}
	out := &Report{Scanner: "Trivy", Artifact: clip(in.ArtifactType)}
	if in.Trivy.Version != "" {
		out.Scanner += " " + clip(in.Trivy.Version)
	}
	if at, err := time.Parse(time.RFC3339Nano, in.CreatedAt); err == nil {
		out.ScannedAt = at.UTC()
	}
	type name struct{ kind, name string }
	packages := map[name]map[string]bool{}
	add := func(kind, pkg, version string) {
		key := name{kind, pkg}
		if packages[key] == nil {
			packages[key] = map[string]bool{}
		}
		packages[key][version] = true
	}
	found := map[string]*Vulnerability{}
	listed := false
	for _, result := range in.Results {
		kind := ecosystem(result.Type)
		for _, p := range result.Packages {
			if p.Name == "" {
				continue
			}
			listed = true
			// The form a vulnerability's InstalledVersion has.
			version := p.Version
			if p.Release != "" {
				version += "-" + p.Release
			}
			if p.Epoch != 0 {
				version = fmt.Sprintf("%d:%s", p.Epoch, version)
			}
			add(kind, clip(p.Name), clip(version))
		}
		for _, v := range result.Vulnerabilities {
			id := strings.ToUpper(clip(v.VulnerabilityID))
			if id == "" || v.PkgName == "" {
				continue
			}
			severity := strings.ToLower(v.Severity)
			if !slices.Contains(Severities, severity) {
				severity = "unknown"
			}
			affected := Affected{Kind: kind, Name: clip(v.PkgName), Installed: clip(v.InstalledVersion), Fixed: clip(v.FixedVersion)}
			add(kind, affected.Name, affected.Installed)
			kept := found[id]
			if kept == nil {
				kept = &Vulnerability{ID: id, Severity: severity, Title: clip(v.Title), URL: webURL(v.PrimaryURL)}
				found[id] = kept
			}
			// Sources can rate the same CVE apart; the worst one counts.
			if severityRank(severity) < severityRank(kept.Severity) {
				kept.Severity = severity
			}
			if !slices.Contains(kept.Affected, affected) {
				kept.Affected = append(kept.Affected, affected)
			}
		}
	}
	// Without the package list a clean result cannot be told from one that
	// looked at nothing, nor a fix from an advisory that was withdrawn.
	if !listed {
		return nil, ErrNoPackages
	}
	if len(packages) > maxPackages || len(found) > maxCVEs {
		return nil, ErrTooLarge
	}
	for key, versions := range packages {
		p := Package{Kind: key.kind, Name: key.name}
		for v := range versions {
			p.Versions = append(p.Versions, v)
		}
		sort.Strings(p.Versions)
		out.Packages = append(out.Packages, p)
	}
	slices.SortFunc(out.Packages, func(a, b Package) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	out.Vulnerabilities = make([]Vulnerability, 0, len(found))
	for _, v := range found {
		slices.SortFunc(v.Affected, func(a, b Affected) int {
			return strings.Compare(a.Kind+"\x00"+a.Name+"\x00"+a.Installed, b.Kind+"\x00"+b.Name+"\x00"+b.Installed)
		})
		out.Vulnerabilities = append(out.Vulnerabilities, *v)
	}
	slices.SortFunc(out.Vulnerabilities, bySeverity)
	return out, nil
}

func bySeverity(a, b Vulnerability) int {
	if c := severityRank(a.Severity) - severityRank(b.Severity); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

func severityRank(severity string) int {
	if i := slices.Index(Severities, severity); i >= 0 {
		return i
	}
	return len(Severities)
}

// ecosystem names where a library comes from. The same library is read from a
// lock file in a folder and from node_modules in an image, under two types.
func ecosystem(kind string) string {
	switch kind {
	case "npm", "node-pkg", "yarn", "pnpm", "bun":
		return "npm"
	case "pip", "pipenv", "poetry", "uv", "pylock", "python-pkg", "conda-pkg":
		return "python"
	case "jar", "pom", "gradle", "sbt":
		return "java"
	case "gomod", "gobinary":
		return "go"
	case "bundler", "gemspec":
		return "ruby"
	case "composer", "composer-vendor":
		return "php"
	case "cargo", "rustbinary":
		return "rust"
	case "nuget", "dotnet-core", "packages-props":
		return "dotnet"
	}
	return clip(kind)
}

// webURL keeps a link the screen can offer, and nothing else.
func webURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "https://") || len(raw) > maxText || strings.ContainsAny(raw, " \"<>\x00") {
		return ""
	}
	return raw
}

// clip is text the database and a table cell take.
func clip(s string) string {
	s = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD"))
	if utf8.RuneCountInString(s) > maxText {
		s = string([]rune(s)[:maxText]) + "…"
	}
	return s
}
