package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// SARIF 2.1.0 (https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), the
// format code scanning and vulnerability management tools take results in. It carries
// what each finding is and where, not its evidence.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver sarifDriver `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifDriver struct {
	Name     string      `json:"name"`
	Version  string      `json:"version,omitempty"`
	Language string      `json:"language"`
	Rules    []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID         string         `json:"id"`
	Short      sarifText      `json:"shortDescription"`
	Full       sarifText      `json:"fullDescription"`
	Help       sarifText      `json:"help"`
	HelpURI    string         `json:"helpUri,omitempty"`
	Properties map[string]any `json:"properties"`

	score float64
}

type sarifResult struct {
	RuleID       string            `json:"ruleId"`
	RuleIndex    int               `json:"ruleIndex"`
	Level        string            `json:"level"`
	Message      sarifText         `json:"message"`
	Locations    []sarifLocation   `json:"locations"`
	Fingerprints map[string]string `json:"partialFingerprints"`
	// Always there: a run in which some results lack it says nothing of them.
	Suppressions []sarifSuppression `json:"suppressions"`
	Properties   map[string]any     `json:"properties"`
}

type sarifLocation struct {
	Physical *sarifPhysical `json:"physicalLocation,omitempty"`
	Logical  []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	Artifact struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
}

type sarifLogical struct {
	Name string `json:"fullyQualifiedName"`
	Kind string `json:"kind"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

var sarifLevels = map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note"}

var (
	httpMethod = regexp.MustCompile(`^[A-Z]+ `)
	// notInQuery is what RFC 3986 does not let a query hold, and the escapes it does.
	notInQuery = regexp.MustCompile("%[0-9A-Fa-f]{2}|[^A-Za-z0-9._~!$&'()*+,;=:@/?-]")
)

// FindingsSARIF writes findings as a SARIF log. assets are the names of their assets by
// id. A finding that is not open any more is there too, suppressed, with the reason.
func FindingsSARIF(fs []*db.DBFinding, assets map[int64]string, version string) ([]byte, error) {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)
	run := sarifRun{Results: []sarifResult{}}
	run.Tool.Driver = sarifDriver{Name: "AegisLoop", Version: version, Language: "ko", Rules: []sarifRule{}}
	rules := map[string]int{}
	for _, f := range items {
		score, scored := db.CVSSScore(f.CVSS)
		id := nz(f.CWE, "unclassified")
		at, known := rules[id]
		if !known {
			at = len(run.Tool.Driver.Rules)
			rules[id] = at
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, newSARIFRule(f))
		}
		// The rule stands for its worst finding; without a vector there is no score to give.
		if rule := &run.Tool.Driver.Rules[at]; scored && score > rule.score {
			rule.score = score
			rule.Properties["security-severity"] = fmt.Sprintf("%.1f", score)
		}
		result := sarifResult{RuleID: id, RuleIndex: at, Level: nz(sarifLevels[f.Severity], "none"), Locations: []sarifLocation{}, Suppressions: []sarifSuppression{},
			Message:      sarifText{strings.TrimSpace(findingTitle(f) + "\n\n" + strings.TrimSpace(f.Summary))},
			Fingerprints: map[string]string{"primaryLocationLineHash": fmt.Sprintf("%016x:1", f.ID)},
			Properties: map[string]any{"findingId": f.ID, "severity": f.Severity, "status": nz(f.Status, db.FindingPending), "vulnClass": f.VulnClass,
				"foundAt": f.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")}}
		if f.Confidence != "" {
			result.Properties["confidence"] = f.Confidence
		}
		if scored {
			result.Properties["cvssVector"], result.Properties["cvssScore"] = f.CVSS, score
		}
		if f.DueAt != nil {
			result.Properties["dueAt"] = f.DueAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		for _, asset := range f.AssetIDs {
			if name := assets[asset]; name != "" {
				result.Locations = append(result.Locations, newSARIFLocation(name))
			}
		}
		if open := []string{"", db.FindingPending, db.FindingInProgress, db.FindingConfirmed}; !slices.Contains(open, f.Status) {
			why := statusName(f.Status)
			if f.AcceptedReason != "" {
				why += ": " + f.AcceptedReason
			}
			result.Suppressions = append(result.Suppressions, sarifSuppression{Kind: "external", Status: "accepted", Justification: why})
		}
		run.Results = append(run.Results, result)
	}
	return json.MarshalIndent(sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}}, "", "  ")
}

func newSARIFRule(f *db.DBFinding) sarifRule {
	rule := sarifRule{ID: nz(f.CWE, "unclassified"), Properties: map[string]any{"tags": []string{"security"}}}
	text := "종류를 정하지 않은 취약점"
	if number, ok := strings.CutPrefix(f.CWE, "CWE-"); ok {
		text = f.CWE + " 취약점"
		rule.HelpURI = "https://cwe.mitre.org/data/definitions/" + number + ".html"
		rule.Properties["tags"] = []string{"security", "external/cwe/cwe-" + fmt.Sprintf("%03s", number)}
	}
	rule.Short, rule.Full, rule.Help = sarifText{text}, sarifText{text}, sarifText{strings.TrimSpace(text + " " + rule.HelpURI)}
	return rule
}

// newSARIFLocation is where a finding is: an address when the asset's name is one, and
// the name of the asset otherwise.
func newSARIFLocation(asset string) sarifLocation {
	out := sarifLocation{Logical: []sarifLogical{{Name: asset, Kind: "resource"}}}
	address := httpMethod.ReplaceAllString(asset, "")
	if u, err := url.Parse(address); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		// net/url keeps a query as it was written; a SARIF reader wants a valid address.
		u.RawQuery = notInQuery.ReplaceAllStringFunc(u.RawQuery, func(bad string) string {
			if strings.HasPrefix(bad, "%") && len(bad) == 3 {
				return bad // an escape already
			}
			return url.PathEscape(bad)
		})
		out.Physical = &sarifPhysical{}
		out.Physical.Artifact.URI = u.String()
	}
	return out
}
