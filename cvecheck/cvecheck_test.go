package cvecheck

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

type vuln struct{ id, pkg, installed, fixed, severity string }

// scan writes a Trivy result: packages as name@version, all of one type.
func scan(t *testing.T, kind string, packages []string, vulns ...vuln) []byte {
	t.Helper()
	result := map[string]any{"Target": "package-lock.json", "Class": "lang-pkgs", "Type": kind}
	list := []map[string]any{}
	for _, p := range packages {
		at := strings.LastIndex(p, "@")
		list = append(list, map[string]any{"ID": p, "Name": p[:at], "Version": p[at+1:]})
	}
	result["Packages"] = list
	found := []map[string]any{}
	for _, v := range vulns {
		found = append(found, map[string]any{"VulnerabilityID": v.id, "PkgName": v.pkg, "InstalledVersion": v.installed,
			"FixedVersion": v.fixed, "Severity": v.severity, "Title": v.pkg + " 취약점", "PrimaryURL": "https://avd.aquasec.com/nvd/" + strings.ToLower(v.id)})
	}
	result["Vulnerabilities"] = found
	raw, err := json.Marshal(map[string]any{"SchemaVersion": 2, "Trivy": map[string]string{"Version": "0.77.0"},
		"CreatedAt": "2026-12-23T03:26:17.41400684Z", "ArtifactName": "/in", "ArtifactType": "filesystem", "Results": []any{result}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parse(t *testing.T, raw []byte) Report {
	t.Helper()
	report, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return *report
}

func TestParse(t *testing.T) {
	report := parse(t, scan(t, "npm", []string{"lodash@4.17.4", "ms@2.0.0", "ms@2.1.3"},
		vuln{"CVE-2020-8203", "lodash", "4.17.4", "4.17.19", "HIGH"},
		vuln{"cve-2019-10744", "lodash", "4.17.4", "4.17.12", "CRITICAL"},
		vuln{"CVE-2020-8203", "lodash.pick", "4.4.0", "", "CRITICAL"},
		vuln{"GHSA-xxxx-yyyy-zzzz", "ms", "2.0.0", "", "SOMETHING"}))
	if report.Scanner != "Trivy 0.77.0" || report.Artifact != "filesystem" || !report.ScannedAt.Equal(time.Date(2026, 12, 23, 3, 26, 17, 414006840, time.UTC)) {
		t.Fatalf("report = %+v", report)
	}
	// Every version counts, and a package only a vulnerability names is there too.
	if len(report.Packages) != 3 || count(report.Packages) != 4 {
		t.Fatalf("packages = %+v", report.Packages)
	}
	ids := []string{}
	for _, v := range report.Vulnerabilities {
		ids = append(ids, v.ID+" "+v.Severity)
	}
	// One CVE in two libraries is one vulnerability, as bad as its worst.
	want := []string{"CVE-2019-10744 critical", "CVE-2020-8203 critical", "GHSA-XXXX-YYYY-ZZZZ unknown"}
	if !slices.Equal(ids, want) {
		t.Fatalf("vulnerabilities = %v, want %v", ids, want)
	}
	if got := report.Vulnerabilities[1].Affected; len(got) != 2 || got[0].Fixed != "4.17.19" || got[1].Fixed != "" {
		t.Fatalf("affected = %+v", got)
	}
}

func TestParseOSPackageVersion(t *testing.T) {
	raw := `{"SchemaVersion":2,"ArtifactType":"container_image","Results":[{"Type":"debian",
"Packages":[{"Name":"openssl","Version":"3.0.1","Release":"2+deb12u1","Epoch":1},{"Name":"base-files","Version":"13"}],
"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1","PkgName":"openssl","InstalledVersion":"1:3.0.1-2+deb12u1","Severity":"LOW","PrimaryURL":"javascript:alert(1)"}]}]}`
	report := parse(t, []byte(raw))
	if count(report.Packages) != 2 || report.Packages[1].Versions[0] != "1:3.0.1-2+deb12u1" {
		t.Fatalf("packages = %+v", report.Packages)
	}
	if report.Vulnerabilities[0].URL != "" || !report.ScannedAt.IsZero() || report.Scanner != "Trivy" {
		t.Fatalf("report = %+v", report)
	}
}

// A result that looked at nothing must not pass for a clean one.
func TestParseRefusesEmptyAndForeign(t *testing.T) {
	for name, tc := range map[string]struct {
		raw  string
		want error
	}{
		"not json":         {`<html>`, ErrReport},
		"another json":     {`{"matches":[]}`, ErrReport},
		"a list":           {`[]`, ErrReport},
		"no results":       {`{"SchemaVersion":2,"ArtifactType":"filesystem"}`, ErrNoPackages},
		"no package list":  {`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Type":"npm","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"a","InstalledVersion":"1"}]}]}`, ErrNoPackages},
		"nothing in a set": {`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Type":"npm","Packages":[]}]}`, ErrNoPackages},
	} {
		if _, err := Parse([]byte(tc.raw)); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

func TestCompareDownToZero(t *testing.T) {
	first := parse(t, scan(t, "npm", []string{"lodash@4.17.4", "request@2.88.0", "ms@2.1.3"},
		vuln{"CVE-2019-10744", "lodash", "4.17.4", "4.17.12", "CRITICAL"},
		vuln{"CVE-2020-8203", "lodash", "4.17.4", "4.17.19", "HIGH"},
		vuln{"CVE-2023-28155", "request", "2.88.0", "", "MEDIUM"}))
	second := parse(t, scan(t, "node-pkg", []string{"lodash@4.17.21", "request@2.88.0", "ms@2.1.3"},
		vuln{"CVE-2023-28155", "request", "2.88.0", "", "MEDIUM"}))
	third := parse(t, scan(t, "npm", []string{"lodash@4.17.21", "ms@2.1.3"}))
	got := Compare("app", []Check{{ID: 1, Version: "1.0", Report: first}, {ID: 2, Version: "1.1", Report: second}, {ID: 3, Version: "1.2", Report: third}})

	totals := []int{}
	for _, r := range got.Rounds {
		totals = append(totals, r.Total)
	}
	if !slices.Equal(totals, []int{3, 1, 0}) {
		t.Fatalf("totals = %v", totals)
	}
	if r := got.Rounds[0]; len(r.Gone) != 0 || len(r.New) != 0 || r.Severity["critical"] != 1 || r.Packages != 3 {
		t.Fatalf("first round = %+v", r)
	}
	// Upgraded, though the second scan read the library from another place.
	gone := got.Rounds[1].Gone
	if len(gone) != 2 || gone[0].Reason != GoneFixed || gone[0].Moves[0].From != "4.17.4" || !slices.Equal(gone[0].Moves[0].To, []string{"4.17.21"}) {
		t.Fatalf("second round gone = %+v", gone)
	}
	// Removed.
	gone = got.Rounds[2].Gone
	if len(gone) != 1 || gone[0].Reason != GoneFixed || gone[0].Moves[0].To == nil || len(gone[0].Moves[0].To) != 0 {
		t.Fatalf("third round gone = %+v", gone)
	}
	for _, v := range got.Vulnerabilities {
		if v.Open || v.Gone != GoneFixed {
			t.Fatalf("still open: %+v", v)
		}
	}
	if v := got.Vulnerabilities[2]; v.ID != "CVE-2023-28155" || !slices.Equal(v.Rounds, []int{0, 1}) {
		t.Fatalf("tracked = %+v", v)
	}
}

// What the advisories did is told apart from what the program did.
func TestCompareAdvisoryChanges(t *testing.T) {
	a := vuln{"CVE-2026-1", "a", "1.0.0", "1.0.1", "HIGH"}
	b := vuln{"CVE-2026-2", "b", "1.0.0", "", "LOW"}
	c := vuln{"CVE-2026-3", "c", "2.0.0", "", "LOW"}
	got := Compare("app", []Check{
		{Report: parse(t, scan(t, "npm", []string{"a@1.0.0", "b@1.0.0"}, a))},
		// a is no longer reported though nothing changed; b was there all along; c came in.
		{Report: parse(t, scan(t, "npm", []string{"a@1.0.0", "b@1.0.0", "c@2.0.0"}, b, c))},
		// a is reported again.
		{Report: parse(t, scan(t, "npm", []string{"a@1.0.0", "b@1.0.0"}, a, b))},
	})
	second := got.Rounds[1]
	if len(second.Gone) != 1 || second.Gone[0].Reason != GoneWithdrawn || second.Gone[0].Moves != nil {
		t.Fatalf("gone = %+v", second.Gone)
	}
	if len(second.New) != 2 || second.New[0].Reason != NewAdvisory || second.New[1].Reason != NewChange || second.New[0].Again {
		t.Fatalf("new = %+v", second.New)
	}
	if last := got.Rounds[2].New; len(last) != 1 || !last[0].Again || last[0].Reason != NewAdvisory {
		t.Fatalf("again = %+v", last)
	}
	if v := got.Vulnerabilities; !v[0].Open || v[0].ID != "CVE-2026-1" || v[0].Gone != "" || !slices.Equal(v[0].Rounds, []int{0, 2}) || v[2].Open || v[2].Gone != GoneFixed {
		t.Fatalf("tracked = %+v", v)
	}
	// Every round adds up from the one before.
	for i := 1; i < len(got.Rounds); i++ {
		if r := got.Rounds[i]; r.Total != got.Rounds[i-1].Total-len(r.Gone)+len(r.New) {
			t.Fatalf("round %d does not add up: %+v", i, r)
		}
	}
}

func TestCompareNothing(t *testing.T) {
	raw, err := json.Marshal(Compare("app", nil))
	if err != nil || string(raw) != `{"target":"app","rounds":[],"vulnerabilities":[]}` {
		t.Fatalf("%s, %v", raw, err)
	}
}
