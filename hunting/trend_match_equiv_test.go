package hunting

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"
)

// The ref* functions are the matcher as it was before tokens were computed once
// per report and once per asset field. They are the oracle: MatchTrendAssets
// must return exactly what they return.

func refTrendWords(s string) []string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	return strings.Fields(b.String())
}

func refTrendHasWords(haystack, needle []string) bool {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		matched := true
		for j, word := range needle {
			if haystack[i+j] != word {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func refTrendUsefulProduct(words []string) bool {
	if len(words) == 0 || len(strings.Join(words, "")) < 3 {
		return false
	}
	if len(words) == 1 {
		switch words[0] {
		case "software", "product", "products", "multiple", "unknown", "server", "service", "web", "http", "https":
			return false
		}
	}
	return true
}

func refTrendTechnologyName(raw string) []string {
	words := refTrendWords(raw)
	out := make([]string, 0, 4)
	for _, word := range words {
		if len(out) >= 4 || len(word) == 0 || word[0] >= '0' && word[0] <= '9' {
			break
		}
		out = append(out, word)
	}
	if !refTrendUsefulProduct(out) {
		return nil
	}
	return out
}

func refTrendMatch(report TrendReport, asset TrendAsset) (TrendAssetMatch, bool) {
	fields := append([]string(nil), asset.Technologies...)
	if asset.AppName != "" {
		fields = append(fields, asset.AppName)
	}
	for _, observed := range fields {
		if observed == "" {
			continue
		}
		basis := ""
		if report.Product != "" {
			product := refTrendWords(report.Product)
			if refTrendUsefulProduct(product) && refTrendHasWords(refTrendWords(observed), product) {
				basis = "kev_product"
			}
		} else if report.Kind == "news" {
			name := refTrendTechnologyName(observed)
			if refTrendHasWords(refTrendWords(report.Title), name) {
				basis = "headline_technology"
			}
		}
		if basis != "" {
			return TrendAssetMatch{AssetID: asset.ID, Label: asset.Label, Target: asset.Target, Observed: trendClean(observed, 160), Basis: basis, LastSeen: asset.LastSeen}, true
		}
	}
	return TrendAssetMatch{}, false
}

func refMatchTrendAssets(reports []TrendReport, assets []TrendAsset) []TrendReport {
	out := make([]TrendReport, len(reports))
	copy(out, reports)
	for i := range out {
		out[i].AssetMatches = nil
		out[i].AssetMatchCount = 0
		for _, asset := range assets {
			match, ok := refTrendMatch(out[i], asset)
			if !ok {
				continue
			}
			out[i].AssetMatchCount++
			if len(out[i].AssetMatches) < 5 {
				out[i].AssetMatches = append(out[i].AssetMatches, match)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return (out[i].AssetMatchCount > 0) && out[j].AssetMatchCount == 0
	})
	return out
}

// trendCorpus builds reports and assets from a small shared vocabulary, so that
// matches, near misses and the awkward inputs all occur often.
type trendCorpus struct{ rng *rand.Rand }

var (
	corpusProducts = []string{
		"nginx", "Apache HTTP Server", "Connect Secure", "Secure Connect", "Exchange Server", "FortiOS",
		"PHP", "Tomcat", "Log4j", "WordPress", "Confluence Data Center", "Citrix ADC", "OpenSSL",
		"한글 워드프로세서", "Élan Portal", "Node.js", "7-Zip", "IIS", "Jenkins", "GitLab CE",
	}
	// Products the matcher must refuse, ones too short to mean anything, and noise.
	corpusOddProducts = []string{
		"server", "Software", "web", "HTTPS", "multiple", "unknown", "go", "x", "", "  ", "---", "<b>nginx</b>",
		"nginx &amp; njs", "Connect  Secure", "CONNECT-SECURE", "connect_secure", "Apache", "HTTP Server",
	}
	corpusVersions = []string{"", "", " 1.25.3", "/2.4.58", " 22.7R2", "-9.0", " v8", " (EOL)", " 2019 CU14", "\t10"}
	corpusFiller   = []string{"취약점", "보도", "exploited", "in", "the", "wild", "patch", "critical", "RCE", "zero-day", "and", "CVE-2026-1234"}
	corpusKinds    = []string{"news", "news", "kev", "kev", "advisory", ""}
)

func (c trendCorpus) pick(from []string) string { return from[c.rng.IntN(len(from))] }

func (c trendCorpus) product() string {
	if c.rng.IntN(4) == 0 {
		return c.pick(corpusOddProducts)
	}
	name := c.pick(corpusProducts)
	switch c.rng.IntN(5) {
	case 0:
		return strings.ToUpper(name)
	case 1:
		return strings.ToLower(name)
	}
	return name
}

func (c trendCorpus) technology() string {
	switch c.rng.IntN(10) {
	case 0:
		return ""
	case 1:
		return c.pick(corpusOddProducts) + c.pick(corpusVersions)
	case 2:
		// A vendor or filler word in front, or a version first, changes what the
		// headline check may use as the product name.
		return c.pick(corpusFiller) + " " + c.pick(corpusProducts) + c.pick(corpusVersions)
	case 3:
		return strings.TrimSpace(c.pick(corpusVersions)) + " " + c.pick(corpusProducts)
	case 4:
		return strings.Repeat(c.pick(corpusProducts)+" ", 1+c.rng.IntN(60))
	}
	return c.pick(corpusProducts) + c.pick(corpusVersions)
}

func (c trendCorpus) title() string {
	words := make([]string, 0, 8)
	for range 1 + c.rng.IntN(7) {
		if c.rng.IntN(3) == 0 {
			words = append(words, c.product())
		} else {
			words = append(words, c.pick(corpusFiller))
		}
	}
	return strings.Join(words, c.pick([]string{" ", ", ", " - ", ": "}))
}

func (c trendCorpus) reports(n int) []TrendReport {
	out := make([]TrendReport, n)
	for i := range out {
		r := TrendReport{TopicKey: fmt.Sprintf("T-%d", i), Kind: c.pick(corpusKinds), Title: c.title(), Priority: "high"}
		if c.rng.IntN(2) == 0 {
			r.Product = c.product()
		}
		// Stale decorations from an earlier read must be replaced, not kept.
		if c.rng.IntN(5) == 0 {
			r.AssetMatchCount = 3
			r.AssetMatches = []TrendAssetMatch{{AssetID: "stale"}}
		}
		out[i] = r
	}
	return out
}

func (c trendCorpus) assets(n int) []TrendAsset {
	seen := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	out := make([]TrendAsset, n)
	for i := range out {
		a := TrendAsset{ID: fmt.Sprint(i), Label: fmt.Sprintf("host-%d.example", i), LastSeen: seen.Add(time.Duration(i) * time.Minute)}
		if c.rng.IntN(3) > 0 {
			a.Target = a.Label + ":443"
		}
		for range c.rng.IntN(6) {
			a.Technologies = append(a.Technologies, c.technology())
		}
		if c.rng.IntN(2) == 0 {
			a.AppName = c.technology()
		}
		out[i] = a
	}
	return out
}

func TestMatchTrendAssetsMatchesReferenceMatcher(t *testing.T) {
	bases := map[string]int{}
	matchedReports, capped := 0, 0
	for seed := range uint64(300) {
		c := trendCorpus{rand.New(rand.NewPCG(seed, 0x7e57))}
		reports := c.reports(c.rng.IntN(25))
		assets := c.assets(c.rng.IntN(60))
		if seed%50 == 0 {
			assets = c.assets(400) // enough matches per report to go past the five kept
		}
		input := slices.Clone(reports)

		want := refMatchTrendAssets(reports, assets)
		got := MatchTrendAssets(reports, assets)
		if !reflect.DeepEqual(got, want) {
			for i := range want {
				if i >= len(got) || !reflect.DeepEqual(got[i], want[i]) {
					t.Fatalf("seed %d: report %d differs from the reference matcher\n got: %+v\nwant: %+v", seed, i, got[i], want[i])
				}
			}
			t.Fatalf("seed %d: got %d reports, want %d", seed, len(got), len(want))
		}
		if !reflect.DeepEqual(reports, input) {
			t.Fatalf("seed %d: the caller's reports were modified", seed)
		}
		for _, r := range want {
			if r.AssetMatchCount > 0 {
				matchedReports++
			}
			if r.AssetMatchCount > len(r.AssetMatches) {
				capped++
			}
			for _, m := range r.AssetMatches {
				bases[m.Basis]++
			}
		}
	}
	t.Logf("compared 300 corpora: %d matched reports, %d past the five kept, bases %v", matchedReports, capped, bases)
	// The comparison proves nothing if the corpus never matches.
	if bases["kev_product"] < 100 || bases["headline_technology"] < 100 || matchedReports < 100 || capped < 10 {
		t.Fatalf("corpus too thin: bases=%v matched reports=%d capped=%d", bases, matchedReports, capped)
	}
}

func TestMatchTrendAssetsEmptyInputs(t *testing.T) {
	c := trendCorpus{rand.New(rand.NewPCG(1, 2))}
	for name, tc := range map[string]struct {
		reports []TrendReport
		assets  []TrendAsset
	}{
		"nothing":    {nil, nil},
		"no assets":  {c.reports(5), nil},
		"no reports": {nil, c.assets(5)},
	} {
		if got, want := MatchTrendAssets(tc.reports, tc.assets), refMatchTrendAssets(tc.reports, tc.assets); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %+v, want %+v", name, got, want)
		}
	}
}

func BenchmarkMatchTrendAssets(b *testing.B) {
	for _, assetCount := range []int{500, 5000} {
		c := trendCorpus{rand.New(rand.NewPCG(42, 42))}
		reports, assets := c.reports(100), c.assets(assetCount)
		b.Run(fmt.Sprintf("reports=100/assets=%d", assetCount), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				MatchTrendAssets(reports, assets)
			}
		})
	}
}
