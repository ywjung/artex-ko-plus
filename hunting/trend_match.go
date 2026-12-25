package hunting

import (
	"sort"
	"strings"
	"time"
	"unicode"
)

// TrendAsset contains only inventory fields safe to display in a lead report.
// Auth, arbitrary extra metadata, and log contents are never loaded here.
type TrendAsset struct {
	ID           string
	Label        string
	Target       string
	AppName      string
	Technologies []string
	LastSeen     time.Time
}

type TrendAssetMatch struct {
	AssetID  string    `json:"asset_id"`
	Label    string    `json:"label"`
	Target   string    `json:"target,omitempty"`
	Observed string    `json:"observed"`
	Basis    string    `json:"basis"` // kev_product or headline_technology
	LastSeen time.Time `json:"last_seen"`
}

func trendWords(s string) []string {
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

func trendHasWords(haystack, needle []string) bool {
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

func trendUsefulProduct(words []string) bool {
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

// A technology fingerprint may contain a version (e.g. nginx/1.25). The
// headline check uses the product prefix only; it cannot verify that version.
// words is the fingerprint already split by trendWords.
func trendTechnologyName(words []string) []string {
	out := make([]string, 0, 4)
	for _, word := range words {
		if len(out) >= 4 || len(word) == 0 || word[0] >= '0' && word[0] <= '9' {
			break
		}
		out = append(out, word)
	}
	if !trendUsefulProduct(out) {
		return nil
	}
	return out
}

// trendAssetField is one observed technology or application name of an asset,
// split into words once so that every report can be compared against it.
type trendAssetField struct {
	observed string
	words    []string // all words, for the KEV product check
	name     []string // product prefix, for the headline check
}

// trendAssetFields lists an asset's non-empty fields in match order:
// technologies first, then the application name.
func trendAssetFields(asset TrendAsset) []trendAssetField {
	fields := make([]trendAssetField, 0, len(asset.Technologies)+1)
	add := func(observed string) {
		if observed == "" {
			return
		}
		words := trendWords(observed)
		fields = append(fields, trendAssetField{observed: observed, words: words, name: trendTechnologyName(words)})
	}
	for _, technology := range asset.Technologies {
		add(technology)
	}
	add(asset.AppName)
	return fields
}

// MatchTrendAssets decorates saved source reports at read time so an inventory
// update changes recommendations without rewriting the original feed record.
// A match is a product-name clue, never a vulnerable-version verdict.
func MatchTrendAssets(reports []TrendReport, assets []TrendAsset) []TrendReport {
	out := make([]TrendReport, len(reports))
	copy(out, reports)
	// Each report is checked against each asset field, so both sides are split
	// into words once here and not again for every pair.
	fields := make([][]trendAssetField, len(assets))
	if len(reports) > 0 {
		for i, asset := range assets {
			fields[i] = trendAssetFields(asset)
		}
	}
	for i := range out {
		out[i].AssetMatches = nil
		out[i].AssetMatchCount = 0
		// A report is matched by its KEV product when it names one, by its
		// headline when it is news, and not at all otherwise.
		var basis string
		var needle []string
		switch {
		case out[i].Product != "":
			basis, needle = "kev_product", trendWords(out[i].Product)
			if !trendUsefulProduct(needle) {
				continue
			}
		case out[i].Kind == "news":
			basis, needle = "headline_technology", trendWords(out[i].Title)
		default:
			continue
		}
		for a, asset := range assets {
			for _, field := range fields[a] {
				matched := false
				if basis == "kev_product" {
					matched = trendHasWords(field.words, needle)
				} else {
					matched = trendHasWords(needle, field.name)
				}
				if !matched {
					continue
				}
				out[i].AssetMatchCount++
				if len(out[i].AssetMatches) < 5 {
					out[i].AssetMatches = append(out[i].AssetMatches, TrendAssetMatch{AssetID: asset.ID, Label: asset.Label, Target: asset.Target,
						Observed: trendClean(field.observed, 160), Basis: basis, LastSeen: asset.LastSeen})
				}
				break // an asset counts once, by its first matching field
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return (out[i].AssetMatchCount > 0) && out[j].AssetMatchCount == 0
	})
	return out
}
