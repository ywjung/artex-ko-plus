package server

import (
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/Autumn-27/artex/closedloop"
	"github.com/Autumn-27/artex/investigation"
	"github.com/Autumn-27/artex/securitysource"
)

// A Sigma draft is not written by the model. It names conditions (field, operator,
// value) in the form the closed loop evaluates; they are checked here and the rule
// is written from them, so what is saved is always well-formed and the same
// conditions can be compared before and after an improvement.

// scenarioLogFields are the fields a condition may use: what the audit log of the
// default field mapping carries.
var scenarioLogFields = securitysource.ClosedLoopRuleFields(investigation.DefaultMapping())

func scenarioFilterProblem(rule *closedloop.Rule) string {
	if rule == nil || closedloop.ValidateRule(*rule) != nil {
		return "규칙 조건"
	}
	allowed := map[string]bool{}
	for _, f := range scenarioLogFields {
		allowed[f] = true
	}
	for _, branch := range rule.Any {
		for _, c := range branch.All {
			if !allowed[c.Field] {
				return "규칙 조건의 필드"
			}
			if strings.ContainsFunc(c.Value, unicode.IsControl) || strings.TrimSpace(c.Value) == "" {
				return "규칙 조건의 값"
			}
		}
	}
	return ""
}

// sigmaValue writes a literal value: Sigma's wildcards lose their meaning, and a
// space becomes the one-character wildcard, because Security Analytics never matches
// a space on a keyword field.
var sigmaValue = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, ` `, `?`)

func yamlString(s string) string {
	s = strings.Join(strings.FieldsFunc(s, unicode.IsControl), " ")
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// sigmaRule writes the conditions as one Sigma rule. A selection holds a field once,
// so a branch that names a field twice becomes several selections joined by "and".
func sigmaRule(rule closedloop.Rule, description, severity, category string, now time.Time) string {
	level := severity
	switch level {
	case "critical", "high", "medium", "low":
	default:
		level = "medium"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "title: %s\nid: %s\nstatus: experimental\ndescription: %s\nauthor: ARTEX\ndate: %s\nlogsource:\n  category: %s\ndetection:\n",
		yamlString(rule.Name), uuid.NewString(), yamlString(description), now.Format("2006/01/02"), category)
	var branches []string
	for i, branch := range rule.Any {
		var selections []map[string]bool
		var lines [][]string
		for _, c := range branch.All {
			key := c.Field
			if c.Op == "contains" {
				key += "|contains"
			}
			at := 0
			for at < len(selections) && selections[at][key] {
				at++
			}
			if at == len(selections) {
				selections, lines = append(selections, map[string]bool{}), append(lines, nil)
			}
			selections[at][key] = true
			lines[at] = append(lines[at], fmt.Sprintf("    %s: %s\n", key, yamlString(sigmaValue.Replace(c.Value))))
		}
		var names []string
		for j := range selections {
			name := fmt.Sprintf("selection_%d", i+1)
			if len(selections) > 1 {
				name += fmt.Sprintf("_%d", j+1)
			}
			names = append(names, name)
			fmt.Fprintf(&b, "  %s:\n%s", name, strings.Join(lines[j], ""))
		}
		joined := strings.Join(names, " and ")
		if len(names) > 1 && len(rule.Any) > 1 {
			joined = "(" + joined + ")"
		}
		branches = append(branches, joined)
	}
	fmt.Fprintf(&b, "  condition: %s\nlevel: %s\n", strings.Join(branches, " or "), level)
	return b.String()
}
