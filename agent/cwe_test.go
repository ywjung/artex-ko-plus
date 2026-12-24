package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCWEArg(t *testing.T) {
	for in, want := range map[string][2]string{
		`"CWE-89"`:                          {"CWE-89", ""},
		`"SQL Injection (CWE-89)"`:          {"CWE-89", ""},
		`89`:                                {"CWE-89", ""},
		`"89"`:                              {"CWE-89", ""},
		`["CWE-79","CWE-80"]`:               {"CWE-79", ""},
		`[89, 564]`:                         {"CWE-89", ""},
		`["SQL Injection","CWE-89"]`:        {"CWE-89", ""},
		`""`:                                {"", ""},
		`null`:                              {"", ""},
		`[]`:                                {"", ""},
		``:                                  {"", ""},
		`"SQL Injection"`:                   {"", "SQL Injection"},
		`["SQL Injection", "A03:2021"]`:     {"", "SQL Injection, A03:2021"},
		`123456`:                            {"", "123456"},
		`true`:                              {"", "true"},
		`"` + strings.Repeat("가", 90) + `"`: {"", strings.Repeat("가", 80) + "…"},
	} {
		if cwe, unread := cweArg(json.RawMessage(in)); cwe != want[0] || unread != want[1] {
			t.Errorf("cweArg(%s) = %q, %q, want %q", in, cwe, unread, want)
		}
	}
}
