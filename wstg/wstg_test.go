package wstg

import (
	"strings"
	"testing"
)

func TestAreas(t *testing.T) {
	for in, want := range map[string]string{
		"INPV": "INPV", " wstg-athn-03 ": "ATHN", "WSTG-INJT-05": "INPV", "injection": "", "": "", "WSTG-": "",
	} {
		if got := Code(in); got != want {
			t.Errorf("Code(%q) = %q, want %q", in, got, want)
		}
	}
	for cwe, want := range map[string]string{"CWE-89": "INPV", "CWE-639": "ATHZ", "CWE-352": "SESS", "CWE-9999": "", "": ""} {
		if got := OfCWE(cwe); got != want {
			t.Errorf("OfCWE(%q) = %q, want %q", cwe, got, want)
		}
	}
	seen := map[string]string{}
	for _, area := range Areas {
		if Code(area.Code) != area.Code || area.Name == "" {
			t.Errorf("area %+v", area)
		}
		for _, cwe := range strings.Fields(area.cwes) {
			if seen[cwe] != "" {
				t.Errorf("CWE-%s is in %s and %s", cwe, seen[cwe], area.Code)
			}
			seen[cwe] = area.Code
		}
	}
}
