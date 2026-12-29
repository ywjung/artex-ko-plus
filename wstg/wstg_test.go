package wstg

import (
	"fmt"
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

func TestTests(t *testing.T) {
	for in, want := range map[string]string{
		"BUSL-05": "BUSL-05", " wstg-busl-05 ": "BUSL-05", "INPV-05.6": "INPV-05.6", "INPV-05.2": "INPV-05", "ERRH-02": "ERRH-01",
		"ATHN-02 기본 계정": "ATHN-02", "ATHN-02: x": "ATHN-02", "BUSL": "", "BUSL-99": "", "": "", ":": "",
	} {
		if got, ok := FindTest(in); got.Code != want || ok != (want != "") {
			t.Errorf("FindTest(%q) = %q %v, want %q", in, got.Code, ok, want)
		}
	}
	seen, areas := map[string]bool{}, map[string]bool{}
	for _, test := range Tests {
		if Code(test.Code) == "" || test.Name == "" || test.How == "" {
			t.Errorf("test %+v", test)
		}
		areas[Code(test.Code)] = true
		for _, number := range append(strings.Fields(test.also), test.Code) {
			if seen[number] {
				t.Errorf("%s is there twice", number)
			}
			seen[number] = true
		}
	}
	if len(areas) != len(Areas) {
		t.Errorf("tests in %d areas, want %d", len(areas), len(Areas))
	}
	// Every test of version 4.2 is in the list or left out for a reason the list gives.
	left := map[string]bool{"INFO-01": true, "CONF-08": true, "CONF-09": true, "CONF-10": true, "CONF-11": true, "CLNT-08": true, "INPV-13": true, "INPV-14": true}
	for area, n := range map[string]int{"INFO": 10, "CONF": 11, "IDNT": 5, "ATHN": 10, "ATHZ": 4, "SESS": 9, "INPV": 19, "ERRH": 2, "CRYP": 4, "BUSL": 9, "CLNT": 13, "APIT": 1} {
		for i := 1; i <= n; i++ {
			if number := fmt.Sprintf("%s-%02d", area, i); seen[number] == left[number] {
				t.Errorf("%s: in the list %v, left out %v", number, seen[number], left[number])
			}
		}
	}
}
