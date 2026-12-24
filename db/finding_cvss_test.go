package db

import (
	"errors"
	"testing"
)

// The vectors and scores are FIRST's own examples (https://www.first.org/cvss/v3-1/examples).
func TestCVSSScore(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": 6.4, // CVE-2013-0375
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": 3.1, // CVE-2014-3566
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9, // CVE-2012-1516
		"CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L": 4.2, // CVE-2009-0783
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H": 7.2, // CVE-2012-0384
		"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H": 7.8, // CVE-2015-1098
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5, // CVE-2014-0160
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, // CVE-2014-6271
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1, // CVE-2017-5942
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,  // the most there is
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	} {
		normal, err := NormalizeCVSS(vector)
		if err != nil || normal != vector {
			t.Fatalf("%s became %q, %v", vector, normal, err)
		}
		if got, ok := CVSSScore(vector); !ok || got != want {
			t.Errorf("%s scores %v, want %v", vector, got, want)
		}
	}
	for _, vector := range []string{"", "9.8", "CVSS:3.1/AV:N"} {
		if _, ok := CVSSScore(vector); ok {
			t.Errorf("%q has a score", vector)
		}
	}
}

func TestNormalizeCVSS(t *testing.T) {
	const want = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	for _, s := range []string{
		want, " cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:n/a:n ", "(AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)",
		"CVSS:3.1/S:U/C:H/I:N/A:N/AV:N/AC:L/PR:N/UI:N", want + "/E:P/RL:O",
	} {
		if got, err := NormalizeCVSS(s); err != nil || got != want {
			t.Errorf("%q became %q, %v", s, got, err)
		}
	}
	if got, err := NormalizeCVSS("  "); err != nil || got != "" {
		t.Errorf("no vector became %q, %v", got, err)
	}
	for _, s := range []string{
		"9.8", "높음", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N", want + "/AV:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	} {
		if got, err := NormalizeCVSS(s); !errors.Is(err, ErrCVSS) {
			t.Errorf("%q became %q, %v", s, got, err)
		}
	}
}
