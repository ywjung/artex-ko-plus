package db

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

// TestSIEMDetectors: a detector that is no longer listed is told of, unless
// another took its place, it had long been off, or the listing says nothing
// of it.
func TestSIEMDetectors(t *testing.T) {
	d, _ := purpleDB(t)
	source, err := d.SaveSecuritySource(t.Context(), 0, 0, "siem detectors fixture", securitysource.Config{Type: securitysource.TypeOpenSearch,
		BaseURL: "https://opensearch.example.invalid:9200", Streams: []securitysource.LogStream{{Index: "logs-*", Kind: "audit"}}},
		true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	// t.Context() is already cancelled when cleanups run.
	t.Cleanup(func() { _ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })

	start := time.Now().UTC().Truncate(time.Second).Add(-10 * 24 * time.Hour)
	on := func(id, name string) SIEMDetector {
		return SIEMDetector{ID: id, Name: name, LogType: "web", Rules: 3, Enabled: true}
	}
	off := func(id, name string, at *time.Time) SIEMDetector {
		return SIEMDetector{ID: id, Name: name, LogType: "web", Rules: 3, StoppedAt: at}
	}
	at := func(hours int) time.Time { return start.Add(time.Duration(hours) * time.Hour) }
	look := func(hours int, list ...SIEMDetector) SIEMDetectorListing {
		return SIEMDetectorListing{Cluster: "a", At: at(hours), Types: []string{"web"}, Complete: true, Detectors: list}
	}
	gone := func(id, name string, seen, found int) GoneSIEMDetector {
		return GoneSIEMDetector{ID: id, Name: name, Rules: 3, SeenAt: at(seen), At: at(found)}
	}
	justOff, longOff := at(1), at(-100)
	cut, dns, moved := look(2, on("1", "a")), look(2), look(2, on("1", "a"))
	cut.Complete, dns.Types, moved.Cluster = false, []string{"dns"}, "b"
	forget := func() {
		t.Helper()
		if _, err := d.Exec(`DELETE FROM siem_detectors WHERE source_id = $1`, source.ID); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		looks []SIEMDetectorListing
		want  []GoneSIEMDetector
	}{
		"all still listed":  {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), look(1, on("1", "a"), on("2", "b"))}, nil},
		"one deleted":       {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), look(1, on("1", "a")), look(5, on("1", "a"))}, []GoneSIEMDetector{gone("2", "b", 0, 1)}},
		"all deleted":       {[]SIEMDetectorListing{look(0, on("1", "a")), look(1)}, []GoneSIEMDetector{gone("1", "a", 0, 1)}},
		"made anew":         {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), look(1, on("1", "a"), on("3", "b"))}, nil},
		"made anew later":   {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), look(1, on("1", "a")), look(2, on("1", "a"), on("3", "b")), look(3, on("1", "a"), off("3", "b", &justOff))}, nil},
		"turned off, then":  {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), look(1, on("1", "a"), off("2", "b", &justOff)), look(2, on("1", "a"))}, []GoneSIEMDetector{gone("2", "b", 1, 2)}},
		"long off":          {[]SIEMDetectorListing{look(0, on("1", "a"), off("2", "b", &longOff)), look(1, on("1", "a"))}, nil},
		"replaced by setup": {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), look(1, on("3", "a"), off("1", "a-old", nil), off("2", "b-old", nil)), look(2, on("3", "a"))}, nil},
		"cut listing":       {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), cut}, nil},
		"other log types":   {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), dns}, nil},
		"other cluster":     {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), moved}, nil},
		"an older look":     {[]SIEMDetectorListing{look(0, on("1", "a")), look(3, on("1", "a"), on("2", "b")), look(2, on("1", "a"))}, nil},
		"an older look, 2":  {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), look(3, on("1", "a")), look(2, on("1", "a"), on("2", "b"))}, []GoneSIEMDetector{gone("2", "b", 0, 3)}},
		"seen again":        {[]SIEMDetectorListing{look(0, on("1", "a"), on("2", "b")), look(1, on("1", "a")), look(2, on("1", "a"), on("2", "b"))}, nil},
	} {
		forget()
		for _, l := range c.looks {
			if err := d.RecordSIEMDetectors(t.Context(), source.ID, l); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		got, err := d.ListGoneSIEMDetectors(t.Context(), source.ID, []string{"web"}, start, at(24))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for i := range got {
			got[i].SeenAt, got[i].At = got[i].SeenAt.UTC(), got[i].At.UTC()
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: gone = %+v, want %+v", name, got, c.want)
		}
	}

	// Out of the range, of another log type, or long past, it is not listed.
	record := func(l SIEMDetectorListing) {
		t.Helper()
		if err := d.RecordSIEMDetectors(t.Context(), source.ID, l); err != nil {
			t.Fatal(err)
		}
	}
	count := func(types []string, from, to time.Time) int {
		t.Helper()
		list, err := d.ListGoneSIEMDetectors(t.Context(), source.ID, types, from, to)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	forget()
	record(look(30, on("8", "x"), on("9", "y")))
	record(look(31, on("8", "x")))
	web := []string{"web"}
	if in, before, after, other := count(web, at(31), at(31)), count(web, start, at(30)), count(web, at(32), at(90)), count([]string{"dns"}, start, at(90)); in != 1 || before+after+other != 0 {
		t.Fatalf("in range %d, before %d, after %d, other type %d", in, before, after, other)
	}
	late := look(0, on("8", "x"))
	late.At = at(31).Add(siemDetectorKeep + time.Hour)
	record(late)
	if n := count(web, start, late.At); n != 0 {
		t.Fatalf("%d kept past %s", n, siemDetectorKeep)
	}
}
