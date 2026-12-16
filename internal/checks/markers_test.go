package checks

import (
	"strings"
	"testing"
)

func TestMarkers(t *testing.T) {
	for in, want := range map[string]string{
		"x {{b64:hi}} y":                    "x aGk= y",
		"{{psenc:dir}}":                     "ZABpAHIA",
		"{{hex:AB}}":                        "4142",
		"{{rot13:Hello}}":                   "Uryyb",
		"{{url:a b}}":                       "%61%20%62",
		"{{epoch:2026-03-02T03:14:00Z}}":    "1772421240",
		"{{filetime:1970-01-01T00:00:00Z}}": "116444736000000000",
		"{{epoch:not a time}}":              "{{epoch:not a time}}",
	} {
		if got := renderMarkers(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	if len(markerErrors("{{epoch:yesterday}}")) != 1 {
		t.Error("bad epoch not reported")
	}
	// The published example from MS-GPPREF decrypts to a known value; our
	// encryption must round-trip.
	c := renderMarkers("{{cpassword:Harbour!Gate77}}")
	if p, err := gppDecrypt(c); err != nil || p != "Harbour!Gate77" {
		t.Fatalf("cpassword round trip: %q %v", p, err)
	}
	if strings.HasSuffix(c, "=") {
		t.Error("cpassword keeps its base64 padding")
	}
	// Known GPP sample (widely published): edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ = "GPPstillStandingStrong2k18"
	if p, err := gppDecrypt("edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ"); err != nil || p != "GPPstillStandingStrong2k18" {
		t.Errorf("published sample: %q %v", p, err)
	}
}

func TestSqliteHistory(t *testing.T) {
	b, err := sqliteHistory("/x/places.sqlite", "https://a.example/ | A | 2026-03-02T22:41:00Z\n")
	if err != nil || len(b) != 8192 || !strings.HasPrefix(string(b), "SQLite format 3\x00") || !strings.Contains(string(b), "https://a.example/") {
		t.Fatalf("bad db: %v %d", err, len(b))
	}
	if _, err := sqliteHistory("History", "no pipes here"); err == nil {
		t.Error("malformed line accepted")
	}
}
