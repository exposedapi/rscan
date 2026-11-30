package fingerprint

import (
	"net/http"
	"strings"
	"testing"
)

// TestDetectsWSO2FromFaultJSON covers a real case.
//
// The root path of the target host returned this JSON, the page had no link, form or script of
// any kind, and the crawler stopped dead right there. But this error structure is itself the
// evidence: it is WSO2's standard output. Only once the product had been recognised did we know
// where to look for entries, and that is exactly how the endpoint the vulnerability sat on was
// found.
func TestDetectsWSO2FromFaultJSON(t *testing.T) {
	body := `{"fault":{"code":404,"type":"Status report","message":"Not Found",` +
		`"description":"The requested resource is not available."}}`
	got := Detect(http.Header{}, body)
	if _, ok := got["WSO2"]; !ok {
		t.Fatalf("should identify WSO2, got %v", got)
	}

	entries := EntriesFor("WSO2")
	if len(entries) == 0 {
		t.Fatal("WSO2 should have known entries")
	}
	var found *Entry
	for i := range entries {
		if entries[i].Path == "/authenticationendpoint/error.do" {
			found = &entries[i]
		}
	}
	if found == nil {
		t.Fatal("authenticationendpoint/error.do should be on record")
	}
	hit := false
	for _, p := range found.Params {
		if p == "statusMsg" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("this entry should be associated with the statusMsg parameter, got %v", found.Params)
	}
}

func TestDetectsFromHeaders(t *testing.T) {
	cases := []struct {
		name   string
		header string
		value  string
		want   string
	}{
		{"Tomcat", "Server", "Apache-Coyote/1.1", "Tomcat"},
		{"Jenkins", "X-Jenkins", "2.440.1", "Jenkins"},
		{"Drupal", "X-Generator", "Drupal 10 (https://www.drupal.org)", "Drupal"},
		{"ASP.NET", "X-AspNet-Version", "4.0.30319", "ASPNET"},
		{"Rails", "X-Runtime", "0.021", "Rails"},
		{"Liferay", "Liferay-Portal", "Liferay DXP", "Liferay"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := http.Header{}
			h.Set(c.header, c.value)
			got := Detect(h, "")
			if _, ok := got[c.want]; !ok {
				t.Errorf("should identify %s, got %v", c.want, got)
			}
		})
	}
}

func TestDetectsFromCookie(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "csrftoken=abc123; Path=/")
	if _, ok := Detect(h, "")["Django"]; !ok {
		t.Error("a csrftoken Cookie should be identified as Django")
	}
}

// TestNoFalsePositiveOnPlainPage verifies that an ordinary page does not get some product forced
// onto it.
//
// The cost of a misjudgement is very real: once the wrong product is recognised, a batch of
// paths that do not exist at all gets requested, the request budget is wasted for nothing, and
// baffling endpoints turn up in the report.
func TestNoFalsePositiveOnPlainPage(t *testing.T) {
	body := "<html><head><title>Company website</title></head><body>" +
		strings.Repeat("<p>Some perfectly normal body text, which mentions status and error and other such ordinary words.</p>", 50) +
		"</body></html>"
	h := http.Header{}
	h.Set("Server", "nginx")
	if got := Detect(h, body); len(got) != 0 {
		t.Errorf("a normal page should not identify any product, got %v", got)
	}
}

// TestBodyScanIsBounded verifies that only the opening stretch of the body is scanned.
func TestBodyScanIsBounded(t *testing.T) {
	body := strings.Repeat("x", 200<<10) + "wp-content"
	if got := Detect(http.Header{}, body); len(got) != 0 {
		t.Errorf("content beyond the scan window should not take part in detection, got %v", got)
	}
}

// TestEveryTechHasEntries verifies that every product on record has entries to go with it.
func TestEveryTechHasEntries(t *testing.T) {
	for _, tech := range KnownTechs() {
		if len(EntriesFor(tech)) == 0 {
			t.Errorf("%s has no known entries at all, there is no point putting it on record", tech)
		}
	}
	if TotalEntries() < 20 {
		t.Errorf("the total number of entries is on the low side: %d", TotalEntries())
	}
}

// TestEntryPathsAreAbsolute verifies that the entry paths are all site-absolute paths.
func TestEntryPathsAreAbsolute(t *testing.T) {
	for _, tech := range KnownTechs() {
		for _, e := range EntriesFor(tech) {
			if !strings.HasPrefix(e.Path, "/") {
				t.Errorf("the %s entry %q should start with a slash", tech, e.Path)
			}
			if strings.Contains(e.Path, "?") {
				t.Errorf("the %s entry %q should not carry a query string, parameters go in Params", tech, e.Path)
			}
		}
	}
}
