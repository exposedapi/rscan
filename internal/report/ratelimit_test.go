package report

import (
	"bytes"
	"encoding/json"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

func rlReport(sum Summary) *Report {
	return Build([]string{"https://t.example/"}, time.Now(), nil, sum)
}

func rlTextOf(r *Report) string {
	var b bytes.Buffer
	r.WriteText(&b)
	return b.String()
}

// Coverage's JSON: the new fields have fixed key names and not one of them appears when everything
// is zero (the history files and the CLI JSON do not look any different); and an old record can be
// read back.
func TestRateLimitCoverageJSON(t *testing.T) {
	b, _ := json.Marshal(Coverage{PagesCapped: 3})
	for _, key := range []string{"rate_limit", "probes_inconclusive", "aux_inconclusive", "passive_rate_limited"} {
		if strings.Contains(string(b), key) {
			t.Errorf("with no rate limiting %q should not appear: %s", key, b)
		}
	}
	full := Coverage{
		RateLimitedRequests: 400, ProbesInconclusive: 30, AuxInconclusive: 2, RateLimitedPages: 366, PassiveRateLimited: 35,
		RateLimitSustained: true,
		RateLimitedHosts:   []RateLimitHost{{Host: "www.example.com", Count: 366, Requests: 516, Pages: 366, Inconclusive: 30, Aux: 2, RetryAfterSecs: 60}},
	}
	b, _ = json.Marshal(full)
	for _, key := range []string{`"rate_limited_requests":400`, `"probes_inconclusive":30`, `"aux_inconclusive":2`, `"rate_limited_pages":366`,
		`"passive_rate_limited":35`, `"rate_limit_sustained":true`, `"host":"www.example.com"`, `"count":366`, `"requests":516`,
		`"pages":366`, `"inconclusive":30`, `"retry_after_s":60`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("the JSON should carry %s: %s", key, b)
		}
	}
	var back Coverage
	if err := json.Unmarshal(b, &back); err != nil || back.RateLimitedRequests != 400 || len(back.RateLimitedHosts) != 1 {
		t.Errorf("the round trip failed: %v %+v", err, back)
	}
	// An old record (without these keys) loads, all zero.
	var old Coverage
	if err := json.Unmarshal([]byte(`{"pages_capped":5,"budget_exhausted":true}`), &old); err != nil || old.RateLimitNotable() || old.RateLimitedRequests != 0 {
		t.Errorf("reading the old record failed: %v %+v", err, old)
	}
}

// Any(): true when a probe is inconclusive because of rate limiting, when an auxiliary probe is
// inconclusive, or when the rate limiting is sustained; a sporadic rate-limit count (not written
// into the ledger) does not count.
func TestCoverageAnyKnowsRateLimit(t *testing.T) {
	for name, c := range map[string]Coverage{
		"probes":    {ProbesInconclusive: 1},
		"aux":       {AuxInconclusive: 1},
		"sustained": {RateLimitSustained: true},
	} {
		c := c
		if !c.Any() {
			t.Errorf("%s: Any() should be true", name)
		}
	}
	for name, c := range map[string]Coverage{
		"empty":                      {},
		"refused page count only":    {RateLimitedPages: 3},
		"archive rate limiting only": {PassiveRateLimited: 40},
		"host detail and total only": {RateLimitedRequests: 4, RateLimitedHosts: []RateLimitHost{{Host: "a", Count: 4}}},
	} {
		c := c
		if c.Any() {
			t.Errorf("%s: Any() should not be true (it is not a coverage gap in itself)", name)
		}
	}
}

func TestRateLimitHostSustained(t *testing.T) {
	cases := []struct {
		h    RateLimitHost
		want bool
	}{
		{RateLimitHost{Count: 19, Requests: 100000}, false},
		{RateLimitHost{Count: 20, Requests: 100000}, true},
		{RateLimitHost{Count: 4, Requests: 4}, false},
		{RateLimitHost{Count: 5, Requests: 100}, true},
		{RateLimitHost{Count: 5, Requests: 101}, false},
		{RateLimitHost{Count: 5, Requests: 0}, false},
	}
	for _, c := range cases {
		if got := c.h.Sustained(); got != c.want {
			t.Errorf("%+v: Sustained = %v, should be %v", c.h, got, c.want)
		}
	}
}

// A large gap (inconclusive points >= 20% of the injection points, or refused pages >= 20% of the
// pages): Trustworthy is false, Warning spells out the rate limiting, and the text report may not
// print "No XSS vulnerabilities found.". A small gap: the conclusion is trustworthy, but the
// explanation becomes a paragraph of its own and the closing sentence carries the precondition.
func TestRateLimitLargeGapIsNotTrustworthy(t *testing.T) {
	mk := func(points, inconclusive, pages, limitedPages int) *Report {
		return rlReport(Summary{
			Requests: 2000, Pages: pages, Endpoints: 50, InjectionPoints: points,
			Coverage: &Coverage{RateLimitedRequests: 400, ProbesInconclusive: inconclusive, RateLimitedPages: limitedPages, RateLimitSustained: true,
				RateLimitedHosts: []RateLimitHost{{Host: "www.example.com", Count: 400, Requests: 1000, RetryAfterSecs: 30}}},
		})
	}

	large := mk(100, 20, 100, 0) // 20% inconclusive
	if large.Trustworthy() {
		t.Error("20% of the injection points are inconclusive: not trustworthy")
	}
	w := large.Warning()
	for _, want := range []string{"the target is rate limiting (HTTP 429)", "400 requests were refused (www.example.com, 40% of its requests)", "20 probe points are inconclusive because of it (this is not \"no reflection\")",
		"the target asked for waits of up to 30 s", "<= 3", "lower concurrency to 2-4", "allow-list the scan source IP"} {
		if !strings.Contains(w, want) {
			t.Errorf("the warning should carry %q:\n%s", want, w)
		}
	}
	out := rlTextOf(large)
	if strings.Contains(out, "No XSS vulnerabilities found") || !strings.Contains(out, "no usable result") {
		t.Errorf("with a large gap it must not print \"No XSS vulnerabilities found\":\n%s", out)
	}
	if strings.Count(out, "the target is rate limiting (HTTP 429)") != 1 {
		t.Errorf("the same passage should not be printed twice:\n%s", out)
	}

	pagesGap := mk(100, 0, 100, 25) // 25% of the page fetches were refused
	if pagesGap.Trustworthy() || !strings.Contains(pagesGap.Warning(), "25 page fetches were refused") {
		t.Errorf("refused pages are 25%%: it should be untrustworthy and write out the page count\n%s", pagesGap.Warning())
	}

	small := mk(1000, 5, 100, 3) // 0.5% inconclusive, 3% of pages refused: trustworthy, but it must be stated
	if !small.Trustworthy() {
		t.Error("the gap is very small: the conclusion is still trustworthy")
	}
	if small.Warning() != "" {
		t.Errorf("with a small gap Warning stays empty (trustworthy => no warning): %q", small.Warning())
	}
	out = rlTextOf(small)
	if !strings.Contains(out, "the target is rate limiting (HTTP 429)") || !strings.Contains(out, "No XSS vulnerabilities found (except the rate limited and inconclusive parts") {
		t.Errorf("with a small gap the explanation becomes a paragraph of its own and the closing sentence carries the precondition:\n%s", out)
	}
	if strings.Contains(out, "No XSS vulnerabilities found.") {
		t.Errorf("it must not print a bare \"No XSS vulnerabilities found.\":\n%s", out)
	}
}

// Not a single page was fetched while the target is rate limiting: it says rate limiting, not "the
// target is unreachable"; when blocking dominates it still says blocked.
func TestZeroPagesWithRateLimitWarning(t *testing.T) {
	cov := &Coverage{RateLimitedRequests: 4, RateLimitSustained: true, RateLimitedHosts: []RateLimitHost{{Host: "t.example", Count: 4, Requests: 4}}}
	r := rlReport(Summary{Requests: 4, Coverage: cov, Blocked: 4}) // a 429 that is short and has no title is counted into "blocked" too
	w := r.Warning()
	if !strings.Contains(w, "the scan could not proceed: not a single page was fetched, the target is rate limiting (HTTP 429), the target is not unreachable") || strings.Contains(w, "Check that the target is reachable") ||
		strings.Contains(w, "blocked by the WAF") {
		t.Errorf("0 pages + rate limiting:\n%s", w)
	}
	r = rlReport(Summary{Requests: 40, Coverage: cov, Blocked: 40}) // far more blocked than rate limited: still blocked
	if w := r.Warning(); !strings.Contains(w, "blocked by the WAF") || strings.Contains(w, "the target is rate limiting") {
		t.Errorf("when blocking dominates it still says blocked:\n%s", w)
	}
	r = rlReport(Summary{Requests: 4}) // no ledger: the old wording
	if w := r.Warning(); !strings.Contains(w, "Check that the target is reachable") {
		t.Errorf("with no trace of rate limiting it keeps the original wording:\n%s", w)
	}
	if rlReport(Summary{Requests: 4, Coverage: cov}).Trustworthy() {
		t.Error("0 pages is not trustworthy")
	}
}

// No rate limiting: the text report, Warning and Trustworthy are exactly as they were before.
func TestNoRateLimitReportUnchanged(t *testing.T) {
	r := rlReport(Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 20, Coverage: &Coverage{PagesCapped: 3}})
	if r.RateLimitNote() != "" || !r.Trustworthy() || r.Warning() != "" {
		t.Errorf("with no rate limiting it should stay as it was: note=%q trust=%v warn=%q", r.RateLimitNote(), r.Trustworthy(), r.Warning())
	}
	if out := rlTextOf(r); !strings.Contains(out, "\nNo XSS vulnerabilities found.\n") || strings.Contains(out, "rate limit") {
		t.Errorf("the text report should stay as it was:\n%s", out)
	}
	var nilCov *Coverage
	if nilCov.RateLimitText() != "" || nilCov.RateLimitNotable() {
		t.Error("a nil Coverage should have no rate-limit explanation")
	}
}

// The hostname comes from the target: in the terminal text control characters are replaced with
// spaces; in the HTML report it is escaped.
func TestRateLimitHostNamesAreSanitized(t *testing.T) {
	evil := "<img src=x onerror=alert(1)>\x1b[31m.example.com"
	r := rlReport(Summary{
		Requests: 500, Pages: 10, Endpoints: 5, InjectionPoints: 20,
		Coverage: &Coverage{RateLimitedRequests: 300, ProbesInconclusive: 10, RateLimitSustained: true,
			RateLimitedHosts: []RateLimitHost{{Host: evil, Count: 300, Requests: 500}}},
	})
	if strings.ContainsRune(rlTextOf(r), 0x1b) {
		t.Error("the terminal text should not carry control characters")
	}
	path := filepath.Join(t.TempDir(), "r.html")
	if err := r.WriteHTML(path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	html := string(b)
	if strings.Contains(html, "<img src=x") || !strings.Contains(html, "&lt;img src=x") {
		t.Errorf("the hostname in the HTML report must be escaped")
	}
	if !strings.Contains(html, "the target is rate limiting (HTTP 429)") {
		t.Errorf("the HTML report should carry the rate-limit explanation")
	}
}

// The HTML template: with no rate limiting the output is byte for byte identical to the template
// from before the change (not one extra blank line); with rate limiting there is one extra warn
// block.
func TestHTMLReportByteIdenticalWithoutRateLimit(t *testing.T) {
	// The template from before the change = the two additions reverted. The first one must sit
	// flush against the end of the existing Warning block (on the same line, with no whitespace in
	// between), otherwise an extra blank line would appear even with no rate-limit explanation;
	// once reverted it must be exactly the passage from before the change (the Warning line, one
	// blank line, the next block).
	const warnLine = "  {{with .Warning}}<div class=\"warn\">{{.}}</div>{{end}}"
	const noteBlock = "{{with .RateLimitNote}}\n  <div class=\"warn\">{{.}}</div>{{end}}"
	if !strings.Contains(htmlTemplate, warnLine+noteBlock+"\n\n  {{if not .Findings}}") {
		t.Fatalf("the rate-limit explanation block must sit flush after the Warning block (on the same line, with no whitespace)")
	}
	base := strings.Replace(htmlTemplate, noteBlock, "", 1)
	base = strings.Replace(base, "XSS vulnerabilities found{{if .RateLimitNote}} (except the rate limited and inconclusive parts, see the notes above){{end}}.", "XSS vulnerabilities found.", 1)
	if base == htmlTemplate || strings.Contains(base, "RateLimitNote") || !strings.Contains(base, warnLine+"\n\n  {{if not .Findings}}") {
		t.Fatalf("could not reconstruct the template from before the change, so the test is void")
	}
	render := func(src string, r *Report) string {
		tmpl, err := template.New("report").Funcs(template.FuncMap{
			"sev": severityLabel, "kind": kindLabel, "conf": confidenceLabel, "ctx": contextLabel,
			"sevClass": func(s model.Severity) string { return string(s) }, "inc": func(i int) int { return i + 1 },
		}).Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := tmpl.Execute(&b, r); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	f := &model.Finding{Kind: model.KindReflected, Severity: model.SevHigh, Confidence: model.ConfInjectable, URL: "https://t.example/x?q=1",
		Method: "GET", Param: "q", Context: model.CtxHTMLText, Remediation: "fix"}
	reports := map[string]*Report{
		"no findings, trustworthy":             rlReport(Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 20}),
		"no findings, with a warning":          rlReport(Summary{Requests: 100, Pages: 0}),
		"has findings":                         Build([]string{"https://t.example/"}, time.Now(), []*model.Finding{f}, Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 20}),
		"has another truncation in the ledger": rlReport(Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 20, Coverage: &Coverage{PagesCapped: 3}}),
	}
	for name, r := range reports {
		r.StartedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		r.Duration = "1s"
		if got, want := render(htmlTemplate, r), render(base, r); got != want {
			t.Errorf("%s: with no rate limiting the HTML must be byte for byte identical to before the change", name)
		}
	}
	// With rate limiting: one extra warn block, and the "no findings" closing sentence carries the
	// precondition.
	lim := rlReport(Summary{Requests: 100, Pages: 10, Endpoints: 5, InjectionPoints: 1000,
		Coverage: &Coverage{RateLimitedRequests: 6, ProbesInconclusive: 2, RateLimitSustained: true,
			RateLimitedHosts: []RateLimitHost{{Host: "t.example", Count: 6, Requests: 100}}}})
	lim.StartedAt = reports["no findings, trustworthy"].StartedAt
	lim.Duration = "1s"
	got := render(htmlTemplate, lim)
	if strings.Count(got, `<div class="warn">`) != 1 || !strings.Contains(got, "No XSS vulnerabilities found (except the rate limited and inconclusive parts, see the notes above).") {
		t.Errorf("the HTML with rate limiting should have one rate-limit explanation block and a closing sentence that carries the precondition")
	}
}
