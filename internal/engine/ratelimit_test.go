package engine

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// A fixture modelled on that logistics site (the first 200 requests are normal, then everything up
// to request 700 is a 429, then it recovers; the rate-limit page is a large page with a title): the
// coverage ledger, the text report and the log must all account for it honestly, and a scan like
// this must no longer print a bare "No XSS vulnerabilities found".
// The /v page that really does have a vulnerability is rate limited too -> 0 findings, exactly the
// "fake clean" the user ran into.
func TestSustainedShapedScanSaysItWasRateLimited(t *testing.T) {
	site := rlLalaSite()
	decide := func(n int, r *http.Request) bool { return (n >= 200 && n < 700) || strings.HasPrefix(r.URL.Path, "/v") }
	rec := &rlRecorder{}
	var seen, limited atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(rlNormalize("A", r))
		if decide(int(seen.Add(1)), r) {
			limited.Add(1)
			rlWrite(w, r, rlHTML)
			return
		}
		site.ServeHTTP(w, r)
	}))
	defer srv.Close()
	r := rlRun(t, []*httptest.Server{srv}, rec, true, 1, nil)

	rep := r.Res.Report
	cov := rep.Summary.Coverage
	if cov == nil || !cov.Any() || !cov.RateLimitNotable() || !cov.RateLimitSustained {
		t.Fatalf("the rate limiting should be recorded in the ledger: %+v", cov)
	}
	if wantLimited := int(limited.Load()); cov.RateLimitedRequests != wantLimited {
		t.Errorf("rate limited responses = %d, the server actually answered %d 429s", cov.RateLimitedRequests, wantLimited)
	}
	var incl int
	for _, res := range r.Results {
		if strings.HasPrefix(res, "inconclusive") {
			incl++
		}
	}
	if cov.ProbesInconclusive != incl || incl == 0 {
		t.Errorf("inconclusive probe points = %d, the progress log says %d", cov.ProbesInconclusive, incl)
	}
	if cov.RateLimitedPages == 0 {
		t.Errorf("the pages rate limited during the crawl should be recorded")
	}
	if len(cov.RateLimitedHosts) != 1 || cov.RateLimitedHosts[0].Host != "127.0.0.1" ||
		cov.RateLimitedHosts[0].Count != cov.RateLimitedRequests || cov.RateLimitedHosts[0].Requests == 0 ||
		cov.RateLimitedHosts[0].Inconclusive != incl || cov.RateLimitedHosts[0].Pages != cov.RateLimitedPages {
		t.Errorf("the per-host breakdown is wrong: %+v", cov.RateLimitedHosts)
	}
	// No other coverage field appeared out of nowhere (not a single cap was reached).
	if cov.PagesCapped != 0 || cov.BudgetExhausted || cov.HostPagesCapped != 0 {
		t.Errorf("there should be no other truncation: %+v", cov)
	}

	// 0 findings: the text report must not print "No XSS vulnerabilities found." but must name the
	// rate limiting.
	if len(rep.Findings) != 0 {
		t.Fatalf("the fixture should give 0 findings, got %d", len(rep.Findings))
	}
	if rep.Trustworthy() {
		t.Error("a large part was never seen because of rate limiting: Trustworthy should be false")
	}
	var txt bytes.Buffer
	rep.WriteText(&txt)
	out := txt.String()
	if testing.Verbose() {
		t.Log(rlNL + out)
		t.Log(rlNL + strings.Join(r.Sink.logs[max(0, len(r.Sink.logs)-8):], rlNL))
	}
	if strings.Contains(out, "No XSS vulnerabilities found.") {
		t.Errorf("it must not print a bare \"No XSS vulnerabilities found.\":\n%s", out)
	}
	for _, want := range []string{"the target is rate limiting (HTTP 429)", "probe points are inconclusive because of it (this is not \"no reflection\")", "page quota", "allow-list the scan source IP"} {
		if !strings.Contains(out, want) {
			t.Errorf("the text report should contain %q:\n%s", want, out)
		}
	}
	// The closing log carries the very same passage (the UI console displays it).
	logs := strings.Join(r.Sink.logs, "\n")
	if !strings.Contains(logs, "Caution: the target is rate limiting (HTTP 429)") {
		t.Errorf("the closing log should explain the rate limiting:\n%s", logs)
	}
	// The exit code is unchanged: the gate only looks at findings (there are none here, so no level
	// blocks).
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if rep.HasBlocking(model.Severity(sev)) {
			t.Errorf("rate limiting should not affect the exit-code gate (%s)", sev)
		}
	}
	// The JSON carries the new fields, with fixed key names.
	var js bytes.Buffer
	enc := json.NewEncoder(&js)
	if err := enc.Encode(rep.Summary.Coverage); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"rate_limited_requests"`, `"rate_limited_hosts"`, `"probes_inconclusive"`, `"rate_limited_pages"`, `"rate_limit_sustained"`} {
		if !strings.Contains(js.String(), key) {
			t.Errorf("the JSON should contain %s: %s", key, js.String())
		}
	}
}

// No rate limiting / only a few sporadic 429s: not one new key in the coverage ledger, and the text
// report is word for word what it was before.
func TestNoRateLimitNoNewKeys(t *testing.T) {
	// control: no rate limiting whatsoever.
	rec := &rlRecorder{}
	srv := rlServer("A", nil, "", rec)
	defer srv.Close()
	r := rlRun(t, []*httptest.Server{srv}, rec, true, 1, nil)
	cov := r.Res.Report.Summary.Coverage
	if cov != nil && (cov.RateLimitNotable() || cov.RateLimitedRequests != 0 || cov.RateLimitedHosts != nil || cov.RateLimitedPages != 0 || cov.PassiveRateLimited != 0) {
		t.Errorf("there was no rate limiting, yet rate-limit fields were recorded: %+v", cov)
	}
	js, _ := json.Marshal(r.Res.Report.Summary)
	for _, key := range []string{"rate_limit", "probes_inconclusive", "aux_inconclusive", "passive_rate"} {
		if strings.Contains(string(js), key) {
			t.Errorf("with no rate limiting the JSON should not contain %q", key)
		}
	}
	var txt bytes.Buffer
	r.Res.Report.WriteText(&txt)
	if strings.Contains(txt.String(), "rate limit") {
		t.Errorf("with no rate limiting the text report should not mention a rate limit:\n%s", txt.String())
	}

	// Sporadic: only three 429s, with nothing lost. The ledger carries no rate-limit field and the
	// log mentions only one line.
	rec2 := &rlRecorder{}
	srv2 := rlServer("A", rlWindow(30, 33), rlHTML, rec2)
	defer srv2.Close()
	r2 := rlRun(t, []*httptest.Server{srv2}, rec2, true, 1, nil)
	cov2 := r2.Res.Report.Summary.Coverage
	if cov2 != nil && (cov2.RateLimitNotable() || cov2.RateLimitedRequests != 0) {
		t.Errorf("a few sporadic 429s should not be written into the ledger: %+v", cov2)
	}
	logs := strings.Join(r2.Sink.logs, "\n")
	if !strings.Contains(logs, "Hint: the target returned a rate limited response (HTTP 429) to 3 requests") {
		t.Errorf("sporadic rate limiting mentions only one line:\n%s", logs)
	}
	if strings.Contains(logs, "Caution: the target is rate limiting") {
		t.Errorf("sporadic rate limiting should not shout:\n%s", logs)
	}
}

// Not a single page was fetched and the target is rate limiting: what the report says is the rate
// limiting, not "the target is unreachable / blocked by the WAF".
func TestZeroPagesUnderRateLimitSaysRateLimit(t *testing.T) {
	for _, kind := range []string{rlShort, rlJSON} {
		rec := &rlRecorder{}
		srv := rlServer("A", rlAlways(), kind, rec)
		r := rlRun(t, []*httptest.Server{srv}, rec, true, 1, nil)
		srv.Close()
		rep := r.Res.Report
		if rep.Summary.Pages != 0 {
			t.Fatalf("%s: the fixture should give 0 pages, got %d", kind, rep.Summary.Pages)
		}
		w := rep.Warning()
		if !strings.Contains(w, "the target is rate limiting (HTTP 429), the target is not unreachable") {
			t.Errorf("%s: the warning for 0 pages + rate limiting is wrong:\n%s", kind, w)
		}
		if strings.Contains(w, "Check that the target is reachable") {
			t.Errorf("%s: it should not point the user at \"check that the target is reachable\":\n%s", kind, w)
		}
		if rep.Trustworthy() {
			t.Errorf("%s: 0 pages is not trustworthy", kind)
		}
	}
}

// withRateLimit's verdict: only sustained rate limiting (>= 20 times, or >= 5 times and 5% of the
// total) goes into the ledger; sporadic rate limiting does not; an inconclusive probe point always
// does.
func TestWithRateLimitThresholds(t *testing.T) {
	snap := func(count, reqs int64) httpx.RateSnapshot {
		return httpx.RateSnapshot{Requests: reqs, RateLimited: count,
			Hosts: []httpx.HostRate{{Host: "a.example", Requests: reqs, RateLimited: count}}}
	}
	cases := []struct {
		name string
		in   rateLimitInputs
		want bool
	}{
		{"no rate limiting", rateLimitInputs{Pages: 10}, false},
		{"one or two scattered", rateLimitInputs{HTTP: snap(2, 1000), Pages: 100}, false},
		{"4 at 50%: fewer than 5 times", rateLimitInputs{HTTP: snap(4, 8), Pages: 100}, false},
		{"5 at 5%", rateLimitInputs{HTTP: snap(5, 100), Pages: 100}, true},
		{"5 at 4%", rateLimitInputs{HTTP: snap(5, 125), Pages: 100}, false},
		{"20 even at a tiny share", rateLimitInputs{HTTP: snap(20, 100000), Pages: 100}, true},
		{"almost no page fetched, the page fetch itself was rate limited", rateLimitInputs{HTTP: snap(1, 3), PagesLimited: 1, Pages: 0}, true},
		{"only one page, and that page is the rate limited one", rateLimitInputs{HTTP: snap(1, 3), PagesLimited: 1, Pages: 1}, true},
		{"only one page, but what was rate limited is another request (robots.txt, say)", rateLimitInputs{HTTP: snap(1, 3), Pages: 1}, false},
		{"a probe point is inconclusive", rateLimitInputs{HTTP: snap(1, 1000), Probes: 1, Pages: 100}, true},
		{"only an auxiliary probe is inconclusive", rateLimitInputs{HTTP: snap(1, 1000), Aux: 1, Pages: 100}, true},
	}
	for _, c := range cases {
		got := withRateLimit(nil, c.in)
		if (got != nil) != c.want {
			t.Errorf("%s: ledger = %v, should be %v", c.name, got != nil, c.want)
			continue
		}
		if got != nil && !got.Any() {
			t.Errorf("%s: the rate limiting was recorded but Any() is false", c.name)
		}
	}
	// With another truncation already there, sporadic rate limiting is not merged in.
	other := &report.Coverage{PagesCapped: 5}
	if got := withRateLimit(other, rateLimitInputs{HTTP: snap(2, 1000), Pages: 100}); got.RateLimitedRequests != 0 || got.RateLimitedHosts != nil {
		t.Errorf("sporadic rate limiting should not be merged into a ledger for another truncation: %+v", got)
	}
}

// The per-host breakdown is bounded and sorted: at most 8, the most refused first; the three
// sources (the response counters, the scanner, the crawler) are merged by host.
func TestMergeRateHostsBoundedAndMerged(t *testing.T) {
	var in rateLimitInputs
	for i := 0; i < 30; i++ {
		in.HTTP.Hosts = append(in.HTTP.Hosts, httpx.HostRate{Host: "h" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Requests: 100, RateLimited: int64(i + 1)})
	}
	in.ScanHosts = []scanner.HostInconclusive{{Host: "hxa", Probes: 7, Aux: 2}, {Host: "only-scanner.example", Probes: 1}}
	in.PageHosts = []report.HostCount{{Host: "hxa", Count: 4}}
	got := mergeRateHosts(in)
	if len(got) != maxRateHostsKept {
		t.Fatalf("only %d should be kept: %d", maxRateHostsKept, len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Count < got[i].Count {
			t.Fatalf("it should be in descending order of refusals: %+v", got)
		}
	}
	for _, h := range got {
		if h.Host == "hxa" && (h.Inconclusive != 7 || h.Aux != 2 || h.Pages != 4) {
			t.Errorf("the three sources should be merged by host: %+v", h)
		}
	}
}
