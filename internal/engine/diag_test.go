package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/testapp"
)

// This group of tests pins down the most dangerous failure mode of all, the "silent clean verdict":
// a scan whose entry never got into the site at all (302'd away to single sign-on, connection
// refused) must no longer end with "No XSS vulnerabilities found"; and at the same time, for a
// normal multi-page scan the command line JSON must stay word for word identical to before (the
// ledger is written only for a degenerate scan).

// diagRun runs one browserless scan of target with no passive intelligence.
func diagRun(t *testing.T, target string, tune func(*config.Config), opts Options) (*Result, *memSink) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cfg.Retries = 1
	cfg.VerifyExec = false
	cfg.EnableDOM = false
	if tune != nil {
		tune(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	opts.NoPassive = true
	opts.NoRender = true
	opts.Sequential = true
	sink := &memSink{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := Run(ctx, cfg, opts, sink)
	if err != nil {
		t.Fatal(err)
	}
	return res, sink
}

func ssoStub(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// An nginx-style empty redirect page: no <a>, and not a single clue in the page content
		w.Header().Set("Location", "http://127.0.0.2:9/sso/login")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The entry 302s off-site (single sign-on): Trustworthy used to be true, Warning empty and the text
// report said "No XSS vulnerabilities found", and the log did not mention a single word about which
// host we were taken to.
func TestEntryRedirectToOutOfScopeHostIsNotACleanVerdict(t *testing.T) {
	srv := ssoStub(t)
	res, _ := diagRun(t, srv.URL+"/", nil, Options{})
	rep := res.Report

	if rep.Summary.Pages != 1 || rep.Summary.Endpoints != 0 {
		t.Fatalf("precondition not met: only the entry redirect page should have been fetched, got %d pages and %d endpoints", rep.Summary.Pages, rep.Summary.Endpoints)
	}
	if rep.Trustworthy() {
		t.Error("a scan that fetched only one redirect page cannot be taken as a trustworthy clean verdict")
	}
	w := rep.Warning()
	for _, want := range []string{"127.0.0.2", "302", "out of scope", "--scope"} {
		if !strings.Contains(w, want) {
			t.Errorf("the warning should name %q:\n%s", want, w)
		}
	}
	var buf bytes.Buffer
	rep.WriteText(&buf)
	if strings.Contains(buf.String(), "No XSS vulnerabilities found") {
		t.Errorf("the text report should not say \"No XSS vulnerabilities found\":\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "no usable result") {
		t.Errorf("the text report should say there is no usable result:\n%s", buf.String())
	}
	// A degenerate scan: the command line JSON carries the ledger, with the entry landing in it.
	d := rep.Summary.Diagnostics
	if d == nil || len(d.Entry) != 1 || d.Entry[0].Redirect != "127.0.0.2" || d.Entry[0].Status != 302 {
		t.Fatalf("a degenerate scan should carry the entry landing in the report: %+v", d)
	}
}

// Connection refused: the 0-page warning must name the reason (it used to be nothing but a vague
// "Check that the target is reachable").
func TestClosedPortScanNamesTheFailureClass(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	res, _ := diagRun(t, "http://"+addr+"/", nil, Options{})
	rep := res.Report
	if rep.Summary.Pages != 0 {
		t.Fatalf("precondition not met: the closed port fetched %d pages", rep.Summary.Pages)
	}
	d := rep.Summary.Diagnostics
	if d == nil || d.Fetch == nil || len(d.Fetch.Errors) == 0 || d.Fetch.Errors[0].Class != report.ErrClassRefused {
		t.Fatalf("the failure reason should be classed as refused: %+v", d)
	}
	if d.Fetch.Errors[0].Count == 0 || d.Fetch.Errors[0].Example == "" {
		t.Errorf("every failure class needs a count and an example: %+v", d.Fetch.Errors[0])
	}
	w := rep.Warning()
	if !strings.Contains(w, "not a single page was fetched") || !strings.Contains(w, "connection refused") || !strings.Contains(w, "refused") {
		t.Errorf("the 0-page warning should name the main failure reason:\n%s", w)
	}
	if rep.Trustworthy() {
		t.Error("0 pages is not trustworthy")
	}
}

// A genuinely single-page static site: give the honest "only the entry page was fetched" hint
// rather than saying "no vulnerabilities found".
func TestSingleStaticPageGetsTheEntryOnlyWarning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html><head><title>hello</title></head><body>just text</body></html>")
	}))
	t.Cleanup(srv.Close)
	res, _ := diagRun(t, srv.URL+"/", nil, Options{})
	rep := res.Report
	if rep.Trustworthy() || !strings.Contains(rep.Warning(), "only the entry page was fetched") {
		t.Errorf("a single-page static site should get the entry page hint: trustworthy=%v warning=%q", rep.Trustworthy(), rep.Warning())
	}
}

// control: an entry page with one form carrying a parameter (even when that is the only page
// fetched) means one endpoint was tested, so it stays trustworthy with no warning.
func TestSinglePageWithParameterEndpointStaysTrustworthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><head><title>s</title></head><body><form action="/search" method="get"><input name="q"></form></body></html>`)
	}))
	t.Cleanup(srv.Close)
	res, _ := diagRun(t, srv.URL+"/", nil, Options{})
	rep := res.Report
	if rep.Summary.Endpoints == 0 {
		t.Fatalf("precondition not met: the form should register one endpoint")
	}
	if !rep.Trustworthy() || rep.Warning() != "" {
		t.Errorf("a single-page scan with a parameter endpoint should stay trustworthy: trustworthy=%v warning=%q", rep.Trustworthy(), rep.Warning())
	}
	if rep.Summary.Diagnostics == nil {
		// Pages <= 1 counts as a degenerate scan, so the ledger is carried all the same -- that is
		// expected; it just does not affect the trustworthiness verdict.
		t.Log("(the single-page scan carried the ledger, as expected)")
	}
}

// A normal multi-page scan: the command line JSON has no diagnostics item (word for word identical
// to before this feature existed); the complete ledger lives in Result.Diagnostics (used by the web
// version's history). Only --verbose-json carries it in the report.
func TestNormalScanJSONHasNoDiagnostics(t *testing.T) {
	srv := httptest.NewServer(testapp.New())
	t.Cleanup(srv.Close)
	tune := func(c *config.Config) { c.MaxPages = 40 }

	res, _ := diagRun(t, srv.URL+"/", tune, Options{})
	if res.Report.Summary.Pages <= 1 {
		t.Fatalf("precondition not met: the practice target should fetch several pages, got %d", res.Report.Summary.Pages)
	}
	if res.Report.Summary.Diagnostics != nil {
		t.Errorf("a normal multi-page scan should not carry diagnostics in the report: %+v", res.Report.Summary.Diagnostics)
	}
	var js bytes.Buffer
	enc := json.NewEncoder(&js)
	if err := enc.Encode(res.Report); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(js.String(), `"diagnostics"`) {
		t.Error("diagnostics turned up in the command line JSON")
	}
	if res.Diagnostics == nil || res.Diagnostics.Fetch == nil || res.Diagnostics.Fetch.Attempts == 0 {
		t.Fatalf("Result.Diagnostics should carry the complete ledger: %+v", res.Diagnostics)
	}
	if res.Diagnostics.Fetch.Failures != 0 {
		t.Errorf("the practice target should have no transport failure: %+v", res.Diagnostics.Fetch)
	}

	// --verbose-json: the same scan, with the ledger in the report.
	res2, _ := diagRun(t, srv.URL+"/", tune, Options{VerboseJSON: true})
	if res2.Report.Summary.Diagnostics == nil {
		t.Error("the report should carry diagnostics under VerboseJSON")
	}
}

func TestDiagnosticsWantedThresholds(t *testing.T) {
	health := func(attempts, failures int) *report.Diagnostics {
		return &report.Diagnostics{Fetch: &report.FetchHealth{Attempts: attempts, Failures: failures}}
	}
	for name, c := range map[string]struct {
		d       *report.Diagnostics
		pages   int
		verbose bool
		want    bool
	}{
		"normal multi-page":           {health(100, 0), 50, false, false},
		"failures under a tenth":      {health(100, 9), 50, false, false},
		"failures exactly a tenth":    {health(100, 10), 50, false, true},
		"failures above a tenth":      {health(20, 4), 50, false, true},
		"only one page":               {health(3, 0), 1, false, true},
		"zero pages":                  {health(3, 3), 0, false, true},
		"two pages is not degenerate": {health(3, 0), 2, false, false},
		"verbose always carries it":   {health(100, 0), 50, true, true},
		"no ledger":                   {nil, 1, true, false},
	} {
		if got := diagnosticsWanted(c.d, c.pages, c.verbose); got != c.want {
			t.Errorf("%s: got %v want %v", name, got, c.want)
		}
	}
}

func TestTargetHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://Www.Example.com/a/b?x=1":     "www.example.com",
		"example.com":                         "example.com",
		"*.example.com":                       "example.com",
		"http://user:pw@a.example.com:8080/x": "a.example.com",
		"http://[::1]:8080/":                  "[::1]",
	} {
		if got := targetHost(in); got != want {
			t.Errorf("targetHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// Note lines: folds, off-site (with the --scope hint for sibling hosts), dangerous skips, what was
// left over at an interrupt, the render ledger; and when there is nothing at all to say, not one
// line is printed.
func TestReportLedgerLines(t *testing.T) {
	sink := &memSink{}
	reportLedger(nil, 5, sink)
	reportLedger(&report.Diagnostics{}, 5, sink)
	if sink.count() != 0 {
		t.Fatalf("with no ledger not a single line should be printed: %v", sink.logs)
	}

	d := &report.Diagnostics{
		Fetch: &report.FetchHealth{Attempts: 20, Failures: 5,
			Errors: []report.ErrorClass{{Class: report.ErrClassTimeout, Count: 5, Example: "x"}},
			Status: []report.StatusCount{{Bucket: "2xx_html", Count: 15}}},
		Crawl: &report.CrawlLedger{
			SigFolded: 37, SigFamilies: 1,
			TopFolds:     []report.FoldFamily{{Shape: "GET h/post [id]", Count: 37, Example: "http://h/post?id=9"}},
			OutOfScope:   9,
			TopHosts:     []report.HostCount{{Host: "sso.example.net", Count: 7}},
			SiblingHosts: []report.HostCount{{Host: "app.example.com", Count: 4}},
			Excluded:     3, Dangerous: 2,
			DangerSamples:  []report.DangerousSample{{URL: "http://h/logout", Keyword: "logout"}},
			LeftoverAtStop: 341, LeftoverSeeds: 5,
		},
		Render: &report.RenderLedger{Rendered: 12, Failed: 1, Timeouts: 1, BrowserRequests: 340, StubRenders: 2},
	}
	reportLedger(d, 10, sink) // 25% failures -> degenerate, so the crawl health must be said too
	out := sink.joined()
	for _, want := range []string{
		"Note: 20 page fetches, 5 of them got no response: timeout 5 times",
		"folded by template: 37 URLs", "GET h/post [id] 37 in all", "http://h/post?id=9",
		"the site links to 9 URLs outside the authorised scope", "sso.example.net (7)",
		"sibling hosts that belong to the same domain as the target: app.example.com (4)", "--scope", "the scope is never widened automatically",
		"3 URLs are on a host in scope", "matched a destructive keyword", "[logout]",
		"341 discovered URLs were still queued", "plus 5 late seeds",
		"rendered 12 pages", "340 requests", "not counted against --max-requests", "2 3xx pages redirecting off-site",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the note lines are missing %q\n%s", want, out)
		}
	}
	for _, l := range sink.logs {
		if l != "" && !strings.HasPrefix(l, "Note:") && !strings.HasPrefix(l, "      ") {
			t.Errorf("the format of the note line is wrong: %q", l)
		}
	}

	// A healthy multi-page scan: do not print the crawl health (said only when degenerate), but do
	// say the folds.
	quiet := &memSink{}
	healthy := &report.Diagnostics{
		Fetch: &report.FetchHealth{Attempts: 100, Failures: 1},
		Crawl: &report.CrawlLedger{SigFolded: 4, SigFamilies: 1},
	}
	reportLedger(healthy, 50, quiet)
	if strings.Contains(quiet.joined(), "page fetches") || !strings.Contains(quiet.joined(), "folded by template") {
		t.Errorf("a healthy scan says only the folds, not the crawl health:\n%s", quiet.joined())
	}
}

// The ranking of off-site links: when the site links to a sibling subdomain, what the engine gives
// is only a suggestion -- the scope itself is never widened because of the ledger.
func TestSiblingHostHintNeverWidensScope(t *testing.T) {
	var offHits int
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { offHits++ }))
	t.Cleanup(off.Close)
	linkTo := strings.Replace(off.URL, "127.0.0.1", "127.0.0.2", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<html><head><title>t</title></head><body><a href="%s/x">sib</a><a href="/p?id=1">p</a></body></html>`, linkTo)
	}))
	t.Cleanup(srv.Close)
	res, sink := diagRun(t, srv.URL+"/", nil, Options{})
	c := res.Diagnostics.Crawl
	if c == nil || c.OutOfScope != 1 || len(c.TopHosts) != 1 || c.TopHosts[0].Host != "127.0.0.2" {
		t.Fatalf("off-site links should be put on the ledger: %+v", c)
	}
	if !strings.Contains(sink.joined(), "the site links to 1 URLs outside the authorised scope") {
		t.Errorf("the note lines did not account for the off-site links:\n%s", sink.joined())
	}
	if offHits != 0 {
		t.Error("an off-site URL was visited")
	}
}

// Sibling hosts are only recognised for domains on the same registrable domain; an IP address has
// no registrable domain, so IPs cannot count as siblings of each other (RegistrableDomain reduces
// both 10.1.0.5 and 192.168.0.5 to "0.5").
func TestSiblingHostsRequireSameRegistrableDomain(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://www.example.com/", "http://10.1.0.5/", "*.shop.co.uk"}
	sib := siblingPredicate(cfg)
	for host, want := range map[string]bool{
		"app.example.com":    true,
		"example.com":        true,
		"static.example.net": false,
		"other.org":          false,
		"192.168.0.5":        false, // the computed "registrable domain" is the same as the target 10.1.0.5, but an IP is no sibling
		"10.1.0.5":           false,
		"api.shop.co.uk":     true,
		"x.other.co.uk":      false,
	} {
		if got := sib(host); got != want {
			t.Errorf("siblingPredicate(%q) = %v, want %v", host, got, want)
		}
	}
}
