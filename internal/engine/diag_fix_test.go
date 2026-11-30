package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/testapp"
)

// This group of tests pins down the gaps the review found in how the ledger feature proves itself
// (end-to-end):
//   - the silent clean verdict: an entry with a query string that 302s off-site (1 page / 1
//     endpoint), and a batch of pages that are all stubs redirecting off-site (pages >= 2);
//   - the wrong reason being given: an entry URL over 120 bytes losing its landing, a scan cut off
//     by an interrupt / by the budget being called an "API-only host", off-site seeds overshadowing
//     a real connection failure;
//   - the sibling-host hint must not take unrelated tenants under a shared hosting suffix (github.io
//     and the like) for siblings.

func lastLine(rep *report.Report) string {
	var buf bytes.Buffer
	rep.WriteText(&buf)
	s := strings.TrimSpace(buf.String())
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// Shape (a): an entry with a query string, 302 off-site. The stub page registered one endpoint with
// a parameter, so 1 page / 1 endpoint.
func TestEntryWithQueryRedirectingOffsiteIsNotACleanVerdict(t *testing.T) {
	srv := ssoStub(t)
	res, _ := diagRun(t, srv.URL+"/?lang=en", nil, Options{})
	rep := res.Report
	if rep.Summary.Pages != 1 || rep.Summary.Endpoints == 0 {
		t.Fatalf("precondition not met: there should be 1 page + at least 1 endpoint, got %d pages and %d endpoints", rep.Summary.Pages, rep.Summary.Endpoints)
	}
	if rep.Trustworthy() {
		t.Error("a scan whose entry carried a query string and 302'd off-site cannot get a trustworthy clean verdict")
	}
	w := rep.Warning()
	for _, want := range []string{"127.0.0.2", "302", "out of scope", "--scope", "the scan never got inside"} {
		if !strings.Contains(w, want) {
			t.Errorf("the warning should name %q:\n%s", want, w)
		}
	}
	if got := lastLine(rep); strings.Contains(got, "vulnerabilities found") || !strings.Contains(got, "no usable result") {
		t.Errorf("the last sentence of the text report is wrong: %q", got)
	}
	// The ledger comes with the report (a degenerate scan), with the entry landing in it.
	d := rep.Summary.Diagnostics
	if d == nil || len(d.Entry) != 1 || d.Entry[0].Redirect != "127.0.0.2" || !d.NoUsablePage() {
		t.Fatalf("the report should carry the ledger and the ledger should judge there was no normal page: %+v", d)
	}
	var js bytes.Buffer
	if err := json.NewEncoder(&js).Encode(rep); err != nil || !strings.Contains(js.String(), `"diagnostics"`) {
		t.Errorf("the command line JSON should carry diagnostics for this kind of scan: %v", err)
	}
}

// Shape (b): every seed fed in 302s to the same off-site host (single sign-on), so pages >= 2 and
// all of them are stubs.
func TestManySeedsAllRedirectingOffsiteIsNotACleanVerdict(t *testing.T) {
	srv := ssoStub(t)
	res, _ := diagRun(t, srv.URL+"/", func(c *config.Config) {
		for i := 0; i < 5; i++ {
			c.SeedURLs = append(c.SeedURLs, fmt.Sprintf("%s/app/p%d?x=1", srv.URL, i))
		}
	}, Options{})
	rep := res.Report
	if rep.Summary.Pages < 2 {
		t.Fatalf("precondition not met: several stub pages should have been fetched, got %d", rep.Summary.Pages)
	}
	if rep.Trustworthy() {
		t.Error("a scan in which every page is an off-site stub cannot get a trustworthy clean verdict")
	}
	w := rep.Warning()
	if !strings.Contains(w, "not one was a normal page of the site") || !strings.Contains(w, "127.0.0.2") || strings.Contains(w, "API-only host") {
		t.Errorf("the warning is wrong:\n%s", w)
	}
	if got := lastLine(rep); strings.Contains(got, "vulnerabilities found") {
		t.Errorf("the text report should not say vulnerabilities found: %q", got)
	}
	d := rep.Summary.Diagnostics
	if d == nil || d.Fetch == nil || !d.NoUsablePage() {
		t.Fatalf("the report should carry the ledger: %+v", d)
	}
	// The note lines account for the status distribution (this kind of scan used to neither carry
	// nor print the ledger).
	_, sink := diagRun(t, srv.URL+"/", func(c *config.Config) {
		for i := 0; i < 5; i++ {
			c.SeedURLs = append(c.SeedURLs, fmt.Sprintf("%s/app/p%d?x=1", srv.URL, i))
		}
	}, Options{})
	if !strings.Contains(sink.joined(), "3xx_outscope") {
		t.Errorf("the log should account for the status distribution of the responses:\n%s", sink.joined())
	}
}

// control: a normal multi-page scan (the practice target) still has no diagnostics in the command
// line JSON and is still trustworthy -- the new criterion causes no collateral damage.
// Nor does a site with a few off-site stubs mixed in: as long as there is one normal page, it is not
// "never got inside".
func TestNormalScanAndMixedStubsStayTrustworthy(t *testing.T) {
	srv := httptest.NewServer(testapp.New())
	t.Cleanup(srv.Close)
	res, _ := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxPages = 40 }, Options{})
	if res.Report.Summary.Pages <= 1 || res.Report.Summary.Diagnostics != nil {
		t.Fatalf("precondition not met: pages=%d diag=%v", res.Report.Summary.Pages, res.Report.Summary.Diagnostics != nil)
	}
	if res.Diagnostics.NoUsablePage() {
		t.Error("the scan of the practice target has plenty of 2xx pages, it must not be judged as having no normal page")
	}
	if !res.Report.Trustworthy() && len(res.Report.Findings) == 0 {
		t.Error("the trustworthiness verdict of a practice-target scan should not change")
	}

	mixed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sso") {
			w.Header().Set("Location", "http://127.0.0.2:9/login")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><a href="/sso1">a</a><a href="/sso2">b</a><a href="/s?q=1">c</a><form action="/s"><input name="q"></form></body></html>`)
	}))
	t.Cleanup(mixed.Close)
	res2, _ := diagRun(t, mixed.URL+"/", nil, Options{})
	if res2.Diagnostics.NoUsablePage() || !res2.Report.Trustworthy() || res2.Report.Warning() != "" {
		t.Errorf("with a normal page present it must not be treated as never got inside: noUsable=%v trustworthy=%v warning=%q",
			res2.Diagnostics.NoUsablePage(), res2.Report.Trustworthy(), res2.Report.Warning())
	}
}

// An entry URL over 120 bytes: the warning still names the host it was redirected to (the landing
// used to be lost, falling back to the vague "API-only host" wording).
func TestLongEntryURLStillNamesTheRedirect(t *testing.T) {
	srv := ssoStub(t)
	res, _ := diagRun(t, srv.URL+"/"+strings.Repeat("a", 150), nil, Options{})
	w := res.Report.Warning()
	if !strings.Contains(w, "127.0.0.2") || strings.Contains(w, "API-only host") {
		t.Errorf("the warning for a long entry URL should name the host it was redirected to:\n%s", w)
	}
}

// cancelSink cancels the scan once the entry page has been fetched (the first progress callback).
type cancelSink struct {
	memSink
	once   sync.Once
	cancel context.CancelFunc
}

func (s *cancelSink) CrawlProgress(done, queued int, url, note string) {
	s.once.Do(s.cancel)
}

func linkedSite(t *testing.T, links int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/robots.txt" || strings.Contains(r.URL.Path, "sitemap") {
			http.NotFound(w, r)
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < links; i++ {
			fmt.Fprintf(&b, `<a href="/page%d">p</a>`, i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Interrupted once the entry page had been fetched: the warning says it was interrupted (and gives
// the number of URLs left queued), and does not say "API-only host / a larger depth will not help".
func TestInterruptedAfterEntryPageIsNotCalledAPIHost(t *testing.T) {
	srv := linkedSite(t, 20)
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	cfg.VerifyExec = false
	cfg.EnableDOM = false
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sink := &cancelSink{cancel: cancel}
	res, err := Run(ctx, cfg, Options{NoPassive: true, NoRender: true, Sequential: true}, sink)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Report.Summary
	if !res.Interrupted || s.Pages != 1 || s.Endpoints != 0 {
		t.Fatalf("precondition not met: interrupted=%v pages=%d endpoints=%d", res.Interrupted, s.Pages, s.Endpoints)
	}
	if d := res.Diagnostics; d == nil || d.Crawl == nil || d.Crawl.LeftoverAtStop != 20 {
		t.Fatalf("precondition not met: 20 URLs should be left queued: %+v", res.Diagnostics)
	}
	w := res.Report.Warning()
	if !strings.Contains(w, "interrupted") || !strings.Contains(w, "20 discovered URLs") || strings.Contains(w, "API-only host") || strings.Contains(w, "a larger depth will not help") {
		t.Errorf("an interrupted scan should say it was interrupted:\n%s", w)
	}
	if res.Report.Trustworthy() {
		t.Error("a scan interrupted at the entry page is not trustworthy")
	}
}

// The request budget runs out around the entry page: the warning says budget and points at
// --max-requests.
func TestBudgetCutAtEntryPageIsNotCalledAPIHost(t *testing.T) {
	srv := linkedSite(t, 20)
	res, _ := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxRequests = 4 }, Options{})
	s := res.Report.Summary
	if s.Pages != 1 || s.Endpoints != 0 || s.Coverage == nil || !s.Coverage.BudgetExhausted {
		t.Fatalf("precondition not met: pages=%d endpoints=%d coverage=%+v", s.Pages, s.Endpoints, s.Coverage)
	}
	w := res.Report.Warning()
	if !strings.Contains(w, "request budget") || !strings.Contains(w, "--max-requests") || strings.Contains(w, "API-only host") {
		t.Errorf("a scan whose budget ran out should say budget:\n%s", w)
	}
}

// The target refuses the connection while --url-file carries a few off-site seeds: the main reason
// is connection refused, not "the entry URL is outside the scope".
func TestRefusedConnectionNotShadowedBySkippedSeeds(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.Listener.Addr().String()
	srv.Close() // close the port: connection refused
	res, _ := diagRun(t, "http://"+addr+"/", func(c *config.Config) {
		c.SeedURLs = []string{"http://elsewhere.example/a", "http://elsewhere.example/b"}
	}, Options{})
	w := res.Report.Warning()
	if !strings.Contains(w, "connection refused") || strings.Contains(w, "no request was sent") {
		t.Errorf("it should say connection refused:\n%s", w)
	}
}

// ---- the sibling-host hint ----

func TestSiblingPredicateExcludesSharedHostingTenants(t *testing.T) {
	mk := func(target string) func(string) bool {
		cfg := config.Default()
		cfg.Targets = []string{target}
		return siblingPredicate(cfg)
	}
	// Shared hosting suffixes: another tenant under the same suffix is no sibling.
	for _, c := range []struct{ target, other string }{
		{"https://alice.github.io/", "bob.github.io"},
		{"https://alice.github.io/", "alice.github.io"},
		{"https://app1.herokuapp.com/", "app2.herokuapp.com"},
		{"https://bucket-a.s3.amazonaws.com/", "bucket-b.s3.amazonaws.com"},
		{"https://a.netlify.app/", "b.netlify.app"},
		{"https://a.blob.core.windows.net/", "b.blob.core.windows.net"},
	} {
		if mk(c.target)(c.other) {
			t.Errorf("%s and %s are unrelated tenants under a shared hosting suffix, they should not be taken for sibling hosts", c.target, c.other)
		}
	}
	// control: under an ordinary domain and under a two-part suffix, hosts on the same registrable
	// domain are still siblings; other domains are not.
	isSib := mk("https://www.example.com/")
	if !isSib("api.example.com") || !isSib("cdn.static.example.com") || isSib("example.org") || isSib("evil-example.com") {
		t.Error("the sibling verdict for an ordinary domain should not change")
	}
	if !mk("https://shop.example.co.uk/")("api.example.co.uk") || mk("https://shop.example.co.uk/")("other.co.uk") {
		t.Error("the sibling verdict for a two-part suffix should not change")
	}
	// The wildcard form and an IP target.
	if !mk("*.example.com")("x.example.com") {
		t.Error("a wildcard target should recognise siblings")
	}
	if mk("http://10.1.0.5/")("192.168.0.5") {
		t.Error("an IP does not take part in the sibling verdict")
	}
}

// The shape table is full (the ledger records only the first so many shapes): the note line must
// honestly say "the shape count and the ranking are lower bounds", the total must not be lost; and
// when it is not full, not one extra word.
func TestReportLedgerSaysWhenFoldTableIsFull(t *testing.T) {
	say := func(overflow int) string {
		sink := &memSink{}
		d := &report.Diagnostics{Crawl: &report.CrawlLedger{
			SigFolded: 9000, SigFamilies: 4096, FoldOverflow: overflow,
			TopFolds: []report.FoldFamily{{Shape: "GET t.example/p [id]", Count: 50, Example: "http://t.example/p?id=1"}},
		}}
		reportLedger(d, 30, sink)
		return sink.joined()
	}
	full := say(77)
	if !strings.Contains(full, "the shape table is full") || !strings.Contains(full, "77 more folds could not be classified") || !strings.Contains(full, "9000 URLs") {
		t.Errorf("when the shape table is full it should say so honestly:\n%s", full)
	}
	if plain := say(0); strings.Contains(plain, "the shape table is full") || !strings.Contains(plain, "9000 URLs") {
		t.Errorf("when it is not full it should say no more:\n%s", plain)
	}
}
