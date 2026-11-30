package crawler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/report"
)

// This group of tests pins down the crawl ledger (ledger.go): it answers "why discovered URLs were not fetched".
// The ledger only counts, it sends no request and changes no crawl result -- so beside every assertion there has to be a control:
// pages that really are on the site are still fetched, and a destructive URL still gets not one request.

// ldRun starts one crawl and returns the crawler. Concurrency of one, so that "which page is fetched when" is deterministic.
func ldRun(t *testing.T, target string, tune func(*config.Config, *Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if tune != nil {
		tune(cfg, c)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c
}

// ldSite is the site the ledger tests use: the home page and /two both carry the same batch of links --
// 40 of /post?id=N (one and the same endpoint shape), 7 off-site links pointing at 127.0.0.2, 2 pointing at 127.0.0.3,
// plus the two destructive URLs /logout and /exit-poll. The same batch of links appears again on every page in order to verify that the ledger counts by "distinct URL".
func ldSite(t *testing.T) (*httptest.Server, func(path string) int) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		if r.URL.Path == "/" || r.URL.Path == "/two" {
			for i := 1; i <= 40; i++ {
				fmt.Fprintf(&b, `<a href="/post?id=%d">p</a>`, i)
			}
			for i := 1; i <= 7; i++ {
				fmt.Fprintf(&b, `<a href="http://127.0.0.2:9/x%d">o</a>`, i)
			}
			for i := 1; i <= 2; i++ {
				fmt.Fprintf(&b, `<a href="http://127.0.0.3:9/y%d">o</a>`, i)
			}
			b.WriteString(`<a href="/logout">out</a><a href="/exit-poll">poll</a>`)
			if r.URL.Path == "/" {
				b.WriteString(`<a href="/two">two</a>`)
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[path]
	}
}

// Folds, off-site links and dangerous skips each have their own ledger, and each counts by distinct URL (the same batch of links appearing on two pages does not double the count).
func TestLedgerCountsFoldsOutOfScopeAndDangerous(t *testing.T) {
	srv, hits := ldSite(t)
	c := ldRun(t, srv.URL+"/", nil)

	d := c.Diagnostics(func(h string) bool { return h == "127.0.0.2" })
	if d == nil || d.Crawl == nil {
		t.Fatalf("no ledger: %+v", d)
	}
	cl := d.Crawl

	// 40 of /post?id=N: only 3 of one endpoint shape are fetched, the other 37 are folded.
	if cl.SigFolded != 37 {
		t.Errorf("SigFolded = %d, want 37 (%d of the 40 instances were fetched)", cl.SigFolded, maxPagesPerEndpoint)
	}
	if len(cl.TopFolds) == 0 || cl.TopFolds[0].Count != 37 ||
		!strings.Contains(cl.TopFolds[0].Shape, "/post") || !strings.Contains(cl.TopFolds[0].Shape, "[id]") ||
		!strings.Contains(cl.TopFolds[0].Example, "/post?id=") {
		t.Errorf("the top of the fold ranking should be /post [id], 37 in all and with an example, got %+v", cl.TopFolds)
	}
	// off-site: 7 + 2 = 9 distinct URLs, top of the ranking 127.0.0.2 (7).
	if cl.OutOfScope != 9 {
		t.Errorf("OutOfScope = %d, want 9", cl.OutOfScope)
	}
	if len(cl.TopHosts) != 2 || cl.TopHosts[0] != (report.HostCount{Host: "127.0.0.2", Count: 7}) ||
		cl.TopHosts[1] != (report.HostCount{Host: "127.0.0.3", Count: 2}) {
		t.Errorf("off-site host ranking = %+v", cl.TopHosts)
	}
	if len(cl.SiblingHosts) != 1 || cl.SiblingHosts[0].Host != "127.0.0.2" {
		t.Errorf("the sibling hosts should keep only 127.0.0.2, by the decision the caller supplied: %+v", cl.SiblingHosts)
	}
	// dangerous: the two of /logout and /exit-poll, with the keyword each one matched.
	if cl.Dangerous != 2 {
		t.Errorf("Dangerous = %d, want 2", cl.Dangerous)
	}
	kws := map[string]string{}
	for _, s := range cl.DangerSamples {
		kws[s.Keyword] = s.URL
	}
	if !strings.HasSuffix(kws["logout"], "/logout") || !strings.HasSuffix(kws["exit"], "/exit-poll") {
		t.Errorf("a danger sample should carry the keyword it matched: %+v", cl.DangerSamples)
	}

	// control: the ledger does not change the crawl. The destructive URLs got not one request; the pages on the site are still fetched.
	if hits("/logout")+hits("/exit-poll") != 0 {
		t.Error("a destructive URL was visited")
	}
	if hits("/two") != 1 || hits("/post") != maxPagesPerEndpoint {
		t.Errorf("the normal crawl was changed: /two=%d /post=%d", hits("/two"), hits("/post"))
	}
}

// URLs still queued when interrupted have to go into the ledger: discovered = fetched + still queued when interrupted, not one of them lost.
func TestLedgerLeftoverAtStop(t *testing.T) {
	const links = 400
	var served atomic.Int64
	var cancel context.CancelFunc
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.HasPrefix(r.URL.Path, "/robots") || strings.Contains(r.URL.Path, "sitemap") {
			http.NotFound(w, r)
			return
		}
		if served.Add(1) == 60 {
			cancel() // interrupt when the 60th page is fetched
		}
		if r.URL.Path == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 0; i < links; i++ {
				// three-letter names: every path is different and so is every endpoint shape, so nothing is folded
				fmt.Fprintf(&b, `<a href="/q%c%c%c">p</a>`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
			return
		}
		fmt.Fprint(w, "<html><body>leaf</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	var ctx context.Context
	ctx, cancel = context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err == nil {
		t.Fatal("the context is already cancelled, Run should return an error")
	}

	d := c.Diagnostics(nil)
	if d == nil || d.Fetch == nil || d.Crawl == nil {
		t.Fatalf("no ledger: %+v", d)
	}
	// the home page + 400 links = 401 URLs; fetch attempts + still queued when interrupted = 401.
	if got := d.Fetch.Attempts + d.Crawl.LeftoverAtStop; got != links+1 {
		t.Errorf("attempts %d + queued when interrupted %d = %d, want %d (not one should be lost)",
			d.Fetch.Attempts, d.Crawl.LeftoverAtStop, got, links+1)
	}
	if d.Crawl.LeftoverAtStop < links-80 || d.Crawl.LeftoverAtStop >= links {
		t.Errorf("interrupted at the 60th page, the queued count should be around 340, got %d", d.Crawl.LeftoverAtStop)
	}
	// control: a scan that was not interrupted leaves this item out.
	srv2, _ := ldSite(t)
	d2 := ldRun(t, srv2.URL+"/", nil).Diagnostics(nil)
	if d2.Crawl.LeftoverAtStop != 0 || d2.Crawl.LeftoverSeeds != 0 {
		t.Errorf("not interrupted, yet there is a queued leftover: %+v", d2.Crawl)
	}
}

// Late seeds that had not yet made it through the gate when the scan was interrupted also have to go into the ledger.
func TestLedgerLeftoverSeedsAtStop(t *testing.T) {
	srv, _ := ldSite(t)
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	c.AddSeeds([]string{srv.URL + "/s1", srv.URL + "/s2", srv.URL + "/s3"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already cancelled before the run starts
	_ = c.Run(ctx)
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil || d.Crawl.LeftoverSeeds != 3 {
		t.Errorf("the 3 unprocessed seeds should be recorded in the ledger: %+v", d)
	}
}

// Crawl health: failures are classified by cause, responses are bucketed by status, and the entry landing is recorded separately.
func TestLedgerFetchHealthAndEntryOutcome(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<a href="/a">a</a><a href="/missing">m</a><a href="/err">e</a><a href="/api">j</a><a href="/deny">d</a>`)
		case "/missing":
			http.NotFound(w, r)
		case "/err":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/deny":
			// a normal login-required page with a title: a 401/403 that is too short and has no title, or whose title looks like a WAF's, is taken for a block page by block detection (and goes into the blocked bucket)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "<html><head><title>Members area</title></head><body>"+strings.Repeat("Please sign in to view this page. ", 40)+"</body></html>")
		case "/api":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>ok</body></html>")
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	d := ldRun(t, srv.URL+"/", nil).Diagnostics(nil)
	if d.Fetch == nil || d.Fetch.Failures != 0 {
		t.Fatalf("no transport failure: %+v", d.Fetch)
	}
	got := map[string]int{}
	for _, s := range d.Fetch.Status {
		got[s.Bucket] = s.Count
	}
	for bucket, want := range map[string]int{bucket2xxHTML: 2, bucket2xxNonHTML: 1, bucket404: 1, bucket5xx: 1, bucket401403: 1} {
		if got[bucket] < want {
			t.Errorf("status bucket %s = %d, should be at least %d (all of them %v)", bucket, got[bucket], want, got)
		}
	}
	if len(d.Entry) != 1 || d.Entry[0].Status != 200 || d.Entry[0].Redirect != "" || d.Entry[0].URL != srv.URL+"/" {
		t.Errorf("entry landing = %+v", d.Entry)
	}
}

// The entry 302s off-site: the host from Location is recorded, the status goes into the 3xx_outscope bucket; it is not fetched as a seed.
func TestLedgerEntryRedirectOffsite(t *testing.T) {
	var offHits atomic.Int64
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { offHits.Add(1) }))
	t.Cleanup(off.Close)
	// the off-site URL uses the loopback alias 127.0.0.2: a different host from the target (127.0.0.1), so the scope does not accept it.
	loc := strings.Replace(off.URL, "127.0.0.1", "127.0.0.2", 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loc+"/sso/login", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	c := ldRun(t, srv.URL+"/", nil)
	d := c.Diagnostics(nil)
	if len(d.Entry) != 1 || d.Entry[0].Status != 302 || d.Entry[0].Redirect != "127.0.0.2" {
		t.Fatalf("the entry landing should record 302 -> 127.0.0.2: %+v", d.Entry)
	}
	got := map[string]int{}
	for _, s := range d.Fetch.Status {
		got[s.Bucket] = s.Count
	}
	if got[bucket3xxOut] != 1 {
		t.Errorf("3xx_outscope bucket = %d, want 1 (%v)", got[bucket3xxOut], got)
	}
	if offHits.Load() != 0 {
		t.Error("an off-site Location must not be visited as a seed")
	}
}

type ldSpyRenderer struct {
	mu    sync.Mutex
	calls []string
	reqs  int
	links []string
}

func (r *ldSpyRenderer) Render(_ context.Context, u string) (RenderResult, error) {
	r.mu.Lock()
	r.calls = append(r.calls, u)
	r.mu.Unlock()
	res := RenderResult{Links: r.links}
	for i := 0; i < r.reqs; i++ {
		res.Requests = append(res.Requests, RenderRequest{Method: "GET", URL: fmt.Sprintf("http://127.0.0.9:9/pix%d.png", i), Type: "Image"})
	}
	return res, nil
}

func ldStubSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.2:9/sso/login", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// Default behaviour unchanged: a 3xx stub that redirects off-site is still handed to the renderer (control), it is merely noted in the render ledger.
func TestOffsiteStubStillRenderedByDefault(t *testing.T) {
	srv := ldStubSite(t)
	spy := &ldSpyRenderer{}
	c := ldRun(t, srv.URL+"/", func(_ *config.Config, c *Crawler) { c.Renderer = spy })
	if len(spy.calls) != 1 {
		t.Fatalf("by default the stub should still be rendered, rendered %d times", len(spy.calls))
	}
	r := c.Diagnostics(nil).Render
	if r == nil || r.Rendered != 1 || r.StubRenders != 1 || r.StubSkipped != 0 {
		t.Errorf("render ledger = %+v", r)
	}
}

// Only turning SkipOffsiteStubRender on explicitly skips it: 0 calls into the renderer, and one skip recorded in the ledger.
func TestOffsiteStubSkippedWhenOptedIn(t *testing.T) {
	srv := ldStubSite(t)
	spy := &ldSpyRenderer{}
	c := ldRun(t, srv.URL+"/", func(_ *config.Config, c *Crawler) {
		c.Renderer = spy
		c.SkipOffsiteStubRender = true
	})
	if len(spy.calls) != 0 {
		t.Fatalf("with SkipOffsiteStubRender on the stub should not be rendered, rendered %v", spy.calls)
	}
	r := c.Diagnostics(nil).Render
	if r == nil || r.StubSkipped != 1 || r.Rendered != 0 {
		t.Errorf("render ledger = %+v", r)
	}
	// the parameters on the stub's own URL are still registered (there are none here, but the path point is still registered and the page is still counted).
	if len(c.Pages()) != 1 {
		t.Errorf("the stub page itself is still counted as a page: %v", c.Pages())
	}
}

// control: a normal page on the site is unaffected by SkipOffsiteStubRender -- it is rendered as before, and the links found after rendering are still collected.
func TestSkipOffsiteStubRenderDoesNotTouchNormalPages(t *testing.T) {
	srv, hits := hitServer(t, func(string) string { return "<html><body>x</body></html>" })
	spy := &ldSpyRenderer{links: []string{srv.URL + "/rendered-only"}, reqs: 7}
	c := ldRun(t, srv.URL+"/", func(_ *config.Config, c *Crawler) {
		c.Renderer = spy
		c.SkipOffsiteStubRender = true
	})
	if hits()["/rendered-only"] != 1 {
		t.Errorf("a link found after rendering should still be fetched: %v", hits())
	}
	r := c.Diagnostics(nil).Render
	// 2 pages rendered once each, 7 requests captured by the browser each time: the browser's requests are counted separately, not against the HTTP client's request count.
	if r == nil || r.Rendered != 2 || r.BrowserRequests != 14 || r.StubSkipped != 0 {
		t.Errorf("render ledger = %+v", r)
	}
	if c.cli.Sent() == 0 {
		t.Error("the HTTP client's request count should not be 0")
	}
}

// The ledger holds only bounded memory: the shape table, the host table, the dedup set and the danger samples all have a cap, and anything beyond it is only counted in the total.
func TestLedgerMemoryIsBounded(t *testing.T) {
	var l Ledger
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	const folds = maxLedgerSigs + 1234
	for i := 0; i < folds; i++ {
		l.noteSigFold(fmt.Sprintf("GET t.example/p%d []", i), fmt.Sprintf("http://t.example/p%d", i))
	}
	const hosts = maxLedgerHosts + 77
	for i := 0; i < hosts; i++ {
		l.noteRejected(cfg, fmt.Sprintf("http://h%d.other.example/x", i))
	}
	for i := 0; i < maxDangerSamples*3; i++ {
		l.noteDangerous(fmt.Sprintf("http://t.example/logout%d", i), "logout")
	}
	for i := 0; i < maxLedgerSeen+500; i++ {
		l.noteRejected(cfg, fmt.Sprintf("http://same.other.example/p%d", i))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.folds) != maxLedgerSigs || l.foldOverflow != 1234 || l.sigFolded != folds {
		t.Errorf("shape table %d entries, overflow %d, total %d", len(l.folds), l.foldOverflow, l.sigFolded)
	}
	if len(l.hosts) > maxLedgerHosts || l.hostsOverflow < 77 {
		t.Errorf("host table %d entries, overflow %d", len(l.hosts), l.hostsOverflow)
	}
	if len(l.danger) != maxDangerSamples || l.dangerous != maxDangerSamples*3 {
		t.Errorf("danger samples %d, total %d", len(l.danger), l.dangerous)
	}
	if len(l.seen) > maxLedgerSeen {
		t.Errorf("dedup set %d entries, over the cap %d", len(l.seen), maxLedgerSeen)
	}
}

// The ranking lists only the top 10, in a deterministic order.
func TestLedgerTopListsAreBoundedAndOrdered(t *testing.T) {
	var l Ledger
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/"}
	_ = cfg.Compile()
	for h := 0; h < 25; h++ {
		for n := 0; n <= h; n++ { // host h has h+1 distinct links
			l.noteRejected(cfg, fmt.Sprintf("http://h%02d.other.example/%d", h, n))
		}
	}
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d == nil || d.Crawl == nil || len(d.Crawl.TopHosts) != ledgerTopK {
		t.Fatalf("the ranking should have exactly %d entries: %+v", ledgerTopK, d)
	}
	if d.Crawl.TopHosts[0].Host != "h24.other.example" || d.Crawl.TopHosts[0].Count != 25 {
		t.Errorf("the top of the ranking should be the host with the most links: %+v", d.Crawl.TopHosts[0])
	}
	for i := 1; i < len(d.Crawl.TopHosts); i++ {
		if d.Crawl.TopHosts[i].Count > d.Crawl.TopHosts[i-1].Count {
			t.Errorf("the ranking is not in descending order of count: %+v", d.Crawl.TopHosts)
		}
	}
}

// A link blocked by --exclude does not count as off-site (the host is in scope): it must not pollute the "which --scope should be added" hint.
func TestLedgerExcludedIsNotOutOfScope(t *testing.T) {
	var l Ledger
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/"}
	cfg.ExcludeRe = []string{`/private`}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"http://t.example/private/a", "http://t.example/private/b", "mailto:x@y.z", "http://evil.example/z"} {
		if cfg.InScope(u) {
			t.Fatalf("precondition not met: %s should not be in scope", u)
		}
		l.noteRejected(cfg, u)
	}
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d.Crawl.Excluded != 2 || d.Crawl.NonHTTP != 1 || d.Crawl.OutOfScope != 1 ||
		len(d.Crawl.TopHosts) != 1 || d.Crawl.TopHosts[0].Host != "evil.example" {
		t.Errorf("ledger = %+v", d.Crawl)
	}
}

// Crawl errors are classified by cause: using real system errors rather than hand-written strings.
func TestClassifyFetchErr(t *testing.T) {
	hc := &http.Client{Timeout: 3 * time.Second}

	// connection refused: bind a port, then close it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	_, refused := hc.Get("http://" + closed + "/")
	if got := classifyFetchErr(refused); got != report.ErrClassRefused {
		t.Errorf("connection refused -> %q (%v)", got, refused)
	}

	// timeout: the server does not answer.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(600 * time.Millisecond) }))
	defer slow.Close()
	_, timeout := (&http.Client{Timeout: 100 * time.Millisecond}).Get(slow.URL)
	if got := classifyFetchErr(timeout); got != report.ErrClassTimeout {
		t.Errorf("timeout -> %q (%v)", got, timeout)
	}

	// reset: the server drops the connection as soon as it gets it.
	rst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}))
	defer rst.Close()
	_, reset := hc.Get(rst.URL)
	if got := classifyFetchErr(reset); got != report.ErrClassReset {
		t.Errorf("connection dropped -> %q (%v)", got, reset)
	}

	// TLS: speak https to a plaintext server.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	_, tlsErr := hc.Get(strings.Replace(plain.URL, "http://", "https://", 1))
	if got := classifyFetchErr(tlsErr); got != report.ErrClassTLS {
		t.Errorf("TLS -> %q (%v)", got, tlsErr)
	}

	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"budget":                 {fmt.Errorf("x: %w", httpx.ErrBudgetExhausted), report.ErrClassBudget},
		"dead domain":            {fmt.Errorf("x: %w", httpx.ErrHostUnresolvable), report.ErrClassDNS},
		"DNS":                    {&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x.invalid", IsNotFound: true}}, report.ErrClassDNS},
		"WSA refused":            {&net.OpError{Op: "dial", Err: syscall.Errno(10061)}, report.ErrClassRefused},
		"WSA reset":              {&net.OpError{Op: "read", Err: syscall.Errno(10054)}, report.ErrClassReset},
		"deadline":               {fmt.Errorf("x: %w", context.DeadlineExceeded), report.ErrClassTimeout},
		"other":                  {errors.New("something odd"), report.ErrClassOther},
		"io.EOF":                 {fmt.Errorf("Get: %w", io.EOF), report.ErrClassReset},
		"string EOF":             {errors.New("EOF"), report.ErrClassOther}, // only a genuine io.EOF counts as a reset
		"budget (wrapped twice)": {fmt.Errorf("a: %w", fmt.Errorf("b: %w", httpx.ErrBudgetExhausted)), report.ErrClassBudget},
	} {
		if got := classifyFetchErr(tc.err); got != tc.want {
			t.Errorf("%s: %q -> %q, want %q", name, tc.err, got, tc.want)
		}
	}
}

// The user pressed stop: an interrupted crawl does not count as a fault of the target and does not enter the failure classification.
func TestCanceledFetchIsNotCountedAsFailure(t *testing.T) {
	srv, _ := ldSite(t)
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = c.fetchPage(ctx, srv.URL+"/")
	d := c.Diagnostics(nil)
	if d == nil || d.Fetch == nil || d.Fetch.Failures != 0 || len(d.Fetch.Errors) != 0 {
		t.Errorf("an interruption on stop should not count as a failure: %+v", d)
	}
}

// The entry itself is kept out at the door by the scope / a destructive keyword: that is the real reason for 0 pages, and it has to be recorded.
func TestLedgerEntrySkipped(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/logout"} // the entry path carries a destructive keyword
	cfg.SeedURLs = []string{"http://other.example/x"} // the fed URL is not in scope
	cfg.RateLimit = 0
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = c.Run(ctx)
	d := c.Diagnostics(nil)
	if d == nil || len(d.Entry) != 2 ||
		d.Entry[0].Class != report.ErrClassSkippedDangerous || d.Entry[1].Class != report.ErrClassSkippedScope {
		t.Errorf("an entry kept out at the door should carry the reason: %+v", d)
	}
}

// When there is nothing to report at all the snapshot is nil (the engine writes nothing on that basis).
func TestEmptyLedgerSnapshotIsNil(t *testing.T) {
	var l Ledger
	if d := l.snapshot(report.CrawlLedger{}, nil); d != nil {
		t.Errorf("an empty ledger should be nil: %+v", d)
	}
	l.NoteExtract(0, false, false)
	if d := l.snapshot(report.CrawlLedger{}, nil); d != nil {
		t.Errorf("an all-zero NoteExtract should not produce a ledger: %+v", d)
	}
}

// The hooks the WP-runtime / extraction stage leaves through the ledger: counting, and a bounded name ranking.
func TestLedgerRuntimeAndExtractHooks(t *testing.T) {
	var l Ledger
	l.NoteRender(RenderStat{Timeout: true, Failed: true, DialogStall: true, RequestCapHit: true, LinkCapHit: true, BrowserRequests: 5})
	l.NoteRender(RenderStat{BrowserRequests: 3})
	for i := 0; i < 5; i++ {
		l.NoteRuntimeLead("/api/save")
	}
	l.NoteRuntimeLead("/api/other")
	for i := 0; i < maxRuntimeLeadNames+50; i++ {
		l.NoteRuntimeLead(fmt.Sprintf("/api/n%d", i))
	}
	l.NoteExtract(2, true, true)
	l.NoteExtract(1, false, false)
	r := l.snapshot(report.CrawlLedger{}, nil).Render
	if r == nil || r.Rendered != 2 || r.Timeouts != 1 || r.Failed != 1 || r.DialogStalls != 1 ||
		r.RequestCapHits != 1 || r.LinkCapHits != 1 || r.BrowserRequests != 8 {
		t.Fatalf("render ledger = %+v", r)
	}
	if r.DroppedForms != 3 || r.FallbackParses != 1 || r.FallbackTruncated != 1 {
		t.Errorf("extraction ledger = %+v", r)
	}
	if r.RuntimeLeadsNonGet != 6+maxRuntimeLeadNames+50 || len(r.RuntimeLeadNames) != ledgerTopK ||
		r.RuntimeLeadNames[0] != (report.NameCount{Name: "/api/save", Count: 5}) {
		t.Errorf("runtime leads = %d %+v", r.RuntimeLeadsNonGet, r.RuntimeLeadNames)
	}
	l.mu.Lock()
	n := len(l.leadNames)
	l.mu.Unlock()
	if n > maxRuntimeLeadNames {
		t.Errorf("lead name table %d entries, over the cap %d", n, maxRuntimeLeadNames)
	}
}
