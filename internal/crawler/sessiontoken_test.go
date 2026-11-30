package crawler

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// c2Hits records every single request the test server saw (path + query string).
type c2Hits struct {
	mu   sync.Mutex
	uris []string
}

func (h *c2Hits) add(s string) {
	h.mu.Lock()
	h.uris = append(h.uris, s)
	h.mu.Unlock()
}

func (h *c2Hits) list() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.uris...)
}

// c2Crawl runs one complete crawl against the given targets with a real client.
func c2Crawl(t *testing.T, targets []string, tune func(*config.Config)) *Crawler {
	t.Helper()
	return c2CrawlHook(t, targets, tune, nil)
}

// c2CrawlHook is the same as c2Crawl, but it allows the crawler itself to be set up before the run
// starts (hooking up the log, for instance).
func c2CrawlHook(t *testing.T, targets []string, tune func(*config.Config), hook func(*Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = targets
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if tune != nil {
		tune(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	if hook != nil {
		hook(c)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c
}

// c2PointKeys tidies the injection points into a set of "method location:name URL", so that two
// crawls can be compared against each other.
func c2PointKeys(c *Crawler) map[string]bool {
	out := map[string]bool{}
	for _, p := range c.Points() {
		out[p.Base.Method+" "+string(p.Location)+":"+p.Name+" "+p.Base.URL] = true
	}
	return out
}

var (
	c2SidRe = regexp.MustCompile(`;jsessionid=[^/?#;]*`)
	c2AspRe = regexp.MustCompile(`/\(S\([^)]*\)\)`)
)

// c2SessionSite simulates a site that "writes the session ID into the URL": n real pages, every
// page links to all of the pages, and every single link carries a brand-new token that has not
// appeared before (the crawler has no cookie jar, so the container re-issues one every time).
//
// mode takes:
//
//	jsessionid  /p3;jsessionid=<new token>
//	aspnet      /(S(<new token>))/p3.aspx
//	plain-js    /p3        (the control for the jsessionid site: the same batch of pages, links with no token)
//	plain-asp   /p3.aspx   (the control for the aspnet site)
func c2SessionSite(t *testing.T, mode string, n int) (*httptest.Server, *c2Hits) {
	t.Helper()
	hits := &c2Hits{}
	var ctr atomic.Int64
	link := func(i int) string {
		id := ctr.Add(1)
		switch mode {
		case "jsessionid":
			return fmt.Sprintf("/p%d;jsessionid=%032X", i, id*7919)
		case "aspnet":
			return fmt.Sprintf("/(S(%024x))/p%d.aspx", id*7919, i)
		case "plain-asp":
			return fmt.Sprintf("/p%d.aspx", i)
		}
		return fmt.Sprintf("/p%d", i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.RequestURI())
		p := c2SidRe.ReplaceAllString(r.URL.Path, "")
		p = c2AspRe.ReplaceAllString(p, "")
		p = strings.TrimSuffix(p, ".aspx")
		if p != "/" {
			var i int
			if _, err := fmt.Sscanf(p, "/p%d", &i); err != nil || i < 1 || i > n {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, `<a href="%s">p%d</a>`, link(i), i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func c2NewCrawler(t *testing.T, target string) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg, httpx.New(cfg))
}

// TestStripSessionTokens gives, one by one, the variants that get stripped and the variants that
// must never be touched.
func TestStripSessionTokens(t *testing.T) {
	strip := map[string]string{
		"https://a.com/list;jsessionid=8F3A9C":               "https://a.com/list",
		"https://a.com/list;JSESSIONID=8F3A9C?q=1":           "https://a.com/list?q=1",
		"https://a.com/a;jsessionid=X/b/c":                   "https://a.com/a/b/c",
		"https://a.com/a;foo=bar;jsessionid=X":               "https://a.com/a;foo=bar",
		"https://a.com/a;jsessionid=X;foo=bar/b":             "https://a.com/a;foo=bar/b",
		"https://a.com/a;jsessionid=X#frag":                  "https://a.com/a#frag",
		"https://a.com/;jsessionid=X":                        "https://a.com/",
		"https://a.com/x;phpsessid=abc":                      "https://a.com/x",
		"https://a.com/x;sessionid=abc":                      "https://a.com/x",
		"https://a.com/x;sessid=abc":                         "https://a.com/x",
		"https://a.com/x;CFID=1;CFTOKEN=2":                   "https://a.com/x",
		"https://a.com/(S(lit3py55t21z5v55vlm25s55))/a.aspx": "https://a.com/a.aspx",
		"https://a.com/app/(A(AbCd_1-2))/a.aspx?x=1":         "https://a.com/app/a.aspx?x=1",
		"https://a.com/(F(zz))/a.aspx":                       "https://a.com/a.aspx",
		"https://a.com/(X(1)S(abc))/a.aspx":                  "https://a.com/a.aspx",
		"https://a.com/(S(abc))/":                            "https://a.com/",
		"//a.com/x;jsessionid=X":                             "//a.com/x",
		"/x;jsessionid=X":                                    "/x",
	}
	for in, want := range strip {
		if got := stripSessionTokens(in); got != want {
			t.Errorf("stripSessionTokens(%q) = %q, want %q", in, got, want)
		}
	}

	// Not a single byte of the ones below may change.
	keep := []string{
		"https://a.com/",
		"https://a.com/list?q=1&page=2",
		"https://a.com/a;b=c",                        // a generic matrix parameter, semantics of the application's own
		"https://a.com/a;v=1;lang=en/b",              // as above
		"https://a.com/a;matrix=jsessionid",          // jsessionid turning up in the name does not make it a token
		"https://a.com/sessionid=1",                  // no semicolon prefix, so not a path parameter
		"https://a.com/x?a=1;jsessionid=zzz&b=2",     // one in the query string is not a path parameter, and it must not swallow the trailing &b=2 along with it
		"https://a.com/x?redirect=/y;jsessionid=zzz", // as above
		"https://a.com/x#a;jsessionid=zzz",           // a fragment
		"https://a.com/wiki/Foo_(bar)",               // ordinary parentheses
		"https://a.com/a/(b)/c",                      // what is inside the parentheses is not an (S|A|F|X)(...) structure
		"https://a.com/(S)/x",                        // as above
		"https://a.com/(s(abc))/x",                   // ASP.NET only issues uppercase, a lowercase one is not it
		"https://a.com/(Y(abc))/x",                   // a marker it does not recognise
		"https://a.com/math/(S(1+2)3)",               // the parentheses do not close as (S(..)) followed by another ), so not a token
		"https://a.com/a;jsess=1",                    // close to one, but not a known session name
		"https://a.com/a;xjsessionid=1",              // an extra character in front of the name makes it another parameter
		"https://a.com/%3Bjsessionid%3DAAA",          // an encoded semicolon is an ordinary character
		"https://a.com/dir;p=1/file;jsessionidx=2",   // an extra character after the name
		"not a url",
		"",
	}
	for _, in := range keep {
		if got := stripSessionTokens(in); got != in {
			t.Errorf("stripSessionTokens(%q) = %q, must be returned unchanged", in, got)
		}
	}
}

// The archives store many copies of one and the same page carrying all sorts of session IDs; after
// the merge only one endpoint should be left.
func TestAbsorbPassiveCollapsesSessionVariants(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	var raw []string
	for i := 0; i < 200; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/shop/list;jsessionid=%032X?cat=1", i*7919))
		raw = append(raw, fmt.Sprintf("https://example.com/(S(%024x))/cart.aspx", i*104729))
	}
	seeds, st := c.AbsorbPassive(raw)
	if st.Distinct != 2 {
		t.Errorf("two pages each stored as 200 variants with different tokens should merge into 2 endpoints, got %d", st.Distinct)
	}
	for _, s := range seeds {
		if strings.Contains(s, "jsessionid") || strings.Contains(s, "/(S(") {
			t.Errorf("there should be no session token in a seed: %s", s)
		}
	}
}

// control: the output of normalizeURL is byte for byte the same as the implementation "before the
// session-token change" -- whether or not the URL carries a token.
// The token takes part in the dedup key (sessionKey) only; it must not rewrite any URL that is to
// be fetched or registered. Stripping tokens is reserved for archive URLs.
func TestNormalizeURLUnchangedForEveryInput(t *testing.T) {
	// old is a verbatim copy of normalizeURL from before the change.
	old := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		u.Fragment = ""
		if u.Path == "" {
			u.Path = "/"
		}
		if (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
			u.Host = u.Hostname()
		}
		return u.String()
	}
	corpus := append(c2TokenlessCorpus(), c2TokenisedCorpus()...)
	for _, in := range corpus {
		if got, want := normalizeURL(in), old(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, before the change it was %q", in, got, want)
		}
	}
	for _, in := range c2TokenlessCorpus() {
		if got := stripSessionTokens(in); got != in {
			t.Errorf("stripSessionTokens changed the token-free URL %q -> %q", in, got)
		}
		if got := sessionKey(in); got != in {
			t.Errorf("sessionKey changed the token-free URL %q -> %q", in, got)
		}
	}
	t.Logf("control over %d URLs", len(corpus))
}

// c2TokenisedCorpus builds a batch of URLs carrying session tokens (path parameters, ASP.NET
// cookieless segments, and the confusing forms where the token turns up in the query string and in
// the fragment).
func c2TokenisedCorpus() []string {
	hosts := []string{"a.com", "a.com:80", "www.a.com:8443"}
	paths := []string{
		"/list;jsessionid=8F3A9C", "/a;JSESSIONID=X/b/c", "/;jsessionid=X", "/x;phpsessid=abc",
		"/x;CFID=1;CFTOKEN=2", "/a;foo=bar;jsessionid=X", "/(S(lit3py55t21z5v55vlm25s55))/a.aspx",
		"/app/(A(AbCd_1-2))/a.aspx", "/(X(1)S(abc))/a.aspx", "/(S(abc))/",
	}
	queries := []string{"", "?q=1", "?a=1;jsessionid=zz&b=2"}
	frags := []string{"", "#top"}
	var out []string
	for _, h := range hosts {
		for _, p := range paths {
			for _, q := range queries {
				for _, f := range frags {
					out = append(out, "https://"+h+p+q+f)
				}
			}
		}
	}
	return out
}

// The hot path: collect has to compute a key once for every link, takeParam once for every
// parameter.
// Almost no URL has a token, and in that case the original string must be returned directly -- no
// regex, no allocation.
func TestSessionKeyDoesNotAllocateForTokenlessURLs(t *testing.T) {
	for _, u := range []string{
		"https://a.com/news/12345.html?id=7&page=2",
		"https://a.com/wiki/Foo_(bar)",
		"https://a.com/x?redirect=/y;jsessionid=zzz", // the token is in the query string, which is none of its business
		"/a/b/c",
	} {
		if n := testing.AllocsPerRun(50, func() { _ = sessionKey(u) }); n != 0 {
			t.Errorf("sessionKey(%q) allocated %v times, want 0", u, n)
		}
	}
}

// TestSessionKey gives, one by one, the variants whose "value gets wiped out" and the variants that
// must be returned unchanged.
//
// The two properties of the key are the foundation of the whole dedup:
//  1. two URLs that differ in the token value and are otherwise the same have the same key (the
//     token variants of one and the same page count as one);
//  2. a variant with a token and a variant without one have different keys (a request without a
//     token has no session, so it cannot stand in for one with a token).
func TestSessionKey(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.com/list;jsessionid=8F3A9C":               "https://a.com/list;jsessionid=",
		"https://a.com/list;JSESSIONID=8F3A9C?q=1":           "https://a.com/list;JSESSIONID=?q=1",
		"https://a.com/a;jsessionid=X/b/c":                   "https://a.com/a;jsessionid=/b/c",
		"https://a.com/a;foo=bar;jsessionid=X":               "https://a.com/a;foo=bar;jsessionid=",
		"https://a.com/x;CFID=1;CFTOKEN=2":                   "https://a.com/x;CFID=;CFTOKEN=",
		"https://a.com/a;jsessionid=X#frag":                  "https://a.com/a;jsessionid=#frag",
		"https://a.com/(S(lit3py55t21z5v55vlm25s55))/a.aspx": "https://a.com/(S())/a.aspx",
		"https://a.com/app/(A(AbCd_1-2))/a.aspx?x=1":         "https://a.com/app/(S())/a.aspx?x=1",
		"https://a.com/(X(1)S(abc))/a.aspx":                  "https://a.com/(S())/a.aspx",
		"/x;jsessionid=X":                                    "/x;jsessionid=",
	} {
		if got := sessionKey(in); got != want {
			t.Errorf("sessionKey(%q) = %q, want %q", in, got, want)
		}
	}

	// property 1: swap the token, the key does not change
	for _, pair := range [][2]string{
		{"https://a.com/list;jsessionid=AAA?q=1", "https://a.com/list;jsessionid=BBBBBB?q=1"},
		{"https://a.com/(S(aaa))/x.aspx", "https://a.com/(S(bbb))/x.aspx"},
		{"https://a.com/(S(aaa))/x.aspx", "https://a.com/(A(bbb))/x.aspx"},
	} {
		if sessionKey(pair[0]) != sessionKey(pair[1]) {
			t.Errorf("variants with different tokens should have the same key: %q vs %q", pair[0], pair[1])
		}
	}
	// property 2: with a token and without one, the keys differ; pages that differ outside the token have different keys too
	for _, pair := range [][2]string{
		{"https://a.com/list;jsessionid=AAA", "https://a.com/list"},
		{"https://a.com/(S(aaa))/x.aspx", "https://a.com/x.aspx"},
		{"https://a.com/list;jsessionid=AAA", "https://a.com/other;jsessionid=AAA"},
		{"https://a.com/list;jsessionid=AAA?p=1", "https://a.com/list;jsessionid=AAA?p=2"},
	} {
		if sessionKey(pair[0]) == sessionKey(pair[1]) {
			t.Errorf("these should not be folded into one key: %q vs %q", pair[0], pair[1])
		}
	}

	// Not a single byte of the ones below may change (the same batch as stripSessionTokens's keep list).
	for _, in := range []string{
		"https://a.com/", "https://a.com/list?q=1&page=2", "https://a.com/a;b=c", "https://a.com/a;v=1;lang=en/b",
		"https://a.com/a;matrix=jsessionid", "https://a.com/sessionid=1",
		"https://a.com/x?a=1;jsessionid=zzz&b=2", "https://a.com/x?redirect=/y;jsessionid=zzz",
		"https://a.com/x#a;jsessionid=zzz", "https://a.com/wiki/Foo_(bar)", "https://a.com/a/(b)/c",
		"https://a.com/(s(abc))/x", "https://a.com/(Y(abc))/x", "https://a.com/a;jsess=1",
		"https://a.com/a;xjsessionid=1", "https://a.com/%3Bjsessionid%3DAAA", "not a url", "",
		"https://a.com/list;jsessionid=", // the value was empty to begin with: already in the form of a key
	} {
		if got := sessionKey(in); got != in {
			t.Errorf("sessionKey(%q) = %q, must be returned unchanged", in, got)
		}
	}
}

// c2TokenlessCorpus builds a batch of URLs of all different shapes, none of which contains a
// session token.
func c2TokenlessCorpus() []string {
	hosts := []string{"a.com", "www.a.com:8080", "a.com:80", "a.com:443", "[::1]:9000", "u:p@a.com", "x.a.com."}
	paths := []string{
		"", "/", "/index.html", "/a/b/c", "/a;b=c", "/a;v=1;lang=en/b", "/wiki/Foo_(bar)", "/a/(b)/c",
		"/x/(s(abc))/y", "/news/2026-09-05", "/p/12345.html", "/c/AbCd1234EfGh", "/%E4%B8%AD%E6%96%87/x",
		"/a%3Bb", "/a/./b/../c", "//double//slash", "/a;", "/;", "/(", "/()", "/(S)", "/(S()", "/sessionid/1",
		"/jsessionid", "/a/jsessionid=1", "/dir;name=jsessionid",
	}
	queries := []string{"", "?", "?a=1", "?a=1&b=2", "?a=1;b=2", "?next=/x;jsessionid=zz&y=1", "?q=(S(1))"}
	frags := []string{"", "#top", "#/route;jsessionid=zz"}
	var out []string
	for _, h := range hosts {
		for _, p := range paths {
			for _, q := range queries {
				for _, f := range frags {
					out = append(out, "https://"+h+p+q+f)
				}
			}
		}
	}
	return out
}

// c2EachRealArchive calls fn once for every URL list exported from a real site's archive.
//
// The corpus is tens of thousands of URLs exported from real site archives and is not distributed
// with the repository: point RSCAN_REAL_URLS at the directory holding the *.txt files (one per
// line); without it the test is skipped.
// Lines in the directory that are not URLs (logs and the like) are ignored.
func c2EachRealArchive(t *testing.T, fn func(name string, urls []string)) {
	t.Helper()
	dir := os.Getenv("RSCAN_REAL_URLS")
	if dir == "" {
		t.Skip("RSCAN_REAL_URLS was not given, skipping")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	if len(files) == 0 {
		t.Skipf("no *.txt under %s", dir)
	}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		var urls []string
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "//") {
				urls = append(urls, line)
			}
		}
		fh.Close()
		if len(urls) > 0 {
			fn(filepath.Base(f), urls)
		}
	}
}

// Not one URL in the real archives is changed by stripSessionTokens, and the dedup key sessionKey
// is exactly the same as the URL itself -- which is to say that for a site without tokens, "dedup
// by key" and "dedup by URL" are equivalent one by one.
func TestSessionTokenNoChangeOnRealArchives(t *testing.T) {
	total, changed, keyDiff := 0, 0, 0
	c2EachRealArchive(t, func(name string, urls []string) {
		for _, line := range urls {
			total++
			if got := stripSessionTokens(line); got != line {
				changed++
				if changed <= 10 {
					t.Logf("changed: %s -> %s", line, got)
				}
			}
			if got := sessionKey(line); got != line {
				keyDiff++
				if keyDiff <= 10 {
					t.Logf("the key differs from the URL: %s -> %s", line, got)
				}
			}
		}
	})
	t.Logf("real archives: %d URLs, %d changed, %d with a different key", total, changed, keyDiff)
	if changed != 0 || keyDiff != 0 {
		t.Errorf("%d real URLs were changed by stripSessionTokens, %d have a key that differs from the URL, want 0 for both", changed, keyDiff)
	}
}
