package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// End-to-end verification of the three new pathways.
//
// A unit test can only prove that the regex recognises those shapes, it cannot prove that the
// crawler really puts those shapes to use -- this project has been burned on exactly that: the
// per-host archive query was written and tested, yet it was wired to the wrong data source and
// never ran at all during a wildcard scan. So what is wanted here is "does the chain connect",
// not "is the regex right".
//
// Not one link on the practice target points at these five URLs, they can only be read out of
// the places below:
//
//	/hidden/csp-report   the report-uri of the CSP
//	/hidden/link-next    the Link response header
//	/hidden/from-json    the response body of a JSON API
//	/hidden/next-data    the JSON-escaped initial state inside the page
//	/hidden/abs-form     an API written as an absolute URL in an inline script
func reconTestApp(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var origin string

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; report-uri /hidden/csp-report?src=policy")
		w.Header().Set("Link", "</hidden/link-next?page=2>; rel=next")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// the backslash is assembled from its character code, so no layer's escaping is relied on
		bs := string(rune(92))
		fmt.Fprintf(w, `<!doctype html><html><body>
<a href="/api/feed">API</a>
<script type="application/json" id="__NEXT_DATA__">
{"props":{"pageProps":{"more":"`+bs+`/hidden`+bs+`/next-data?tab=1"}}}
</script>
<script>
  var api = "%s/hidden/abs-form?ref=inline";
</script>
</body></html>`, origin)
	})

	mux.HandleFunc("/api/feed", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		bs := string(rune(92))
		fmt.Fprint(w, `{"next":"`+bs+`/hidden`+bs+`/from-json?cursor=2`+bs+`u0026size=20"}`)
	})

	// these five URLs exist, but no link at all points at them
	for _, p := range []string{
		"/hidden/csp-report", "/hidden/link-next", "/hidden/from-json",
		"/hidden/next-data", "/hidden/abs-form",
	} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>arrived</body></html>")
		})
	}

	srv := httptest.NewServer(mux)
	origin = srv.URL
	t.Cleanup(srv.Close)
	return srv
}

func runReconCrawler(t *testing.T, srv *httptest.Server) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c
}

func TestReconReachesLinklessEndpoints(t *testing.T) {
	srv := reconTestApp(t)
	c := runReconCrawler(t, srv)

	seen := strings.Join(c.Pages(), "\n")
	for _, tc := range []struct{ path, from string }{
		{"/hidden/csp-report", "the report-uri of the CSP"},
		{"/hidden/link-next", "the Link response header"},
		{"/hidden/from-json", "the response body of a JSON API"},
		{"/hidden/next-data", "the JSON-escaped initial state inside the page"},
		{"/hidden/abs-form", "the absolute URL in an inline script"},
	} {
		if !strings.Contains(seen, tc.path) {
			t.Errorf("never reached %s -- the %s pathway is broken", tc.path, tc.from)
		}
	}
}

// The parameters on these URLs must become injection points too, merely reaching the page is
// not enough.
func TestReconRegistersParamsFromNewSources(t *testing.T) {
	srv := reconTestApp(t)
	c := runReconCrawler(t, srv)

	got := map[string]bool{}
	for _, p := range c.Points() {
		got[p.Name] = true
	}
	// size comes from the second parameter behind an escaped & -- without un-escaping it does not exist at all
	for _, name := range []string{"src", "page", "cursor", "size", "tab", "ref"} {
		if !got[name] {
			t.Errorf("parameter %s was not registered as an injection point, got %v", name, keysOfMap(got))
		}
	}
}

func keysOfMap(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// End-to-end verification of these two pathways: error pages and redirects.
//
//	/hidden/from-404  written only inside a 404 page
//	/login?returnUrl  appears only on the URL after the 302
func errorPageApp(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>
<a href="/gone">a page that is gone</a>
<a href="/go-away">a page that redirects</a>
</body></html>`)
	})

	// the 404 page of a traditional site often carries the site search, and the search box is exactly where Reflected XSS turns up most easily
	mux.HandleFunc("/gone", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `<html><body><h1>404</h1>
<a href="/hidden/from-404?e=1">try this</a>
<form action="/search" method="get"><input name="kw"></form>
</body></html>`)
	})

	// the server sends a not-logged-in visit to the login page, carrying the redirect target back in the URL
	mux.HandleFunc("/go-away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login?returnUrl=%2Fgo-away&sso=1", http.StatusFound)
	})

	for _, p := range []string{"/login", "/hidden/from-404", "/search"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>arrived</body></html>")
		})
	}

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestErrorPagesAreStillParsed(t *testing.T) {
	c := runReconCrawler(t, errorPageApp(t))
	seen := strings.Join(c.Pages(), "\n")
	if !strings.Contains(seen, "/hidden/from-404") {
		t.Errorf("the link inside the 404 page was not followed -- the 404 shell of a single-page app and the 404 search box of a traditional site would both be missed wholesale")
	}
	if !strings.Contains(seen, "/search") {
		t.Errorf("the search form on the 404 page was not followed")
	}
}

func TestRedirectTargetParamsAreRegistered(t *testing.T) {
	c := runReconCrawler(t, errorPageApp(t))
	got := map[string]bool{}
	for _, p := range c.Points() {
		got[p.Name] = true
	}
	for _, name := range []string{"returnUrl", "sso"} {
		if !got[name] {
			t.Errorf("parameter %s, which only grew out of the redirect, was not registered, got %v", name, keysOfMap(got))
		}
	}
	// the parameters carried by the form and the link on the 404 page must be registered just the same
	for _, name := range []string{"e", "kw"} {
		if !got[name] {
			t.Errorf("parameter %s on the 404 page was not registered, got %v", name, keysOfMap(got))
		}
	}
}

// Wildcard entries in robots.txt must be followed too.
//
// A site writing Disallow: /admin/* is saying out loud that this directory exists.
// The part in front of the asterisk is a genuine path, and following it is a different matter
// from guessing paths.
func TestRobotsWildcardEntries(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"/admin/*", "/admin/"},
		{"/export/*.csv", "/export/"},
		{"/private$", "/private"},
		{"/search?q=*", "/search?q="},
		{"  /spaced/  ", "/spaced/"},
		{"/*", ""},
		{"/", ""},
		{"*", ""},
		{"", ""},
		{"$", ""},
	} {
		if got := robotsPath(c.in); got != c.want {
			t.Errorf("robotsPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
