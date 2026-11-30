package crawler

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// Custom URL attributes (ajaxurl, loadurl, _src ...) are a newly collected
// source. A URL whose value carries an action verb is not collected, even when
// IsDangerous's 13 English keywords do not recognise it (clear2, close2,
// disable3 ...).
func TestCustomURLAttrValuesWithVerbsAreNotCollected(t *testing.T) {
	body := `<html><body>
<div ajaxurl="/cart/clear2?x=1"></div>
<div loadurl="/account/close2?id=1"></div>
<iframe _src="/panel/disable3?id=1"></iframe>
<div _url="/panel/disable4?id=1"></div>
<div geturl="/ops/rm-all"></div>
<div ajaxurl="/api/search?q=1"></div>
<div loadurl="/items/list-more"></div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, bad := range []string{"/cart/clear2", "/account/close2", "/panel/disable3", "/panel/disable4", "/ops/rm-all"} {
		for _, l := range links {
			if strings.Contains(l, bad) {
				t.Errorf("a custom-attribute URL whose value carries an action verb should not be collected: %s", l)
			}
		}
	}
	// control: harmless API URLs are still collected.
	for _, want := range []string{"https://a.com/api/search?q=1", "https://a.com/items/list-more"} {
		if !hasLink(links, want) {
			t.Errorf("a harmless custom-attribute URL should still be collected: %s, got %v", want, links)
		}
	}
}

func TestCustomValueHasVerbTable(t *testing.T) {
	for v, want := range map[string]bool{
		"/cart/clear2?x=1": true, "/account/close2": true, "/panel/disable3": true, "/a/b/delete": true,
		"/user/follow/9": true, "/ops/rm-all": true, "/clearCart": true, "/api/v1/del.do": true,
		"/api/search": false, "/items/list-more": false, "/page2": false, "/api/closematches": false,
		"/news/closed-captions": false, "/products?q=clear": false,
	} {
		if got := customValueHasVerb(v); got != want {
			t.Errorf("customValueHasVerb(%q) = %v, want %v", v, got, want)
		}
	}
}

// A hostile page: deep nesting left unclosed, followed by several hundred
// thousand pairs of mutually distinct tag names. The leaves table used not to
// delete keys, so it grew linearly with the number of distinct tag names (the
// same problem as the open table).
func TestFallbackLeavesMapIsCleanedUp(t *testing.T) {
	const distinct = 290000
	build := func(unique bool) []byte {
		var b strings.Builder
		b.WriteString("<html><body>")
		b.WriteString(strings.Repeat("<div>", 520)) // more than 512 levels: takes the fallback tree; not closed
		for i := 0; i < distinct; i++ {
			if unique {
				fmt.Fprintf(&b, "<t%06d>x</t%06d>", i, i)
			} else {
				b.WriteString("<tt>x</tt>")
			}
		}
		return []byte(b.String())
	}
	alloc := func(body []byte) uint64 {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		doc, _ := parseBounded(body)
		_ = doc
		runtime.ReadMemStats(&m1)
		return m1.TotalAlloc - m0.TotalAlloc
	}
	same, uniq := alloc(build(false)), alloc(build(true))
	if uniq > same+6<<20 {
		t.Errorf("mutually distinct tag names allocated %.1f MB more (same-name page %.1f MB, distinct-name page %.1f MB), the keys of the leaves table were not cleared",
			float64(uniq-same)/(1<<20), float64(same)/(1<<20), float64(uniq)/(1<<20))
	}
}

// The landing URL lowercases the hostname only; the case of the path, the query
// and the fragment must be preserved exactly as it is -- a case-sensitive server
// (/Page.aspx?ID=Abc on Linux) relies on this to find the page at all.
func TestRedirectLandingFoldsOnlyTheHostCase(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/Page?Id=Abc", port), 302)
		case "/Page":
			fmt.Fprint(w, `<html><body><a href="/Other?X=Y">o</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	want := "http://localhost:" + port + "/Page?Id=Abc"
	found := false
	for _, p := range c.Pages() {
		if p == want {
			found = true
		}
		if strings.Contains(p, "LOCALHOST") || strings.Contains(p, "/page?id=abc") {
			t.Errorf("the host in the page URL should be lowercase while the path and query stay as they are, got %s", p)
		}
	}
	if !found {
		t.Errorf("the landing page should be registered as %s, got %v", want, c.Pages())
	}
}
