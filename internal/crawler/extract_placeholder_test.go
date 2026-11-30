package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Unrendered template placeholders: href="/item/{{id}}?q={{term}}", href="${link}", href="undefined",
// href="[object Object]". They resolve to /undefined or /item/%7B%7Bid%7D%7D, requesting them only
// gets a 404, and on top of that a pile of path injection points gets registered on junk paths
// (measured: 8 of them, path:append / seg0..seg2 / query:q). None of these is a URL.

func TestPlaceholderHrefsAreNotCrawled(t *testing.T) {
	body := `<html><body>
<a href="/item/{{id}}?q={{term}}">a</a>
<a href="${link}">b</a>
<a href="undefined">c</a>
<a href="[object Object]">d</a>
<a href="null">e</a>
<a href=" NaN ">f</a>
<a href="<%= url %>">g</a>
<a href="/x/%7B%7Bid%7D%7D">h</a>
<a href="/list?a=1&b={{b}}">i</a>
<a href="Undefined">j</a>
<div data-url="/data/{{id}}"></div>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/", body) {
		t.Errorf("a placeholder is not a URL, it should not be accepted: %s", l)
	}
}

// control: things that look alike but are real URLs are unaffected (paths that contain these words,
// query values, ordinary curly braces).
func TestPlaceholderFilterKeepsRealLinks(t *testing.T) {
	body := `<html><body>
<a href="/undefined-page">a</a>
<a href="/null/ok">b</a>
<a href="/a?x=undefined">c</a>
<a href="/nan.html">d</a>
<a href="/dollar$sign?x=1">e</a>
<a href="/brace?x={">f</a>
<a href="/obj?x=[object">g</a>
<a href="/lt?x=1%3C2">h</a>
</body></html>`
	links := linksOf(t, "https://ex.com/", body)
	want := []string{
		"https://ex.com/undefined-page", "https://ex.com/null/ok", "https://ex.com/a?x=undefined", "https://ex.com/nan.html",
		"https://ex.com/dollar$sign?x=1", "https://ex.com/brace?x={", "https://ex.com/obj?x=[object", "https://ex.com/lt?x=1%3C2",
	}
	for _, w := range want {
		if !hasLink(links, w) {
			t.Errorf("a real URL was hit by mistake: missing %s, Links=%v", w, links)
		}
	}
}

// The filter lives only in the link criterion (accept) of Extract, it does not reach the shared
// resolve: the behaviour of form action / script src does not change.
func TestPlaceholderFilterDoesNotTouchResolve(t *testing.T) {
	base := mustURLC2(t, "https://ex.com/")
	if got := resolve(base, "undefined"); got != "https://ex.com/undefined" {
		t.Errorf("resolve should not be changed by the placeholder filter: %q", got)
	}
	info := Extract(base, []byte(`<html><body><form action="/f/{{id}}" method=post><input name=q></form></body></html>`))
	if len(info.Forms) != 1 || !strings.Contains(info.Forms[0].Action, "/f/") {
		t.Errorf("the criterion for form action does not change: %+v", info.Forms)
	}
}

// Crawl layer: not a single request should be sent for these junk hrefs.
func TestPlaceholderHrefsSendNoRequests(t *testing.T) {
	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body><a href="/tpl/{{id}}?q={{term}}">a</a><a href="undefined">b</a><a href="${x}">c</a><a href="[object Object]">d</a><a href="/real?x=1">e</a></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c := c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	for _, u := range uris {
		if strings.Contains(u, "tpl") || strings.Contains(u, "undefined") || strings.Contains(u, "%7B") || strings.Contains(u, "{") || strings.Contains(u, "object") {
			t.Errorf("a placeholder href should send no request: %s", u)
		}
	}
	for _, p := range c.Points() {
		if strings.Contains(p.Base.URL, "tpl") || strings.Contains(p.Base.URL, "undefined") {
			t.Errorf("no injection point should be registered on a junk path: %s %s:%s", p.Base.URL, p.Location, p.Name)
		}
	}
	if !strings.Contains(strings.Join(uris, " "), "/real?x=1") {
		t.Errorf("the real link /real?x=1 should be requested as usual: %v", uris)
	}
}
