package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// The content type lies: a JSON API is served as text/html by an old back end.
//
// resp.IsHTML() used to look only at the Content-Type, so a response like this went only through
// HTML parsing -- the whole JSON being one text node, with the next-page URL, the detail URL and the
// parameter names inside it all invisible, while mineNonHTML, which reads JSON specifically, was
// never called because "it is HTML". One and the same content yielding two different results, found
// and not found, depending on the Content-Type is the most typical kind of missed detection.

// rcJSONBody is the JSON API output used by the tests: one detail URL (with parameters), one
// next-page URL, and one URL with escaped slashes.
// The escaped one is there specifically to prove that the same mining is used (the unescaping lives
// in MineNonHTMLText) rather than a second copy having been written.
func rcJSONBody() string {
	bs := string(rune(92)) // a backslash, assembled from its character code so it does not depend on any layer's escaping
	return `{"items":[{"detail":"/svc/detail?item_id=7&view_mode=full"}],` +
		`"next":"/svc/list-page-2?cursor=abc",` +
		`"esc":"` + bs + `/svc` + bs + `/escaped-link"}`
}

// rcServeAPI brings up a site: the home page links to /api/feed, and /api/feed serves body with
// contentType.
// Every other path returns a blank page (waiting to be recorded in the request log).
func rcServeAPI(t *testing.T, contentType, body string) (*httptest.Server, *rcHits) {
	t.Helper()
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><body><a href="/api/feed">feed</a></body></html>`)
		case "/api/feed":
			w.Header().Set("Content-Type", contentType)
			fmt.Fprint(w, body)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><body>leaf</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, hl
}

// rcSiteResult is the comparable product of one crawl: which URLs were requested, and which
// injection points were registered.
type rcSiteResult struct {
	hits   []string
	points []string
}

func rcRunAPI(t *testing.T, contentType, body string) rcSiteResult {
	t.Helper()
	srv, hl := rcServeAPI(t, contentType, body)
	c := rcCrawl(t, []string{srv.URL + "/"}, nil)
	hits := hl.all()
	sort.Strings(hits)
	return rcSiteResult{hits: hits, points: rcPointKeys(c, srv.URL)}
}

// Served as text/html and as application/json, one and the same JSON must yield exactly identical findings.
func TestJSONServedAsHTMLIsMinedLikeJSON(t *testing.T) {
	ref := rcRunAPI(t, "application/json", rcJSONBody())
	// The control itself must stand up first: the genuine JSON path read out the next-page URL and the detail URL's parameters
	for _, want := range []string{"/svc/list-page-2?cursor=abc", "/svc/escaped-link"} {
		found := false
		for _, h := range ref.hits {
			if h == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("the control group (application/json) did not even follow up %s, the fixture is broken: %v", want, ref.hits)
		}
	}
	joined := strings.Join(ref.points, "\n")
	for _, name := range []string{"item_id", "view_mode", "cursor"} {
		if !strings.Contains(joined, ":"+name) {
			t.Fatalf("the control group did not register parameter %s: %v", name, ref.points)
		}
	}

	for _, ct := range []string{
		"text/html",
		"text/html; charset=UTF-8",
		"application/xhtml+xml",
	} {
		got := rcRunAPI(t, ct, rcJSONBody())
		if !rcSameStrings(got.hits, ref.hits) {
			t.Errorf("the request set for Content-Type=%q differs from application/json:\n  html: %v\n  json: %v", ct, got.hits, ref.hits)
		}
		if !rcSameStrings(got.points, ref.points) {
			t.Errorf("the injection points for Content-Type=%q differ from application/json:\n  html: %v\n  json: %v", ct, got.points, ref.points)
		}
	}
}

// JSON with a BOM, with leading whitespace, or being an array must be recognised just the same.
func TestJSONServedAsHTMLShapes(t *testing.T) {
	obj := rcJSONBody()
	items := `[{"detail":"/svc/detail?item_id=7&view_mode=full"},{"next":"/svc/list-page-2?cursor=abc"},"/svc/escaped-link"]`
	for name, body := range map[string]string{
		"object":       obj,
		"array":        items,
		"leading-ws":   "\r\n\t  " + obj,
		"bom":          "\xef\xbb\xbf" + obj,
		"bom-then-ws":  "\xef\xbb\xbf\n  " + items,
		"trailing-nl":  obj + "\n",
		"array-inline": " " + items,
	} {
		t.Run(name, func(t *testing.T) {
			srv, hl := rcServeAPI(t, "text/html; charset=UTF-8", body)
			rcCrawl(t, []string{srv.URL + "/"}, nil)
			if !hl.has("/svc/list-page-2?cursor=abc") {
				t.Errorf("the next-page URL in the JSON was not followed up: %v", hl.all())
			}
		})
	}
}

// Control: a genuine HTML page (one that does not start with { or [) is not affected by a single byte.
//
// Text that happens to be JSON-shaped in the body of a page is still only text -- only when the
// first significant character of the whole response body is { or [ does the newly added path
// trigger. This must hold both before and after the change.
func TestHTMLPageWithJSONTextIsNotMined(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			// starts with a doctype; the body holds a piece of JSON-shaped text, and the URL inside it is only text
			fmt.Fprint(w, "<!doctype html>\n<html><body><p>{\"next\":\"/svc/hidden-in-text\"}</p>"+
				`<a href="/svc/real-link">real</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>leaf</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)
	rcCrawl(t, []string{srv.URL + "/"}, nil)

	if hl.has("/svc/hidden-in-text") {
		t.Errorf("JSON-shaped text in the body of an HTML page was mined as an API response: %v", hl.all())
	}
	if !hl.has("/svc/real-link") {
		t.Errorf("an ordinary <a> link was not followed up, the fixture is broken: %v", hl.all())
	}
}

// Control: for every page in the practice target declared as HTML, the response body does not trigger the newly added path.
func TestRealHTMLPagesNeverLookLikeJSON(t *testing.T) {
	c, _, _ := runCrawler(t)
	pages := c.Pages()
	if len(pages) == 0 {
		t.Fatal("not a single page was fetched from the practice target")
	}
	for _, p := range pages {
		resp, err := http.Get(p)
		if err != nil {
			t.Fatalf("fetching %s failed: %v", p, err)
		}
		buf := make([]byte, 4096)
		n, _ := resp.Body.Read(buf)
		resp.Body.Close()
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if !strings.Contains(ct, "html") {
			continue // the JSON APIs in the practice target go down the non-HTML path anyway
		}
		if looksLikeJSONBody(buf[:n]) {
			t.Errorf("%s is an HTML page but was recognised as JSON: %q", p, buf[:n])
		}
	}
}

func TestLooksLikeJSONBody(t *testing.T) {
	yes := []string{
		`{}`, `[]`, `{"a":1}`, `[1,2]`, " \t\r\n{", "\xef\xbb\xbf{", "\xef\xbb\xbf \n[", strings.Repeat(" ", 100) + "{",
	}
	no := []string{
		"", " ", "\n\n", "<html>", "<!doctype html>", "<?xml version=\"1.0\"?>", "<!-- c -->{",
		"var x = {", `"{"`, "hello {", "1", "null", "\xef\xbb\xbf<html>",
		// so much leading whitespace it does not look like API output: look no further
		strings.Repeat(" ", maxJSONSniffBytes+1) + "{",
	}
	for _, s := range yes {
		if !looksLikeJSONBody([]byte(s)) {
			t.Errorf("%q should be recognised as JSON-shaped", s)
		}
	}
	for _, s := range no {
		if looksLikeJSONBody([]byte(s)) {
			t.Errorf("%q should not be recognised as JSON-shaped", s)
		}
	}
}
