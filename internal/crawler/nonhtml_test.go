package crawler

import (
	"strings"
	"testing"
)

// URLs inside a JSON API response.
//
// This is the whole block that used to be thrown away: the crawler queued the API, sent the request, got the response back,
// and then dropped it outright because the Content-Type was not HTML.
func TestJSONBodyYieldsURLs(t *testing.T) {
	body := `{"items":[{"id":7,"detail":"/article/view?id=7&from=list"}],
		"next":"/api/v2/articles?page=2&size=20",
		"profile":"https://user.example.net/u/profile?uid=7"}`
	paths, endpoints := MineNonHTMLText(body)
	if !hasStr(paths, "/api/v2/articles?page=2&size=20") {
		t.Errorf("the next-page URL was not read out: %v", paths)
	}
	if !hasStr(paths, "https://user.example.net/u/profile?uid=7") {
		t.Errorf("the cross-host URL was not read out: %v", paths)
	}
	if e := findEndpoint(endpoints, "/article/view"); e == nil || !hasStr(e.Params, "id") {
		t.Errorf("the endpoint and its parameters were not read out: %v", pathsOf(endpoints))
	}
}

// A JSON serialiser escapes the slashes. Without restoring them not one URL regex matches --
// it is not that less is mined, it is that the whole block is invisible.
func TestJSONEscapedSlashesAreRestored(t *testing.T) {
	// build the backslash from a character code, so it depends on no layer's escaping
	bs := string(rune(92))
	body := `{"url":"https:` + bs + `/` + bs + `/api.example.net` + bs + `/v1` + bs + `/search?q=a"}`
	paths, endpoints := MineNonHTMLText(body)
	if !hasStr(paths, "https://api.example.net/v1/search?q=a") {
		t.Errorf("the escaped slashes were not restored: %v", paths)
	}
	if e := findEndpoint(endpoints, "https://api.example.net/v1/search"); e == nil {
		t.Errorf("the endpoint was not read out: %v", pathsOf(endpoints))
	}
}

// Go's encoding/json turns & into & by default.
// Without restoring it, every parameter on a URL but the first is invisible.
func TestJSONUnicodeAmpIsRestored(t *testing.T) {
	bs := string(rune(92))
	body := `{"link":"/search?q=x` + bs + `u0026lang=zh` + bs + `u0026page=3"}`
	_, endpoints := MineNonHTMLText(body)
	e := findEndpoint(endpoints, "/search")
	if e == nil {
		t.Fatalf("the endpoint was not read out: %v", pathsOf(endpoints))
	}
	for _, want := range []string{"q", "lang", "page"} {
		if !hasStr(e.Params, want) {
			t.Errorf("parameter %s was not read out, got %v", want, e.Params)
		}
	}
}

// Only text-like responses are mined. Scanning an image or a font as text only burns CPU for nothing.
func TestOnlyTextLikeBodiesAreMined(t *testing.T) {
	for _, ct := range []string{
		"application/json", "application/json; charset=utf-8",
		"text/javascript", "application/javascript", "text/plain",
	} {
		if !minableBody(ct) {
			t.Errorf("%s should be mined", ct)
		}
	}
	for _, ct := range []string{
		"image/png", "font/woff2", "application/zip",
		"application/octet-stream", "video/mp4",
	} {
		if minableBody(ct) {
			t.Errorf("%s should not be mined", ct)
		}
	}
}

// An oversized response is only read for its first stretch. The useful URLs are basically all near the front,
// and the back half of the list is the same template over again.
func TestHugeBodyIsTruncated(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"head":"/api/first?a=1",`)
	b.WriteString(`"pad":"`)
	b.WriteString(strings.Repeat("x", maxNonHTMLMineBytes+1000))
	b.WriteString(`","tail":"/api/last?z=9"}`)
	paths, _ := MineNonHTMLText(b.String())
	if !hasStr(paths, "/api/first?a=1") {
		t.Errorf("the URL near the front should have been read: %v", paths)
	}
	if hasStr(paths, "/api/last?z=9") {
		t.Errorf("the part beyond the cap should not have been scanned")
	}
}

func TestNonHTMLEmptyIsSafe(t *testing.T) {
	if p, e := MineNonHTMLText(""); len(p) != 0 || len(e) != 0 {
		t.Errorf("empty input should return empty")
	}
}

// The initial state stuffed into the page is JSON-escaped.
//
// Next.js's __NEXT_DATA__ and Nuxt's __NUXT__ hold a complete set of API URLs,
// and without restoring the escaping not one of them matches -- it is not that less is mined, it is that the whole block is invisible.
func TestNextDataBlobIsUnescaped(t *testing.T) {
	bs := string(rune(92))
	blob := `{"props":{"api":"` + bs + `/api` + bs + `/v3` + bs + `/feed?cursor=0"}}`
	got := unescapeIfJSON(blob)
	if !strings.Contains(got, "/api/v3/feed?cursor=0") {
		t.Errorf("the JSON escaping was not restored: %s", got)
	}
	if !hasStr(MinePaths(got), "/api/v3/feed?cursor=0") {
		t.Errorf("the URL still cannot be mined after restoring")
	}
}

// Real JS must not be touched.
//
// The regex literal /https:\/\// is everywhere in minified output, and replacing it across the board would break the code --
// that trades one new capability for a whole swathe of existing ones. Only content starting with { or [ is accepted.
func TestRealJSIsNotRewritten(t *testing.T) {
	bs := string(rune(92))
	js := `var re = /^https:` + bs + `/` + bs + `//; go("/real/path?x=1");`
	if got := unescapeIfJSON(js); got != js {
		t.Errorf("ordinary JS was rewritten:\noriginal %s\nafter %s", js, got)
	}
}
