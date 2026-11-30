package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Raw text containers: noframes / noembed / iframe fallback content / iframe srcdoc.
//
// x/net/html keeps the content of the first three as plain text (the same as noscript), so not a
// single a / form inside them ever becomes a node; a srcdoc is a whole embedded HTML document packed
// into an attribute. The entire frameless navigation of an old-style frameset site hides inside
// noframes. This reuses noscript's re-parse (noscriptDoc, the same nesting depth cap), at most
// maxRawTextDocs segments per page, 64 KB per segment.

func TestRawTextContainersAreParsed(t *testing.T) {
	// a frameset page has no body (a frameset that appears after body content is dropped by the parser), so it becomes a document of its own
	frames := `<html><frameset><frame src="/nav.html"><noframes><a href="/noframes/link">x</a></noframes></frameset></html>`
	info0 := Extract(mustURLC2(t, "https://ex.com/"), []byte(frames))
	for _, want := range []string{"https://ex.com/nav.html", "https://ex.com/noframes/link"} {
		if !hasLink(info0.Links, want) {
			t.Errorf("frameset page missing %s, Links=%v", want, info0.Links)
		}
	}
	body := `<html><body>
<noembed><a href="/noembed/link">x</a></noembed>
<iframe src="/fr"><a href="/iframe/fallback">x</a></iframe>
<iframe srcdoc="&lt;a href='/sd/link?x=1'&gt;x&lt;/a&gt;&lt;form action='/sd/form'&gt;&lt;input name=sdf&gt;&lt;/form&gt;"></iframe>
</body></html>`
	info := Extract(mustURLC2(t, "https://ex.com/"), []byte(body))
	for _, want := range []string{
		"https://ex.com/noembed/link", "https://ex.com/fr",
		"https://ex.com/iframe/fallback", "https://ex.com/sd/link?x=1",
	} {
		if !hasLink(info.Links, want) {
			t.Errorf("missing %s, Links=%v", want, info.Links)
		}
	}
	found := false
	for _, f := range info.Forms {
		if f.Action == "https://ex.com/sd/form" {
			if _, ok := f.Fields["sdf"]; ok {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("the form /sd/form(sdf) inside srcdoc was lost: %d forms", len(info.Forms))
	}
}

// control: the fallback content is one line of plain text (the vast majority of pages), it produces nothing extra; an ordinary noscript works as before; a srcdoc without '<' is not parsed.
func TestRawTextContainersPlainFallbackAddsNothing(t *testing.T) {
	body := `<html><body>
<iframe src="/fr">your browser does not support iframe</iframe>
<iframe srcdoc="just some text, not markup"></iframe>
<noembed>please install the plugin href=/not/a/link</noembed>
<noscript><a href="/ns/link">n</a></noscript>
</body></html>`
	links := linksOf(t, "https://ex.com/", body)
	want := []string{"https://ex.com/fr", "https://ex.com/ns/link"}
	if strings.Join(links, " ") != strings.Join(want, " ") {
		t.Errorf("Links=%v, want %v", links, want)
	}
}

// Caps: at most maxRawTextDocs segments per page; at most 64 KB per segment; nesting (a srcdoc inside another srcdoc) is limited by noscriptDepthCap.
func TestRawTextContainersAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 24; i++ { // literal 24 = 3 times the per-page cap of 8, deliberately not referencing the constant: this case must fail when the constant is raised
		fmt.Fprintf(&b, `<noframes><a href="/nf/%s">x</a></noframes>`, daName(i))
	}
	b.WriteString("</body></html>")
	links := linksOf(t, "https://ex.com/", b.String())
	if len(links) != 8 {
		t.Errorf("at most 8 segments are re-parsed per page, got %d links", len(links))
	}

	big := `<a href="/big/link">x</a>` + strings.Repeat(" ", maxRawTextDocBytes)
	links = linksOf(t, "https://ex.com/", "<html><body><noframes>"+big+"</noframes></body></html>")
	if len(links) != 0 {
		t.Errorf("a segment over %d bytes should not be parsed: %v", maxRawTextDocBytes, links)
	}
	ok := `<a href="/small/link">x</a>` + strings.Repeat(" ", 1000)
	links = linksOf(t, "https://ex.com/", "<html><body><noframes>"+ok+"</noframes></body></html>")
	if len(links) != 1 {
		t.Errorf("a segment under the cap should be parsed as usual: %v", links)
	}

	// nesting: srcdoc inside srcdoc inside srcdoc ... up to noscriptDepthCap, never infinite recursion
	inner := `<a href="/deep/leaf">x</a>`
	for i := 0; i < 6; i++ {
		inner = fmt.Sprintf(`<a href="/deep/l%d">x</a><iframe srcdoc="%s"></iframe>`, i, strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;").Replace(inner))
	}
	links = linksOf(t, "https://ex.com/", "<html><body>"+inner+"</body></html>")
	if len(links) == 0 || len(links) > noscriptDepthCap+1 {
		t.Errorf("srcdoc nesting should stop at the depth cap (at most %d levels): got %d links %v", noscriptDepthCap+1, len(links), links)
	}
}

// Crawl layer: links inside noframes really are requested (the frameless navigation of old frameset sites).
func TestNoframesLinksAreCrawled(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><frameset cols="20%,80%"><frame src="/menu"><noframes><body><a href="/noframes/page?id=1">x</a></body></noframes></frameset></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(paths, " "), "/noframes/page") {
		t.Errorf("links inside noframes should be requested, got %v", paths)
	}
}
