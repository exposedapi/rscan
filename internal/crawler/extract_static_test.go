package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// Static assets should not be taken in as pages.
//
// Measured on 24 real pages: of the 2567 links extracted, 171 carried a suffix such as
// .css/.png/.ico/.woff2/.pdf, and another 25 were image-proxy URLs pointed at by <img data-src>.
// Fetching them back reads out nothing at all, yet they take up the request budget and a browser
// render slot just like a page, and a cache buster like ?v=3 even gets registered as an injection
// point. This recognises them by tag and by rel, with no content-type filtering -- a JSON endpoint
// without parameters must stay in Pages().

// Stylesheets, icons, font preloads, lazy-loaded images, pdf/zip/mp4, static paths inside inline
// scripts: not one of them should come out.
//
// Fourth-round change: this used to carry a few more "the path has no static suffix" cases
// (/s/css2?family=, /s/favicon, /s/apple-pre, /s/preload-style?x=1, /s/hero?w=800, /s/clip?id=1)
// and one with a real parameter (/s/pic.PNG?x=1), asserted as not taken in as well --
// but those are dynamic endpoints / URLs with real parameters, before the change (BEFORE) they were
// fetched and their parameters tested too, so dropping them means less coverage
// (proved by the third-round review S6). They moved to extract_staticquery_test.go, asserted there
// as "must be taken in".
// Only the "static suffix and no real parameter (no query string, or a query string that is all
// cache busters)" cases stay here, and still not one of them should come out.
func TestStaticAssetLinksAreNotExtracted(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/s/site.css?v=3">
<link rel="stylesheet" href="/s/site2.css">
<link rel="icon" href="/s/fav.png?ver=2">
<link rel="shortcut icon" href="/s/fav.ico">
<link rel="apple-touch-icon" href="/s/apple.png">
<link rel="apple-touch-icon-precomposed" href="/s/apple-pre.png">
<link rel="mask-icon" href="/s/mask.svg" color="#000">
<link rel="preload" as="font" href="/s/f.woff2" crossorigin>
<link rel="preload" as="style" href="/s/preload-style.css?v=9&t=1690000000">
<link rel="preload" as="image" href="/s/hero.webp?_=17">
<link rel="prefetch" as="video" href="/s/clip.mp4">
</head><body>
<img data-src="/s/lazy.jpg">
<img data-src="/s/img-proxy?url=abc&w=100">
<video data-src="/s/movie?id=9"></video>
<source data-src="/s/src-tag?id=9">
<a href="/s/doc.pdf">p</a><a href="/s/dl.zip">z</a><a href="/s/clip.mp4">v</a>
<a href="/s/pic.PNG?_=1690000000">upper</a>
<script>var i="/s/logo.png";var j="/s/inline.css";var k="/s/real?page=1";</script>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, bad := range []string{
		"site.css", "site2.css", "fav.png", "fav.ico", "apple.png", "apple-pre.png", "mask.svg",
		"f.woff2", "preload-style.css", "hero.webp", "clip.mp4", "lazy.jpg",
		"doc.pdf", "dl.zip", "pic.PNG", "logo.png", "inline.css",
	} {
		for _, l := range links {
			if strings.Contains(l, bad) {
				t.Errorf("the static asset %q should not be treated as a page, yet %s appeared", bad, l)
			}
		}
	}
	// before the change dynamic media endpoints (thumbnail proxies, video URLs with parameters) were
	// fetched and their parameters tested too, so they must still be taken in here:
	// the review measured 25 img.example.com/?url=...&thumbnail=... image-proxy URLs on one real
	// portal home page, and dropping the whole class means less coverage. Only the ones with a static
	// suffix (lazy.jpg) are blocked above.
	for _, want := range []string{
		"https://a.com/s/img-proxy?url=abc&w=100", "https://a.com/s/movie?id=9", "https://a.com/s/src-tag?id=9",
	} {
		if !hasLink(links, want) {
			t.Errorf("the dynamic media endpoint %s would be fetched before the change, it must not be dropped: %v", want, links)
		}
	}
	// a real endpoint in the same inline script is unaffected
	if !hasLink(links, "https://a.com/s/real?page=1") {
		t.Errorf("the real endpoint inside the inline script was lost: %v", links)
	}
}

// Three kinds whose suffix is in staticSuffixes but which are useful once fetched back must be
// kept: .js is mined as text, .svg can be generated dynamically (visited directly, the browser
// executes the script inside it), and a .map holds uncompressed source. JSON/XML endpoints without
// a static suffix must not be touched either.
func TestLiveResourcesKeptDespiteStaticSuffix(t *testing.T) {
	body := `<html><head>
<link rel="modulepreload" href="/s/chunk-abc.js">
<link rel="preload" as="script" href="/s/pre.js">
<link rel="preload" as="fetch" href="/s/pre-fetch?id=1" crossorigin>
<link rel="prefetch" href="/s/next-chunk.js">
<script src="/s/app.js"></script>
</head><body>
<a href="/s/lib.js">l</a>
<a href="/s/chart.svg?title=x">svg</a>
<a href="/s/app.js.map">map</a>
<a href="/s/api/list.json">json</a>
<a href="/s/feed.xml">xml</a>
<script>var a="/s/inline-app.js";var b="/s/dyn.svg?t=1";</script>
</body></html>`
	info := Extract(mustURL(t, "https://a.com/"), []byte(body))
	for _, want := range []string{
		"https://a.com/s/chunk-abc.js", "https://a.com/s/pre.js", "https://a.com/s/pre-fetch?id=1",
		"https://a.com/s/next-chunk.js", "https://a.com/s/lib.js", "https://a.com/s/chart.svg?title=x",
		"https://a.com/s/app.js.map", "https://a.com/s/api/list.json", "https://a.com/s/feed.xml",
		"https://a.com/s/inline-app.js", "https://a.com/s/dyn.svg?t=1",
	} {
		if !hasLink(info.Links, want) {
			t.Errorf("the URL %s should not have been dropped but is gone, got %v", want, info.Links)
		}
	}
	// <script src> travels another route and is unaffected
	if len(info.Scripts.External) != 1 || info.Scripts.External[0] != "https://a.com/s/app.js" {
		t.Errorf("external scripts were touched: %v", info.Scripts.External)
	}
}

// Not one of the genuinely valuable rel values in a <link> may be missing.
//
// hreflang points at a regional subdomain (each one a whole application), canonical/next/prev are
// pagination and canonical URLs, amphtml is another rendering, manifest/search are description
// files, shortlink is a short link.
// dns-prefetch/preconnect are kept too: their href is a host root URL rather than a resource file,
// in a single-host scan the ones pointing at another host are stopped by the scope, while one
// inside the same wildcard range may well be a separate host.
func TestLinkRelsWorthFollowingAreKept(t *testing.T) {
	body := `<html><head>
<link rel="alternate" hreflang="de" href="https://de.a.com/">
<link rel="alternate" type="application/rss+xml" href="/s/feed">
<link rel="canonical" href="/s/canon">
<link rel="amphtml" href="/s/amp">
<link rel="next" href="/s/p2">
<link rel="prev" href="/s/p0">
<link rel="manifest" href="/s/manifest">
<link rel="search" type="application/opensearchdescription+xml" href="/s/os">
<link rel="shortlink" href="/s/short?p=1">
<link rel="preload" as="fetch" href="/s/pl-fetch">
<link rel="preload" as="document" href="/s/pl-doc">
<link rel="preload" href="/s/pl-noas">
<link rel="prefetch" href="/s/pf-noas">
<link rel="dns-prefetch" href="https://api.a.com/">
<link rel="preconnect" href="https://cdn.a.com/">
<link href="/s/norel">
</head><body></body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://de.a.com/", "https://a.com/s/feed", "https://a.com/s/canon", "https://a.com/s/amp",
		"https://a.com/s/p2", "https://a.com/s/p0", "https://a.com/s/manifest", "https://a.com/s/os",
		"https://a.com/s/short?p=1", "https://a.com/s/pl-fetch", "https://a.com/s/pl-doc",
		"https://a.com/s/pl-noas", "https://a.com/s/pf-noas", "https://api.a.com/", "https://cdn.a.com/",
		"https://a.com/s/norel",
	} {
		if !hasLink(links, want) {
			t.Errorf("the rel worth following %s was lost, got %v", want, links)
		}
	}
}

// rel is a space-separated multi-value and case-insensitive; the same goes for as.
func TestLinkRelIsParsedAsTokens(t *testing.T) {
	body := `<html><head>
<link rel="SHORTCUT ICON" href="/s/t1.ico">
<link rel="alternate stylesheet" title="dark" href="/s/t2.css">
<link rel="Stylesheet" href="/s/t3.css">
<link rel="preload" AS="FONT" href="/s/t4.woff2">
<link rel="  prefetch  " as=" image " href="/s/t5.png">
<link rel="alternate" hreflang="fr" href="/s/keep-fr">
<link rel="canonical alternate" href="/s/keep-both">
</head><body></body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, bad := range []string{"/s/t1.ico", "/s/t2.css", "/s/t3.css", "/s/t4.woff2", "/s/t5.png"} {
		for _, l := range links {
			if strings.HasSuffix(l, bad) {
				t.Errorf("the rel/as multi-value or its case was not recognised, %s should not appear", l)
			}
		}
	}
	for _, want := range []string{"https://a.com/s/keep-fr", "https://a.com/s/keep-both"} {
		if !hasLink(links, want) {
			t.Errorf("%s should have been kept but was caught by mistake: %v", want, links)
		}
	}
}

// On media tags: the nine old names (data-src, data-url, data-href ...) are still taken in (a
// dynamic one with parameters is a real endpoint; static images are blocked by the static-suffix
// filter), and only the newly added "name suffix" sources (data-image-url and the like) exclude
// media tags.
func TestMediaTagDataAttrsKeepPreRoundBehaviour(t *testing.T) {
	body := `<html><body>
<img data-src="/s/m1?id=1" data-url="/s/m2?id=1" data-href="/s/m3" data-image-url="/s/m4?id=1">
<picture><source data-src="/s/m5?id=1"><img data-original="/s/m6"></picture>
<video data-src="/s/m7?id=1"><track data-url="/s/m8?id=1"></video>
<audio data-src="/s/m9?id=1"></audio>
<iframe data-src="/s/keep-iframe?id=1"></iframe>
<div data-src="/s/keep-div?id=1" data-search-url="/s/keep-div-search?id=1"></div>
<a href="/s/plain" data-url="/s/keep-a?id=1">x</a>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, l := range links {
		// the new sources (name suffix) are not taken in on media tags; data-original is not in the old list, so it is not taken in either
		for _, bad := range []string{"/s/m4", "/s/m6"} {
			if strings.Contains(l, bad) {
				t.Errorf("%s on a media tag is not in the old list and should not be taken in: %s", bad, l)
			}
		}
	}
	for _, want := range []string{
		"https://a.com/s/m1?id=1", "https://a.com/s/m2?id=1", "https://a.com/s/m3", "https://a.com/s/m5?id=1",
		"https://a.com/s/m7?id=1", "https://a.com/s/m8?id=1", "https://a.com/s/m9?id=1",
		"https://a.com/s/keep-iframe?id=1", "https://a.com/s/keep-div?id=1",
		"https://a.com/s/keep-div-search?id=1", "https://a.com/s/keep-a?id=1", "https://a.com/s/plain",
	} {
		if !hasLink(links, want) {
			t.Errorf("%s on a non-media tag was lost: %v", want, links)
		}
	}
}

// control: blocking static assets must not catch the other sources by mistake. This one page
// covers every link source of Extract, and the output (including the order) must be identical word
// for word to before the change.
func TestExtractOtherSourcesUnchangedByStaticFilter(t *testing.T) {
	body := `<html><head>
<base href="/app/">
<meta http-equiv="refresh" content="5;url=/s/refresh">
<link rel="alternate" hreflang="en" href="https://en.a.com/">
<link rel="canonical" href="/s/canon">
</head><body>
<a href="rel-page?x=1">a</a>
<area href="/s/area">
<iframe src="/s/frame?f=1"></iframe>
<object data="/s/obj.htm"></object>
<embed src="/s/emb.htm">
<div data-href="/s/d-href" data-url="/s/d-url?u=1" data-route="/s/d-route"></div>
<button onclick="location.href='/s/onclick?o=1'">b</button>
<noscript><a href="/s/noscript">n</a></noscript>
<!-- <a href="/s/commented?c=1">old</a> -->
<form action="/s/form-get" method="get"><input name="q"></form>
<script>var u="/s/inline?i=1";</script>
<a href="rel-page?x=1">dup</a>
<a href="mailto:x@y.z">m</a><a href="javascript:void(0)">j</a>
</body></html>`
	info := Extract(mustURL(t, "https://a.com/"), []byte(body))
	want := []string{
		"https://a.com/s/refresh",
		"https://en.a.com/",
		"https://a.com/s/canon",
		"https://a.com/app/rel-page?x=1",
		"https://a.com/s/area",
		"https://a.com/s/frame?f=1",
		"https://a.com/s/obj.htm",
		"https://a.com/s/emb.htm",
		"https://a.com/s/d-href",
		"https://a.com/s/d-url?u=1",
		"https://a.com/s/d-route",
		"https://a.com/s/onclick?o=1",
		"https://a.com/s/noscript",
		"https://a.com/s/commented?c=1",
		"https://a.com/s/inline?i=1",
	}
	if strings.Join(info.Links, "\n") != strings.Join(want, "\n") {
		t.Errorf("link source output changed\ngot: %q\nwant: %q", info.Links, want)
	}
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://a.com/s/form-get" {
		t.Errorf("forms were touched: %v", formActions(info))
	}
}

// Boundaries of inertAssetPath: it looks only at the path, is case-insensitive, a suffix inside the
// query string does not count, and the three kinds that are kept (.js/.svg/.map) never count as an
// inert asset however they are spelled.
func TestInertAssetPathBoundaries(t *testing.T) {
	for _, p := range []string{
		"/a.css", "/a.CSS?v=3", "https://a.com/x/y.png", "/f.woff2", "/d.pdf", "/z.zip",
		"/v.mp4", "/i.ico", "/i.jpeg", "/a.webp",
	} {
		if !inertAssetPath(p) {
			t.Errorf("%s should count as a static asset", p)
		}
	}
	for _, p := range []string{
		"/a.js", "/a.svg", "/a.SVG?x=1", "/a.js.map", "/a.css.map", "/api/x.json", "/",
		"/search?q=/x.png", "/x.png/", "/noext", "https://a.com", "/png", "/a.png.js",
	} {
		if inertAssetPath(p) {
			t.Errorf("%s should not count as a static asset", p)
		}
	}
}

// ---------- end-to-end: a real crawler run ----------

// staticFarm is a practice target whose one page is hung with static assets, recording every request that arrives.
type staticFarm struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits []string
}

func (f *staticFarm) hit(p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.hits {
		if h == p || strings.HasPrefix(h, p+"?") {
			return true
		}
	}
	return false
}

func newStaticFarm(t *testing.T) *staticFarm {
	t.Helper()
	f := &staticFarm{}
	mux := http.NewServeMux()
	html := func(w http.ResponseWriter, s string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(s))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			html(w, "<html><body>ok</body></html>")
			return
		}
		html(w, `<html><head>
<link rel="stylesheet" href="/assets/site.css?v=3">
<link rel="icon" href="/favicon.ico">
<link rel="apple-touch-icon" href="/apple.png">
<link rel="preload" as="font" href="/fonts/f.woff2" crossorigin>
<link rel="modulepreload" href="/chunk.js">
<link rel="alternate" hreflang="de" href="/de/home?lang=de">
<link rel="canonical" href="/canon?ref=1">
<link rel="next" href="/page/2?p=2">
<link rel="amphtml" href="/amp/home?amp=1">
</head><body>
<img data-src="/img/lazy.jpg">
<a href="/doc.pdf">pdf</a><a href="/dl.zip">zip</a>
<a href="/search?q=1">s</a>
<script>var x="/static/logo.png"; var y="/static/x.css"; var z="/api/list?page=1";</script>
</body></html>`)
	})
	ct := func(path, typ, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", typ)
			w.Write([]byte(body))
		})
	}
	ct("/assets/site.css", "text/css", "body{}")
	ct("/favicon.ico", "image/x-icon", "ico")
	ct("/apple.png", "image/png", "png")
	ct("/fonts/f.woff2", "font/woff2", "f")
	ct("/img/lazy.jpg", "image/jpeg", "j")
	ct("/doc.pdf", "application/pdf", "%PDF")
	ct("/dl.zip", "application/zip", "PK")
	ct("/static/logo.png", "image/png", "p")
	ct("/static/x.css", "text/css", "a{}")
	// the module-preload chunk must be kept: fetched back it is mined as text, and it holds an endpoint that appears only here
	ct("/chunk.js", "application/javascript", `fetch("/api/from-chunk?cq=1")`)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits = append(f.hits, r.URL.RequestURI())
		f.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func crawlStaticFarm(t *testing.T, srv *httptest.Server) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	cfg.Retries = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	c.NoFingerprint = true
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c
}

// A real crawler run: not one request should be sent for a static asset, and none should appear in
// Pages() or in the injection points; not one of the ones worth following
// (hreflang/canonical/next/amphtml/the module-preload chunk/real endpoints) may be missing.
func TestCrawlerSkipsStaticAssets(t *testing.T) {
	f := newStaticFarm(t)
	c := crawlStaticFarm(t, f.srv)

	for _, p := range []string{
		"/assets/site.css", "/favicon.ico", "/apple.png", "/fonts/f.woff2", "/img/lazy.jpg",
		"/doc.pdf", "/dl.zip", "/static/logo.png", "/static/x.css",
	} {
		if f.hit(p) {
			t.Errorf("the static asset %s should not be fetched as a page", p)
		}
	}
	for _, pg := range c.Pages() {
		path := strings.SplitN(pg, "?", 2)[0]
		for _, sfx := range []string{".css", ".ico", ".png", ".woff2", ".jpg", ".pdf", ".zip"} {
			if strings.HasSuffix(path, sfx) {
				t.Errorf("Pages() should hold no static asset: %s", pg)
			}
		}
	}
	for _, pt := range c.Points() {
		if strings.Contains(pt.Base.URL, "/assets/site.css") {
			t.Errorf("a cache buster like ?v=3 should not be registered as an injection point: %s %s", pt.Name, pt.Base.URL)
		}
	}

	for _, p := range []string{
		"/de/home", "/canon", "/page/2", "/amp/home", "/search", "/api/list",
		"/chunk.js", "/api/from-chunk",
	} {
		if !f.hit(p) {
			t.Errorf("%s should have been fetched but was not, matches: %v", p, f.hits)
		}
	}
	// the parameter of that endpoint inside the chunk must be registered as an injection point too -- this is the whole point of keeping .js
	found := false
	for _, pt := range c.Points() {
		if pt.Name == "cq" && strings.Contains(pt.Base.URL, "/api/from-chunk") {
			found = true
		}
	}
	if !found {
		t.Error("the endpoint parameter cq read out of the module-preload chunk was not registered as an injection point")
	}
}
