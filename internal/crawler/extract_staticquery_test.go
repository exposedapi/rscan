package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// Static suffix with a query string, dynamic stylesheet endpoints: the class the third-round review
// (S6) proved to be "worse than before the change".
//
// Not fetching static assets as pages (extract.go accept / extractmore.go inertAssetPath,
// inertLink) used to be a blanket rule: anything whose path ended in .css/.png/.pdf ... was
// dropped, the query string was not looked at; a <link rel=stylesheet|icon|preload> had its URL
// ignored too, only its rel was looked at. But before the change (BEFORE) all of these were
// fetched and their parameters tested too --
//
//	/img/photo.jpg?w=100      thumbnail proxy (the path looks like a static file, behind it is a
//	                          handler with parameters; 163's cms-bucket
//	                          .jpg?imageView&thumbnail=240x240 in the 24-page corpus is one)
//	/files/report.pdf?dl=1    download handler; 163's signed pdf (Signature/Expires/NOSAccessKeyId)
//	                          is this class too
//	/css.php?theme=dark       dynamic stylesheet (rel=stylesheet, no static suffix on the path);
//	                          ASP.NET's /StylesResources.axd?s=...&encoding=none and JD.com's
//	                          /??a.css,b.css combined URL are the same
//	/favicon.ico?x=1
//
// Review S6: BEFORE-only matches /a.css?v=3, /css.php?theme=dark, /favicon.ico?x=1,
// /files/report.pdf?dl=1, /img/photo.jpg?w=100, injection points css.php query:theme,
// css.php path:append, favicon.ico query:x, report.pdf query:dl,
// photo.jpg query:w, a.css query:v. The 24-page real corpus: BASE has 170 links fewer than BEFORE,
// 32 of them with a query string.
//
// Rule: a static suffix is dropped only when it "has no query string, or every parameter in its
// query string is a pure cache buster" (the bulk of the budget saving is still saved: of the 24
// pages, 138 static assets without a query string are still not fetched); anything with even one
// real parameter is still taken in. The same goes for stylesheet/icon/preload <link>s, and a path
// with no static suffix (css.php, /style?theme=, /favicon) is never dropped.

// S6 fixture (the review's page copied verbatim): the four that should be taken in + the few that should be dropped.
func TestStaticSuffixWithRealQueryIsKept(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/a.css?v=3">
<link rel="icon" href="/favicon.ico?x=1">
<link rel="preload" as="font" href="/f.woff2">
<link rel="preload" as="fetch" href="/api/pre">
<link rel="canonical" href="/canon">
<link rel="alternate" hreflang="fr" href="/fr/">
<link rel="stylesheet" href="/css.php?theme=dark">
</head><body>
<a href="/files/report.pdf">pdf</a>
<a href="/files/report.pdf?dl=1">pdf</a>
<a href="/dyn.svg?x=1">svg</a>
<a href="/dl/archive.zip">zip</a>
<a href="/img/photo.jpg?w=100">jpg</a>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://a.com/favicon.ico?x=1", "https://a.com/css.php?theme=dark",
		"https://a.com/files/report.pdf?dl=1", "https://a.com/img/photo.jpg?w=100",
		"https://a.com/dyn.svg?x=1", "https://a.com/api/pre", "https://a.com/canon", "https://a.com/fr/",
	} {
		if !hasLink(links, want) {
			t.Errorf("%s, which BEFORE would fetch, was lost: %v", want, links)
		}
	}
	for _, bad := range []string{
		"https://a.com/a.css?v=3", "https://a.com/f.woff2", "https://a.com/files/report.pdf", "https://a.com/dl/archive.zip",
	} {
		if hasLink(links, bad) {
			t.Errorf("a static asset (no query string, or cache busters only) should not be taken in: %s", bad)
		}
	}
}

// control (control group): not one static suffix without a query string is taken in -- this is the
// bulk of what BASE saves over BEFORE, 138 of them in the 24-page real corpus. The sources covered
// are a, link, iframe, inline scripts, the old data-* names, and the name suffix sources.
func TestStaticWithoutQueryStillSkipped(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><head>")
	rels := []string{
		`rel="stylesheet" href="/x/a.css"`, `rel="icon" href="/x/b.ico"`, `rel="shortcut icon" href="/x/b2.png"`,
		`rel="apple-touch-icon" href="/x/c.png"`, `rel="mask-icon" href="/x/m.svg"`,
		`rel="preload" as="font" href="/x/d.woff2"`, `rel="preload" as="image" href="/x/e.jpg"`,
		`rel="preload" as="style" href="/x/f.css"`, `rel="prefetch" as="video" href="/x/g.mp4"`,
	}
	for _, r := range rels {
		fmt.Fprintf(&b, "<link %s>\n", r)
	}
	b.WriteString(`</head><body>
<a href="/x/h.png">a</a><a href="/x/i.pdf">a</a><a href="/x/j.zip">a</a><a href="/x/k.mp3">a</a>
<a href="/x/l.woff">a</a><a href="/x/m.ttf">a</a><a href="/x/n.eot">a</a><a href="/x/o.gif">a</a><a href="/x/p.webm">a</a>
<iframe src="/x/q.jpeg"></iframe>
<img data-src="/x/r.jpg"><div data-url="/x/s.webp"></div><div data-search-url="/x/t.png"></div>
<script>var a="/x/u.css", b="/x/v.png?v=3";</script>
</body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	if len(links) != 0 {
		t.Errorf("not one static suffix without a real parameter should be taken in, got %d: %v", len(links), links)
	}
}

// The cache buster list is pinned: changing it changes "which query parameters count as a cache
// buster", so the rationale in the comments has to be changed along with it.
// Keep the list narrow rather than wide -- one more name on it = one more class of URLs dropped
// that may carry a real parameter.
func TestCacheBusterNamesArePinned(t *testing.T) {
	want := []string{
		"_", "build", "bust", "cache", "cachebust", "cachebuster", "cb", "hash", "mtime", "nocache",
		"r", "random", "rev", "revision", "rnd", "stamp", "t", "time", "timestamp", "ts", "v", "ver", "version",
	}
	var got []string
	for k, v := range cacheBusterNames {
		if v {
			got = append(got, k)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("cache buster list changed\ngot: %v\nwant: %v", got, want)
	}
	if stampTokenMaxLen != 40 {
		t.Errorf("stampTokenMaxLen is %d, want 40 (fits an md5/sha1 hex digest)", stampTokenMaxLen)
	}
	// these look like cache busters, but they are often real parameters and must not be on the list
	for _, notBuster := range []string{
		"w", "h", "width", "height", "size", "q", "quality", "format", "fmt", "dl", "download", "id", "name", "file",
		"theme", "lang", "language", "type", "s", "o", "delta", "include", "thumbnail", "imageview", "signature",
		"expires", "token", "sig", "key", "page", "p", "x", "y", "d", "f", "a", "m", "c", "u",
	} {
		if cacheBusterNames[notBuster] {
			t.Errorf("%q is often a real parameter and should not count as a cache buster", notBuster)
		}
	}
}

// Boundaries of the query string verdict: it counts only when everything is a cache buster (order, case, encoding, ;-separation and empty segments all have to be right).
func TestOnlyCacheBusters(t *testing.T) {
	yes := []string{
		"", "v=3", "V=3", "ver=6.2.1", "version=1.0", "t=1690000000", "ts=1&v=2", "_=1690000000", "%5F=1",
		"rev=abc123&hash=ff", "cb=1&r=2&nocache=1", "v=3&", "&v=3", "v=3&&t=1", "v=", "v",
		// bare cache busters: a short string with digits (Drupal's tls2fv, v2, a pure-digit timestamp, a dotted version, a hex digest)
		"tls2fv", "v2", "1690000000", "1.2.3", "a4feecea96fa", "20240101", "r5abc9", "0123456789abcdef0123456789abcdef",
		"tls2fv&v=3", "v=3;t=2",
	}
	for _, q := range yes {
		if !onlyCacheBusters(q) {
			t.Errorf("%q is all cache busters and should count", q)
		}
	}
	no := []string{
		"w=100", "dl=1", "theme=dark", "x=1", "o=search", "s=abc&encoding=none", "v=3&theme=dark", "theme=dark&v=3",
		"v=3;theme=x", "v=3&w=1", "imageView", "imageView&thumbnail=240x240", "download", "raw", "debug", "=3", "v2=1",
		"Signature=abc&Expires=1&NOSAccessKeyId=k&clickfrom=w", "delta=0&language=ko-KR&theme=geodis_ss&include=eJyN",
		// has digits but is not a cache buster shape: too long / contains other symbols
		strings.Repeat("a1", 21), "a1+b2", "a1/b2", "a1:b2",
	}
	for _, q := range no {
		if onlyCacheBusters(q) {
			t.Errorf("%q holds a real parameter and should not count as all cache busters", q)
		}
	}
}

// The shape of a bare cache buster (a parameter with no equals sign): at least one digit, only
// alphanumerics and . - _, no more than 40 characters.
// Letters-only ones (?imageView, ?download, ?raw) are real switches, not cache busters.
func TestIsStampToken(t *testing.T) {
	for _, s := range []string{"tls2fv", "v2", "1", "1.2.3", "a-1", "a_1", "ABC123", strings.Repeat("a", 39) + "1"} {
		if !isStampToken(s) {
			t.Errorf("%q should be a cache buster shape", s)
		}
	}
	for _, s := range []string{"", "imageView", "download", "raw", "a b1", "a1!", "a1=b", strings.Repeat("a", 40) + "1", "é1"} {
		if isStampToken(s) {
			t.Errorf("%q should not be a cache buster shape", s)
		}
	}
}

// Boundaries of inertAssetPath with a query string.
func TestInertAssetPathWithQuery(t *testing.T) {
	inert := []string{
		"/a.css", "/a.css?v=3", "/a.CSS?VER=2", "https://a.com/x/y.png?t=1690000000", "/f.woff2?_=1", "/d.pdf?v=1&ts=2",
		"/i.ico?tls2fv", "/i.ico?v2", "/a.png?", "/a.png?&", "/a.css?v=3#frag",
		// the fragment is not part of the query string (the URLs Extract produces have already had the fragment stripped, this is the function's own boundary)
		"/a.css?tls2fv#x",
	}
	for _, p := range inert {
		if !inertAssetPath(p) {
			t.Errorf("%s is a static asset (no query string, or cache busters only) and should be dropped", p)
		}
	}
	live := []string{
		"/img/photo.jpg?w=100", "/files/report.pdf?dl=1", "/favicon.ico?x=1", "/a.css?theme=dark", "/a.css?v=3&theme=dark",
		"/x.png?imageView&thumbnail=240x240", "/x.jpg?o=search", "/x.pdf?Signature=a&Expires=1", "/x.css?delta=0&language=ko",
		// without a static suffix it still does not count as a static asset
		"/css.php?theme=dark", "/", "/api/x?v=3", "/dl?file=a.pdf",
		// the three suffixes that are kept never count however they are spelled
		"/a.js?v=3", "/a.svg", "/a.svg?x=1", "/a.js.map?v=1",
	}
	for _, p := range live {
		if inertAssetPath(p) {
			t.Errorf("%s should not be dropped as a static asset", p)
		}
	}
}

// The URL of a <link rel=stylesheet|icon|preload>: one with no static suffix on the path (a dynamic
// endpoint) is never dropped, and a static suffix with a real parameter is not dropped either; only
// a static suffix with no real parameter is dropped.
func TestDynamicLinkHrefsAreNeverSkipped(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/css.php?theme=dark">
<link rel="stylesheet" href="/css.php?theme=dark&v=3">
<link rel="stylesheet" href="/style?theme=blue">
<link rel="stylesheet" href="/dyn/styles">
<link rel="stylesheet" href="/StylesResources.axd?s=InCMsWb%2fFH5q&encoding=none">
<link rel="stylesheet" href="https://a.com/??jdf/1.0.0/global-footer.css,jdf/1.0.0/service.css">
<link rel="stylesheet" href="/a.css?theme=dark">
<link rel="stylesheet" href="/css/curateur.css?delta=0&language=ko-KR&theme=x&include=eJyN">
<link rel="icon" href="/favicon">
<link rel="icon" href="/favicon.ico?x=1">
<link rel="apple-touch-icon" href="/touch-icon?size=180">
<link rel="mask-icon" href="/mask?c=000">
<link rel="preload" as="image" href="/hero?w=800">
<link rel="preload" as="font" href="/fonts/roboto">
<link rel="preload" as="style" href="/preload-style?x=1">
<link rel="prefetch" as="video" href="/clip?id=1">
<link rel="stylesheet" href="/s/site.css?v=3">
<link rel="stylesheet" href="/s/site.css?tls2fv">
<link rel="icon" href="/s/fav.ico?v2">
</head><body></body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://a.com/css.php?theme=dark", "https://a.com/css.php?theme=dark&v=3", "https://a.com/style?theme=blue",
		"https://a.com/dyn/styles",
		"https://a.com/StylesResources.axd?s=InCMsWb%2fFH5q&encoding=none",
		"https://a.com/??jdf/1.0.0/global-footer.css,jdf/1.0.0/service.css",
		"https://a.com/a.css?theme=dark", "https://a.com/css/curateur.css?delta=0&language=ko-KR&theme=x&include=eJyN",
		"https://a.com/favicon", "https://a.com/favicon.ico?x=1", "https://a.com/touch-icon?size=180", "https://a.com/mask?c=000",
		"https://a.com/hero?w=800", "https://a.com/fonts/roboto", "https://a.com/preload-style?x=1", "https://a.com/clip?id=1",
	} {
		if !hasLink(links, want) {
			t.Errorf("the dynamic / real-parameter <link> URL %s, which BEFORE would fetch, was lost: %v", want, links)
		}
	}
	for _, bad := range []string{"https://a.com/s/site.css?v=3", "https://a.com/s/site.css?tls2fv", "https://a.com/s/fav.ico?v2"} {
		if hasLink(links, bad) {
			t.Errorf("a static asset <link> with cache busters only should not be taken in: %s", bad)
		}
	}
	if len(links) != 16 {
		t.Errorf("there should be exactly 16 (the 16 dynamic / real-parameter ones), got %d: %v", len(links), links)
	}
}

// The four shapes seen on real pages (the 24-page corpus): all of them fetched by BEFORE, dropped by BASE, and now to come back.
func TestRealPageShapesComeBack(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/StylesResources.axd?s=InCMsWb%2fFH5qBKmNUqzKDfEPGlyzoM8RtOUEfJPD5co%3d&encoding=none">
<link rel="stylesheet" href="//misc.a.com/??jdf/1.0.0/unit/global-footer/5.0.0/global-footer.css,jdf/1.0.0/unit/service/5.0.0/service.css">
<link rel="stylesheet" href="/sites/default/files/css/css_ImEzhmEoEPqB.css?delta=0&language=ko-KR&theme=geodis_ss&include=eJyNk2Fu">
<link rel="stylesheet" href="/css/search1_260903.css?o=search">
</head><body>
<img data-src="http://cms.a.com/2025/0707/2f95.jpg?imageView&thumbnail=240x240">
<a href="https://wp.a.com/163%2Fnewcmslog%2F1Q24_Earnings.pdf?Signature=xunl6Xw7&Expires=2032411543&NOSAccessKeyId=7f81bb97&clickfrom=w_wydt">p</a>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	if len(links) != 6 {
		t.Errorf("all six shapes from real pages should be taken in, got %d: %v", len(links), links)
	}
	// in the same batch the ones with cache busters only are still dropped: a research site's (Drupal) ?tls2fv, bing's favicon.ico?v2, isale's ?v=07
	body2 := `<html><head>
<link rel="stylesheet" href="/core/misc/components/progress.module.css?tls2fv">
<link rel="stylesheet" href="/css/SYdesignStyle.css?v=07">
<link rel="icon" href="/favicon.ico?v2">
</head></html>`
	if links := linksOf(t, "https://a.com/", body2); len(links) != 0 {
		t.Errorf("a static asset with cache busters only should not be taken in: %v", links)
	}
}

// The other sources benefit the same way: a static path with a real parameter inside an inline
// script, the old data-* names (including data-src on a media tag), a, iframe.
// The dynamic thumbnail proxy (img data-src=/photo.jpg?w=100) was fetched before the change and its
// parameters tested, so it must stay that way.
func TestStaticWithRealQueryKeptFromEverySource(t *testing.T) {
	body := `<html><body>
<a href="/s/a.pdf?dl=1">a</a>
<iframe src="/s/f.png?w=5"></iframe>
<img data-src="/s/thumb.jpg?w=100&h=50">
<div data-url="/s/d.css?theme=dark"></div>
<script>var a="/s/i.png?size=big"; var b="/s/j.png?v=3";</script>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://a.com/s/a.pdf?dl=1", "https://a.com/s/f.png?w=5", "https://a.com/s/thumb.jpg?w=100&h=50",
		"https://a.com/s/d.css?theme=dark", "https://a.com/s/i.png?size=big",
	} {
		if !hasLink(links, want) {
			t.Errorf("the static suffix URL with a real parameter %s was lost: %v", want, links)
		}
	}
	if hasLink(links, "https://a.com/s/j.png?v=3") {
		t.Errorf("the ones with cache busters only should not be taken in")
	}
}

// ---------- end-to-end: S6 ----------

// A real crawler run (the review S6 fixture): the four BEFORE-only classes of matches and injection
// points must come back; /a.css?v=3 with cache busters only and static assets without a query
// string are still not fetched.
func TestCrawlerFetchesStaticSuffixWithRealQuery(t *testing.T) {
	var (
		mu   sync.Mutex
		hits []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><head>
<link rel="stylesheet" href="/a.css?v=3">
<link rel="icon" href="/favicon.ico?x=1">
<link rel="preload" as="font" href="/f.woff2">
<link rel="preload" as="fetch" href="/api/pre">
<link rel="canonical" href="/canon">
<link rel="alternate" hreflang="fr" href="/fr/">
<link rel="stylesheet" href="/css.php?theme=dark">
</head><body>
<a href="/files/report.pdf">pdf</a>
<a href="/files/report.pdf?dl=1">pdf</a>
<a href="/dyn.svg?x=1">svg</a>
<a href="/dl/archive.zip">zip</a>
<a href="/img/photo.jpg?w=100">jpg</a>
</body></html>`)
			return
		}
		fmt.Fprint(w, "<html><body>page "+r.URL.Path+"</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := crawlStaticFarm(t, srv)

	hit := func(p string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, h := range hits {
			if h == p {
				return true
			}
		}
		return false
	}
	for _, p := range []string{
		"/css.php?theme=dark", "/favicon.ico?x=1", "/files/report.pdf?dl=1", "/img/photo.jpg?w=100",
		"/dyn.svg?x=1", "/api/pre", "/canon", "/fr/",
	} {
		if !hit(p) {
			t.Errorf("%s, which BEFORE would fetch, was not fetched, matches: %v", p, hits)
		}
	}
	for _, p := range []string{"/a.css?v=3", "/f.woff2", "/files/report.pdf", "/dl/archive.zip"} {
		if hit(p) {
			t.Errorf("the static asset (no query string, or cache busters only) %s should not be fetched", p)
		}
	}
	// injection points: these parameters were tested before the change and must come back; the v on a.css is a pure cache buster and is not registered (the part BASE saves)
	type pt struct{ path, loc, name string }
	got := map[pt]bool{}
	for _, p := range c.Points() {
		path := p.Base.URL
		if i := strings.Index(path, "://"); i >= 0 {
			path = path[i+3:]
			if j := strings.IndexByte(path, '/'); j >= 0 {
				path = path[j:]
			}
		}
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		got[pt{path, string(p.Location), p.Name}] = true
	}
	for _, want := range []pt{
		{"/css.php", "query", "theme"}, {"/css.php", "path", "append"}, {"/favicon.ico", "query", "x"},
		{"/files/report.pdf", "query", "dl"}, {"/img/photo.jpg", "query", "w"},
	} {
		if !got[want] {
			t.Errorf("the injection point %v that BEFORE would register is missing: %v", want, got)
		}
	}
	if got[pt{"/a.css", "query", "v"}] {
		t.Errorf("the v in a.css?v=3 is a pure cache buster and should not be registered as an injection point")
	}
}

// ---------- real pages (RSCAN_REAL_DATA/pages/p1..p8.html, skipped when not provided) ----------

// Measured on 8 public home pages:
// BASE has 82 links fewer than BEFORE, 17 of them with a query string. After this round: 7 with a
// real parameter come back (one 163 cms-bucket .jpg?imageView&thumbnail=240x240, four signed pdfs,
// two JD.com combo stylesheet URLs), and the remaining 10 are all a research site's (Drupal)
// .css?tls2fv -- pure cache busters, still not fetched.
// The numbers move with the corpus, so this asserts only the "shape": static assets with cache
// busters do not appear, the ones with real parameters come back, the name suffix sources are
// unchanged.
func TestRealPagesStaticQueryAndDataNames(t *testing.T) {
	dir := realDataDirOrSkip(t)
	origins := map[string]string{
		"p1.html": "https://www.example.org/", "p3.html": "https://www.gov.uk/",
		"p6.html": "https://portal.example.com/", "p7.html": "https://www.jd.com/",
	}
	linksFor := func(name string) []string {
		b, err := os.ReadFile(filepath.Join(dir, "pages", name))
		if err != nil {
			t.Skipf("cannot read %s: %v", name, err)
		}
		base, _ := url.Parse(origins[name])
		return Extract(base, b).Links
	}
	total := 0
	for name := range origins {
		links := linksFor(name)
		total += len(links)
		for _, l := range links {
			if inertAssetPath(l) {
				t.Errorf("%s: a static asset (no query string, or cache busters only) should not appear: %s", name, l)
			}
		}
	}
	t.Logf("four pages, %d links in total", total)

	for _, l := range linksFor("p1.html") {
		if strings.Contains(l, ".css?tls2fv") {
			t.Errorf("p1: a stylesheet with cache busters only should not be taken in: %s", l)
		}
	}
	p6 := linksFor("p6.html")
	signed, resize := 0, false
	for _, l := range p6 {
		if strings.Contains(l, ".pdf?Signature=") {
			signed++
		}
		if strings.Contains(l, ".jpg?imageView&thumbnail=") {
			resize = true
		}
	}
	if signed < 4 || !resize {
		t.Errorf("p6: there should be 4 signed pdfs (got %d) and 1 thumbnail proxy (got %v)", signed, resize)
	}
	combo := 0
	for _, l := range linksFor("p7.html") {
		if strings.Contains(l, "360buyimg.com/") && strings.Contains(l, "??") {
			combo++
		}
	}
	if combo < 2 {
		t.Errorf("p7: there should be 2 JD.com combo stylesheet URLs, got %d", combo)
	}
	p3 := linksFor("p3.html")
	for _, want := range []string{"https://www.gov.uk/api/search/autocomplete.json", "https://www.gov.uk/search/all"} {
		if !hasLink(p3, want) {
			t.Errorf("p3: the gov.uk data-*-url endpoint %s was lost", want)
		}
	}
}
