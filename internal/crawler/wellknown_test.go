package crawler

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// The tests in this file use only seedWellKnown and the public constructors, they reference no
// newly added symbol, so they can be dropped unchanged onto the code from before the change --
// which is exactly the evidence of "failing before the change".

// wktSite is a test site that records every request.
type wktSite struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits []string
}

func (s *wktSite) origin() string { return s.srv.URL }

func (s *wktSite) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hits...)
}

func (s *wktSite) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hits = nil
}

// count counts how many of the requests start with prefix.
func (s *wktSite) count(prefix string) int {
	n := 0
	for _, h := range s.requests() {
		if strings.HasPrefix(h, prefix) {
			n++
		}
	}
	return n
}

// wktNextIP gives every test site a different loopback address.
//
// The per-host page cap and the per-host even split are both computed by hostname (without the
// port), while the sites httptest starts all have the hostname 127.0.0.1 -- without separating
// them, dozens of "different hosts" are one and the same on the ledger.
var wktNextIP atomic.Int32

func wktListener() net.Listener {
	n := int(wktNextIP.Add(1))
	if l, err := net.Listen("tcp", fmt.Sprintf("127.0.%d.%d:0", n/250, 2+n%250)); err == nil {
		return l
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	return l
}

// wktNeedsOwnHosts skips a test that needs every test site on its own loopback address.
//
// The per-host caps are keyed by hostname without the port. Linux and Windows route the whole of
// 127.0.0.0/8 to loopback, so wktListener can hand each site an address of its own; macOS
// configures 127.0.0.1 only, the fallback above kicks in, and every "host" turns into the same one
// on the ledger. A test that asserts on per-host numbers cannot hold there, so it is skipped
// rather than left to fail: the behaviour it checks is a property of the crawler, not of the
// machine running it.
func wktNeedsOwnHosts(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("needs one loopback address per test site (127.0.0.0/8); not available on this system")
	}
	l.Close()
}

// newWktSite starts a site. The origin the handler receives is the site's own address, which
// makes it easy to write absolute URLs inside a sitemap.
func newWktSite(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, origin string)) *wktSite {
	t.Helper()
	s := &wktSite{}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits = append(s.hits, r.URL.RequestURI())
		s.mu.Unlock()
		handler(w, r, "http://"+r.Host)
	}))
	s.srv.Listener.Close()
	s.srv.Listener = wktListener()
	s.srv.Start()
	t.Cleanup(s.srv.Close)
	return s
}

// wktCrawler builds a crawler with no rate limit and no retries. seeds are the fed URLs (the
// hosts discovered in a wildcard scan are in here).
func wktCrawler(t *testing.T, targets, seeds []string, tune func(*config.Config, *Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = targets
	cfg.SeedURLs = seeds
	// The test sites are on different loopback addresses, the target's subdomain rule does not
	// cover them. In a real wildcard scan one --allow-host *.example.com rule covers every
	// discovered host.
	for _, raw := range append(append([]string(nil), targets...), seeds...) {
		if u, err := url.Parse(raw); err == nil && strings.HasPrefix(u.Hostname(), "127.") {
			cfg.AllowHosts = append(cfg.AllowHosts, u.Hostname())
		}
	}
	cfg.RateLimit = 0
	cfg.Concurrency = 16
	cfg.Timeout = 5 * time.Second
	cfg.Retries = 0
	c := New(cfg, nil)
	if tune != nil {
		tune(cfg, c)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c.cli = httpx.New(cfg)
	c.NoFingerprint = true
	return c
}

// wktSeeds runs seedWellKnown once and returns the entries it hands out.
func wktSeeds(t *testing.T, c *Crawler) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.seedWellKnown(ctx)
}

func wktGz(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.Bytes()
}

func wktHas(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func wktURLSet(locs ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
	for _, l := range locs {
		fmt.Fprintf(&b, "<url><loc>%s</loc></url>", l)
	}
	b.WriteString("</urlset>")
	return b.String()
}

func wktIndex(locs ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
	for _, l := range locs {
		fmt.Fprintf(&b, "<sitemap><loc>%s</loc></sitemap>", l)
	}
	b.WriteString("</sitemapindex>")
	return b.String()
}

// A gzip-compressed sitemap must be readable, with no extra requests.
//
// sitemap.xml.gz is the norm on large sites (a single file is capped at 50MB, only a few MB once
// compressed). Servers usually label it application/x-gzip, the transport layer does not
// decompress it for them, and what was read before was a pile of binary with not one URL
// recognisable in it -- the whole sitemap silently amounted to nothing.
func TestWellKnownGzipSitemapIsRead(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: *\nSitemap: %s/sm-a.xml.gz\nSitemap: %s/sm-b.xml\n", origin, origin)
		case "/sm-a.xml.gz":
			w.Header().Set("Content-Type", "application/x-gzip")
			w.Write(wktGz(wktURLSet(origin+"/from-gz-a?g=1", origin+"/from-gz-b")))
		case "/sm-b.xml":
			// the file name is .xml but the content is a compressed stream: only the magic number identifies it
			w.Header().Set("Content-Type", "application/xml")
			w.Write(wktGz(wktURLSet(origin + "/from-disguised-gz")))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	for _, p := range []string{"/from-gz-a?g=1", "/from-gz-b", "/from-disguised-gz"} {
		if !wktHas(seeds, site.origin()+p) {
			t.Errorf("%s in the gzip-compressed sitemap was not read out, got entries %v", p, seeds)
		}
	}
	// the archive itself is not a page, it cannot be an entry
	for _, s := range seeds {
		if strings.Contains(s, "sm-a.xml.gz") {
			t.Errorf("the compressed sitemap file itself should not become an entry: %s", s)
		}
	}
	// decompression is local: reading those two files + robots.txt is three requests in all, not one more
	if got := len(site.requests()); got != 3 {
		t.Errorf("robots.txt + two sitemaps should be exactly 3 requests, got %d: %v", got, site.requests())
	}
}

// Child files in an index are identified by content, not by suffix.
//
// Before, only a loc ending in .xml was read as a sitemap, so child files like
// sitemap.php?type=cats and sitemap.xml.gz were stuffed into the entries as ordinary pages while
// not one of the thousands of URLs inside them was read. That style is very common in WordPress
// plugins, in all kinds of CMSes and in home-grown systems.
func TestWellKnownIndexChildrenAreReadByContent(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktIndex(origin+"/sitemap.php?type=cats", origin+"/child-two.xml.gz", origin+"/child-three.xml"))
		case "/sitemap.php":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktURLSet(origin+"/cat/shoes", origin+"/cat/hats"))
		case "/child-two.xml.gz":
			w.Header().Set("Content-Type", "application/gzip")
			w.Write(wktGz(wktURLSet(origin + "/from-child-two")))
		case "/child-three.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktURLSet(origin+"/from-child-three"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	for _, p := range []string{"/cat/shoes", "/cat/hats", "/from-child-two", "/from-child-three"} {
		if !wktHas(seeds, site.origin()+p) {
			t.Errorf("%s in the index child files was not read out, got entries %v", p, seeds)
		}
	}
	for _, s := range seeds {
		if strings.Contains(s, "sitemap.php") || strings.Contains(s, ".xml") {
			t.Errorf("a child sitemap in the index is not a page, it should not become an entry: %s", s)
		}
	}
}

// The newly added way of reading an index must not open a side door to a destructive action.
//
// The old code never read child files like sitemap.php?... and .xml.gz; now that they are read,
// they have to pass the destructive gate -- reading one is a GET, and URLs like /logout and
// /purge take effect on a single GET.
func TestWellKnownNewIndexShapesGoThroughDangerGate(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(origin+"/logout-map.php?t=1", origin+"/purge-cache.xml.gz", origin+"/ok-map.php?t=2"))
		case "/ok-map.php":
			fmt.Fprint(w, wktURLSet(origin+"/from-ok-map"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if !reflect.DeepEqual(seeds, []string{site.origin() + "/from-ok-map"}) {
		t.Errorf("the only entry should be /from-ok-map, got %v", seeds)
	}
	for _, h := range site.requests() {
		if strings.Contains(h, "logout") || strings.Contains(h, "purge") {
			t.Errorf("a destructive URL should not be requested: %s (all requests %v)", h, site.requests())
		}
	}
}

// Child files beyond the read cap are neither read nor allowed to be page entries.
//
// Before, once an index went past the 12 slots, the remaining .xml child files fell into add()
// and became page entries: each wasted one entry slot and one fetch, and what came back was an
// XML file out of which nothing grows.
func TestWellKnownUnreadIndexChildrenAreNotSeeds(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			var locs []string
			for i := 0; i < 30; i++ {
				locs = append(locs, fmt.Sprintf("%s/sm-sec%02d.xml", origin, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		case strings.HasPrefix(r.URL.Path, "/sm-sec"):
			var n int
			fmt.Sscanf(r.URL.Path, "/sm-sec%d.xml", &n)
			fmt.Fprint(w, wktURLSet(fmt.Sprintf("%s/sec%02d/page", origin, n)))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if got := site.count("/sm-sec"); got != maxSitemapFetches-2 {
		t.Errorf("the default names take 2 of the 12 slots, 10 child files should be read, got %d", got)
	}
	for _, s := range seeds {
		if strings.Contains(s, "/sm-sec") {
			t.Errorf("an unread child sitemap should not be treated as a page entry: %s", s)
		}
	}
	if len(seeds) != maxSitemapFetches-2 {
		t.Errorf("10 child files were read with one URL each, there should be 10 entries, got %d", len(seeds))
	}
}

// control: a file that is not an index keeps the old rule -- a loc ending in .xml inside a urlset
// is still read as a sitemap.
//
// Some sites wrongly write a child sitemap into a urlset. The old behaviour is to read it and not
// treat it as a page entry, and "classify by root element" must not change that in passing.
func TestWellKnownURLSetKeepsXMLSuffixRule(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktURLSet(origin+"/real-page", origin+"/misfiled-child.xml"))
		case "/misfiled-child.xml":
			fmt.Fprint(w, wktURLSet(origin+"/from-misfiled-child"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	want := []string{site.origin() + "/real-page", site.origin() + "/from-misfiled-child"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("entry should be %v, got %v", want, seeds)
	}
	if site.count("/misfiled-child.xml") != 1 {
		t.Errorf(".xml inside a urlset should be read once as a sitemap, got requests %v", site.requests())
	}
}

// A plain-text sitemap (one URL per line) must be read too, while an HTML error page served with
// status 200 must not be misread.
func TestWellKnownTextSitemap(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/sitemap.txt\n", origin)
		case "/sitemap.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "%[1]s/t-one\r\n%[1]s/t-two?q=1\r\nnot a url line\r\n  %[1]s/t-three  \n", origin)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	want := []string{site.origin() + "/t-one", site.origin() + "/t-two?q=1", site.origin() + "/t-three"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("the text sitemap should read out %v, got %v", want, seeds)
	}
}

// control: a single-page application returns a 200 HTML shell for any path, and that is not a
// sitemap. The shell is full of URLs starting with http (scripts, styles, canonical), not one of
// which may become an entry.
func TestWellKnownHTMLSoftErrorIsNotASitemap(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><html><head><link rel="canonical" href="%[1]s/canon">
<script src="%[1]s/static/app.js"></script></head><body>
%[1]s/bare-url-in-text
<a href="%[1]s/link">x</a></body></html>`, origin)
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if len(seeds) != 0 {
		t.Errorf("an HTML shell is not a sitemap, no entry should be read out, got %v", seeds)
	}
}

// Past the adoption cap the selection is round-robin by shape, not the first 500 in document order.
//
// This is a shape seen in the field: the first 1500 entries of a sitemap are articles from one
// template, and only after them come the few distinct entries /search, /account/orders and the
// like. Take the first 500 and not one of those later kinds ever gets its turn -- the same number
// of requests, coverage an order of magnitude worse.
func TestWellKnownShapesBeatDocumentOrder(t *testing.T) {
	distinct := []string{"/search", "/account/orders", "/tools/convert?fmt=pdf", "/support/tickets", "/api/v1/status"}
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < 1500; i++ {
			locs = append(locs, fmt.Sprintf("%s/blog/post-%d", origin, 1000+i*7))
		}
		for _, p := range distinct {
			locs = append(locs, origin+p)
		}
		fmt.Fprint(w, wktURLSet(locs...))
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if len(seeds) != 500 {
		t.Fatalf("the adoption cap is 500 (it must be neither raised nor lowered), got %d", len(seeds))
	}
	for _, p := range distinct {
		if !wktHas(seeds, site.origin()+p) {
			t.Errorf("%s, which sits behind 1500 articles from one template, was squeezed out", p)
		}
	}
	posts := 0
	for _, s := range seeds {
		if strings.Contains(s, "/blog/post-") {
			posts++
		}
	}
	if posts != 495 {
		t.Errorf("one each for the 5 distinct entries, the remaining slots go to articles (495), got %d", posts)
	}
}

// Single pages at the root (/about-us, /pricing) must not be starved.
//
// Each of them is a shape of its own. A "keep only 3 per shape and throw the rest away" approach
// would treat them the same as several hundred articles -- the round-robin here takes one from
// each shape in turn until the quota is full, so not one of several hundred all-different single
// pages is lost.
func TestWellKnownRootLevelPagesAreNotStarved(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < 400; i++ {
			locs = append(locs, fmt.Sprintf("%s/blog/post-%d", origin, 1000+i))
		}
		for i := 0; i < 300; i++ {
			locs = append(locs, fmt.Sprintf("%s/page-%c%c-name", origin, 'a'+i/26, 'a'+i%26))
		}
		fmt.Fprint(w, wktURLSet(locs...))
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	slugs := 0
	for _, s := range seeds {
		if strings.Contains(s, "/page-") {
			slugs++
		}
	}
	if slugs != 300 {
		t.Errorf("all 300 all-different root-level single pages should be kept (the old behaviour kept only 100), got %d", slugs)
	}
	if len(seeds) != 500 {
		t.Errorf("the total should be exactly 500, got %d", len(seeds))
	}
}

// The selection is deterministic: the same input twice gives word-for-word the same result, in
// the same order.
func TestWellKnownSelectionIsDeterministic(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < 900; i++ {
			switch i % 3 {
			case 0:
				locs = append(locs, fmt.Sprintf("%s/a/item-%d?x=1", origin, i))
			case 1:
				locs = append(locs, fmt.Sprintf("%s/b/item-%d.html", origin, i))
			default:
				locs = append(locs, fmt.Sprintf("%s/c%d/list", origin, i))
			}
		}
		fmt.Fprint(w, wktURLSet(locs...))
	})
	first := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	second := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if !reflect.DeepEqual(first, second) {
		t.Error("the same input twice selected different entries or a different order")
	}
}

// wktLegacySeedWellKnown is a verbatim copy of seedWellKnown from before the change, renamed and
// nothing else. It is the control baseline for "a single-target scan stays exactly as it was": on
// input that touches none of the new capabilities, the new code must hand out the same entry
// list, in the same order, and send the same requests, word for word.
func wktLegacySeedWellKnown(c *Crawler, ctx context.Context) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		u := normalizeURL(strings.TrimSpace(raw))
		if u == "" || seen[u] || len(out) >= maxWellKnownURLs {
			return
		}
		if !c.cfg.InScope(u) || c.cfg.IsDangerous(u) {
			return
		}
		seen[u] = true
		out = append(out, u)
	}

	for _, origin := range c.targetOrigins() {
		if ctx.Err() != nil {
			break
		}
		var sitemaps []string

		if body, ok := c.fetchText(ctx, origin+"/robots.txt"); ok {
			paths := 0
			for _, m := range robotsPathRe.FindAllStringSubmatch(body, 300) {
				p := robotsPath(m[1])
				if p == "" {
					continue
				}
				if abs, err := url.Parse(origin); err == nil {
					if ref, err := url.Parse(p); err == nil {
						add(abs.ResolveReference(ref).String())
						paths++
					}
				}
			}
			for _, m := range robotsSitemapRe.FindAllStringSubmatch(body, 20) {
				sitemaps = append(sitemaps, m[1])
			}
			c.Log("robots.txt: %s adopted %d paths, declared %d sitemaps", origin, paths, len(sitemaps))
		}

		if len(sitemaps) == 0 {
			sitemaps = append(sitemaps, origin+"/sitemap.xml", origin+"/sitemap_index.xml")
		}

		fetched := 0
		for i := 0; i < len(sitemaps) && fetched < maxSitemapFetches; i++ {
			if ctx.Err() != nil {
				break
			}
			body, ok := c.fetchText(ctx, sitemaps[i])
			if !ok {
				continue
			}
			fetched++
			n := 0
			for _, m := range sitemapLocRe.FindAllStringSubmatch(body, 3000) {
				loc := strings.TrimSpace(m[1])
				// a loc inside a sitemap index file still points at a sitemap
				if strings.HasSuffix(strings.ToLower(loc), ".xml") && len(sitemaps) < maxSitemapFetches {
					sitemaps = append(sitemaps, loc)
					continue
				}
				add(loc)
				n++
			}
			if n > 0 {
				c.Log("sitemap: %s adopted %d URLs", shortenURL(sitemaps[i]), n)
			}
		}
	}
	return out
}

// wktParityFixtures is a handful of common robots.txt / sitemap combinations, all of them shapes
// the old code handles correctly. Absolute URLs inside a site are built from origin, and two runs
// are only comparable when the port is the same, so the same site is run twice.
var wktParityFixtures = []struct {
	name    string
	handler func(w http.ResponseWriter, r *http.Request, origin string)
}{
	{"robots and a single sitemap", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: *\nDisallow: /admin/\nDisallow: /export/*.csv\nAllow: /public\nDisallow: /*\nSitemap: %s/sm.xml\n", o)
		case "/sm.xml":
			fmt.Fprint(w, wktURLSet(o+"/p1", o+"/p2?id=5", o+"/admin/", o+"/p3#frag", "http://elsewhere.invalid/x"))
		default:
			http.NotFound(w, r)
		}
	}},
	{"no robots.txt, both default names exist", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/sm-a.xml", o+"/sm-b.xml"))
		case "/sitemap_index.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-index-name"))
		case "/sm-a.xml":
			fmt.Fprint(w, wktURLSet(o+"/a1", o+"/a2"))
		case "/sm-b.xml":
			fmt.Fprint(w, wktURLSet(o+"/b1"))
		default:
			http.NotFound(w, r)
		}
	}},
	{"robots declares several sitemaps, including forms other than duplicate URLs", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/one.xml\nSitemap: %s/two.xml\nSitemap: %s/missing.xml\n", o, o, o)
		case "/one.xml":
			fmt.Fprint(w, wktURLSet(o+"/one-a", o+"/one-b", o+"/logout", o+"/delete/9"))
		case "/two.xml":
			fmt.Fprint(w, wktURLSet(o+"/two-a"))
		default:
			http.NotFound(w, r)
		}
	}},
	{"robots.txt only", func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprint(w, "User-agent: *\nDisallow: /backup/\nDisallow: /cgi-bin/*\nDisallow: /tmp$\n")
			return
		}
		http.NotFound(w, r)
	}},
	{"nothing at all", func(w http.ResponseWriter, r *http.Request, o string) { http.NotFound(w, r) }},
	{"two-level index, every child file ends in .xml", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/lvl2.xml"))
		case "/lvl2.xml":
			fmt.Fprint(w, wktIndex(o+"/lvl3.xml"))
		case "/lvl3.xml":
			fmt.Fprint(w, wktURLSet(o+"/deep-1", o+"/deep-2"))
		default:
			http.NotFound(w, r)
		}
	}},
	// On a target origin the old code never puts a sitemap ending in .xml through the destructive
	// gate, and that is kept as it was (coverage unchanged); the tightening happens only on the new
	// forms the old code would never read at all, see the dedicated test below.
	{".xml child file whose name carries a dangerous keyword: old behaviour kept as it was", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/sitemap-delete-log.xml", o+"/sitemap-ok.xml"))
		case "/sitemap-delete-log.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-delete-log"))
		case "/sitemap-ok.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-ok"))
		default:
			http.NotFound(w, r)
		}
	}},
	{"close to the cap but not over: 480 entries", func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < 480; i++ {
			locs = append(locs, fmt.Sprintf("%s/blog/post-%d", o, i))
		}
		fmt.Fprint(w, wktURLSet(locs...))
	}},
	{"robots paths plus sitemap come to exactly 500", func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			var b strings.Builder
			for i := 0; i < 100; i++ {
				fmt.Fprintf(&b, "Disallow: /d%03d/\n", i)
			}
			w.Write([]byte(b.String()))
		case "/sitemap.xml":
			var locs []string
			for i := 0; i < 400; i++ {
				locs = append(locs, fmt.Sprintf("%s/blog/post-%d", o, i))
			}
			fmt.Fprint(w, wktURLSet(locs...))
		default:
			http.NotFound(w, r)
		}
	}},
}

// Single-target scan: the entry list, the order and the requests sent are word for word the same
// as before the change.
func TestWellKnownSingleTargetParityWithLegacy(t *testing.T) {
	for _, fx := range wktParityFixtures {
		fx := fx
		t.Run(fx.name, func(t *testing.T) {
			site := newWktSite(t, fx.handler)
			target := []string{site.origin() + "/"}

			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			legacy := wktLegacySeedWellKnown(wktCrawler(t, target, nil, nil), ctx)
			legacyReqs := site.requests()
			site.reset()
			got := wktSeeds(t, wktCrawler(t, target, nil, nil))
			gotReqs := site.requests()

			if !reflect.DeepEqual(got, legacy) {
				t.Errorf("the entry list changed\nold: %v\nnew: %v", legacy, got)
			}
			if !reflect.DeepEqual(gotReqs, legacyReqs) {
				t.Errorf("the request sequence changed\nold: %v\nnew: %v", legacyReqs, gotReqs)
			}
		})
	}
}

// Several targets (the common shape of --url-file) are the same: while the candidates stay under
// the cap, the order is "origin by origin: robots first, then sitemap".
func TestWellKnownMultiTargetParityWithLegacy(t *testing.T) {
	a := newWktSite(t, wktParityFixtures[0].handler)
	b := newWktSite(t, wktParityFixtures[1].handler)
	c := newWktSite(t, wktParityFixtures[3].handler)
	targets := []string{a.origin() + "/", b.origin() + "/x", c.origin() + "/"}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	legacy := wktLegacySeedWellKnown(wktCrawler(t, targets, nil, nil), ctx)
	got := wktSeeds(t, wktCrawler(t, targets, nil, nil))
	if !reflect.DeepEqual(got, legacy) {
		t.Errorf("the multi-target entry list changed\nold: %v\nnew: %v", legacy, got)
	}
	if len(got) == 0 {
		t.Error("the control fixture itself should have entries")
	}
}

// When the fed URLs are all on the target host they are not "discovered hosts" and no extra
// request is sent.
func TestWellKnownSeedURLsOnTargetHostChangeNothing(t *testing.T) {
	site := newWktSite(t, wktParityFixtures[0].handler)
	target := []string{site.origin() + "/"}
	seedURLs := []string{site.origin() + "/", site.origin() + "/some/page?x=1", site.origin() + "/other"}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	legacy := wktLegacySeedWellKnown(wktCrawler(t, target, nil, nil), ctx)
	legacyReqs := site.requests()
	site.reset()

	got := wktSeeds(t, wktCrawler(t, target, seedURLs, nil))
	if !reflect.DeepEqual(got, legacy) {
		t.Errorf("fed URLs on the same host should not change the entries\nold: %v\nnew: %v", legacy, got)
	}
	if !reflect.DeepEqual(site.requests(), legacyReqs) {
		t.Errorf("fed URLs on the same host should not send extra requests\nold: %v\nnew: %v", legacyReqs, site.requests())
	}
}

// The same sitemap is read only once.
//
// It is very common for a robots.txt grouped by User-agent to repeat the same Sitemap line, and
// an index may list itself again as well. The old code read it once per occurrence: wasted
// requests, and wasted slots out of the 12 reads.
func TestWellKnownDuplicateSitemapIsReadOnce(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: a\nSitemap: %[1]s/sm.xml\nUser-agent: b\nSitemap: %[1]s/sm.xml\n", origin)
		case "/sm.xml":
			// the index lists itself as well
			fmt.Fprint(w, wktIndex(origin+"/sm.xml", origin+"/child.xml"))
		case "/child.xml":
			fmt.Fprint(w, wktURLSet(origin+"/from-child"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if !reflect.DeepEqual(seeds, []string{site.origin() + "/from-child"}) {
		t.Errorf("the only entry should be /from-child, got %v", seeds)
	}
	if got := site.count("/sm.xml"); got != 1 {
		t.Errorf("/sm.xml should be read only once, got %d times: %v", got, site.requests())
	}
}

// Several targets (the shape of --url-file) share the cap of 500: round-robin by shape gives every
// host a slot instead of letting the hosts that come first in document order eat them all.
//
// Seen in the field: 20 hosts with 40 Disallow lines each, and the old code adopted the paths of
// only the first 12 hosts, while the robots.txt of the remaining 8 hosts was read for nothing.
func TestWellKnownMultiTargetCapSpreadsAcrossHosts(t *testing.T) {
	var targets []string
	for i := 0; i < 20; i++ {
		s := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
			if r.URL.Path != "/robots.txt" {
				http.NotFound(w, r)
				return
			}
			for j := 0; j < 40; j++ {
				fmt.Fprintf(w, "Disallow: /dir%02d/\n", j)
			}
		})
		targets = append(targets, s.origin()+"/")
	}
	seeds := wktSeeds(t, wktCrawler(t, targets, nil, nil))
	if len(seeds) != maxWellKnownURLs {
		t.Fatalf("800 candidates should be squeezed down to %d, got %d", maxWellKnownURLs, len(seeds))
	}
	per := map[string]int{}
	for _, s := range seeds {
		u, _ := url.Parse(s)
		per[u.Host]++
	}
	if len(per) != 20 {
		t.Errorf("all 20 hosts should have entries, got only %d", len(per))
	}
}

// end-to-end: the URLs read out of a gzip sitemap and out of index child files really are fetched
// by the crawler.
func TestWellKnownGzipAndIndexSeedsAreCrawled(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/index.xml\n", origin)
		case "/index.xml":
			fmt.Fprint(w, wktIndex(origin+"/sitemap.php?type=cats", origin+"/more.xml.gz"))
		case "/sitemap.php":
			fmt.Fprint(w, wktURLSet(origin+"/only-in-php-sitemap?a=1"))
		case "/more.xml.gz":
			w.Header().Set("Content-Type", "application/x-gzip")
			w.Write(wktGz(wktURLSet(origin + "/only-in-gz-sitemap")))
		case "/only-in-php-sitemap", "/only-in-gz-sitemap":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>arrived</body></html>")
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>home</body></html>")
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, func(cfg *config.Config, _ *Crawler) { cfg.MaxDepth = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	seen := strings.Join(c.Pages(), "\n")
	for _, p := range []string{"/only-in-php-sitemap", "/only-in-gz-sitemap"} {
		if !strings.Contains(seen, p) {
			t.Errorf("%s from the sitemap was not fetched, got pages:\n%s", p, seen)
		}
	}
}
