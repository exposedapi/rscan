package crawler

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// Two loose ends on the child files of a sitemap index.
//
// The previous round read every child file in the index as a sitemap (no longer only the ones
// ending in .xml), and the review proved two places where that is worse than the old code:
//  1. in a malformed index (what it lists is really HTML pages) those pages used to be fetched as
//     entries, now they are read once, found not to be a sitemap, and dropped;
//  2. out-of-scope non-.xml child files take up a read slot before it turns out they cannot be
//     read, squeezing the in-scope child files behind them into "not read".
//
// The tests in this file use only seedWellKnown and the shared constructors, they reference no
// newly added symbol, and can be run as-is against the code before the fix.

// wktHTMLPage returns an ordinary HTML page.
func wktHTMLPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, `<html><body><a href="/deeper">d</a></body></html>`)
}

// A malformed index: what the <sitemapindex> lists is HTML pages.
//
// The old code took a non-.xml loc straight to be a page entry, so those pages were fetched all
// the same. After the change to "read it as a sitemap first", once the read shows it is not a
// sitemap at all (no sitemap root element and no <loc>), we have to fall back to the old
// behaviour and treat it as a page entry, otherwise the request is spent all the same and nobody
// ever looks at the page again.
func TestWellKnownIndexOfHTMLPagesStillSeedsThem(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/a.html", o+"/b?x=1", o+"/c/d"))
		case "/a.html", "/b", "/c/d":
			wktHTMLPage(w)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))

	want := []string{
		normalizeURL(site.origin() + "/a.html"), normalizeURL(site.origin() + "/b?x=1"), normalizeURL(site.origin() + "/c/d"),
	}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("the HTML pages listed in the index should still be entries (that is what the old code did)\nwant %v\ngot %v", want, seeds)
	}
	// The request count is bounded: robots.txt + the two default names + one read per child file
	// (once the read shows it is a page, the crawl stage fetches it again)
	if got := len(site.requests()); got != 6 {
		t.Errorf("should be exactly 6 requests (robots + the two default names + 3 child files), got %d: %v", got, site.requests())
	}
}

// Control: a child file that really does read as a sitemap must not become a page entry because
// of this.
//
// A real urlset (with URLs and without), and a real index, are all sitemaps, not pages; only the
// ones that are "neither a sitemap root element nor carrying a <loc>" fall back to the old
// behaviour. A feed (rss) is not a sitemap, and the old code treated it as a page.
func TestWellKnownIndexFallbackDoesNotSeedRealSitemaps(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/real.php?t=1", o+"/page.html", o+"/empty.php", o+"/nested.php", o+"/feed"))
		case "/real.php":
			fmt.Fprint(w, wktURLSet(o+"/from-real"))
		case "/empty.php":
			fmt.Fprint(w, wktURLSet())
		case "/nested.php":
			fmt.Fprint(w, wktIndex(o+"/inner.php"))
		case "/inner.php":
			fmt.Fprint(w, wktURLSet(o+"/from-inner"))
		case "/page.html":
			wktHTMLPage(w)
		case "/feed":
			w.Header().Set("Content-Type", "application/rss+xml")
			fmt.Fprint(w, `<?xml version="1.0"?><rss version="2.0"><channel><item><link>http://x/y</link></item></channel></rss>`)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))

	want := []string{
		site.origin() + "/from-real", site.origin() + "/page.html", site.origin() + "/feed", site.origin() + "/from-inner",
	}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("entry should be %v\ngot %v", want, seeds)
	}
	for _, s := range seeds {
		if strings.Contains(s, "real.php") || strings.Contains(s, "empty.php") || strings.Contains(s, "nested.php") || strings.Contains(s, "inner.php") {
			t.Errorf("a child file that reads as a sitemap should not become a page entry: %s", s)
		}
	}
}

// Control: a child file in the index that ends in .xml is not made a page entry even when the
// read shows it is not a sitemap -- the old code never did that either (everything ending in
// .xml is read as a sitemap, and if nothing comes out, so be it). The fallback to a page entry is
// opened only for the batch the old code treated as pages (child files without .xml), it must not
// be widened to .xml as a side effect.
func TestWellKnownIndexXMLChildThatIsNotASitemapIsNotSeeded(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/not-a-map.xml", o+"/real2.xml"))
		case "/not-a-map.xml":
			wktHTMLPage(w)
		case "/real2.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-real2"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if want := []string{site.origin() + "/from-real2"}; !reflect.DeepEqual(seeds, want) {
		t.Errorf("entry should be only %v, got %v", want, seeds)
	}
}

// Same for discovered hosts: there is no old behaviour to preserve there, but the pages in a
// malformed index must not be dropped either.
func TestWellKnownDiscoveredHostIndexOfHTMLPagesStillSeedsThem(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktIndex(o+"/h1.html", o+"/h2.html"))
		case "/h1.html", "/h2.html":
			wktHTMLPage(w)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(h), nil))
	want := []string{h.origin() + "/h1.html", h.origin() + "/h2.html"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("the discovered host's entry should be %v, got %v", want, seeds)
	}
	if got := len(h.requests()); got > 5 {
		t.Errorf("at most 5 requests per discovered host, got %d: %v", got, h.requests())
	}
}

// Out-of-scope index child files do not take up read slots.
//
// There are 12 slots (the two default names take 2, the child files 10). An out-of-scope URL is
// refused before a request is really sent, but it took a slot first: when the first 10 child
// files in the index are outside and the last 10 are inside, not one of the inside ones is read.
func TestWellKnownOutOfScopeIndexChildrenDoNotTakeReadSlots(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			var locs []string
			for i := 0; i < 10; i++ {
				locs = append(locs, fmt.Sprintf("http://cdn-elsewhere.invalid/s.php?p=%d", i))
			}
			for i := 0; i < 10; i++ {
				locs = append(locs, fmt.Sprintf("%s/map.php?p=%d", o, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		case r.URL.Path == "/map.php":
			fmt.Fprint(w, wktURLSet(o+"/from-map-"+r.URL.Query().Get("p")))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	seeds := wktSeeds(t, c)

	if len(seeds) != 10 {
		t.Fatalf("all 10 in-scope child files should be read and each yield one entry, got %d: %v", len(seeds), seeds)
	}
	for i := 0; i < 10; i++ {
		if want := fmt.Sprintf("%s/from-map-%d", site.origin(), i); !wktHas(seeds, want) {
			t.Errorf("missing entry %s, got %v", want, seeds)
		}
	}
	if got := site.count("/map.php"); got != 10 {
		t.Errorf("the in-scope child files should be read 10 times, got %d", got)
	}
	// Out-of-scope ones do not count as "not read": they could never be read anyway, so they must
	// not get mixed into the ledger of "how much the read cap truncated"
	if st := c.WellKnownStats(); st.UnreadSitemaps != 0 {
		t.Errorf("out-of-scope child files should not be recorded as not read because of the read cap, got %d recorded", st.UnreadSitemaps)
	}
}

// Same as above with every child file ending in .xml (the old code has the same flaw): the
// out-of-scope ones take the slots first, the inside ones are squeezed out and land in add() as
// page entries (an XML file fetched as a page, out of which nothing can grow). After the fix the
// inside ones are read as sitemaps as usual.
func TestWellKnownOutOfScopeXMLIndexChildrenDoNotTakeReadSlots(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			var locs []string
			for i := 0; i < 10; i++ {
				locs = append(locs, fmt.Sprintf("http://cdn-elsewhere.invalid/s%d.xml", i))
			}
			for i := 0; i < 10; i++ {
				locs = append(locs, fmt.Sprintf("%s/map%d.xml", o, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		case strings.HasPrefix(r.URL.Path, "/map"):
			fmt.Fprint(w, wktURLSet(o+"/from"+strings.TrimSuffix(r.URL.Path, ".xml")))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	if len(seeds) != 10 {
		t.Fatalf("should be 10 entries (one read out of each child file), got %d: %v", len(seeds), seeds)
	}
	for _, s := range seeds {
		if strings.HasSuffix(s, ".xml") {
			t.Errorf("a child sitemap was taken as a page entry: %s", s)
		}
	}
}

// When out-of-scope child files sit in the middle of the in-scope ones, only the in-scope ones
// take a slot and only they count towards "not read": in-scope ones beyond the read slots are
// still recorded honestly as "not read" (the meaning of a slot has not changed).
func TestWellKnownInScopeChildrenBeyondSlotsStillCountedUnread(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			var locs []string
			// 5 out-of-scope ones sit in the middle, they must not affect the bookkeeping of the
			// 25 in-scope ones: 10 read, 15 not read
			for i := 0; i < 25; i++ {
				locs = append(locs, fmt.Sprintf("%s/m.php?p=%d", o, i))
				if i == 3 {
					for j := 0; j < 5; j++ {
						locs = append(locs, fmt.Sprintf("http://cdn-elsewhere.invalid/x.php?p=%d", j))
					}
				}
			}
			fmt.Fprint(w, wktIndex(locs...))
		case r.URL.Path == "/m.php":
			fmt.Fprint(w, wktURLSet(o+"/from-m-"+r.URL.Query().Get("p")))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	seeds := wktSeeds(t, c)
	if len(seeds) != maxSitemapFetches-2 {
		t.Errorf("should read 10 child files and yield 10 entries, got %d", len(seeds))
	}
	if st := c.WellKnownStats(); st.UnreadSitemaps != 15 {
		t.Errorf("10 of the 25 in-scope child files were read, 15 should be recorded as not read, got %d", st.UnreadSitemaps)
	}
}
