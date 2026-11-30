package crawler

import (
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// The few spots that survived mutation testing: change the corresponding line in wellknown.go and
// all the original tests still pass. Each test here corresponds to one concrete mutation, and
// breaking that line makes it fail.

// A text sitemap only accepts lines where "the whole line is the URL".
//
// Mutation: drop the start-of-line and end-of-line anchors from sitemapTextLineRe and an http URL
// appearing at any position is taken in. The one junk line in the original fixture ("not a url
// line") has no URL in it at all, so a missing anchor does not show. Text sitemaps in the field
// not uncommonly have explanatory prose mixed in, and the links on those lines are not sitemap
// entries.
func TestWellKnownTextSitemapOnlyTakesWholeLineURLs(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/sitemap.txt\n", o)
		case "/sitemap.txt":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "%[1]s/ok-one\n"+
				"see %[1]s/mid-line-junk for details\n"+ // URL in the middle of the line
				"visit us at %[1]s/line-end-junk\n"+ // URL at the end of the line, with words before it
				"%[1]s/trailing-junk and some more words\n"+ // more words after the URL
				"href=\"%[1]s/in-attr\"\n"+ // attribute form (without angle brackets: with them it would be taken as an XML root element, which is another path)
				"\"%[1]s/quoted\"\n"+ // with quotes
				"  %[1]s/ok-two  \r\n", o)
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, []string{site.origin() + "/"}, nil, nil))
	want := []string{site.origin() + "/ok-one", site.origin() + "/ok-two"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("a text sitemap should read out only the two lines that are entirely a URL\nwant %v\ngot %v", want, seeds)
	}
}

// Two discovered hosts declare the same central sitemap: the URLs inside are adopted only once.
//
// Mutation: drop the cross-host seen[u] check in the merge phase. Both hosts read out the same
// batch of URLs and each selects them into its own entries, and without cross-host deduplication
// each produces a copy: the same page enters the first level twice, and the per-host page ledger
// is counted twice as well.
// (In the review, "one central sitemap declared by the robots.txt of several hosts" was
// explicitly listed as a known shape.)
func TestDiscoveredHostsSharingACentralSitemapAreNotDuplicated(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	a := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %s/central.xml\n", o)
		case "/central.xml":
			fmt.Fprint(w, wktURLSet(o+"/x1", o+"/y2", o+"/z3"))
		default:
			http.NotFound(w, r)
		}
	})
	// b's robots.txt declares the central sitemap that sits on a
	b := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprintf(w, "Sitemap: %s/central.xml\n", a.origin())
			return
		}
		http.NotFound(w, r)
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(a, b), func(_ *config.Config, cw *Crawler) { cw.MaxPagesPerHost = 40 })
	seeds := wktSeeds(t, c)

	want := []string{a.origin() + "/x1", a.origin() + "/y2", a.origin() + "/z3"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("the URLs in one central sitemap should be adopted only once\nwant %v\ngot %v", want, seeds)
	}
	c.mu.Lock()
	got := c.hostPages[hostOfURL(a.origin())]
	c.mu.Unlock()
	if got != 3 {
		t.Errorf("the per-host page ledger should record 3, got %d", got)
	}
}

// The two numbers for reading discovered hosts must be pinned, not just follow the constants.
//
// Mutation: change maxDiscoveredOrigins to 1000 and discoveredWorkers to 100. The test references
// the constants themselves, so however the constants change the test changes with them, which is
// the same as testing nothing. Each of these two numbers has a reason behind it (the headroom
// left by the default 40 of --max-hosts; there is no need to queue up beyond the global
// in-flight gate's default of 10), and changing them means deliberately changing the test along
// with them.
func TestDiscoveredReadingLimitsArePinned(t *testing.T) {
	if maxDiscoveredOrigins != 100 {
		t.Errorf("maxDiscoveredOrigins should be 100, got %d", maxDiscoveredOrigins)
	}
	if discoveredWorkers != 8 {
		t.Errorf("discoveredWorkers should be 8, got %d", discoveredWorkers)
	}
	if maxDiscoveredSitemapFiles != 4 || maxDiscoveredDeclared != 3 {
		t.Errorf("the per-host read caps changed: sitemap files %d (should be 4), declared %d (should be 3)", maxDiscoveredSitemapFiles, maxDiscoveredDeclared)
	}
	if maxDiscoveredSeedsPerOrigin != 15 || maxDiscoveredSeedsTotal != 300 {
		t.Errorf("the entry caps changed: per host %d (should be 15), total %d (should be 300)", maxDiscoveredSeedsPerOrigin, maxDiscoveredSeedsTotal)
	}
}

// The total entries across discovered hosts are capped by the budget: a two-hundredth of the
// budget, which at the default budget of sixty thousand is exactly 300 (unchanged to the letter),
// shrunk proportionally at a small budget, and the cap value is used when there is no budget limit.
func TestDiscoveredSeedsTotalScalesWithBudget(t *testing.T) {
	for _, tc := range []struct{ budget, want int }{
		{0, 300}, {-1, 300}, {60000, 300}, {200000, 300}, {30000, 150}, {3000, 15}, {199, 0},
	} {
		if got := discoveredSeedsTotalFor(tc.budget); got != tc.want {
			t.Errorf("budget %d: total entries should be %d, got %d", tc.budget, tc.want, got)
		}
	}
}
