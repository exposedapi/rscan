package crawler

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// control cases: now that the robots.txt / sitemap of discovered hosts is read after level 0, not
// one bit of the coverage the old code (read first, then fetch level 0) obtained may be lost. The
// tests in this file use only Run and the public constructors, so they can be dropped unchanged
// onto the code from before the change (they passed there too -- they are evidence of "nothing
// got worse", not evidence of "failing before the change").

// A live discovered host: the directories declared in robots.txt and the pages that appear only
// in the sitemap must both be fetched by Run; a host that cannot connect (dial refused) in the
// same batch of seeds does not affect them.
func TestLiveDiscoveredHostSeedsAreCrawledThroughRun(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/" {
			wklHTML(w, "apex")
			return
		}
		http.NotFound(w, r)
	})
	live := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nDisallow: /admin-area/\nSitemap: "+o+"/sm.xml\n")
		case "/sm.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktURLSet(o+"/only-in-sitemap?q=1"))
		default:
			wklHTML(w, "live "+r.URL.Path)
		}
	})
	gone := wktHostSite(t, nil, nil)
	goneURL := gone.origin() + "/"
	gone.srv.Close() // dial refused

	c := wktCrawler(t, wktRoots(apex), []string{goneURL, live.origin() + "/"}, func(cfg *config.Config, _ *Crawler) {
		cfg.MaxDepth = 1
		cfg.Concurrency = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if live.count("/admin-area/") == 0 {
		t.Errorf("the directory declared in robots.txt was not fetched: %v", live.requests())
	}
	if live.count("/only-in-sitemap") == 0 {
		t.Errorf("the page that is only in the sitemap was not fetched: %v", live.requests())
	}
	if st := c.WellKnownStats(); st.HostSeeds != 2 {
		t.Errorf("2 entries should be adopted (the robots directory + the sitemap page), ledger %+v", st)
	}
}

// The seeds that arrived along the way (the archive / subdomain reconnaissance run in parallel in
// the engine and their results come in through AddSeeds) are still merged into level 0 and
// fetched together with the entries of the discovered hosts, so their descendants get the full
// depth: with --depth 1 the seeds' links (level 1) must be fetched.
//
// Now that the reading moved after level 0, the easiest thing to write is to ignore the seeds
// that arrived along the way and leave them to be merged into the next level -- that gives them
// one more level of depth and their links are then not fetched. The order it should be (the same
// as the old code) is: the starting targets, the fed URLs, the target origin entries, the
// discovered host entries, the seeds that arrived along the way, all at level 0.
func TestPendingSeedsStillJoinTheFirstLevelAlongsideDiscoveredSeeds(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/late-seed/":
			wklHTML(w, `<a href="/late-child/">child</a>`)
		default:
			wklHTML(w, "apex "+r.URL.Path)
		}
	})
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "Disallow: /from-robots/\n")
		case "/from-robots/":
			wklHTML(w, `<a href="/robots-child/">child</a>`)
		default:
			wklHTML(w, "h "+r.URL.Path)
		}
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, _ *Crawler) {
		cfg.MaxDepth = 1
		cfg.Concurrency = 1
	})
	c.AddSeeds([]string{apex.origin() + "/late-seed/"})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if h.count("/robots-child/") == 0 {
		t.Errorf("the entries of a discovered host are level 0, --depth 1 should reach their links: %v", h.requests())
	}
	if apex.count("/late-child/") == 0 {
		t.Errorf("the seeds that arrived along the way merge into level 0, --depth 1 should reach their links: %v", apex.requests())
	}
}

// With no discovered host at all (a single-target scan) Run takes exactly the old path: level 0
// fetches one batch only, and the request count has nothing to do with the reading phase.
func TestSingleTargetScanIsUnaffectedByTheDiscoveredPhase(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/":
			wklHTML(w, `<a href="/a">a</a>`)
		case "/a":
			wklHTML(w, "a")
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, wktRoots(apex), nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// target origin: robots.txt + sitemap.xml + sitemap_index.xml, pages: / and /a
	if got := len(apex.requests()); got != 5 {
		t.Errorf("a single-target scan should be exactly 5 requests, got %d: %v", got, apex.requests())
	}
}
