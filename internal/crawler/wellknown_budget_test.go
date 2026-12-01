package crawler

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// Reading the robots.txt / sitemap of discovered hosts happens before the crawl and spends the
// same global request budget.
//
// The defect proved in review: this step does not look at the size of the budget, 40 hosts spend
// a fixed 80 to 200 requests, and when --max-requests is turned down the budget is gone before
// the crawl even starts (budget 50: the old code fetched 47 pages, 0 after the change).
// The tests in this file use only seedWellKnown, Run and the public constructors, they reference
// no newly added symbol, so they can be dropped unchanged onto the code from before the fix --
// which is exactly the evidence of "failing before the change".

// wktStarveFixture builds the wildcard scenario from the review: one target (apex) plus n
// discovered hosts. Each host's robots.txt has 2 Disallow lines and its home page links to 2
// pages; the target has only a home page.
// No rate limit and no retries, so the request count comes out exact.
func wktStarveFixture(t *testing.T, n int) (apex *wktSite, hosts []*wktSite, seedURLs []string) {
	t.Helper()
	apex = newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>apex</body></html>")
			return
		}
		http.NotFound(w, r)
	})
	for i := 0; i < n; i++ {
		s := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<html><body><a href="/p1?a=1">x</a><a href="/p2?b=1">y</a></body></html>`)
			case "/robots.txt":
				fmt.Fprint(w, "Disallow: /adm/\nDisallow: /exp/\n")
			default:
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "<html><body>leaf</body></html>")
			}
		})
		hosts = append(hosts, s)
		seedURLs = append(seedURLs, s.origin()+"/")
	}
	return apex, hosts, seedURLs
}

// wktWellKnownHits counts the total robots.txt / sitemap requests across the hosts (that is, the
// budget this step spent).
func wktWellKnownHits(hosts []*wktSite) (total, hostsRead int) {
	for _, h := range hosts {
		n := 0
		for _, r := range h.requests() {
			if r == "/robots.txt" || strings.HasPrefix(r, "/sitemap") {
				n++
			}
		}
		total += n
		if n > 0 {
			hostsRead++
		}
	}
	return total, hostsRead
}

// With a very small budget, reading discovered hosts must not starve the crawl.
//
// The expected values are the page counts the old code from before the fix (which had no such
// step) was measured to fetch on the same fixture: budget 50 fetches 47 (3 requests in all went
// to the target's robots and the two sitemap names), budget 100 fetches 97, and once the budget
// is enough (150 and up) it fetches the full 121 -- target 1 + home pages 40 + two linked pages
// per host 80.
// Those numbers are the floor after the fix: when the budget is tight this step would rather read
// nothing than eat the crawl's share.
func TestDiscoveredPhaseDoesNotStarveCrawlAtSmallBudget(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts, seedURLs := wktStarveFixture(t, 40)

	for _, tc := range []struct {
		budget    int
		minPages  int // pages the old code fetched at the same budget
		wantHosts int // how many hosts' robots.txt should be read (how many two percent of the budget can afford)
	}{
		{50, 47, 0},
		{100, 97, 0},
		{150, 121, 1},
		{200, 121, 1},
		{250, 121, 1},
		{300, 121, 2},
	} {
		tc := tc
		t.Run(fmt.Sprintf("budget %d", tc.budget), func(t *testing.T) {
			apex.reset()
			for _, h := range hosts {
				h.reset()
			}
			c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, cw *Crawler) {
				cfg.MaxRequests = tc.budget
				cfg.MaxDepth = 2
				cw.MaxPagesPerHost = 40
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			_ = c.Run(ctx)

			pages := len(c.Pages())
			if pages < tc.minPages {
				t.Errorf("budget %d: fetched %d pages, the old code could fetch %d -- reading the robots of discovered hosts starved the crawl",
					tc.budget, pages, tc.minPages)
			}
			spent, read := wktWellKnownHits(hosts)
			// the share is 2% of the budget: the requests this step spends in all must not exceed it
			if limit := tc.budget * 2 / 100; spent > limit {
				t.Errorf("budget %d: reading robots/sitemap spent %d requests, over 2%% of the budget (%d)", tc.budget, spent, limit)
			}
			if read != tc.wantHosts {
				t.Errorf("budget %d: %d hosts should be read, got %d (requests %d)", tc.budget, tc.wantHosts, read, spent)
			}
		})
	}
}

// control: at the default budget (sixty thousand) this step is word for word as it was -- all 40
// hosts are read, each one robots.txt once + sitemap.xml once, and the adopted entries (/adm/ and
// /exp/ on each) are all fetched.
// The same holds when there is no budget limit (MaxRequests <= 0).
func TestDiscoveredPhaseIsUnchangedAtDefaultBudget(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts, seedURLs := wktStarveFixture(t, 40)

	for _, budget := range []int{config.DefaultMaxRequests, 0} {
		budget := budget
		t.Run(fmt.Sprintf("budget %d", budget), func(t *testing.T) {
			apex.reset()
			for _, h := range hosts {
				h.reset()
			}
			c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, cw *Crawler) {
				cfg.MaxRequests = budget
				cfg.MaxDepth = 2
				cw.MaxPagesPerHost = 40
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := c.Run(ctx); err != nil {
				t.Fatal(err)
			}
			spent, read := wktWellKnownHits(hosts)
			if read != 40 || spent != 80 {
				t.Errorf("budget %d: all 40 hosts should be read with 2 requests each (80 in all), got %d read and %d requests", budget, read, spent)
			}
			// target 1 + home pages 40 + linked pages 80 + robots entries 80 = 201
			if pages := len(c.Pages()); pages != 201 {
				t.Errorf("budget %d: 201 pages should be fetched, got %d", budget, pages)
			}
			st := c.WellKnownStats()
			if st.Hosts != 40 || st.HostSeeds != 80 || st.HostRequests != 80 {
				t.Errorf("budget %d: the ledger changed: %+v", budget, st)
			}
		})
	}
}

// When the share is not enough to read every host, the scale shrinks with the share rather than
// skipping the step entirely or reading on regardless.
//
// The share at budget 6000 is 120 requests, and 40 hosts at up to 5 each (200) do not fit: the
// per-host read cap is first squeezed down to 3 requests (robots.txt + at most 2 sitemaps),
// 40 x 3 = 120 fits exactly, and not one host is lost.
// The share at budget 3000 is 60, and 3 each only fits 20 hosts: the first 20 are read (in
// SeedURLs order), the rest are not.
func TestDiscoveredPhaseScalesToTheBudgetShare(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts, seedURLs := wktStarveFixture(t, 40)

	for _, tc := range []struct {
		budget    int
		wantHosts int
	}{
		{6000, 40},
		{3000, 20},
	} {
		tc := tc
		t.Run(fmt.Sprintf("budget %d", tc.budget), func(t *testing.T) {
			apex.reset()
			for _, h := range hosts {
				h.reset()
			}
			c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, _ *Crawler) {
				cfg.MaxRequests = tc.budget
			})
			seeds := wktSeeds(t, c)

			spent, read := wktWellKnownHits(hosts)
			if read != tc.wantHosts {
				t.Errorf("%d hosts should be read, got %d", tc.wantHosts, read)
			}
			if limit := tc.budget * 2 / 100; spent > limit {
				t.Errorf("reading robots/sitemap spent %d requests, over 2%% of the budget (%d)", spent, limit)
			}
			// the hosts read are the ones that come first: the order is decided by SeedURLs, not by how fast
			// they answer
			for i, h := range hosts {
				got := h.count("/robots.txt")
				want := 0
				if i < tc.wantHosts {
					want = 1
				}
				if got != want {
					t.Errorf("host #%d's robots.txt should be read %d times, got %d", i, want, got)
				}
			}
			// each host read contributes the two entries /adm/ and /exp/; the total entries are still capped
			// by the budget (a two-hundredth of the budget)
			wantSeeds := min(2*tc.wantHosts, tc.budget/200)
			if len(seeds) != wantSeeds {
				t.Errorf("there should be %d entries, got %d", wantSeeds, len(seeds))
			}
		})
	}
}

// Once the share is squeezed, the per-host read cap is squeezed with it, which is what makes the
// total spend guaranteed.
//
// A host's robots.txt declares 3 sitemaps, which under the old cap means sending 1 + 3 = 4
// requests; under the share at budget 6000 each host has an allowance of only 3 requests: only
// the first two declarations are adopted.
func TestDiscoveredPhaseScaledHostLimitsHoldTheShare(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 40; i++ {
		hosts = append(hosts, newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			switch {
			case r.URL.Path == "/robots.txt":
				fmt.Fprintf(w, "Sitemap: %[1]s/s1.xml\nSitemap: %[1]s/s2.xml\nSitemap: %[1]s/s3.xml\n", o)
			case strings.HasSuffix(r.URL.Path, ".xml"):
				fmt.Fprint(w, wktURLSet(o+"/pg"+strings.TrimSuffix(r.URL.Path, ".xml")))
			default:
				http.NotFound(w, r)
			}
		}))
	}
	c := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 6000
	})
	wktSeeds(t, c)

	total, over := 0, 0
	for i, h := range hosts {
		n := len(h.requests())
		total += n
		if n > 3 {
			if over == 0 {
				t.Errorf("host #%d sent %d requests, under the share each host gets at most 3: %v", i, n, h.requests())
			}
			over++
		}
	}
	if over > 1 {
		t.Errorf("%d hosts in all went over the limit of 3 requests each", over)
	}
	if limit := 6000 * 2 / 100; total > limit {
		t.Errorf("%d requests in all, over 2%% of the budget (%d)", total, limit)
	}
	if total < 40*3 {
		// all 40 hosts read their full 3 (robots + the 2 declared sitemaps): the share is used up, not
		// left idle
		t.Errorf("the share of 120 should be used up (40 hosts x 3), only %d was spent", total)
	}
}

// The share takes a second minimum against "the budget still left when the phase starts": when
// earlier phases have already spent well over half the budget, this step should take only a small
// slice of what is left, even if MaxRequests itself is not small.
func TestDiscoveredPhaseShareFollowsRemainingBudget(t *testing.T) {
	_, hosts, seedURLs := wktStarveFixture(t, 40)
	apex := wktHostSite(t, nil, nil)
	c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 3000
	})
	// 2000 of the budget has already been spent, only about 1000 is left: the share is 1000/20 = 50,
	// which fits 16 hosts (at least 3 each).
	// Looking only at two percent of MaxRequests (60) would let 20 hosts through.
	spendBudget(t, c, apex, 2000)
	wktSeeds(t, c)

	spent, read := wktWellKnownHits(hosts)
	if spent > 50 {
		t.Errorf("a twentieth of the roughly 1000 remaining budget is 50, yet %d requests were spent", spent)
	}
	if read == 0 || read > 16 {
		t.Errorf("with about 1000 of the budget left 1 to 16 hosts should be read, got %d", read)
	}
}

// spendBudget sends n requests to the site, spending n units of the client's budget, to simulate
// what the earlier phases spent.
func spendBudget(t *testing.T, c *Crawler, site *wktSite, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for i := 0; i < n; i++ {
		req := &model.Request{Method: http.MethodGet, URL: site.origin() + "/spend", Headers: http.Header{}, BodyKind: model.BodyNone}
		if _, err := c.cli.Do(ctx, req); err != nil {
			t.Fatalf("warm-up request #%d failed: %v", i, err)
		}
	}
}

// The share is counted in logical requests, while every request to a host that cannot connect is
// retried by the client (2 retries by default, and every attempt takes one budget unit): at worst
// one host spends 3 times what was planned. Once the share is overspent, no new host is opened
// for reading.
//
// 30 hosts that cannot connect, budget 1500: share 30, at least 3 requests each, 10 planned to be
// read. With 8-way concurrency the first batch of 8 hosts sends two requests each, robots.txt and
// sitemap.xml, x 3 attempts = 6 budget units, 48 in all -- already over the share of 30, so hosts
// 9 and 10 are not read. Without this brake 10 hosts would spend 60.
func TestDiscoveredPhaseRetriesCannotKeepSpendingPastTheShare(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var seedURLs []string
	for i := 0; i < 30; i++ {
		dead := wktHostSite(t, nil, nil)
		seedURLs = append(seedURLs, dead.origin()+"/")
		dead.srv.Close() // connection refused, every attempt fails and is retried
	}
	c := wktCrawler(t, wktRoots(apex), seedURLs, func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 1500
		cfg.Retries = 2
	})
	wktSeeds(t, c)

	phase := int(c.cli.Sent()) - len(apex.requests())
	if phase > 8*6 {
		t.Errorf("share 30 with 8-way concurrency should stop after the first batch of 8 hosts (at most 48 budget units), %d was spent", phase)
	}
	if phase < 30 {
		t.Errorf("control precondition: a host that cannot connect should really be retried and take budget, only %d was spent", phase)
	}
}
