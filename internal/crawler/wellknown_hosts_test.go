package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// Wildcard scan: the target is the apex domain alone, and the discovered hosts appear only in
// cfg.SeedURLs (see cmd/rscan/main.go and discoverHosts in engine/recon.go).
// The tests below are all built to that shape: the first site is the target, the rest are
// "discovered hosts".

// wktHostSite starts a discovered host: a nil robots / sitemap means that file does not exist.
func wktHostSite(t *testing.T, robots, sitemap func(origin string) string) *wktSite {
	t.Helper()
	return newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch {
		case r.URL.Path == "/robots.txt" && robots != nil:
			fmt.Fprint(w, robots(origin))
		case r.URL.Path == "/sitemap.xml" && sitemap != nil:
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, sitemap(origin))
		default:
			http.NotFound(w, r)
		}
	})
}

func wktRoots(sites ...*wktSite) []string {
	var out []string
	for _, s := range sites {
		out = append(out, s.origin()+"/")
	}
	return out
}

// The robots.txt and sitemap of a discovered host must be read too.
//
// Under a wildcard scan seedWellKnown looked only at the target (the apex domain), and not one of
// the admin areas and export endpoints spelled out in the robots.txt of dozens of discovered
// hosts, nor one of the entries in their sitemaps, was ever read -- yet the places on those hosts
// that links alone can never reach are exactly the ones the site declares most clearly itself.
func TestDiscoveredHostsRobotsAndSitemapAreRead(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	// b declares its own sitemap, so the default names need not be tried
	b := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nDisallow: /admin-b/\nDisallow: /export-b/*.csv\nSitemap: "+o+"/sm-b.xml\n")
		case "/sm-b.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktURLSet(o+"/only-in-sitemap-b?q=1"))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktHostSite(t, nil, func(o string) string { return wktURLSet(o + "/c-page") })

	crawler := wktCrawler(t, wktRoots(apex), wktRoots(b, c), nil)
	seeds := wktSeeds(t, crawler)

	for _, want := range []string{
		b.origin() + "/admin-b/", b.origin() + "/export-b/", b.origin() + "/only-in-sitemap-b?q=1",
		c.origin() + "/c-page",
	} {
		if !wktHas(seeds, want) {
			t.Errorf("the discovered host entry %s was not read out, got %v", want, seeds)
		}
	}

	// request ledger: the target origin is as it was (robots + the two default names); each
	// discovered host sends only the few requests it needs.
	if got := apex.requests(); !reflect.DeepEqual(got, []string{"/robots.txt", "/sitemap.xml", "/sitemap_index.xml"}) {
		t.Errorf("the requests to the target origin changed: %v", got)
	}
	if got := b.requests(); !reflect.DeepEqual(got, []string{"/robots.txt", "/sm-b.xml"}) {
		t.Errorf("host b should send exactly robots.txt + the declared sitemap, got %v", got)
	}
	if got := c.requests(); !reflect.DeepEqual(got, []string{"/robots.txt", "/sitemap.xml"}) {
		t.Errorf("host c, which has no robots.txt, should send exactly 2 requests (robots.txt + sitemap.xml), got %v", got)
	}
	st := crawler.WellKnownStats()
	if st.Hosts != 2 || st.HostRequests != 4 || st.HostSeeds != 4 || st.HostTimedOut != 0 {
		t.Errorf("the ledger is wrong: %+v", st)
	}
}

// The request count for each discovered host has a hard cap: 1 robots.txt + at most 4 sitemap
// files = 5. Even with ten sitemaps declared only the first three are adopted, and however far
// an index expands it tops up only to four.
func TestDiscoveredHostRequestCostIsBounded(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	d := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/robots.txt":
			for i := 1; i <= 10; i++ {
				fmt.Fprintf(w, "Sitemap: %s/decl%d.xml\n", o, i)
			}
		case r.URL.Path == "/decl1.xml":
			var locs []string
			for i := 0; i < 20; i++ {
				locs = append(locs, fmt.Sprintf("%s/child%d.xml", o, i))
			}
			fmt.Fprint(w, wktIndex(locs...))
		case strings.HasPrefix(r.URL.Path, "/decl"), strings.HasPrefix(r.URL.Path, "/child"):
			fmt.Fprint(w, wktURLSet(o+r.URL.Path+"-page"))
		default:
			http.NotFound(w, r)
		}
	})
	crawler := wktCrawler(t, wktRoots(apex), wktRoots(d), nil)
	seeds := wktSeeds(t, crawler)

	reqs := d.requests()
	if len(reqs) != 5 {
		t.Errorf("the worst case should be exactly 5 requests (robots.txt + 3 declared + 1 index child file), got %d: %v", len(reqs), reqs)
	}
	if d.count("/decl4") != 0 || d.count("/decl10") != 0 {
		t.Errorf("the 4th and later Sitemap declarations should not be read: %v", reqs)
	}
	if st := crawler.WellKnownStats(); st.HostRequests != 5 {
		t.Errorf("the request count on the ledger should be 5, got %+v", st)
	}
	// the child files in index decl1 were not all read, they cannot be page entries
	for _, s := range seeds {
		if strings.Contains(s, ".xml") && !strings.HasSuffix(s, "-page") {
			t.Errorf("an unread child sitemap became an entry: %s", s)
		}
	}
}

// The reading is concurrent, and the concurrency has a cap: dozens of hosts must not line up in
// one long queue and leave the crawl blank for minutes, nor may dozens of connections all be
// opened at once.
func TestDiscoveredHostsAreReadConcurrentlyAndBounded(t *testing.T) {
	wktNeedsOwnHosts(t)
	var inflight, peak atomic.Int32
	slow := func(t *testing.T) *wktSite {
		return newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			if r.URL.Path != "/robots.txt" {
				http.NotFound(w, r)
				return
			}
			n := inflight.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(150 * time.Millisecond)
			inflight.Add(-1)
			fmt.Fprint(w, "Disallow: /slow-dir/\n")
		})
	}
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 24; i++ {
		hosts = append(hosts, slow(t))
	}
	start := time.Now()
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(hosts...), nil))
	elapsed := time.Since(start)

	if got := peak.Load(); got < 2 {
		t.Errorf("discovered hosts should be read concurrently, at most %d were in flight at once", got)
	}
	// the literal 8, not a reference to discoveredWorkers: this must catch the constant being changed to 100
	if got := peak.Load(); got > 8 {
		t.Errorf("the concurrency should not exceed 8, got %d in flight at once", got)
	}
	// serial would take 24 x 150ms = 3.6s or more; 8-way concurrency about 0.5s. Plenty of headroom
	// is given, this only guards against regressing to serial.
	if elapsed > 3*time.Second {
		t.Errorf("reading 24 hosts took %v, which looks serial", elapsed)
	}
	if len(seeds) != 24 {
		t.Errorf("one entry per host (/slow-dir/), there should be 24, got %d", len(seeds))
	}
}

// At most 15 entries are adopted per discovered host, round-robin by the first path segment, with
// the robots paths the site declared itself coming first.
func TestDiscoveredHostSeedsAreSampledByFirstSegment(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string {
		var b strings.Builder
		for _, d := range []string{"admin", "export", "internal"} {
			fmt.Fprintf(&b, "Disallow: /%s/\nDisallow: /%s/deep/a\nDisallow: /%s/deep/b\n", d, d, d)
		}
		return b.String()
	}, func(o string) string {
		var locs []string
		for i := 0; i < 300; i++ {
			locs = append(locs, fmt.Sprintf("%s/blog/post-%d", o, 1000+i))
		}
		for _, s := range []string{"about-us", "pricing", "contact", "careers", "press", "help", "status", "docs"} {
			locs = append(locs, o+"/"+s)
		}
		return wktURLSet(locs...)
	})
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(h), nil))

	if len(seeds) != maxDiscoveredSeedsPerOrigin {
		t.Fatalf("exactly %d entries should be adopted per host, got %d: %v", maxDiscoveredSeedsPerOrigin, len(seeds), seeds)
	}
	first := map[string]int{}
	for _, s := range seeds {
		u, _ := url.Parse(s)
		first[strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2)[0]]++
	}
	// one each for the 12 distinct first segments (3 robots directories + blog + 8 root-level single
	// pages), then a second round tops up 3 deep paths from the robots directories to make 15
	if first["blog"] != 1 {
		t.Errorf("300 articles should take only one slot, got %d: %v", first["blog"], first)
	}
	for _, d := range []string{"admin", "export", "internal"} {
		if !wktHas(seeds, h.origin()+"/"+d+"/") {
			t.Errorf("/%s/ declared in robots should be among the entries: %v", d, seeds)
		}
	}
	for _, s := range []string{"about-us", "pricing", "contact", "careers", "press", "help", "status", "docs"} {
		if !wktHas(seeds, h.origin()+"/"+s) {
			t.Errorf("the root-level single page /%s was starved: %v", s, seeds)
		}
	}
}

// At most 300 entries in all, split evenly by round-robin: with more hosts each gets fewer, but
// nobody is eaten out by the ones that come first.
func TestDiscoveredSeedsTotalCapIsFair(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 30; i++ {
		hosts = append(hosts, wktHostSite(t, func(o string) string {
			var b strings.Builder
			for j := 0; j < 30; j++ {
				fmt.Fprintf(&b, "Disallow: /dir%02d/\n", j)
			}
			return b.String()
		}, nil))
	}
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(hosts...), nil))

	if len(seeds) != maxDiscoveredSeedsTotal {
		t.Fatalf("30 hosts x 15 each = 450, which should be squeezed down to %d by the total cap, got %d", maxDiscoveredSeedsTotal, len(seeds))
	}
	per := map[string]int{}
	for _, s := range seeds {
		u, _ := url.Parse(s)
		per[u.Host]++
	}
	if len(per) != 30 {
		t.Errorf("every host should get slots, got only %d hosts with entries", len(per))
	}
	for h, n := range per {
		if n != maxDiscoveredSeedsTotal/30 {
			t.Errorf("with an even split each host should have exactly %d, %s has %d", maxDiscoveredSeedsTotal/30, h, n)
		}
	}
}

// The entries of a discovered host count against the per-host page cap, and take at most half of
// it.
//
// The entries are the first level, ahead of any page reached by a link. If they took no slot, the
// per-host cap (--pages-per-host) would be mere decoration: however many lines the site writes,
// that many pages get fetched.
func TestDiscoveredSeedsCountAgainstPerHostCap(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	robots := func(o string) string {
		var b strings.Builder
		for j := 0; j < 30; j++ {
			fmt.Fprintf(&b, "Disallow: /dir%02d/\n", j)
		}
		return b.String()
	}
	h := wktHostSite(t, robots, nil)
	hostname := hostOfURL(h.origin())

	cases := []struct{ limit, wantSeeds int }{
		{40, 15}, // the command-line default: half is 20, take 15
		{10, 5},  // half
		{3, 1},
		{1, 0},  // half is 0: read none, all slots left to the home page's links
		{0, 15}, // unlimited: nothing is recorded
	}
	for _, tc := range cases {
		c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(_ *config.Config, cw *Crawler) { cw.MaxPagesPerHost = tc.limit })
		h.reset()
		seeds := wktSeeds(t, c)
		if len(seeds) != tc.wantSeeds {
			t.Errorf("per-host cap %d: entries should be %d, got %d", tc.limit, tc.wantSeeds, len(seeds))
		}
		c.mu.Lock()
		got := c.hostPages[hostname]
		c.mu.Unlock()
		want := tc.wantSeeds
		if tc.limit == 0 {
			want = 0 // with no cap set hostPages records nothing in the first place
		}
		if got != want {
			t.Errorf("per-host cap %d: hostPages should record %d, got %d", tc.limit, want, got)
		}
		if tc.limit == 1 && len(h.requests()) != 0 {
			t.Errorf("with 0 slots no request should be wasted: %v", h.requests())
		}
	}
}

// One more line of defence: should the host's slots already be full from elsewhere, the entries
// must not push the host past the cap, and must be recorded on the "fetched fewer" ledger.
func TestDiscoveredSeedsRespectAlreadyFullHost(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string { return "Disallow: /a/\nDisallow: /b/\nDisallow: /c/\n" }, nil)
	hostname := hostOfURL(h.origin())
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(_ *config.Config, cw *Crawler) {
		cw.MaxPagesPerHost = 10
		cw.hostPages[hostname] = 9 // only one slot left
	})
	seeds := wktSeeds(t, c)
	if len(seeds) != 1 {
		t.Errorf("with only one slot left only 1 entry should be let through, got %v", seeds)
	}
	dropped, hosts := c.HostCapped()
	if dropped != 2 || len(hosts) != 1 || hosts[0].Host != hostname {
		t.Errorf("the 2 entries blocked by the cap should be recorded on the per-host ledger, got %d %+v", dropped, hosts)
	}
}

// end-to-end: the entries are fetched at the first level, while the per-host page cap is still a cap.
func TestDiscoveredSeedsEndToEndHonourPerHostCap(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var pagesHit sync.Map
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch {
		case r.URL.Path == "/robots.txt":
			for j := 0; j < 30; j++ {
				fmt.Fprintf(w, "Disallow: /robots-dir%02d/\n", j)
			}
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			var b strings.Builder
			b.WriteString("<html><body>")
			for j := 0; j < 30; j++ {
				fmt.Fprintf(&b, `<a href="/link-%02d/x">l</a>`, j)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
		case strings.HasPrefix(r.URL.Path, "/robots-dir"), strings.HasPrefix(r.URL.Path, "/link-"):
			pagesHit.Store(r.URL.Path, true)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>leaf</body></html>")
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, cw *Crawler) {
		cfg.MaxDepth = 2
		cfg.Concurrency = 1
		cw.MaxPagesPerHost = 10
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	robotsDirs, links := 0, 0
	pagesHit.Range(func(k, _ any) bool {
		if strings.HasPrefix(k.(string), "/robots-dir") {
			robotsDirs++
		} else {
			links++
		}
		return true
	})
	if robotsDirs != 5 {
		t.Errorf("half of the cap of 10 (5) goes to the robots entries, got %d fetched", robotsDirs)
	}
	// the home page is itself a fed seed and takes no slot; 5 entries + 5 links = 10
	if robotsDirs+links > 10 {
		t.Errorf("the per-host page cap is 10, yet %d pages were fetched (entries %d + links %d)", robotsDirs+links, robotsDirs, links)
	}
	if links == 0 {
		t.Error("the other half of the slots should be left to pages crawled along the home page's links, not one was fetched")
	}
}

// The entries on a discovered host go through the scope gate and the destructive gate too, and a
// URL that is already a crawl entry is not adopted again.
func TestDiscoveredSeedsGoThroughScopeAndDangerGates(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string {
		return "Disallow: /logout-all\nDisallow: /account/delete\nDisallow: /reports/\n"
	}, func(o string) string {
		return wktURLSet(o+"/", o+"/keep-me", "http://elsewhere.invalid/x", o+"/purge-cache")
	})
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(h), nil))
	want := []string{h.origin() + "/reports/", h.origin() + "/keep-me"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("entry should be %v, got %v", want, seeds)
	}
}

// Overall time limit: a few hosts leaving requests hanging must not hold up the start of the crawl.
func TestDiscoveredPhaseHasWallClockLimit(t *testing.T) {
	old := discoveredPhaseTimeout
	discoveredPhaseTimeout = 1500 * time.Millisecond
	t.Cleanup(func() { discoveredPhaseTimeout = old })

	apex := wktHostSite(t, nil, nil)
	release := make(chan struct{})
	hang := func() *wktSite {
		return newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		})
	}
	fast := func() *wktSite {
		return wktHostSite(t, func(o string) string { return "Disallow: /fast-dir/\n" }, nil)
	}
	f1, f2 := fast(), fast()
	hosts := []*wktSite{f1, f2}
	for i := 0; i < 10; i++ {
		hosts = append(hosts, hang())
	}
	crawler := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), nil)
	// the hanging handlers must be released before the server closes, otherwise Close waits for them
	// forever
	defer close(release)

	start := time.Now()
	seeds := wktSeeds(t, crawler)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("the overall time limit is 1.5s, yet it waited %v", elapsed)
	}
	if !wktHas(seeds, f1.origin()+"/fast-dir/") || !wktHas(seeds, f2.origin()+"/fast-dir/") {
		t.Errorf("the entries of the fast-responding hosts should be kept, got %v", seeds)
	}
	// 8-way concurrency, the first 8 (2 fast + 6 hanging) fill it up, and once the fast ones are read
	// their 2 slots are taken over by hanging ones, so the remaining 2 never got its turn
	if st := crawler.WellKnownStats(); st.HostTimedOut != 2 {
		t.Errorf("should record 2 hosts that never got its turn, got %+v", st)
	}
}

// When the request budget is exhausted the reading stops at once, with no panic and no overspend.
func TestDiscoveredReadingStopsAtBudget(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 6; i++ {
		hosts = append(hosts, wktHostSite(t, func(o string) string { return "Disallow: /d/\n" }, nil))
	}
	c := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, _ *Crawler) { cfg.MaxRequests = 5 })
	wktSeeds(t, c)
	// count what the server really received: under concurrency the client's counter may record a few
	// extra refused attempts
	total := len(apex.requests())
	for _, h := range hosts {
		total += len(h.requests())
	}
	if total > 5 {
		t.Errorf("the request budget is 5, yet the server received %d requests", total)
	}
}

// A host that cannot connect must not drag down the other hosts.
func TestDiscoveredDeadHostDoesNotBlockOthers(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	dead := wktHostSite(t, nil, nil)
	deadURL := dead.origin() + "/"
	dead.srv.Close()
	live := wktHostSite(t, func(o string) string { return "Disallow: /live-dir/\n" }, nil)
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), []string{deadURL, live.origin() + "/"}, nil))
	if !wktHas(seeds, live.origin()+"/live-dir/") {
		t.Errorf("a host that cannot connect should not affect the live hosts, got %v", seeds)
	}
}

// Reading discovered hosts depends only on SeedURLs: each host is read once, no matter how many
// times it appears in SeedURLs; the target host and hosts outside the scope do not count.
func TestDiscoveredOriginsAreDeduplicatedAndScoped(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string { return "Disallow: /x/\n" }, nil)
	seedURLs := []string{
		h.origin() + "/", h.origin() + "/page1", h.origin() + "/page2?q=1", // three lines for the same host
		apex.origin() + "/other",     // the target itself: not counted as discovered
		"http://elsewhere.invalid/z", // outside the scope
		"not a url",
	}
	c := wktCrawler(t, wktRoots(apex), seedURLs, nil)
	origins, skipped := c.discoveredOrigins()
	if !reflect.DeepEqual(origins, []string{h.origin()}) || skipped != 0 {
		t.Errorf("the only discovered origin should be %s, got %v (skipped %d)", h.origin(), origins, skipped)
	}
	wktSeeds(t, c)
	if got := h.count("/robots.txt"); got != 1 {
		t.Errorf("robots.txt should be read only once, got %d", got)
	}
}

// When the host count goes over the cap only the leading ones are read, and how many were skipped
// is recorded.
func TestDiscoveredOriginsAreCapped(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var seedURLs []string
	// the literals 100 / 107, not a reference to maxDiscoveredOrigins: this must catch the constant being raised
	for i := 0; i < 107; i++ {
		seedURLs = append(seedURLs, fmt.Sprintf("http://127.0.0.1:%d/", 20000+i))
	}
	c := wktCrawler(t, wktRoots(apex), seedURLs, nil)
	origins, skipped := c.discoveredOrigins()
	if len(origins) != 100 || skipped != 7 {
		t.Errorf("100 should be taken and 7 skipped, got %d and %d skipped", len(origins), skipped)
	}
}

// Reading the discovered hosts must speak up live (product standard: live progress), with one
// robots.txt log line for every host finished.
func TestDiscoveredHostsReportProgress(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h1 := wktHostSite(t, func(o string) string { return "Disallow: /one/\n" }, nil)
	h2 := wktHostSite(t, func(o string) string { return "Disallow: /two/\n" }, nil)
	c := wktCrawler(t, wktRoots(apex), wktRoots(h1, h2), nil)
	var mu sync.Mutex
	var lines []string
	c.Log = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	wktSeeds(t, c)
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(lines, "\n")
	for _, s := range []*wktSite{h1, h2} {
		if !strings.Contains(joined, "robots.txt: "+s.origin()) {
			t.Errorf("no progress log after host %s was read:\n%s", s.origin(), joined)
		}
	}
	if !strings.Contains(joined, "wildcard hosts: read 2 hosts") {
		t.Errorf("there should be a summary line at the end:\n%s", joined)
	}
}

// An entry the target origin already adopted is not adopted again when a discovered host's
// sitemap lists it once more, and does not waste the host's quota.
func TestDiscoveredSeedsSkipWhatTargetAlreadyAdopted(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex := wktAdminSite(t)
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/sitemap.xml":
			fmt.Fprint(w, wktURLSet(apex.origin()+"/admin/", o+"/own-page"))
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(_ *config.Config, cw *Crawler) { cw.MaxPagesPerHost = 20 })
	seeds := wktSeeds(t, c)

	want := []string{apex.origin() + "/admin/", h.origin() + "/own-page"}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("entry should be %v, got %v", want, seeds)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if got := c.hostPages[hostOfURL(apex.origin())]; got != 0 {
		t.Errorf("an entry the target origin already adopted should not be recorded against the host quota again, got %d recorded", got)
	}
}

// wktAdminSite starts a site whose robots.txt declares /admin/, as the precondition for "the
// target origin has already adopted /admin/".
func wktAdminSite(t *testing.T) *wktSite {
	t.Helper()
	return wktHostSite(t, func(o string) string { return "Disallow: /admin/\n" }, nil)
}

// The entry list depends only on the order of SeedURLs and the content of each host, not on which
// host answers first.
//
// The order of the concurrent reads is not deterministic, but the result must be: only when two
// scans of the same target hand out word for word the same entries do the report and the
// reproduction mean anything.
func TestDiscoveredSeedsDoNotDependOnResponseOrder(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var pattern atomic.Int32
	var hosts []*wktSite
	for i := 0; i < 12; i++ {
		i := i
		hosts = append(hosts, newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			if r.URL.Path != "/robots.txt" {
				http.NotFound(w, r)
				return
			}
			// on the first pass the leading hosts answer slowly, on the second the other way round
			d := i
			if pattern.Load() == 1 {
				d = 11 - i
			}
			time.Sleep(time.Duration(d) * 15 * time.Millisecond)
			for j := 0; j < 20; j++ {
				fmt.Fprintf(w, "Disallow: /dir%02d/\n", j)
			}
		}))
	}
	cfgTune := func(_ *config.Config, cw *Crawler) { cw.MaxPagesPerHost = 20 }

	first := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(hosts...), cfgTune))
	pattern.Store(1)
	second := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(hosts...), cfgTune))
	if len(first) == 0 {
		t.Fatal("control precondition: there should be entries")
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("the response order changed, the entry list should not\nfirst pass: %v\nsecond pass: %v", first, second)
	}
}

// Discovered hosts are newly added reading with no old behaviour to keep: of the declared
// sitemaps and the child files an index expands to, not one is read whose URL points at a
// destructive action (reading one is a GET, and URLs like /logout take effect on a GET).
func TestDiscoveredHostSitemapsGoThroughDangerGate(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "Sitemap: %[1]s/logout-sitemap.xml\nSitemap: %[1]s/idx.xml\n", o)
		case "/idx.xml":
			fmt.Fprint(w, wktIndex(o+"/purge-list.xml", o+"/delete-old.php?x=1", o+"/good.xml"))
		case "/good.xml":
			fmt.Fprint(w, wktURLSet(o+"/from-good"))
		default:
			http.NotFound(w, r)
		}
	})
	seeds := wktSeeds(t, wktCrawler(t, wktRoots(apex), wktRoots(h), nil))
	if !reflect.DeepEqual(seeds, []string{h.origin() + "/from-good"}) {
		t.Errorf("the only entry should be /from-good, got %v", seeds)
	}
	for _, r := range h.requests() {
		if strings.Contains(r, "logout") || strings.Contains(r, "purge") || strings.Contains(r, "delete") {
			t.Errorf("a destructive sitemap URL should not be requested: %s (all requests %v)", r, h.requests())
		}
	}
}
