package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// Handling of late passive seeds (the historical archives come back slower than the crawl).
//
// There used to be two gaps:
//   - the main loop waited for seeds only when the queue had emptied. On a site that runs out of
//     levels first, nobody fetched the URLs the archives delivered late -- the engine only waited
//     for the archives to finish after Run returned, and by then nobody would read whatever
//     AddSeeds fed in;
//   - seeds awaited after the queue had emptied were crawled on from the depth already used,
//     whereas the comment said "level with the initial targets, taking no depth", so a site with
//     only two levels could crawl only two levels of the seeds hanging off it.

// rcChainSite starts a chain site: home -> a1 -> ... -> a<maxA> (maxA=0 means the home page has
// no outgoing link); /seed -> s1 -> s2 -> ... (an endless chain, crawled as many levels deep as
// the depth allows, used to measure "how many levels of depth the seeds got").
// /late/<n> is a leaf page, used to measure "how many seeds were fetched".
func rcChainSite(t *testing.T, maxA int, hl *rcHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		num := func(prefix string) (int, bool) {
			if !strings.HasPrefix(p, prefix) {
				return 0, false
			}
			n, err := strconv.Atoi(strings.TrimPrefix(p, prefix))
			return n, err == nil
		}
		switch {
		case p == "/":
			if maxA >= 1 {
				fmt.Fprint(w, `<html><body>home <a href="/a1">a1</a></body></html>`)
			} else {
				fmt.Fprint(w, `<html><body>home</body></html>`)
			}
		case p == "/seed":
			fmt.Fprint(w, `<html><body>seed <a href="/s1">s1</a></body></html>`)
		default:
			if n, ok := num("/a"); ok {
				if n < maxA {
					fmt.Fprintf(w, `<html><body>a%d <a href="/a%d">next</a></body></html>`, n, n+1)
				} else {
					fmt.Fprintf(w, `<html><body>a%d end</body></html>`, n)
				}
				return
			}
			if n, ok := num("/s"); ok {
				fmt.Fprintf(w, `<html><body>s%d <a href="/s%d">next</a></body></html>`, n, n+1)
				return
			}
			if strings.HasPrefix(p, "/late/") {
				fmt.Fprint(w, `<html><body>late leaf</body></html>`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// rcSeedChain picks out of the request log the pages on the seed chain that were fetched, and
// returns them sorted by path.
func rcSeedChain(hl *rcHits) []string {
	var got []string
	for _, h := range hl.all() {
		if h == "/seed" {
			got = append(got, h)
			continue
		}
		if strings.HasPrefix(h, "/s") {
			if _, err := strconv.Atoi(strings.TrimPrefix(h, "/s")); err == nil {
				got = append(got, h)
			}
		}
	}
	return got
}

// rcLateSeedsAfter waits until the site has received the waitFor request, waits settle on top of
// that, and only then feeds the seeds in and closes the seed gate.
// The returned channel is closed after AddSeeds.
//
// The timing is not "so many milliseconds from the start": when the machine is busy the crawl is
// slow and a timed seed could land in the middle of the crawl (that is "early", not the "late"
// this is meant to test). It follows the site's own requests, independent of how fast the machine
// is.
func rcLateSeedsAfter(cw *Crawler, hl *rcHits, waitFor string, settle time.Duration, seeds []string) <-chan struct{} {
	gate := make(chan struct{})
	added := make(chan struct{})
	cw.SetSeedGate(gate)
	go func() {
		defer close(added)
		defer close(gate)
		for deadline := time.Now().Add(20 * time.Second); !hl.has(waitFor) && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(settle)
		cw.AddSeeds(seeds)
	}()
	return added
}

func rcLateURLs(origin string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s/late/%d", origin, i)
	}
	return out
}

// A late seed chain must get the full depth, no matter how the crawl ended.
//
// Four situations (MaxDepth=3, i.e. levels 0 to 3, four levels in all):
//
//	seeds given from the start                   -- there is no "late" about it, behaviour unchanged, four levels
//	the site empties at level 2                  -- it used to crawl only /seed, /s1, two levels (continuing from the depth already used)
//	the site empties at level 1                  -- it used to crawl only three levels
//	the site is five levels deep, levels run out -- it used to crawl none at all (the seeds lay in the queue with nobody to fetch them)
func TestLateSeedChainGetsFullDepth(t *testing.T) {
	full := []string{"/seed", "/s1", "/s2", "/s3"}
	cases := []struct {
		name  string
		maxA  int
		late  bool
		last  string   // the last page the main crawl will request: the seeds arrive only after it shows up
		chain []string // the seed chain we want fetched
	}{
		{"seeds given from the start", 1, false, "", full},
		{"site empties at level 2, seeds arrive late", 1, true, "/a1", full},
		{"site empties at level 1, seeds arrive late", 0, true, "/", full},
		{"site five levels deep, seeds arrive late", 5, true, "/a3", full},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hl := &rcHits{}
			srv := rcChainSite(t, tc.maxA, hl)
			var added <-chan struct{}
			cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
				if !tc.late {
					cfg.SeedURLs = []string{srv.URL + "/seed"}
					return
				}
				added = rcLateSeedsAfter(cc, hl, tc.last, 300*time.Millisecond, []string{srv.URL + "/seed"})
			})
			if tc.late {
				<-added
			}
			if got := rcSeedChain(hl); !rcSameStrings(got, tc.chain) {
				t.Errorf("the seed chain should have fetched %v, got %v", tc.chain, got)
			}
			if cw.hasPendingSeeds() {
				t.Error("seeds are still lying in the queue with nobody to fetch them")
			}
			// the depth cap still governs late seeds: level 5, /s4, must not be fetched
			if hl.has("/s4") {
				t.Error("late seeds went past the depth cap, /s4 should not have been fetched")
			}
		})
	}
}

// control: seeds that arrive along the way are merged into the level current at the time, and the
// behaviour is exactly as it was before -- they hang off the depth already reached, so only three
// levels are left (/seed /s1 /s2), not four.
//
// This is the line between "early" and "late": only seeds picked up after the main loop has ended
// (the queue emptied or the levels ran out) count from level 0 as entries on a level with the
// initial targets.
func TestEarlyDeliveredSeedsKeepTheirDepth(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		switch {
		case p == "/":
			time.Sleep(600 * time.Millisecond) // level 0 is still running, the seeds have already arrived
			fmt.Fprint(w, `<html><body>home <a href="/a1">a1</a></body></html>`)
		case p == "/a1":
			fmt.Fprint(w, `<html><body>a1</body></html>`)
		case p == "/seed":
			fmt.Fprint(w, `<html><body>seed <a href="/s1">s1</a></body></html>`)
		case strings.HasPrefix(p, "/s") && len(p) > 2 && p[2] >= '0' && p[2] <= '9':
			n, _ := strconv.Atoi(p[2:])
			fmt.Fprintf(w, `<html><body>s%d <a href="/s%d">next</a></body></html>`, n, n+1)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	var added <-chan struct{}
	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		added = rcLateSeedsAfter(cc, hl, "/", 0, []string{srv.URL + "/seed"}) // the home-page request has arrived and is still slowly returning: level 0 is running
	})
	<-added
	want := []string{"/seed", "/s1", "/s2"}
	if got := rcSeedChain(hl); !rcSameStrings(got, want) {
		t.Errorf("seeds arriving along the way should carry on down from level 1 %v, got %v", want, got)
	}
}

// control: with no late seeds, the sequence of requests sent does not change by a single byte.
//
// Concurrency 1 makes the crawl order deterministic; the wanted sequence is taken from the
// implementation from before the change.
// Three "no seed" situations: no seed gate, the seed gate closed from the start, the seed gate
// open but no seed ever arriving (closed when its time is up).
func TestNoLateSeedsMeansIdenticalRequests(t *testing.T) {
	want := []string{
		"/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/", "/a1", "/a2",
	}
	for _, mode := range []string{"no-gate", "closed-gate", "gate-closes-empty"} {
		t.Run(mode, func(t *testing.T) {
			hl := &rcHits{}
			srv := rcChainSite(t, 2, hl)
			rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
				cfg.Concurrency = 1
				switch mode {
				case "closed-gate":
					g := make(chan struct{})
					close(g)
					cc.SetSeedGate(g)
				case "gate-closes-empty":
					g := make(chan struct{})
					cc.SetSeedGate(g)
					go func() {
						time.Sleep(300 * time.Millisecond)
						close(g)
					}()
				}
			})
			if got := hl.all(); !rcSameStrings(got, want) {
				t.Errorf("with no late seeds the request sequence should be exactly identical to before the change:\n  want %v\n  got  %v", want, got)
			}
		})
	}
}

// Cap one: the extra part of the late seed crawl may take at most a quarter of MaxPages in all.
//
// "The extra part" means the levels the old logic could never reach. The site is five levels deep,
// the levels are already used up, and of the 30 seeds arriving afterwards the old logic would
// fetch none at all; the new logic fetches at most MaxPages/4 of them and records the rest in
// LateSeedsCapped.
func TestLateSeedsBeyondOldDepthAreCappedAtAQuarter(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 5, hl)
	seeds := rcLateURLs(srv.URL, 30)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 100
		added = rcLateSeedsAfter(cc, hl, "/a3", 300*time.Millisecond, seeds)
	})
	<-added

	budget := 100 / lateSeedBudgetDiv
	if got := len(hl.pathsWithPrefix("/late/")); got != budget {
		t.Errorf("late seeds should have fetched exactly MaxPages/4 = %d, got %d", budget, got)
	}
	if got := cw.LateSeedsCapped(); got != 30-budget {
		t.Errorf("the seeds held back by the budget should be recorded as %d, got %d", 30-budget, got)
	}
	// the total page count is not exceeded either: 4 pages of main crawl + the seeds within the budget
	if got := len(cw.Pages()); got > 4+budget {
		t.Errorf("page count %d is over main crawl 4 + budget %d", got, budget)
	}
	// no overlap with the two existing ledgers
	if byPages, _ := cw.Capped(); byPages != 0 {
		t.Errorf("the global page cap was not reached, yet %d was recorded", byPages)
	}
	if dropped, _ := cw.HostCapped(); dropped != 0 {
		t.Errorf("no per-host cap was set, yet %d was recorded", dropped)
	}
}

// control: the levels the old logic would have crawled anyway are not subject to this quarter
// limit, exactly as before.
//
// The site empties at level 1, and in the old logic (continuing from the depth already used) the
// 30 seeds arriving afterwards were to be crawled.
// With a page cap of 100 the budget is only 25, but these seeds are on "levels the old logic could
// reach", so they are all crawled and no truncation is recorded.
func TestLateSeedsWithinOldDepthAreNotBudgeted(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 0, hl)
	seeds := rcLateURLs(srv.URL, 30)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 100
		added = rcLateSeedsAfter(cc, hl, "/", 300*time.Millisecond, seeds)
	})
	<-added
	if got := len(hl.pathsWithPrefix("/late/")); got != 30 {
		t.Errorf("the old logic would have crawled these 30 seeds anyway, only %d were crawled now", got)
	}
	if got := cw.LateSeedsCapped(); got != 0 {
		t.Errorf("no seed was held back, yet %d was recorded", got)
	}
}

// Late seeds the old logic would have crawled anyway (those arriving while the depth loop was
// still alive) are not charged against the per-host page cap, exactly as before.
//
// Per-host cap 10, 30 late seeds, the site empties at level 1: the old logic crawled all 30 of
// them (it sets no per-host cap for seeds).
// At one point this was changed to charge them all, crawling only 10, and review proved that worse
// than before the change -- now only the part the old logic could not reach is charged.
func TestLateSeedsWithinOldDepthIgnoreTheHostCap(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 0, hl)
	seeds := rcLateURLs(srv.URL, 30)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cc.MaxPagesPerHost = 10
		added = rcLateSeedsAfter(cc, hl, "/", 300*time.Millisecond, seeds)
	})
	<-added
	if got := len(hl.pathsWithPrefix("/late/")); got != 30 {
		t.Errorf("the old logic crawled all 30 of these seeds anyway (no per-host cap), only %d were crawled now", got)
	}
	if got := cw.LateSeedsCapped(); got != 0 {
		t.Errorf("no seed was held back, yet %d was recorded", got)
	}
}

// Cap two: the part the old logic could not reach (seeds arriving only after the depth ran out) is
// charged against the per-host page cap.
//
// The site is five levels deep and the 30 seeds are delivered only after the main loop has used up
// MaxDepth=3: this is an extra round outside the main loop, the per-host cap of 10 must govern it,
// what is held back is recorded in LateSeedsCapped, and it does not overlap with HostCapped.
// (These seeds used to bypass the per-host cap: in a wildcard scan the archive URLs of one large
// host could squeeze out every slot of a whole batch of seeds.)
func TestLateSeedsBeyondOldDepthCountAgainstHostCap(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 5, hl)
	seeds := rcLateURLs(srv.URL, 30)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cc.MaxPagesPerHost = 10
		added = rcLateSeedsAfter(cc, hl, "/a3", 300*time.Millisecond, seeds)
	})
	<-added
	crawled := len(hl.pathsWithPrefix("/late/"))
	capped := cw.LateSeedsCapped()
	if capped == 0 {
		t.Fatalf("the per-host cap of 10 should hold back some of the late seeds, got %d crawled and not one held back", crawled)
	}
	if crawled+capped != 30 {
		t.Errorf("each of the 30 seeds was either crawled or held back and recorded: crawled %d + held back %d = %d", crawled, capped, crawled+capped)
	}
	if crawled > 10 {
		t.Errorf("per-host cap 10, late seeds should not have crawled more than 10, got %d", crawled)
	}
	// no overlap with HostCapped, so they can simply be added up in the summary
	if dropped, _ := cw.HostCapped(); dropped != 0 {
		t.Errorf("seeds held back should not also be recorded in HostCapped, got %d", dropped)
	}
}

// The page cap governs late seeds as before: once the page count has been reached they are only
// recorded in the original cappedPages and no request is sent.
func TestLateSeedsRespectGlobalPageCap(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 5, hl)
	seeds := rcLateURLs(srv.URL, 10)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 4 // the main crawl (home page + a1 to a3) uses it up exactly
		added = rcLateSeedsAfter(cc, hl, "/a3", 300*time.Millisecond, seeds)
	})
	<-added
	if got := len(hl.pathsWithPrefix("/late/")); got != 0 {
		t.Errorf("the page cap was reached, no more late seeds should be crawled, got %d crawled", got)
	}
	if got := len(cw.Pages()); got != 4 {
		t.Errorf("the page count should stop at the cap 4, got %d", got)
	}
	// these 10 were held back by the page cap and are charged to the page cap's ledger
	// (plus a4 from the main crawl), they must not be put down to the "late seed budget"
	// -- the two ledgers do not overlap.
	if byPages, _ := cw.Capped(); byPages != 11 {
		t.Errorf("the page cap should record 11 (a4 + 10 seeds), got %d", byPages)
	}
	if got := cw.LateSeedsCapped(); got != 0 {
		t.Errorf("the seeds were held back by the page cap, they should not be recorded in LateSeedsCapped, got %d", got)
	}
}

// With the seed gate open the whole time but no seed arriving, the crawl must be cancellable
// instead of hanging forever.
func TestLateSeedWaitHonoursContext(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 5, hl) // five levels deep: the main loop ends because the levels ran out, then it waits for seeds
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cw := New(cfg, nil)
	cw.SetSeedGate(make(chan struct{})) // never closed
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cw.cli = httpx.New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cw.Run(ctx) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the context was cancelled, yet the crawl is still hanging on waiting for seeds")
	}
}
