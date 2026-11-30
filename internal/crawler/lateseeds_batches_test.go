package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// Late seeds come in more than one batch: in recon.go the engine first sends a batch of subdomain
// seeds, then a batch of archive URLs a few minutes later.
//
// The second batch arrives while the crawl of the first is still running -- originally (the
// unchanged baseline) it was merged into the queue at the start of the next level, bound only by
// the page cap, with no extra budget. The late seed round (crawlLateSeeds) was at one point
// changed to "wait for all the waves of the first batch to finish, then treat the second batch as
// a new batch, continuing to count from the depth already used", and then, as soon as the first
// batch pushed the shadow depth past MaxDepth, the second batch fell into the MaxPages/4 budget
// and was partly trimmed away: pages the baseline could fetch were no longer fetched. The fix is
// to follow the baseline and merge the seeds that arrived along the way into the queue inside the
// wave loop.

// rcWaitHit waits until the site has received the req request (at most 20 seconds).
func rcWaitHit(hl *rcHits, req string) {
	for dl := time.Now().Add(20 * time.Second); !hl.has(req) && time.Now().Before(dl); {
		time.Sleep(5 * time.Millisecond)
	}
}

// rcTwoBatchSite starts a site on which "wave 0 of the first batch is stuck":
//
//	/                the main site, no outgoing link (the main loop empties at level 0, everything after that belongs to the late seed round)
//	<first>          the first batch of seeds, stuck until release is closed, then links to /chain/1
//	/chain/<n>       an endless chain
//	<second>         the head of the chain in the second batch (may be empty), links to /t/1; /t/<n> is another endless chain
//	/late/<n>        leaf pages
//
// It is stuck on the site side rather than relying on timing: the second batch is certainly fed in
// while some wave of the first batch is being crawled, independent of how fast the machine is.
func rcTwoBatchSite(t *testing.T, hl *rcHits, first, second string, release <-chan struct{}) *httptest.Server {
	t.Helper()
	num := func(p, prefix string) (int, bool) {
		if !strings.HasPrefix(p, prefix) {
			return 0, false
		}
		n, err := strconv.Atoi(strings.TrimPrefix(p, prefix))
		return n, err == nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		switch {
		case p == "/":
			fmt.Fprint(w, `<html><body>home</body></html>`)
		case p == first:
			select {
			case <-release:
			case <-time.After(20 * time.Second):
			}
			fmt.Fprint(w, `<html><body><a href="/chain/1">n</a></body></html>`)
		case second != "" && p == second:
			fmt.Fprint(w, `<html><body><a href="/t/1">n</a></body></html>`)
		case strings.HasPrefix(p, "/chain/"):
			n, _ := num(p, "/chain/")
			fmt.Fprintf(w, `<html><body><a href="/chain/%d">n</a></body></html>`, n+1)
		case strings.HasPrefix(p, "/t/"):
			n, _ := num(p, "/t/")
			fmt.Fprintf(w, `<html><body><a href="/t/%d">n</a></body></html>`, n+1)
		case strings.HasPrefix(p, "/late/"):
			fmt.Fprint(w, `<html><body>leaf</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The second batch arrives along the way, in the middle of wave 0 of the first batch's crawl: not
// one of the 30 leaf seeds may be trimmed away by the budget.
//
// Unfixed: the chain of the first batch pushes the shadow depth past MaxDepth, the second batch
// starts only once the first has knocked off, and falls into the MaxPages/4 budget; of the
// 100/4=25 a chain page of the first batch takes one first, so only 24 leaves are fetched and
// lateCapped=6.
// The baseline (the unchanged logic) merges them into the queue at the start of the next level and
// fetches all thirty.
func TestTwoLateBatchesSecondIsNotBudgeted(t *testing.T) {
	hl := &rcHits{}
	release := make(chan struct{})
	srv := rcTwoBatchSite(t, hl, "/seedA", "", release)

	var done chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 100
		gate := make(chan struct{})
		done = make(chan struct{})
		cc.SetSeedGate(gate)
		go func() {
			defer close(done)
			defer close(gate)
			rcWaitHit(hl, "/")
			time.Sleep(300 * time.Millisecond) // let the main loop empty out first, so the first batch counts as "late"
			cc.AddSeeds([]string{srv.URL + "/seedA"})
			rcWaitHit(hl, "/seedA")
			cc.AddSeeds(rcLateURLs(srv.URL, 30)) // wave 0 of the first batch is still stuck
			close(release)
		}()
	})
	<-done

	if got := len(hl.pathsWithPrefix("/late/")); got != 30 {
		t.Errorf("all 30 leaf seeds that arrived along the way should be fetched (the baseline fetches them all), got %d/30", got)
	}
	if got := cw.LateSeedsCapped(); got != 0 {
		t.Errorf("the 30 leaves are well within the page cap, not one should be recorded in lateCapped, got %d", got)
	}
	// the first batch's own chain carries on down as before (the baseline reaches /chain/2 within the depth cap, here it is at least as far)
	if got := len(hl.pathsWithPrefix("/chain/")); got < 2 {
		t.Errorf("the first batch's chain should have fetched at least /chain/2, got %v", hl.pathsWithPrefix("/chain/"))
	}
}

// control: a batch arriving when the shadow depth is already past MaxDepth is one the baseline
// would not fetch a single page of (the depth loop has already ended); it is now treated as a new
// batch on a level with the initial targets, counting depth again from level 0 -- it must not be
// merged into the first batch's queue mid-way, because then it would be left with less than one
// whole round of levels.
//
// The main site is five levels deep and the main loop uses up its levels (shadow depth
// = 4 > MaxDepth=3); the second batch /seed2 arrives while wave 0 of the first batch's /seed is
// stuck. The second batch should get the full four levels: /seed2 -> /t/1 -> /t/2 -> /t/3.
// If the seeds that arrived along the way are merged indiscriminately into a mid-way wave of the
// first batch, it is left with only three levels and /t/3 is never fetched.
func TestLateBatchBeyondOldDepthKeepsFullDepth(t *testing.T) {
	hl := &rcHits{}
	release := make(chan struct{})
	srv := rcDeepMainSite(t, hl, release)

	var done chan struct{}
	_ = rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		gate := make(chan struct{})
		done = make(chan struct{})
		cc.SetSeedGate(gate)
		go func() {
			defer close(done)
			defer close(gate)
			rcWaitHit(hl, "/a3")
			time.Sleep(300 * time.Millisecond) // after the /a3 level the main loop has used up its levels
			cc.AddSeeds([]string{srv.URL + "/seed"})
			rcWaitHit(hl, "/seed")
			cc.AddSeeds([]string{srv.URL + "/seed2"}) // wave 0 of the first batch is still stuck
			close(release)
		}()
	})
	<-done

	for _, want := range []string{"/seed", "/chain/1", "/chain/2", "/chain/3", "/seed2", "/t/1", "/t/2", "/t/3"} {
		if !hl.has(want) {
			t.Errorf("both batches should get the full four levels of depth, %s is missing; got requests %v", want, hl.all())
		}
	}
}

// rcDeepMainSite starts a site whose main site is five levels deep (/ -> /a1 ... /a5) and which
// carries two seed chains at the same time.
func rcDeepMainSite(t *testing.T, hl *rcHits, release <-chan struct{}) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		link := func(prefix string, n int) {
			fmt.Fprintf(w, `<html><body><a href="%s%d">n</a></body></html>`, prefix, n)
		}
		atoi := func(prefix string) int {
			n, _ := strconv.Atoi(strings.TrimPrefix(p, prefix))
			return n
		}
		switch {
		case p == "/":
			link("/a", 1)
		case strings.HasPrefix(p, "/a"):
			if n := atoi("/a"); n < 5 {
				link("/a", n+1)
			} else {
				fmt.Fprint(w, `<html><body>end</body></html>`)
			}
		case p == "/seed":
			select {
			case <-release:
			case <-time.After(20 * time.Second):
			}
			link("/chain/", 1)
		case p == "/seed2":
			link("/t/", 1)
		case strings.HasPrefix(p, "/chain/"):
			link("/chain/", atoi("/chain/")+1)
		case strings.HasPrefix(p, "/t/"):
			link("/t/", atoi("/t/")+1)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Once the second batch has been merged into the queue mid-way through the first batch's waves, it
// must get the full depth.
//
// The second batch is one chain, /seedB -> /t/1 -> /t/2 -> /t/3. The baseline (the unchanged
// logic) treats it as a batch on a level with the initial targets, its descendants can walk the
// full MaxDepth levels and all four pages are fetched; the patched version at one point let it
// carry on with the levels left over from the first batch, and the deepest level of the second
// batch (/t/3) was lost -- less coverage than the baseline. Merged-in seeds must be counted again
// from level 0.
func TestMergedSecondBatchKeepsItsFullDepth(t *testing.T) {
	hl := &rcHits{}
	release := make(chan struct{})
	srv := rcTwoBatchSite(t, hl, "/seedA", "/seedB", release)

	var done chan struct{}
	_ = rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 100
		gate := make(chan struct{})
		done = make(chan struct{})
		cc.SetSeedGate(gate)
		go func() {
			defer close(done)
			defer close(gate)
			rcWaitHit(hl, "/")
			time.Sleep(300 * time.Millisecond)
			cc.AddSeeds([]string{srv.URL + "/seedA"})
			rcWaitHit(hl, "/seedA")
			cc.AddSeeds([]string{srv.URL + "/seedB"}) // wave 0 of the first batch is still stuck
			close(release)
		}()
	})
	<-done

	for _, want := range []string{"/seedB", "/t/1", "/t/2", "/t/3"} {
		if !hl.has(want) {
			t.Errorf("the second batch's chain should walk the full depth, %s missing (the /t/ fetched: %v)", want, hl.pathsWithPrefix("/t/"))
		}
	}
}
