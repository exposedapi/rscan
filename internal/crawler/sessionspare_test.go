package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// What this group of tests guards is "when the token variants of one and the same page land in
// one batch, the spare variant brings back the one the earlier arrival blocked".
//
// Background: the crawl dedup keys on sessionKey (the token value does not go into the key), so a
// site that swaps the token on every link no longer multiplies requests. The cost is that when
// the same page turns up twice in one batch with two different tokens, only the earlier arrival is
// let through. If the earlier one happens to carry a stale token, what comes back is a 403, and
// the valid token that arrived later has already been shut out -- the whole private area is lost.
// Before the change every variant was fetched once, so this is a place where less is fetched than
// before the change. Releasing the slot (releaseSessionKey) only helps when the valid one arrives
// later still (the next batch, the next level).
//
// The spare (variantSlot): at most one is kept per key, it is fetched only once the claimant's
// fetch has failed and is not fetched at all when the claimant succeeds -- so a site that swaps
// the token on every link and whose pages are all healthy sends the same number of requests, and
// a site whose pages all fail fetches at most one extra time per key per level.

// spareSite starts a site where "the root page links to several token variants of /app/list".
//
//	/                    links to each of the variants rootLinks gives
//	/app/list;...=VALID  valid, links to /app/private;jsessionid=VALID?x=1
//	/app/list;...=other  stale, fails in the way dead asks for
//	everything else      an ordinary page
//
// dead takes "403" (a short page with no title, which is taken for blocked by the WAF),
// "404", "500" or "reset" (the server cuts the connection outright, a transport error).
func spareSite(t *testing.T, rootLinks []string, dead string) (*httptest.Server, *rcHits) {
	t.Helper()
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		p := r.URL.Path
		w.Header().Set("Content-Type", "text/html")
		// A new connection for every request: otherwise net/http quietly resends once by
		// itself when a reused connection is cut, and the request count is no longer accurate.
		w.Header().Set("Connection", "close")
		switch {
		case p == "/":
			var b strings.Builder
			b.WriteString("<html><body>")
			for _, l := range rootLinks {
				fmt.Fprintf(&b, `<a href="%s">x</a>`, l)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
		case strings.HasPrefix(p, "/app/list"):
			if strings.Contains(p, "jsessionid=VALID") {
				fmt.Fprint(w, `<html><body><a href="/app/private;jsessionid=VALID?x=1">p</a></body></html>`)
				return
			}
			switch dead {
			case "reset":
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					conn.Close()
				}
			case "403":
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "session expired")
			case "500":
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, "<html><head><title>Server Error</title></head><body>boom</body></html>")
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, "<html><head><title>Not Found</title></head><body>gone</body></html>")
			}
		case strings.HasPrefix(p, "/app/private"):
			fmt.Fprint(w, `<html><body>private area</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, hl
}

// count counts how many of the requests contain sub.
func spareCount(hl *rcHits, sub string) int {
	n := 0
	for _, h := range hl.all() {
		if strings.Contains(h, sub) {
			n++
		}
	}
	return n
}

// The proof fixture (the zzb_sess the verifier supplied): in one batch the stale token first, the
// valid token second.
//
// Before the change both variants were fetched and /app/private was reachable; when only the
// earlier arrival is let through just the stale one is fetched and the private area is lost.
// With the valid token in front all three are reachable -- that half serves as the control.
func TestSameBatchStaleTokenFirstStillReachesPrivateArea(t *testing.T) {
	const dead = "/app/list;jsessionid=DEAD"
	const valid = "/app/list;jsessionid=VALID"

	t.Run("stale-first", func(t *testing.T) {
		srv, hl := spareSite(t, []string{dead, valid}, "403")
		rcCrawl(t, []string{srv.URL + "/"}, nil)
		if !hl.has(valid) {
			t.Fatalf("the variant with the valid token was blocked by the stale variant that arrived earlier in the same batch: %v", hl.all())
		}
		if !hl.has("/app/private;jsessionid=VALID?x=1") {
			t.Errorf("the private area should have been fetched: %v", hl.all())
		}
		if n := spareCount(hl, "jsessionid=DEAD"); n != 1 {
			t.Errorf("the stale one should be fetched only once, got %d times", n)
		}
		if n := spareCount(hl, "jsessionid=VALID"); n != 2 { // once for the list page, once for the private page
			t.Errorf("the valid token should account for 2 requests (the list page, the private page), got %d: %v", n, hl.all())
		}
	})

	t.Run("valid-first", func(t *testing.T) {
		srv, hl := spareSite(t, []string{valid, dead}, "403")
		rcCrawl(t, []string{srv.URL + "/"}, nil)
		if !hl.has("/app/private;jsessionid=VALID?x=1") {
			t.Errorf("the private area should have been fetched: %v", hl.all())
		}
		// The valid variant that arrived first succeeded: the spare should not be fetched
		// (this is what keeps a site that swaps the token on every link from being amplified)
		if n := spareCount(hl, "jsessionid=DEAD"); n != 0 {
			t.Errorf("the spare should not be fetched once the claimant has succeeded, but it was fetched %d times: %v", n, hl.all())
		}
	})
}

// The spare has to take over in all four ways the claimant can fail: blocked by the WAF (a 403
// short page with no title), 404, 500, and a transport error (the connection is cut).
//
// The transport-error branch also guards the call to releaseSessionKey on the error path: if the
// error path does not call it, the spare never gets its turn.
func TestSpareTakesOverWhenFirstVariantFails(t *testing.T) {
	for _, dead := range []string{"403", "404", "500", "reset"} {
		t.Run(dead, func(t *testing.T) {
			srv, hl := spareSite(t, []string{
				"/app/list;jsessionid=DEAD",
				"/app/list;jsessionid=VALID",
			}, dead)
			rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) {
				cfg.Retries = 0 // no retry on a transport error, so the requests are easy to count
			})
			if !hl.has("/app/private;jsessionid=VALID?x=1") {
				t.Errorf("%s: the spare did not take over, the private area was lost: %v", dead, hl.all())
			}
			if n := spareCount(hl, "jsessionid=DEAD"); n != 1 {
				t.Errorf("%s: the failing variant should be fetched only once, got %d times", dead, n)
			}
		})
	}
}

// control: when both variants are healthy only the earlier arrival is fetched -- the spare must
// not turn into "fetch every variant once".
// This is the dividing line between before the change (every variant fetched once) and now; a
// healthy site that swaps the token on every link relies entirely on it not to be amplified.
func TestSpareNotFetchedWhenFirstVariantSucceeds(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body><a href="/p;jsessionid=AAAA">a</a><a href="/p;jsessionid=BBBB">b</a><a href="/p;jsessionid=CCCC">c</a></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	t.Cleanup(srv.Close)
	rcCrawl(t, []string{srv.URL + "/"}, nil)
	var got []string
	for _, h := range hl.all() {
		if strings.HasPrefix(h, "/p") {
			got = append(got, h)
		}
	}
	if len(got) != 1 || got[0] != "/p;jsessionid=AAAA" {
		t.Errorf("all three token variants are healthy, only the earlier arrival should be fetched, got %v", got)
	}
}

// There is at most one spare, and once it has taken over and failed in turn nothing further is
// looked for: with three variants in one batch (stale, stale, valid) the first two are fetched and
// the third is not. This is an upper bound, not a wish -- only at most one extra fetch per key per
// level makes "not putting the amplification back" worth saying.
func TestSpareGivesUpAfterOneAttempt(t *testing.T) {
	srv, hl := spareSite(t, []string{
		"/app/list;jsessionid=DEAD1",
		"/app/list;jsessionid=DEAD2",
		"/app/list;jsessionid=VALID",
	}, "404")
	rcCrawl(t, []string{srv.URL + "/"}, nil)
	if n := spareCount(hl, "/app/list"); n != 2 {
		t.Errorf("three variants in one batch, 2 should be fetched (the claimant + one spare), got %d: %v", n, hl.all())
	}
}

// A site that swaps the token on every single link and whose pages are all error pages (the
// verifier's fresh404 / fresh403): the request count must be bounded.
//
// Before the change every new token was a new page and every level multiplied (over a thousand
// requests at depth 6 here). Once the slot is released along with the failure, only one is fetched
// per key per level; the spare adds at most one more -- at most 2 per key per level, an upper
// bound of 1 + 2 x keys x depth.
// On the control site whose pages are all healthy nothing extra is fetched at all: the root page +
// once per key.
func TestFreshTokenFailingPagesStayBounded(t *testing.T) {
	const keys = 8 // every page links to /sec/1../sec/6, /find, /about
	run := func(t *testing.T, status, depth int) int {
		var seq atomic.Int64
		hl := &rcHits{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hl.add(r.URL.RequestURI())
			fresh := func(p string) string { return fmt.Sprintf("%s;jsessionid=T%06d", p, seq.Add(1)) }
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 1; i <= 6; i++ {
				fmt.Fprintf(&b, `<a href="%s">s</a>`, fresh(fmt.Sprintf("/sec/%d", i)))
			}
			fmt.Fprintf(&b, `<a href="%s?q=x">f</a><a href="%s">a</a></body></html>`, fresh("/find"), fresh("/about"))
			w.Header().Set("Content-Type", "text/html")
			if status != http.StatusOK && strings.HasPrefix(r.URL.Path, "/sec/") {
				w.WriteHeader(status)
			}
			fmt.Fprint(w, b.String())
		}))
		t.Cleanup(srv.Close)
		rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) {
			cfg.MaxDepth = depth
			cfg.MaxPages = 2000
		})
		n := 0
		for _, h := range hl.all() {
			if h != "/robots.txt" && !strings.HasPrefix(h, "/sitemap") {
				n++
			}
		}
		return n
	}
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		for _, depth := range []int{3, 6} {
			t.Run(fmt.Sprintf("%d-depth%d", status, depth), func(t *testing.T) {
				got, max := run(t, status, depth), 1+2*keys*depth
				if got > max {
					t.Errorf("status %d depth %d: the server saw %d requests, upper bound %d (at most 2 per key per level)", status, depth, got, max)
				}
				t.Logf("status %d depth %d: %d requests (upper bound %d)", status, depth, got, max)
			})
		}
	}
	t.Run("healthy-control", func(t *testing.T) {
		// All pages healthy: the root page + once per key; on the levels after that every key
		// is already claimed, so there is not a single new request.
		if got, want := run(t, http.StatusOK, 6), 1+keys; got != want {
			t.Errorf("a site whose pages are all healthy should fetch exactly %d (the root page + once per key), got %d", want, got)
		}
	})
}

// A spare that takes over is subject to the page cap: the claimant and the spare are both pages,
// and once the cap is used up nothing more is fetched.
// (The spare does not go through collect's gate, so this one has to be checked by itself at the
// moment it takes over.)
func TestSpareRespectsThePageCap(t *testing.T) {
	links := []string{"/app/list;jsessionid=DEAD", "/app/list;jsessionid=VALID"}

	// The root page + the stale page (a 404 counts as a page too) already fill both pages, so the spare should not be fetched.
	srv, hl := spareSite(t, links, "404")
	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { cfg.MaxPages = 2 })
	if hl.has("/app/list;jsessionid=VALID") {
		t.Errorf("the spare should not be fetched once the page cap is used up: %v", hl.all())
	}

	// control: leave one more slot and the spare is fetched (proof that the case above is
	// not the spare being broken altogether).
	srv, hl = spareSite(t, links, "404")
	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { cfg.MaxPages = 3 })
	if !hl.has("/app/list;jsessionid=VALID") {
		t.Errorf("the spare should be fetched while the page cap still has room: %v", hl.all())
	}
}

// The start URL and the fed seeds go through the dedup inside Run: two token variants of the same
// page (the stale one first, the valid one second) have to get a spare as well.
// Before the change both were fetched.
func TestSeedTokenVariantsGetASpare(t *testing.T) {
	srv, hl := spareSite(t, nil, "403")
	rcCrawl(t, []string{srv.URL + "/app/list;jsessionid=DEAD"}, func(cfg *config.Config, c *Crawler) {
		cfg.SeedURLs = []string{srv.URL + "/app/list;jsessionid=VALID"}
	})
	if !hl.has("/app/list;jsessionid=VALID") || !hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("the valid variant in the seeds was blocked by the stale variant that arrived earlier in the same batch: %v", hl.all())
	}
}
