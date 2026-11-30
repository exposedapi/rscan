package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// What this group of tests guards is the relation between the spare variant (variantSlot) and "the
// page cap for a single host" (MaxPagesPerHost), as well as the first of the two gates in front of
// a spare fetch (the context has already been cancelled, the page cap is already full).
//
// Background: the spare is fetched directly in fetchOne, outside collect's gate -- it replaces the
// claimant, and the claimant's slot has already been charged to the ledger. But "the slot has been
// charged" is only the page layer (c.pages), plus the one per-host page charged to the claimant in
// collect; the spare itself is yet another fetch, and without charging it a host whose "pages with
// a token all fail" would be fetched twice per key and the pages fetched would be twice the
// per-host cap. Before the change every variant was fetched once and each took a per-host slot of
// its own, so the cap did hold: the spare must not loosen that cap.

// capSite starts a site where "the root page links out as many pages as pages asks for, each with
// two token variants (;jsessionid=A<i>, ;jsessionid=B<i>), while every /pg* is a 404". The second
// variant is precisely the spare for after the first one fails.
func capSite(t *testing.T, pages int) (*httptest.Server, *rcHits) {
	t.Helper()
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		// A new connection for every request: only then is the request count accurate (see spareSite).
		w.Header().Set("Connection", "close")
		if r.URL.Path == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 0; i < pages; i++ {
				fmt.Fprintf(&b, `<a href="/pg%d;jsessionid=A%d">a</a><a href="/pg%d;jsessionid=B%d">b</a>`, i, i, i, i)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "<html><head><title>Not Found</title></head><body>gone</body></html>")
	}))
	t.Cleanup(srv.Close)
	return srv, hl
}

// The proof fixture (the verifier's Adv8_HostCap): 20 pages on one host, each carrying two token
// variants, all of them 404, per-host cap 5.
//
// Before the change: every variant took a slot of its own, it stopped at 5, and the server saw 5
// /pg requests. Letting only the earlier arrival through, with no spare, is 5 as well. With a
// spare that is not charged to the ledger it is 10 (5 claimants + 5 spares) -- the per-host cap is
// overshot by a factor of two, and in a wildcard scan one single host can eat up the quota of the
// others.
//
// The spare has to be charged to the per-host pages, and once the slots are used up it is not
// fetched any more; the row with 3 pages (6 variants) and cap 5 pins this charging in particular:
// if it is only checked and not charged, all 3 spares get in after the 3 claimants and the total
// is 6 rather than 5.
func TestSpareIsChargedToHostPageCap(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pages   int
		cap     int
		want    int // the number of /pg requests the server saw
		dropped int // the number of URLs in the summary that were "not fetched because of the per-host cap" (blocked claimants + blocked spares)
	}{
		{"20pages-cap5", 20, 5, 5, 20},  // the claimants use the slots up on their own (15 claimants blocked), and not one of the 5 spares gets its turn
		{"3pages-cap5", 3, 5, 5, 1},     // 3 claimants + room for only 2 spares: charging gives 5, checking without charging gives 6
		{"3pages-cap6", 3, 6, 6, 0},     // the slots are exactly enough for 3 + 3: the spares are fetched as usual, the cap is not "never fetch a spare"
		{"3pages-cap100", 3, 100, 6, 0}, // control: when the slots are plentiful every failing page is topped up with one spare
		{"3pages-no-cap", 3, 0, 6, 0},   // control: with no cap (the default) the behaviour is the same as before
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, hl := capSite(t, tc.pages)
			c := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { c.MaxPagesPerHost = tc.cap })
			got := len(hl.pathsWithPrefix("/pg"))
			if got != tc.want {
				t.Errorf("per-host cap %d, %d pages each with two token variants, all 404: the server should see %d /pg requests, got %d: %v",
					tc.cap, tc.pages, tc.want, got, hl.pathsWithPrefix("/pg"))
			}
			if tc.cap > 0 {
				if pages := c.hostPages[hostOfURL(srv.URL)]; pages > tc.cap {
					t.Errorf("the per-host page charge %d exceeds the cap %d", pages, tc.cap)
				}
			}
			// What was not fetched has to be said out loud: a spare that was not fetched counts
			// as a URL blocked by the cap too, otherwise a host where "the claimants finished off
			// exactly and only the spares were blocked" shows no sign in the summary of having hit
			// the cap.
			if dropped, _ := c.HostCapped(); dropped != tc.dropped {
				t.Errorf("per-host cap %d: the summary should report %d URLs blocked by the cap, got %d", tc.cap, tc.dropped, dropped)
			}
		})
	}
}

// Boundary: when the claimants have already charged the slots up to "the cap - 1" the spare uses
// exactly the last one; when they have charged up to the cap the spare is not fetched.
// What is pinned is the comparison operator (>= or >): written as > it would let one more spare
// through after the cap has been used up.
func TestSpareHostCapBoundary(t *testing.T) {
	const valid = "/app/list;jsessionid=VALID"
	links := []string{"/app/list;jsessionid=DEAD", valid}

	// cap 1: the claimant (DEAD) fills it, the spare (VALID) is not fetched.
	srv, hl := spareSite(t, links, "403")
	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { c.MaxPagesPerHost = 1 })
	if hl.has(valid) {
		t.Errorf("the per-host cap of 1 has already been used up by the claimant, the spare should not be fetched: %v", hl.all())
	}

	// cap 2: one claimant, one spare, let through exactly (the spare is fetched, and the
	// private page it links out to has no slot left).
	srv, hl = spareSite(t, links, "403")
	c := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { c.MaxPagesPerHost = 2 })
	if !hl.has(valid) {
		t.Errorf("the per-host cap of 2 still has one slot left, the spare should be fetched: %v", hl.all())
	}
	if hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("the spare has already used the last slot, the private page it links out to should not be fetched too: %v", hl.all())
	}
	if got := c.hostPages[hostOfURL(srv.URL)]; got != 2 {
		t.Errorf("the claimant + the spare charge 2 per-host pages in all, got %d", got)
	}
}

// control: on a host where the slots are plentiful the spare brings back the valid variant the
// earlier arrival blocked (the private area is fetched), and the ledger is right: the claimant 1 +
// the spare 1 + the private page the spare links out to 1 (charged in collect) = 3.
// This is the evidence that the rows above must not overcorrect -- never fetching a spare at all
// would keep the cap too, but it would lose the private area all over again.
func TestSpareStillReachesPrivateAreaUnderAHostCap(t *testing.T) {
	srv, hl := spareSite(t, []string{"/app/list;jsessionid=DEAD", "/app/list;jsessionid=VALID"}, "403")
	c := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { c.MaxPagesPerHost = 50 })
	if !hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("when the slots are plentiful the spare should take over and the private area should be fetched: %v", hl.all())
	}
	if got := c.hostPages[hostOfURL(srv.URL)]; got != 3 {
		t.Errorf("the per-host pages should be charged 3 (the claimant, the spare, the private page), got %d", got)
	}
}

// The first gate in front of a spare fetch: if the context has already been cancelled, do not
// fetch.
//
// By the time the claimant's response comes back the crawl has already been called off (the user
// interrupted it, the overall deadline was reached), and sending one more request for the spare
// would only waste one more attempt (in httpx spend charges the ledger first and only then
// discovers that the context has been cancelled). The server cannot tell the difference -- a
// cancelled context cannot send a request at all -- so what is counted is the client's request
// ledger (Sent) and the crawler's log (a failed fetch prints a line).
func TestSpareNotAttemptedOnceContextIsCancelled(t *testing.T) {
	const dead, valid = "/app/list;jsessionid=DEAD", "/app/list;jsessionid=VALID"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var cr atomic.Pointer[Crawler] // the handler is not called before the crawler has been built, but an atomic pointer saves having to argue that
	var sentAtCancel atomic.Int64
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Connection", "close")
		switch {
		case r.URL.Path == "/":
			fmt.Fprintf(w, `<html><body><a href="%s">a</a><a href="%s">b</a></body></html>`, dead, valid)
		case strings.HasPrefix(r.URL.RequestURI(), dead):
			// Call the crawl off at the very moment the claimant fails: by the time the response
			// gets back to the crawler the context is already in the cancelled state.
			sentAtCancel.Store(cr.Load().cli.Sent())
			cancel()
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<html><head><title>Not Found</title></head><body>gone</body></html>")
		default:
			fmt.Fprint(w, "<html><body>ok</body></html>")
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	var logs atomic.Value
	logs.Store("")
	c := New(cfg, httpx.New(cfg))
	cr.Store(c)
	c.Log = func(format string, args ...any) {
		logs.Store(logs.Load().(string) + fmt.Sprintf(format, args...) + "\n")
	}
	runCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	_ = c.Run(runCtx) // cancelled half way, so a context error is the expected return

	if sentAtCancel.Load() == 0 {
		t.Fatalf("the claimant was never fetched at all, the test did not reach what it is meant to test: %v", hl.all())
	}
	if hl.has(valid) {
		t.Errorf("the spare should not be fetched once the context has been cancelled: %v", hl.all())
	}
	if got := c.cli.Sent(); got != sentAtCancel.Load() {
		t.Errorf("there should be no further request attempt once the context has been cancelled: %d sent at the cancellation, %d at the end", sentAtCancel.Load(), got)
	}
	if s := logs.Load().(string); strings.Contains(s, "jsessionid=VALID") {
		t.Errorf("the spare should not be attempted once the context has been cancelled (it turned up in the log): %s", s)
	}
}
