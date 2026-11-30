package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// linkFarm starts a site: the home page links out to n pages that all differ from each other (each
// has its own path, so the endpoint signatures differ too and the "at most three fetched per
// endpoint" gate will not fold them away).
func linkFarm(t *testing.T, n int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&b, `<a href="/s%c/index">p%d</a>`, 'a'+i, i)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
			return
		}
		fmt.Fprint(w, "<html><body>leaf</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func crawlFarm(t *testing.T, srv *httptest.Server, tune func(*config.Config, *Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1 // single concurrency, so that "which page number hits the cap" is deterministic
	c := New(cfg, nil)
	tune(cfg, c)
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c
}

// When the page count hits the cap half way through a level, every URL that never got its turn to
// be fetched must be written into the ledger.
//
// The home page links out to 26 pages: at enqueue time the page count is still 1, so all 26 of them
// passed the page check in collect. They are then fetched one by one, crawlLevel stops at the 5th
// page, and the remaining 22 are simply dropped like that -- originally these entered no count at
// all, so the final summary under-reported them or did not report them at all, and "the page count
// hit the cap" is exactly the one thing a user most needs to know.
func TestPageCapMidLevelIsCounted(t *testing.T) {
	srv := linkFarm(t, 26)
	c := crawlFarm(t, srv, func(cfg *config.Config, _ *Crawler) { cfg.MaxPages = 5 })

	pages := len(c.Pages())
	byPages, _ := c.Capped()
	if byPages == 0 {
		t.Fatalf("a page cap of 5 truncated 26 pages, yet 0 were recorded as not fetched")
	}
	// a page was either fetched or recorded under "not fetched because of the page count", no more and no less.
	if got := pages + byPages; got != 27 {
		t.Errorf("fetched %d + not fetched because of the page count %d = %d, should equal the site total of 27 pages", pages, byPages, got)
	}
}

// Record nothing when no cap was hit: falsely reporting truncation would hang a warning on the end
// of every scan, and before long nobody would read them.
func TestNoCapsRecordedWhenUnderLimits(t *testing.T) {
	srv := linkFarm(t, 6)
	c := crawlFarm(t, srv, func(cfg *config.Config, _ *Crawler) { cfg.MaxPages = 100 })

	if byPages, byDepth := c.Capped(); byPages != 0 || byDepth != 0 {
		t.Errorf("no cap was hit, yet truncation was recorded: pages %d depth %d", byPages, byDepth)
	}
	if dropped, hosts := c.HostCapped(); dropped != 0 || len(hosts) != 0 {
		t.Errorf("no cap was hit, yet a per-host truncation was recorded: %d %v", dropped, hosts)
	}
}

// When the per-host page cap is hit, record how many fewer pages were fetched and which host it was.
//
// This gate used to be silent, and under a wildcard scan it binds earlier than the global page cap
// -- the user raises "Max pages" to no effect at all, sees no hint either, and can only conclude
// that the tool is not responding.
func TestHostCapIsRecorded(t *testing.T) {
	srv := linkFarm(t, 10)
	c := crawlFarm(t, srv, func(cfg *config.Config, cw *Crawler) {
		cfg.MaxPages = 1000
		cw.MaxPagesPerHost = 3
	})

	dropped, hosts := c.HostCapped()
	if dropped != 7 {
		t.Errorf("10 links with a per-host cap of 3, 7 should have gone unfetched, got %d", dropped)
	}
	if len(hosts) != 1 || hosts[0].Dropped != 7 {
		t.Fatalf("there should be only one host, recorded with 7, got %+v", hosts)
	}
	if !strings.Contains(srv.URL, hosts[0].Host) {
		t.Errorf("the recorded host %q is not the test site %s", hosts[0].Host, srv.URL)
	}
	// hitting the per-host cap must not count as hitting the global page cap: the two gates have different remedies.
	if byPages, _ := c.Capped(); byPages != 0 {
		t.Errorf("the global page cap was not hit, yet %d was recorded", byPages)
	}
}

// The bookkeeping must not change the crawl itself.
//
// The page cap is a soft cap: the check happens before waiting for a concurrency slot, so the few
// already in flight are fetched as well (the overshoot never exceeds the concurrency), which is the
// behaviour that was there before -- the 1500 -> 1502 in the history record is exactly that. This
// pins it down -- the change that added the counting should only produce extra ledger entries, it
// should not fetch one page more or one page less.
func TestCountingDoesNotChangeWhatIsCrawled(t *testing.T) {
	srv := linkFarm(t, 26)
	c := crawlFarm(t, srv, func(cfg *config.Config, _ *Crawler) { cfg.MaxPages = 5 })
	if got := len(c.Pages()); got < 5 || got > 5+1 {
		t.Errorf("with a page cap of 5 and concurrency 1, the number of pages fetched should be between 5 and 6, got %d", got)
	}
}
