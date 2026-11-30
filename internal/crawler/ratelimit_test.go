package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Counting rate limited pages in the crawl ledger (RL1L): counting only. A rate
// limited page is still registered as a page and still uses up page quota (the
// same as before the change), and the request count does not change.
// control: with no rate limiting the count is zero.
func TestLedgerCountsRateLimitedPagesWithoutChangingTheCrawl(t *testing.T) {
	run := func(limit bool) (*Crawler, int64) {
		var hits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			if r.URL.Path == "/" {
				var b strings.Builder
				for i := 0; i < 12; i++ {
					fmt.Fprintf(&b, `<a href="/%s?x=1">p</a>`, string(rune('a'+i))+"page")
				}
				fmt.Fprint(w, "<html><head><title>home</title></head><body>"+b.String()+"</body></html>")
				return
			}
			if limit && r.URL.Path < "/fpage" { // five pages, apage..epage, are rate limited
				w.WriteHeader(429)
				fmt.Fprint(w, "<html><head><title>429</title></head><body>"+strings.Repeat("slow down. ", 160)+"</body></html>")
				return
			}
			fmt.Fprint(w, "<html><head><title>p</title></head><body>page</body></html>")
		}))
		t.Cleanup(srv.Close)
		return ldRun(t, srv.URL+"/", nil), hits.Load()
	}

	lim, limHits := run(true)
	ok, okHits := run(false)

	total, hosts := lim.RateLimitedPages()
	if total != 5 || len(hosts) != 1 || hosts[0].Host != "127.0.0.1" || hosts[0].Count != 5 {
		t.Errorf("rate limited pages should count 5: %d %+v", total, hosts)
	}
	if total0, hosts0 := ok.RateLimitedPages(); total0 != 0 || len(hosts0) != 0 {
		t.Errorf("should be zero with no rate limiting: %d %+v", total0, hosts0)
	}
	if limHits != okHits || len(lim.Pages()) != len(ok.Pages()) {
		t.Errorf("rate limiting does not change the crawl: requests %d/%d pages %d/%d (a rate limited page is still registered)", limHits, okHits, len(lim.Pages()), len(ok.Pages()))
	}
}

// The host table of rate limited pages is bounded: past its capacity entries are
// merged into the bucket for the other hosts, and the total is not lost.
func TestLedgerRateLimitedHostTableBounded(t *testing.T) {
	var c Crawler
	const n = maxLedgerRLHosts * 3
	c.ledger.mu.Lock()
	for i := 0; i < n; i++ {
		c.ledger.noteRateLimitedLocked(fmt.Sprintf("h%d.example.com", i))
	}
	c.ledger.mu.Unlock()
	total, hosts := c.RateLimitedPages()
	if total != n || len(hosts) > maxLedgerRLHosts {
		t.Fatalf("total %d (should be %d), host entries %d (cap %d)", total, n, len(hosts), maxLedgerRLHosts)
	}
	sum, overflow := 0, 0
	for _, h := range hosts {
		sum += h.Count
		if h.Host == rlOverflowHost {
			overflow = h.Count
		}
	}
	if sum != n || overflow != n-(maxLedgerRLHosts-1) {
		t.Errorf("the sum of the entries is %d (should be %d), the other hosts bucket %d (should be %d)", sum, n, overflow, n-(maxLedgerRLHosts-1))
	}
	if limitedHostKey("http://A.Example.COM:8080/x") != "a.example.com" || limitedHostKey("::bad::") != rlOverflowHost ||
		limitedHostKey("http://"+strings.Repeat("a", 300)+".com/") != rlOverflowHost {
		t.Error("the host key normalisation is wrong")
	}
}
