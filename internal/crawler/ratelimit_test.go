package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// 抓取账目里数被限速的页面 (RL1L): 只计数。被限速的页面照旧登记成页面、照旧占页数额度 (与改动前一样),
// 请求数不变。对照: 没有限速时计数为零。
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
			if limit && r.URL.Path < "/fpage" { // apage..epage 五个页面被限速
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
		t.Errorf("被限速页面应计 5 个: %d %+v", total, hosts)
	}
	if total0, hosts0 := ok.RateLimitedPages(); total0 != 0 || len(hosts0) != 0 {
		t.Errorf("没有限速时应为零: %d %+v", total0, hosts0)
	}
	if limHits != okHits || len(lim.Pages()) != len(ok.Pages()) {
		t.Errorf("限速不改变抓取: 请求 %d/%d 页面 %d/%d (被限速的页面照旧登记)", limHits, okHits, len(lim.Pages()), len(ok.Pages()))
	}
}

// 被限速页面的主机表有界: 超过容量后并进其余主机桶, 总数不丢。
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
		t.Fatalf("总数 %d (应为 %d), 主机条目 %d (上限 %d)", total, n, len(hosts), maxLedgerRLHosts)
	}
	sum, overflow := 0, 0
	for _, h := range hosts {
		sum += h.Count
		if h.Host == rlOverflowHost {
			overflow = h.Count
		}
	}
	if sum != n || overflow != n-(maxLedgerRLHosts-1) {
		t.Errorf("各条目之和 %d (应为 %d), 其余主机桶 %d (应为 %d)", sum, n, overflow, n-(maxLedgerRLHosts-1))
	}
	if limitedHostKey("http://A.Example.COM:8080/x") != "a.example.com" || limitedHostKey("::bad::") != rlOverflowHost ||
		limitedHostKey("http://"+strings.Repeat("a", 300)+".com/") != rlOverflowHost {
		t.Error("主机键规整不对")
	}
}
