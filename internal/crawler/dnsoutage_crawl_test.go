package crawler

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// The crawler drains the queue in a closed loop: a worker goroutine finishes one request and
// immediately picks up the next. The client's memory for "a domain confirmed non-existent" makes
// later requests fail fast within microseconds, so if one false NXDOMAIN (network jitter, a VPN
// dropping out: the domain is not in the records, and a while later it is again) survives the full
// retry run and gets the host recorded as non-existent, the links left in the queue are drained in
// their entirety and lost for good before DNS recovers -- before the change every failed request
// blocked for about 0.6 seconds (three attempts plus two backoffs), so only the few that happened
// to arrive during the outage were lost.
//
// The review measured this on 25 links pointing at a host that "answers NXDOMAIN within 1.5
// seconds of the first time it is asked" (concurrency 1 / 3 / 10): before the change 24 / 20 / 6
// pages were fetched, and the version before that (before the grace period) fetched only 1. The
// grace period in httpx (deadHostGrace) brings this usage back up to the level it was at before
// the change; here it is pinned at the crawler level, while the opposite side is guarded at the
// same time: a genuinely dead domain is still far cheaper.
//
// The fake DNS points the resolver at a UDP service that listens on loopback only (see
// wkStartFakeDNS), and the site is an httptest on loopback reached by port; it changes the
// process-wide default resolver, so it cannot run in parallel. It is skipped when a proxy
// environment variable is set: a request for a .test domain would be carried off this machine by
// the proxy.

func skipIfProxied(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if os.Getenv(k) != "" {
			t.Skipf("the proxy environment variable %s is set: a request for a .test domain would leave this machine", k)
		}
	}
}

// linkedHostSite brings up two sites: the entry site (a loopback address, which is the scan target)
// links out n links pointing at host:port, and the linked site records every /p request. It returns
// the entry URL and the linked site's request records.
func linkedHostSite(t *testing.T, host string, n int) (root string, hits *rcHits) {
	t.Helper()
	hits = &rcHits{}
	linked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Connection", "close") // a new connection per request: what is counted is requests, not the luck of connection reuse
		fmt.Fprint(w, "<html><body>linked</body></html>")
	}))
	t.Cleanup(linked.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(linked.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	entry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, `<a href="http://%s:%s/p%d?q=%d">l%d</a> `, host, port, i, i, i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(entry.Close)
	return entry.URL + "/", hits
}

// A host reached only through a link (not a target, not a seed, never answered before), with DNS
// falsely answering NXDOMAIN within 1.5 seconds of the first time it is asked: one worker goroutine
// at concurrency 1 drains 25 links in a closed loop. Before the change about 24 pages were all
// fetched (only the one or two that happened to arrive during the outage were lost); a dead-domain
// memory without a grace period records the host as non-existent after the first request, and the
// remaining 24 are all lost within microseconds (0 fetched).
func TestLinkedHostWithAShortFalseNXDOMAINOutageIsStillCrawled(t *testing.T) {
	skipIfProxied(t)
	wkStartFakeDNS(t)
	const links = 25
	root, hits := linkedHostSite(t, "flaplong.test", links)

	rcCrawl(t, []string{root}, func(cfg *config.Config, c *Crawler) {
		cfg.AllowHosts = append(cfg.AllowHosts, "flaplong.test")
		cfg.Concurrency = 1
		cfg.MaxDepth = 2
	})
	got := len(hits.pathsWithPrefix("/p"))
	// before the change 24 were fetched; leave some margin for a few more being lost when the machine is busy, but still a wide gap from "all lost" (0)
	if got < 18 {
		t.Errorf("after the 1.5 second false NXDOMAIN outage ends the linked site should have about 24/%d pages fetched (24 before the change, 0 without a grace period), got %d", links, got)
	}
}

// The opposite side: the speed-up for a genuinely offline domain (always NXDOMAIN) must be kept.
// 25 links, one worker goroutine: before the change every one of them paid the full three attempts
// (25 × 3 = 75 resolutions); the grace period lets only the first few requests pay full price, and
// after that they fail fast.
// Count the queries the fake DNS receives (rather than relying on time): it must be far fewer than
// the 75 resolutions before the change, and not a single page may be fetched.
func TestLinkedDeadHostStillCostsFarLessThanBefore(t *testing.T) {
	skipIfProxied(t)
	dns := wkStartFakeDNS(t)
	const links = 25

	// measure how many queries one full resolution sends (A / AAAA, and the search domains vary with the local configuration)
	if _, err := net.DefaultResolver.LookupHost(t.Context(), "deadprobe.test"); err == nil {
		t.Fatal("deadprobe.test should fail to resolve")
	}
	perLookup := dns.queries("deadprobe.test")
	if perLookup < 1 {
		t.Fatal("the fake DNS received not a single query, the fixture is not in effect")
	}

	root, hits := linkedHostSite(t, "deadlong.test", links)
	rcCrawl(t, []string{root}, func(cfg *config.Config, c *Crawler) {
		cfg.AllowHosts = append(cfg.AllowHosts, "deadlong.test")
		cfg.Concurrency = 1
		cfg.MaxDepth = 2
	})
	if got := len(hits.all()); got != 0 {
		t.Errorf("a host that can never be resolved should have no request arrive at all, got %d", got)
	}
	before := links * 3 * perLookup // before the change: every link paid the full three resolutions
	got := dns.queries("deadlong.test")
	t.Logf("DNS queries on the dead host: %d (before the change %d, %d queries per resolution)", got, before, perLookup)
	if got*10 > before*6 {
		t.Errorf("a dead host should be far cheaper than before the change: %d queries, %d before the change (should be at most 60%%)", got, before)
	}
	if got < 3*perLookup {
		t.Errorf("at least the first request must pay the full three resolutions (%d queries), got %d", 3*perLookup, got)
	}
}
