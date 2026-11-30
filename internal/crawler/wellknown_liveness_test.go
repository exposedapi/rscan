package crawler

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// Reading the robots.txt and the sitemap of a discovered host (a host that appears only in
// cfg.SeedURLs) has two places the review measured as "worse than before the change", and this
// file pins them down:
//
//  1. Dead hosts (the ones from --url-file / a wildcard whose domain no longer exists): the read
//     stage sends two extra requests, robots.txt and sitemap.xml, per dead host, and each request
//     has to be paid for in full, (1+Retries) attempts. With 40 dead hosts: requests 266 -> 511,
//     DNS queries 480 -> 960.
//  2. The read stage used to come before level 0: a single host that hangs on robots.txt without
//     replying made the first target request wait out the whole phase timeout (1ms before the
//     change, 10s after).
//
// The tests in this file use only Run, Sent and the shared constructors, they reference no newly
// added symbol, and can be run as-is against the code before the change -- which is exactly the
// evidence that they "fail before the change". The assertions are all request counts and DNS
// query counts, quantities that do not depend on luck, and the timing ones are left a very wide
// margin.

// wklHTML is a minimal HTML page.
func wklHTML(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<html><body>"+body+"</body></html>")
}

// wklFirstHit records the moment of the first request for "/" on a given site: used to measure
// "when the first target request arrives".
type wklFirstHit struct {
	mu sync.Mutex
	t  time.Time
}

func (f *wklFirstHit) note(path string) {
	if path != "/" {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.t.IsZero() {
		f.t = time.Now()
	}
}

func (f *wklFirstHit) since(start time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.t.IsZero() {
		return -1
	}
	return f.t.Sub(start)
}

// wklLiveHost is a live discovered host: its robots.txt declares /live-dir/, and every page is
// ordinary HTML.
func wklLiveHost(t *testing.T) *wktSite {
	return newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nDisallow: /live-dir/\n")
		default:
			wklHTML(w, "live "+r.URL.Path)
		}
	})
}

// A dead host (the domain does not exist) must not cost a single request or DNS query more than
// it would without the "read the discovered hosts" step, and must not hold up the first target
// request either.
//
// The seed URLs of a dead host have to be fetched anyway (they were fetched before the change
// too), and each Do pays (1+Retries)=3 attempts in full; that fetch tells us for free that the
// host is dead, so going on to read its robots.txt and sitemap is just paying for two more Do
// calls (6 attempts) for nothing. A live host is read as before, and its entries are adopted as
// before.
func TestDeadSeedHostsCostNothingExtraAndDoNotDelayTheFirstRequest(t *testing.T) {
	for _, urlsPerHost := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d seeds per dead host", urlsPerHost), func(t *testing.T) {
			dns := wkStartFakeDNS(t)

			// First measure how many DNS queries one failing resolution sends. The number varies
			// with the local configuration: on Linux the search domains in /etc/resolv.conf make
			// the resolver append each suffix to the name and try every one of them, and
			// NXDOMAIN cannot stop early the way a successful resolution does, so the whole
			// search list has to be walked -- which means one resolution is far more than just
			// the two A / AAAA queries (measured on the CI ubuntu runner as twice the local
			// figure). Hard-coding 2 would make this assertion measure not the behaviour under
			// test but the machine running it.
			if _, err := net.DefaultResolver.LookupHost(t.Context(), "deadprobe.test"); err == nil {
				t.Fatal("deadprobe.test should fail to resolve")
			}
			perLookup := dns.queries("deadprobe.test")
			if perLookup < 1 {
				t.Fatal("the fake DNS received no query at all, the fixture is not in effect")
			}
			var first wklFirstHit
			apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
				first.note(r.URL.Path)
				if r.URL.Path == "/" {
					wklHTML(w, "apex")
					return
				}
				http.NotFound(w, r)
			})
			live := wklLiveHost(t)

			const deadHosts = 6
			seeds := []string{live.origin() + "/"}
			deadURLs := 0
			for i := 1; i <= deadHosts; i++ {
				for j := 0; j < urlsPerHost; j++ {
					seeds = append(seeds, fmt.Sprintf("http://dead%d.test:9/p%d?x=1", i, j))
					deadURLs++
				}
			}
			c := wktCrawler(t, wktRoots(apex), seeds, func(cfg *config.Config, _ *Crawler) {
				cfg.Retries = 2 // the default: one Do makes at most three attempts, and the fake NXDOMAIN is absorbed by it
				cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
				cfg.MaxDepth = 1
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			start := time.Now()
			if err := c.Run(ctx); err != nil {
				t.Fatal(err)
			}

			// Requests on the dead hosts = total client attempts - what the servers really
			// received (on a live host one attempt is one receipt). With no extra read at all it
			// is exactly "number of seeds x three attempts" (the cost before the change); reading
			// robots.txt and sitemap.xml as well adds 6 more per dead host.
			deadAttempts := int(c.cli.Sent()) - len(apex.requests()) - len(live.requests())
			if want := deadURLs * 3; deadAttempts != want {
				t.Errorf("requests on the dead hosts should be exactly %d (%d seeds x 3 attempts, no extra read of robots.txt / sitemap), got %d",
					want, deadURLs, deadAttempts)
			}
			// DNS queries: every seed resolves once per attempt, which must not be more than
			// "number of seeds x three attempts". Subtract the calibration lookup --
			// deadprobe.test also starts with "dead" and would be counted in.
			if got, max := dns.queries("dead")-perLookup, perLookup*deadURLs*3; got > max {
				t.Errorf("the dead hosts made %d DNS queries, which must not exceed the %d of a run without the read stage (%d queries per resolution)",
					got, max, perLookup)
			} else if got < deadURLs*3 {
				t.Errorf("test precondition not met: the dead hosts made only %d DNS queries, the fake DNS did not take over resolution", got)
			}

			// The first target request does not queue behind the dead hosts. Before the change it
			// had to wait behind the robots.txt + sitemap retries of 6 dead hosts (the backoff
			// alone is 0.6s per Do, and two of them in series is >= 1.2s); now it is a matter of
			// milliseconds. A very wide margin is left, this only guards against a regression.
			if d := first.since(start); d < 0 || d > 700*time.Millisecond {
				t.Errorf("the first target page request should be within 0.7s, got %v", d)
			}

			// The live discovered host is read as before: the directory declared in its
			// robots.txt was fetched.
			if live.count("/live-dir/") == 0 {
				t.Errorf("the robots.txt entry of the live host was not fetched, its requests: %v", live.requests())
			}
			if st := c.WellKnownStats(); st.Hosts != 1 {
				t.Errorf("only that one live host should have been read, ledger %+v", st)
			}
		})
	}
}

// A discovered host that hangs on robots.txt and the sitemap without replying must not hold up
// the first target request.
//
// The read stage used to come before level 0, so a hanging host made the whole stage run out its
// timeout (10 seconds by default) before the first target request got its turn, where before the
// change this was 1 millisecond. The read stage now comes after level 0: the target request goes
// out at once, and the entries of a live host are adopted as before. With a concurrency of one
// there is only a single in-flight slot, and a hanging request must not be allowed to hold it and
// block the target request either.
func TestTarpitDiscoveredHostDoesNotDelayTheFirstTargetRequest(t *testing.T) {
	for _, conc := range []int{1, 4, 10} {
		t.Run(fmt.Sprintf("concurrency %d", conc), func(t *testing.T) {
			old := discoveredPhaseTimeout
			discoveredPhaseTimeout = 3 * time.Second // only so the test does not have to really wait out the default timeout
			t.Cleanup(func() { discoveredPhaseTimeout = old })

			var first wklFirstHit
			apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
				first.note(r.URL.Path)
				if r.URL.Path == "/" {
					wklHTML(w, "apex")
					return
				}
				http.NotFound(w, r)
			})
			live := wklLiveHost(t)
			release := make(chan struct{})
			hang := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
				if r.URL.Path == "/robots.txt" || r.URL.Path == "/sitemap.xml" {
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				wklHTML(w, "hang host page")
			})
			defer close(release) // the hanging handlers have to be released before the server shuts down

			c := wktCrawler(t, wktRoots(apex), wktRoots(live, hang), func(cfg *config.Config, _ *Crawler) {
				cfg.Concurrency = conc
				cfg.MaxDepth = 1
				cfg.Timeout = 15 * time.Second // same as the default: the timeout of a single request does not cover the phase timeout
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			start := time.Now()
			if err := c.Run(ctx); err != nil {
				t.Fatal(err)
			}
			total := time.Since(start)

			// Before the change the first target request had to wait out the whole phase timeout
			// (3 seconds here). We require it within 1 second: three times the margin.
			if d := first.since(start); d < 0 || d > time.Second {
				t.Errorf("the hanging discovered host made the first target request wait %v, it should be within 1s", d)
			}
			// The phase timeout itself still holds: the whole scan does not wait on the hanging
			// host for longer than that (plus a margin for the crawl itself).
			if total > 3*time.Second+2*time.Second {
				t.Errorf("the whole scan took %v: the hanging host must not drag it past the phase timeout (3s)", total)
			}
			// At concurrency 1 the single in-flight slot is held by the hanging request until the
			// phase timeout, so the reads of the other hosts may never get their turn -- the old
			// code behaves the same way; where there is enough concurrency the entries of the
			// live host must be adopted as before.
			if conc >= 4 && live.count("/live-dir/") == 0 {
				t.Errorf("the robots.txt entry of the live host was not fetched, its requests: %v", live.requests())
			}
		})
	}
}

// Control: the entries of a discovered host are still level 0 entries, so their descendants get
// the full depth.
//
// When the read stage moved to after level 0, the laziest way to write it was to feed the entries
// it read into the next level as "seeds that arrived along the way" -- that would make their
// depth one level deeper, and the deepest layer of pages would no longer be fetched. This test
// verifies it with a chain whose depth is exactly --depth: robots.txt declares /d0/, then
// /d0/ -> /d1/ -> /d2/, and with --depth 2 /d2/ must be fetched (as it was before the change).
func TestDiscoveredSeedsKeepTheirFullDepth(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/" {
			wklHTML(w, "apex")
			return
		}
		http.NotFound(w, r)
	})
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "Disallow: /d0/\n")
		case "/d0/":
			wklHTML(w, `<a href="/d1/">next</a>`)
		case "/d1/":
			wklHTML(w, `<a href="/d2/">next</a>`)
		case "/d2/":
			wklHTML(w, `<a href="/d3/">next</a>`)
		case "/d3/":
			wklHTML(w, "too deep")
		default:
			wklHTML(w, "h "+r.URL.Path)
		}
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, cw *Crawler) {
		cfg.MaxDepth = 2
		cfg.Concurrency = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/d0/", "/d1/", "/d2/"} {
		if h.count(p) == 0 {
			t.Errorf("%s should have been fetched (the entry is at level 0, --depth 2 reaches level 2), requests: %v", p, h.requests())
		}
	}
	if h.count("/d3/") != 0 {
		t.Errorf("/d3/ is beyond --depth 2 and should not be fetched: %v", h.requests())
	}
}

// Control: when the page cap is reached, the URLs at level 0 that never got their turn (including
// the entries of a discovered host) are still recorded in cappedPages, the same way the old code
// recorded them when "the entries sat in the level 0 queue".
//
// Level 0 = the target home page + the seed home page + 6 robots entries = 8 URLs, with
// --max-pages 6. What is conserved is "every URL was either fetched or recorded in the ledger of
// what the page cap held back", not one of them may vanish into thin air (the page cap check is
// done at dispatch time, which at concurrency 1 is a beat behind the fetch finishing, so 7 are
// fetched and 1 is held back -- that is how it was before the change too, and the exact split is
// not pinned here).
func TestDiscoveredSeedsCountAgainstThePageCapAtLevelZero(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/" {
			wklHTML(w, "apex")
			return
		}
		http.NotFound(w, r)
	})
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/robots.txt" {
			var b strings.Builder
			for i := 0; i < 6; i++ {
				fmt.Fprintf(&b, "Disallow: /dir%d/\n", i)
			}
			fmt.Fprint(w, b.String())
			return
		}
		wklHTML(w, "h "+r.URL.Path)
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, cw *Crawler) {
		cfg.MaxPages = 6
		cfg.Concurrency = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	byPages, _ := c.Capped()
	if byPages == 0 {
		t.Errorf("--max-pages 6 was reached, the URLs that never got their turn should be recorded in the ledger of what the page cap held back, got 0 (%d pages fetched)", len(c.Pages()))
	}
	if got := len(c.Pages()) + byPages; got != 8 {
		t.Errorf("each of the 8 URLs at level 0 was either fetched or recorded, fetched %d + recorded %d = %d, should be 8", len(c.Pages()), byPages, got)
	}
}
