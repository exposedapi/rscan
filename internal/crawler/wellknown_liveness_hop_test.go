package crawler

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// Two gaps in the liveness verdict for discovered hosts (originLiveness), both measured by the
// review in the previous round:
//
//  1. The failure is recorded against "the host that was requested", but the one that failed may
//     be another host further down the redirect chain. When the home page of a live host 302s to
//     an in-scope host whose domain has gone offline (or whose port is closed), the fetch error
//     is the NXDOMAIN / dial refused of the later hop, yet this live host is recorded as "cannot
//     connect" and its robots.txt and sitemap are not read at all -- whereas V4 (and its read
//     stage) does read them. The *url.Error the client returns carries the URL of the hop that
//     failed, and only a failure that lands on this origin itself says anything about the
//     liveness of this origin.
//  2. The key used for registration has to be originKey(o) and not the raw spelling. The sites in
//     the other tests are all a loopback address with an explicit port, where the two spellings
//     happen to be identical; the real --url-file and wildcard seeds are written with the default
//     port (http://h/, https://h/, http://h:80/), and there the keys do not match, so the whole
//     "do not read a dead host" quietly stops working.

// The "/" of a live host redirects to an in-scope host that cannot be connected to, but its
// robots.txt answers normally: this host is alive, so the entries declared in its robots.txt must
// be read and fetched (that is what V4 does). The landing of the redirect comes in two kinds: the
// domain does not exist, and the port refuses the dial.
func TestLiveHostRedirectingToADeadHostIsStillRead(t *testing.T) {
	for _, hop := range []string{"the domain does not exist", "dial refused"} {
		t.Run(hop, func(t *testing.T) {
			wkStartFakeDNS(t)
			apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) { wklHTML(w, "apex") })
			closed := wktHostSite(t, nil, nil)
			closedURL := closed.origin()
			closed.srv.Close() // once it is shut down, a dial to this address is refused
			landing := "http://dead7.test:9/landing"
			if hop == "dial refused" {
				landing = closedURL + "/landing"
			}
			a := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
				switch r.URL.Path {
				case "/":
					http.Redirect(w, r, landing, http.StatusFound)
				case "/robots.txt":
					fmt.Fprint(w, "User-agent: *\nDisallow: /adv-dir/\n")
				default:
					wklHTML(w, "a "+r.URL.Path)
				}
			})
			c := wktCrawler(t, wktRoots(apex), wktRoots(a), func(cfg *config.Config, _ *Crawler) {
				cfg.Retries = 2 // the default: one Do makes at most three attempts, and only all three failing is "confirmed"
				cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
				if u, err := url.Parse(closedURL); err == nil {
					cfg.AllowHosts = append(cfg.AllowHosts, u.Hostname())
				}
				cfg.MaxDepth = 1
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := c.Run(ctx); err != nil {
				t.Fatal(err)
			}

			// Before the change the discovered hosts were not read; V4 reads them (the "/" of
			// this host cannot be fetched, but the host is alive and its robots.txt answered).
			if a.count("/robots.txt") == 0 || a.count("/adv-dir/") == 0 {
				t.Errorf("both the robots.txt of the live host and the entries it declares should have been read, its requests: %v", a.requests())
			}
			if st := c.WellKnownStats(); st.HostUnreachable != 0 || st.Hosts != 1 {
				t.Errorf("a home page redirecting to a dead host does not make this host dead, the ledger should be 1 read and 0 that cannot connect: %+v", st)
			}
			if got := len(c.Pages()); got < 2 {
				t.Errorf("the target home page plus /adv-dir/ is at least 2 pages, got %d", got)
			}
		})
	}
}

// Control: a failure on the redirect hop must not let a "genuinely dead host" off the hook either
// -- a dead seed host is still not read, and the live ones (including the one whose home page
// redirects to a dead host) are read as before. Three seed hosts are mixed together: one
// genuinely dead (with two seed URLs), one live host whose home page redirects to a dead host,
// and one ordinary live host.
func TestDeadSeedHostsAreStillDroppedNextToARedirectingLiveHost(t *testing.T) {
	dns := wkStartFakeDNS(t)

	// First measure how many DNS queries one failing resolution sends. The number varies with the
	// local configuration: on Linux the search domains in /etc/resolv.conf make the resolver
	// append each suffix to the name and try every one of them, and NXDOMAIN cannot stop early the
	// way a successful resolution does, so the whole search list has to be walked -- which means
	// one resolution is far more than just the two A / AAAA queries (measured on the CI ubuntu
	// runner as twice the local figure). Hard-coding 2 would make this assertion measure not the
	// behaviour under test but the machine running it.
	if _, err := net.DefaultResolver.LookupHost(t.Context(), "deadprobe.test"); err == nil {
		t.Fatal("deadprobe.test should fail to resolve")
	}
	perLookup := dns.queries("deadprobe.test")
	if perLookup < 1 {
		t.Fatal("the fake DNS received no query at all, the fixture is not in effect")
	}
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) { wklHTML(w, "apex") })
	a := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "http://dead7.test:9/landing", http.StatusFound)
		case "/robots.txt":
			fmt.Fprint(w, "Disallow: /a-dir/\n")
		default:
			wklHTML(w, "a "+r.URL.Path)
		}
	})
	live := wklLiveHost(t)
	seeds := append(wktRoots(a, live), "http://dead1.test:9/p0?x=1", "http://dead1.test:9/p1?x=1")
	c := wktCrawler(t, wktRoots(apex), seeds, func(cfg *config.Config, _ *Crawler) {
		cfg.Retries = 2
		cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
		cfg.MaxDepth = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}

	if st := c.WellKnownStats(); st.HostUnreachable != 1 || st.Hosts != 2 {
		t.Errorf("dead1 is the only dead one: 2 should be read (the redirecting live host and the ordinary live host) and 1 cannot connect, got %+v", st)
	}
	if a.count("/a-dir/") == 0 || live.count("/live-dir/") == 0 {
		t.Errorf("the entries of both live hosts should have been fetched: a=%v live=%v", a.requests(), live.requests())
	}
	// On dead1 there should be only the attempts of the seed URLs themselves (at most three per
	// Do), with no extra read of robots.txt / sitemap.xml: the two seeds make at most 2*3 attempts
	// in all, and each attempt counts as the number of queries calibrated above.
	if got, max := dns.queries("dead1"), perLookup*2*3; got > max {
		t.Errorf("dead1 made %d DNS queries, which must not exceed the %d of a run that only fetches the seed URLs (%d queries per resolution)",
			got, max, perLookup)
	}
}

// The unit test for recording liveness: only a failure whose hop lands on this origin itself
// counts as "cannot connect"; one that lands elsewhere, or that cannot be told apart, never
// counts, and this host is read as before (when we cannot tell, two extra requests are preferable
// to risking dropping a live host entirely).
func TestOriginLivenessBlamesOnlyTheHopThatFailed(t *testing.T) {
	nxErr := func(name string) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}}
	}
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	hop := func(u string, inner error) error { return &url.Error{Op: "Get", URL: u, Err: inner} }
	// The client's fast failure on a domain already confirmed dead: it happens before the request
	// is sent and judges only by the requested host name, there is no *url.Error in the error, and
	// it speaks about the requested host itself, so it must count as "cannot connect" all the same
	// -- taking it for "a failure elsewhere" would mean a dead host with many seeds is the one we
	// fail to recognise (a fed seed host is an authoritative host inside the client and never
	// enters the dead-domain table, only the hosts beyond the registration cap get this far, so it
	// is hard to hit in a real run and the shape can only be pinned here).
	failFast := fmt.Errorf("%w: %w", httpx.ErrHostUnresolvable, &net.DNSError{Err: "no such host", Name: "h.test", IsNotFound: true})

	const o = "http://h.test:8080"
	for _, tc := range []struct {
		name     string
		tracked  string
		target   string
		err      error
		wantDead bool
	}{
		{"the failure is this very hop: the domain does not exist", o, o + "/p", hop(o+"/p", nxErr("h.test")), true},
		{"the failure is this very hop: dial refused", o, o + "/p", hop(o+"/p", refused), true},
		{"this very hop, a redirect back to another path of itself counts too", o, o + "/p", hop(o+"/elsewhere", nxErr("h.test")), true},
		{"the two spellings of the default port are the same origin", "http://h.test", "http://h.test/p", hop("http://h.test:80/x", nxErr("h.test")), true},
		{"a fast failure has no *url.Error, it speaks about the requested host itself", o, o + "/p", failFast, true},
		{"a redirect to another host whose domain does not exist", o, o + "/", hop("http://dead7.test:9/landing", nxErr("dead7.test")), false},
		{"a redirect to another host whose port refuses the dial", o, o + "/", hop("http://127.9.9.9:9/", refused), false},
		{"same host, different port", o, o + "/", hop("http://h.test:9/", refused), false},
		{"same host, different scheme (dial refused after the upgrade to https)", "http://h.test", "http://h.test/", hop("https://h.test/", refused), false},
		{"the URL of the failing hop will not parse: cannot tell, so it does not count", o, o + "/p", hop("://bad", nxErr("h.test")), false},
		{"the URL of the failing hop is empty: cannot tell, so it does not count", o, o + "/p", hop("", nxErr("h.test")), false},
	} {
		l := newTestLiveness(tc.tracked)
		l.note(tc.target, tc.err)
		if answered, dead := l.verdict(tc.tracked); answered || dead != tc.wantDead {
			t.Errorf("%s: answered=%v dead=%v, should be false / %v", tc.name, answered, dead, tc.wantDead)
		}
	}

	// The bookkeeping measure has not changed: judging a host dead requires that all of the
	// failures are "cannot connect". After one failure elsewhere (recorded as other), it is not
	// judged dead even if a failure on this very hop follows -- when liveness cannot be told, read
	// it (same as V4); a genuinely dead host never has a failure elsewhere, because it cannot even
	// get the first hop connected.
	l := newTestLiveness(o)
	l.note(o+"/a", hop("http://dead7.test:9/landing", nxErr("dead7.test"))) // elsewhere
	if _, dead := l.verdict(o); dead {
		t.Error("with only a failure elsewhere, it should not be judged dead")
	}
	l.note(o+"/b", hop(o+"/b", nxErr("h.test"))) // itself
	if _, dead := l.verdict(o); dead {
		t.Error("with one earlier failure elsewhere, be conservative and do not judge it dead (same as V4: read it)")
	}
	// A failure on this very hop plus a fast failure: all of them are "cannot connect", so it is
	// judged dead; but once it has answered it is alive for good.
	l = newTestLiveness(o)
	l.note(o+"/a", hop(o+"/a", nxErr("h.test")))
	l.note(o+"/b", failFast)
	if _, dead := l.verdict(o); !dead {
		t.Error("a failure on this very hop plus a fast failure should be judged dead")
	}
	l.note(o+"/c", nil)
	if answered, dead := l.verdict(o); !answered || dead {
		t.Errorf("once it has answered it is alive: answered=%v dead=%v", answered, dead)
	}
}

// The real --url-file and wildcard seeds are written with the default port: http://h/, https://h/,
// http://h:80/, https://h:443/. The sites in the other tests are all a loopback address with an
// explicit port, so registering by the raw spelling (instead of originKey) passes there too --
// here every seed is written with the default port, and if the keys do not match no dead host is
// recognised at all. The domains go through the fake DNS and are NXDOMAIN before the dial, so
// nothing really has to listen on 80 / 443.
func TestDeadSeedHostsOnImplicitDefaultPortsAreRecognised(t *testing.T) {
	wkStartFakeDNS(t)
	apex := wktHostSite(t, nil, nil)
	seeds := []string{
		"http://dead1.test/a?x=1", "http://dead1.test/b?y=1", // two URLs on the same host
		"https://dead2.test/c",
		"http://DEAD3.test:80/d", // case plus an explicit default port
		"https://dead4.test:443/e",
		"http://dead5.test/",
	}
	const deadHosts, deadURLs = 5, 6
	c := wktCrawler(t, wktRoots(apex), seeds, func(cfg *config.Config, _ *Crawler) {
		cfg.Retries = 2
		cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
		cfg.MaxDepth = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if st := c.WellKnownStats(); st.HostUnreachable != deadHosts || st.Hosts != 0 {
		t.Errorf("every dead seed host written with the default port should be recognised (%d of them) and not read: %+v", deadHosts, st)
	}
	// The attempts on the dead hosts must not exceed "number of seeds x three" (reading robots.txt
	// and sitemap.xml as well adds 6 more per host).
	if dead := int(c.cli.Sent()) - len(apex.requests()); dead > deadURLs*3 {
		t.Errorf("%d attempts on the dead hosts, which must not exceed the %d of a run that only fetches the seed URLs", dead, deadURLs*3)
	}
}

// The white-box version of the previous test: the key we register under has to land on the same
// origin as the URL reported back by the level 0 fetch, for every spelling of the default port.
// Level 0 fetches the URL after normalizeURL (with :80 / :443 stripped), while what is registered
// is the raw spelling from the seeds.
func TestTrackedOriginKeysMatchTheFetchedSpelling(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	seeds := []string{
		"http://dead1.test/a?x=1",
		"https://dead2.test/c",
		"http://DEAD3.test:80/d",
		"https://dead4.test:443/e",
		"http://dead5.test:8080/f", // an explicit non-default port: it matches anyway
	}
	c := wktCrawler(t, wktRoots(apex), seeds, func(cfg *config.Config, _ *Crawler) {
		cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
	})
	c.trackDiscoveredOrigins()
	if l := c.wkLive.p.Load(); l == nil || len(l.m) != len(seeds) {
		t.Fatalf("should register %d discovered hosts, got %+v", len(seeds), l)
	}
	for _, s := range seeds {
		c.noteOriginFetch(normalizeURL(s), errNX)
	}
	origins, _ := c.discoveredOrigins()
	kept, dropped := c.dropUnreachableOrigins(origins)
	if dropped != len(seeds) || len(kept) != 0 {
		t.Errorf("the fetch failure of every seed host should be recorded against the registered origin: dropped %d (should be %d), kept %v", dropped, len(seeds), kept)
	}
}
