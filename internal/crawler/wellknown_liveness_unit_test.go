package crawler

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// Unit tests for the liveness verdict of discovered hosts. The behaviour tests that go through
// Run live in wellknown_liveness_test.go.

func TestOriginKeyNormalisesDefaultPortsAndCase(t *testing.T) {
	// normalizeURL strips :80 / :443, while the spelling in cfg.SeedURLs may carry them: the two
	// sides have to land on the same key, otherwise the fetch results from level 0 do not match
	// the registered origins and a dead host is not recognised.
	same := [][2]string{
		{"http://Host.Example:80/x?y=1", "http://host.example/"},
		{"https://host.example:443", "https://host.example/a/b"},
		{"http://[::1]:8080/", "http://[::1]:8080/deep"},
	}
	for _, p := range same {
		if a, b := originKey(p[0]), originKey(p[1]); a == "" || a != b {
			t.Errorf("%q and %q should be the same origin, keys %q / %q", p[0], p[1], a, b)
		}
	}
	differ := [][2]string{
		{"http://h/", "https://h/"},     // a different scheme is a different origin
		{"http://h:8080/", "http://h/"}, // a different port is a different origin
		{"http://h1.test/", "http://h2.test/"},
	}
	for _, p := range differ {
		if a, b := originKey(p[0]), originKey(p[1]); a == b {
			t.Errorf("%q and %q should not be the same origin, both keys are %q", p[0], p[1], a)
		}
	}
	for _, bad := range []string{"", "not a url", "/relative/path", "://x"} {
		if k := originKey(bad); k != "" {
			t.Errorf("no origin can be parsed out of %q, it should return the empty string, got %q", bad, k)
		}
	}
}

// The verdict for "cannot connect" has to be narrow: only the domain not existing and a dial
// failure (refused, unreachable, dial timeout) count as dead. A failure after the connection is
// up (response read timeout, reset), too many redirect hops, a TLS failure, a DNS timeout and a
// temporary fault all say nothing about the liveness of a host -- a host that is alive but cannot
// be fetched (a cookie portal that routes the request into a redirect loop) must not be given up
// on as a dead host because of that.
func TestOriginUnreachableIsNarrow(t *testing.T) {
	dnsErr := func(mut func(*net.DNSError)) error {
		e := &net.DNSError{Err: "no such host", Name: "dead.test", IsNotFound: true}
		if mut != nil {
			mut(e)
		}
		return &url.Error{Op: "Get", URL: "http://dead.test/", Err: &net.OpError{Op: "dial", Net: "tcp", Err: e}}
	}
	refused := &url.Error{Op: "Get", URL: "http://h/", Err: &net.OpError{Op: "dial", Net: "tcp",
		Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}
	dialTimeout := &url.Error{Op: "Get", URL: "http://h/", Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}}
	readErr := &url.Error{Op: "Get", URL: "http://h/", Err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}}
	redirectLoop := &url.Error{Op: "Get", URL: "http://h/", Err: errors.New("too many redirect hops")}
	// The transport's fast failure on a domain already confirmed dead: its error chain carries a
	// clean NXDOMAIN just the same
	failFast := fmt.Errorf("%w: %w", errors.New("the domain was already confirmed non-existent, no further attempt"),
		&net.DNSError{Err: "no such host", Name: "dead.test", IsNotFound: true})

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"a clean NXDOMAIN", dnsErr(nil), true},
		{"a fast failure carries an NXDOMAIN too", failFast, true},
		{"dial refused", refused, true},
		{"DNS timeout", dnsErr(func(e *net.DNSError) { e.IsTimeout = true }), false},
		{"temporary DNS fault", dnsErr(func(e *net.DNSError) { e.IsTemporary = true }), false},
		{"a DNS error that is not NotFound", dnsErr(func(e *net.DNSError) { e.IsNotFound = false }), false},
		{"dial timeout (a dead host whose packets a firewall drops)", dialTimeout, true},
		{"reset half way through the read", readErr, false},
		{"timeout half way through reading the response", errTimeout, false},
		{"too many redirect hops", redirectLoop, false},
		{"context cancelled", context.Canceled, false},
		{"no error", nil, false},
	} {
		if got := originUnreachable(tc.err); got != tc.want {
			t.Errorf("%s: originUnreachable = %v, should be %v", tc.name, got, tc.want)
		}
	}
	// cleanNoSuchHost is narrower still: it accepts only an NXDOMAIN, a dial refused does not
	// count (whether the sitemap exists is another matter).
	if !cleanNoSuchHost(dnsErr(nil)) || cleanNoSuchHost(refused) || cleanNoSuchHost(nil) {
		t.Error("cleanNoSuchHost should accept only a clean NXDOMAIN")
	}
}

func newTestLiveness(origins ...string) *originLiveness {
	l := &originLiveness{m: map[string]*originOutcome{}}
	for _, o := range origins {
		l.m[originKey(o)] = &originOutcome{}
	}
	return l
}

var (
	errNX      = &net.DNSError{Err: "no such host", Name: "dead.test", IsNotFound: true}
	errRefused = &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	errTimeout = &url.Error{Op: "Get", URL: "http://h/", Err: os.ErrDeadlineExceeded}
)

// Liveness evidence: only "it was fetched, it never answered once, and every failure is cannot
// connect" counts as dead; once it has answered it is alive, and everything else is no evidence
// at all.
func TestOriginLivenessVerdict(t *testing.T) {
	const o = "http://h.test:8080"
	for _, tc := range []struct {
		name         string
		errs         []error // nil means this fetch got a response
		wantAnswered bool
		wantDead     bool
	}{
		{"never fetched", nil, false, false},
		{"answered once", []error{nil}, true, false},
		{"answered and then failed (a fake NXDOMAIN)", []error{errNX, nil, errNX}, true, false},
		{"both seeds are NXDOMAIN", []error{errNX, errNX}, false, true},
		{"dial refused", []error{errRefused}, false, true},
		{"NXDOMAIN plus dial refused", []error{errNX, errRefused}, false, true},
		{"only a timeout: says nothing about liveness", []error{errTimeout}, false, false},
		{"NXDOMAIN plus a timeout: says nothing about liveness", []error{errNX, errTimeout}, false, false},
	} {
		l := newTestLiveness(o)
		for _, e := range tc.errs {
			l.note(o+"/p", e)
		}
		a, dead := l.verdict(o)
		if a != tc.wantAnswered || dead != tc.wantDead {
			t.Errorf("%s: answered=%v dead=%v, should be %v / %v", tc.name, a, dead, tc.wantAnswered, tc.wantDead)
		}
	}
}

// Only registered origins are recorded: the fetch results of every other URL are ignored, so the
// memory does not grow with the number of URLs fetched.
func TestOriginLivenessOnlyTracksRegisteredOrigins(t *testing.T) {
	l := newTestLiveness("http://a.test")
	for i := 0; i < 1000; i++ {
		l.note(fmt.Sprintf("http://other%d.test/x", i), errNX)
	}
	l.note("not a url", errNX)
	if len(l.m) != 1 {
		t.Errorf("an unregistered origin should not be recorded, the table holds %d items", len(l.m))
	}
	// A different spelling of the default port is recognised too
	l.note("http://a.test:80/p", nil)
	if a, _ := l.verdict("http://a.test"); !a {
		t.Error("the :80 spelling should be recorded against the same origin")
	}
	// A slot that is not recording: everything goes on as usual and nothing happens
	var s liveSlot
	if s.answered("http://a.test") {
		t.Error("an empty slot should not say any origin has answered")
	}
}

// Dropping the dead hosts: the count is right and the order is unchanged; when nothing is being
// recorded it returns the input as is.
func TestDropUnreachableOriginsKeepsTheOrder(t *testing.T) {
	c := New(config.Default(), nil)
	origins := []string{"http://a.test", "http://b.test", "http://c.test", "http://d.test", "http://e.test"}
	if got, n := c.dropUnreachableOrigins(append([]string(nil), origins...)); n != 0 || !reflect.DeepEqual(got, origins) {
		t.Fatalf("when nothing is being recorded it should return the input as is, got %v (dropped %d)", got, n)
	}
	l := newTestLiveness(origins...)
	l.note("http://b.test/x", errNX)      // dead
	l.note("http://c.test/x", nil)        // alive
	l.note("http://d.test/x", errTimeout) // no evidence
	l.note("http://e.test/x", errRefused) // dead
	l.note("http://e.test/y", nil)        // but it answered later on -> alive
	c.wkLive.p.Store(l)
	got, n := c.dropUnreachableOrigins(append([]string(nil), origins...))
	want := []string{"http://a.test", "http://c.test", "http://d.test", "http://e.test"}
	if n != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("only b should be dropped: kept %v (dropped %d), should be %v (dropped 1)", got, n, want)
	}
}

// Registration: with no discovered host (a single-target scan) it does nothing and Run still
// takes the original path; where there are some, only those origins are registered.
func TestTrackDiscoveredOriginsOnlyWhenThereAreOrigins(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, nil, nil)

	c := wktCrawler(t, wktRoots(apex), nil, nil)
	c.trackDiscoveredOrigins()
	if c.wkLive.p.Load() != nil {
		t.Error("a single-target scan should not start recording")
	}

	c = wktCrawler(t, wktRoots(apex), []string{apex.origin() + "/other", h.origin() + "/", h.origin() + "/p"}, nil)
	c.trackDiscoveredOrigins()
	l := c.wkLive.p.Load()
	if l == nil || len(l.m) != 1 {
		t.Fatalf("should register exactly one discovered host (the target itself does not count), got %+v", l)
	}
	if _, ok := l.m[originKey(h.origin())]; !ok {
		t.Errorf("what was registered is not %s: %v", h.origin(), l.m)
	}
}

// A host proven at level 0 to be impossible to connect to is not read; the ledger and the log have
// to account for that (it must not quietly read less).
func TestSeedDiscoveredSkipsHostsProvenUnreachable(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	dead := wktHostSite(t, func(o string) string { return "Disallow: /dead-dir/\n" }, nil)
	live := wktHostSite(t, func(o string) string { return "Disallow: /live-dir/\n" }, nil)
	c := wktCrawler(t, wktRoots(apex), wktRoots(dead, live), nil)
	var logged []string
	c.Log = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	l := newTestLiveness(dead.origin(), live.origin())
	l.note(dead.origin()+"/", errNX)
	l.note(live.origin()+"/", nil)
	c.wkLive.p.Store(l)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	seeds := c.seedDiscovered(ctx, nil)

	if !wktHas(seeds, live.origin()+"/live-dir/") || wktHas(seeds, dead.origin()+"/dead-dir/") {
		t.Errorf("only the entries of the live host should be adopted, got %v", seeds)
	}
	if n := len(dead.requests()); n != 0 {
		t.Errorf("a host proven impossible to connect to should receive no request at all, got %v", dead.requests())
	}
	st := c.WellKnownStats()
	if st.HostUnreachable != 1 || st.Hosts != 1 {
		t.Errorf("the ledger should be 1 that cannot connect and 1 read: %+v", st)
	}
	found := false
	for _, s := range logged {
		if strings.Contains(s, "1 host") && strings.Contains(s, "no longer read") {
			found = true
		}
	}
	if !found {
		t.Errorf("skipping a dead host has to be accounted for in the log: %q", logged)
	}
}

// When every one of them cannot be connected to, the read stage is skipped entirely, but the
// ledger still records how many there were: "nothing was read" must not be made to look like
// "there is no discovered host".
func TestSeedDiscoveredAllUnreachableStillReportsThem(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	d1, d2 := wktHostSite(t, nil, nil), wktHostSite(t, nil, nil)
	c := wktCrawler(t, wktRoots(apex), wktRoots(d1, d2), nil)
	l := newTestLiveness(d1.origin(), d2.origin())
	l.note(d1.origin()+"/", errRefused)
	l.note(d2.origin()+"/", errNX)
	c.wkLive.p.Store(l)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if seeds := c.seedDiscovered(ctx, nil); len(seeds) != 0 {
		t.Errorf("there is no readable host, the entries should be empty: %v", seeds)
	}
	if st := c.WellKnownStats(); st.HostUnreachable != 2 {
		t.Errorf("should record 2 hosts that cannot connect: %+v", st)
	}
}

// A host with no record of having answered: as soon as robots.txt gets an NXDOMAIN the sitemap is
// not tried any more (the name does not even exist, one Do is enough); an NXDOMAIN that shows up
// on a host that has answered is fake, so the later requests are tried as usual.
//
// This is a second safety net, for the hosts that were never fetched at level 0 (their seeds were
// held back by the scope / destructive-action gate, or the page cap never gave them their turn).
func TestNoSuchHostStopsTheSitemapProbeOnlyWithoutEvidenceOfLife(t *testing.T) {
	const origin = "http://dead1.test:9"
	run := func(t *testing.T, answered bool) (attempts int64) {
		wkStartFakeDNS(t)
		apex := wktHostSite(t, nil, nil)
		c := wktCrawler(t, wktRoots(apex), []string{origin + "/"}, func(cfg *config.Config, _ *Crawler) {
			cfg.Retries = 2
			cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
		})
		if answered {
			l := newTestLiveness(origin)
			l.note(origin+"/", nil)
			c.wkLive.p.Store(l)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		before := c.cli.Sent()
		c.seedDiscovered(ctx, nil)
		return c.cli.Sent() - before
	}
	// No evidence: one Do for robots.txt (three attempts), and sitemap.xml is not tried afterwards
	if got := run(t, false); got != 3 {
		t.Errorf("a dead domain with no record of answering should cost only one Do (3 attempts), got %d", got)
	}
	// It has answered: one Do each for robots.txt and sitemap.xml (three attempts each)
	if got := run(t, true); got != 6 {
		t.Errorf("an NXDOMAIN on a host that has answered must not be taken at face value: both robots.txt and sitemap.xml should be tried (6 attempts), got %d", got)
	}
}

// Dial refused is not "the domain does not exist": robots.txt being unreachable does not mean the
// sitemap does not exist, and this check accepts only an NXDOMAIN.
func TestConnectionRefusedDoesNotStopTheSitemapProbe(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	closed := wktHostSite(t, nil, nil)
	closedURL := closed.origin() + "/"
	closed.srv.Close()
	c := wktCrawler(t, wktRoots(apex), []string{closedURL}, nil) // Retries = 0: one Do, one attempt
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	before := c.cli.Sent()
	c.seedDiscovered(ctx, nil)
	if got := c.cli.Sent() - before; got != 2 {
		t.Errorf("on a dial refused both robots.txt and sitemap.xml should be tried (one attempt each), got %d", got)
	}
}

// The overall timeout of the read stage is pinned at 10 seconds.
//
// Mutation: change it back to 30 seconds (or remove it entirely). The other tests all turn this
// variable down temporarily so they do not really have to wait, and then test that "the timeout
// takes effect", so not one of them watches its default value -- change it back and nobody would
// notice. Where the 10 seconds comes from: a live host answers in one or two hundred
// milliseconds, so the timeout only catches the odd host that hangs on robots.txt without
// replying, and that host no longer blocks the first target request, only the start of level 1;
// the timeout of a single request is 15 seconds, and a few dozen hosts hanging in a queue is
// minutes. Changing it has to be a conscious decision, together with the tests.
func TestDiscoveredPhaseTimeoutIsPinned(t *testing.T) {
	if discoveredPhaseTimeout != 10*time.Second {
		t.Errorf("discoveredPhaseTimeout should be 10s, got %v", discoveredPhaseTimeout)
	}
}

// Liveness is recorded only during level 0: as soon as Run has fetched level 0 it clears the slot,
// so every fetch after that no longer does an extra parse and takes an extra lock.
func TestTrackingEndsAfterTheFirstLevel(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	h := wktHostSite(t, func(o string) string { return "Disallow: /d/\n" }, nil)
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, _ *Crawler) { cfg.MaxDepth = 2 })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if c.wkLive.p.Load() != nil {
		t.Error("after level 0 has been fetched it should no longer be recording the fetch results of the discovered hosts")
	}
}

// When there is nothing at all at level 0 (no starting URL, no entry from a discovered host, no
// seed that arrived along the way), ran is false, and Run uses that to wrap up the way the old
// code did, without counting an extra level of depth.
func TestFirstLevelReportsNothingToCrawl(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	c := wktCrawler(t, wktRoots(apex), nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if next, ran := c.crawlFirstLevel(ctx, nil, nil); ran || len(next) != 0 {
		t.Errorf("with nothing at all it should return (empty, false), got %v, %v", next, ran)
	}
}

// A real dial refused (the server is already shut down) has to be recognised too: the shape of
// the error chain differs from system to system (on Windows it is connectex), and a synthesised
// error can only prove the verdict function itself, while only really going over the network
// tells us whether what fetchOne recorded is right.
func TestRefusedSeedHostIsNotReadByTheDiscoveredPhase(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	closed := wktHostSite(t, nil, nil)
	closedURL := closed.origin() + "/"
	closed.srv.Close()
	c := wktCrawler(t, wktRoots(apex), []string{closedURL}, nil) // Retries = 0: one Do, one attempt

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if st := c.WellKnownStats(); st.HostUnreachable != 1 || st.Hosts != 0 {
		t.Errorf("a refused seed host should be recorded as cannot connect and not read: %+v", st)
	}
	// The target origin's robots.txt + sitemap.xml + sitemap_index.xml (3) + the target home page
	// (1) + the refused seed (1) = 5 attempts; going on to read the robots.txt and sitemap.xml of
	// the refused host would make it 7.
	if got := c.cli.Sent(); got != 5 {
		t.Errorf("the client attempt count should be 5, got %d", got)
	}
}
