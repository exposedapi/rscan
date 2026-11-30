package engine

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// The hosts a wildcard scan probes for liveness are only appended to cfg.SeedURLs by discoverHosts,
// which runs after httpx.New, and the client registered only the seeds that existed at New time, so
// the probed hosts have to be registered afterwards by protectDiscoveredHosts before they enjoy the
// "the scan target's own host never enters the memory for 'the domain does not exist'" protection
// (review fixture B3d: without that extra registration, one fake NXDOMAIN beyond the retry window
// gets the host recorded as non-existent).

// startNXDNS starts a UDP DNS service on this machine that answers NXDOMAIN to everything and
// returns its address; queries counts the query packets received.
func startNXDNS(t *testing.T, queries *atomic.Int64) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			// question section: after the 12-byte header comes a run of length-prefixed labels
			// ending in 0, followed by 4 more bytes (type + class)
			i := 12
			for i < n && buf[i] != 0 {
				i += int(buf[i]) + 1
			}
			end := i + 1 + 4
			if i >= n || end > n {
				continue
			}
			resp := append([]byte(nil), buf[:end]...)
			resp[2] = 0x81                             // QR=1, RD=1
			resp[3] = 0x80 | 3                         // RA=1 + RCODE=3 (NXDOMAIN)
			copy(resp[6:12], []byte{0, 0, 0, 0, 0, 0}) // zero the answer / authority / additional record counts
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

// After the extra registration, every request to a host found by liveness probing pays the full
// three attempts and nothing is recorded (identical to BEFORE);
// an ordinary host with no extra registration (the control) first gets a grace period (httpx's
// deadHostGrace, 2 seconds: during it every request also pays the full three attempts), and is only
// recorded as non-existent after the confirmation that crosses the grace period, so the next
// request is a probe and resolves only once.
// The two are told apart by the DNS query count: one attempt × per queries for each resolution.
func TestProtectDiscoveredHostsKeepsThemOutOfTheDeadHostMemory(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		if os.Getenv(k) != "" {
			t.Skip("a proxy is set in the environment, name resolution does not happen on this machine, so this test does not hold")
		}
	}
	var queries atomic.Int64
	dnsAddr := startNXDNS(t, &queries)
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
	}}
	old := net.DefaultResolver
	net.DefaultResolver = resolver
	t.Cleanup(func() { net.DefaultResolver = old })

	cfg := config.Default()
	cfg.Targets = []string{"http://target.test/"}
	cfg.AllowHosts = []string{"*.test"}
	cfg.RateLimit = 0
	cfg.Retries = 2
	cfg.Timeout = 5 * time.Second
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)

	// How many queries one full resolution sends varies with the local DNS configuration, so
	// measure it first and then assert in multiples of it
	queries.Store(0)
	_, _ = resolver.LookupHost(t.Context(), "measure.test")
	per := queries.Load()
	if per == 0 {
		t.Fatal("the fake DNS received no query, test precondition not met")
	}

	// Same as engine.Run: note the seed count before anything is appended, let discoverHosts append
	// the hosts found by liveness probing, then register them afterwards
	seedsBefore := len(cfg.SeedURLs)
	cfg.SeedURLs = append(cfg.SeedURLs, "http://disc.test/")
	protectDiscoveredHosts(cli, cfg, seedsBefore)

	do := func(host string) {
		_, _ = cli.Do(t.Context(), &model.Request{Method: "GET", URL: "http://" + host + "/x"})
	}
	// Three requests, with the grace period elapsing before the second one (take
	// httpx.DeadHostGrace plus 0.2 s of margin, rather than copying its number)
	three := func(host string) {
		do(host)
		time.Sleep(httpx.DeadHostGrace + 200*time.Millisecond)
		do(host)
		do(host)
	}
	// The two hosts run at the same time (which saves half the waiting) and their query counts are
	// counted together: the protected host's 3 requests each pay three full resolutions = 9 × per,
	// and the ordinary host's 2 full confirmations + 1 probe = 7 × per. Whichever side gets its
	// protection wrong, the total does not add up (protection lost 14, over-protection 18).
	queries.Store(0)
	var wg sync.WaitGroup
	for _, h := range []string{"disc.test", "plain.test"} {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			three(h)
		}(h)
	}
	wg.Wait()
	if got := queries.Load(); got != 16*per {
		t.Errorf("the protected probed host's 3 requests total %d queries + the ordinary host's 2 confirmations plus 1 probe total %d queries = %d, got %d (if the protected one were recorded as non-existent there would be %d fewer)",
			9*per, 7*per, 16*per, got, 2*per)
	}
}

// Edge case: with no newly appended seed (discoverHosts discovered no host at all) it is not called
// and does not go out of bounds.
func TestProtectDiscoveredHostsHandlesNothingAppended(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://target.test/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	protectDiscoveredHosts(cli, cfg, len(cfg.SeedURLs)) // nothing appended at all
	protectDiscoveredHosts(cli, cfg, 5)                 // index past the end: no crash
	protectDiscoveredHosts(cli, cfg, -1)                // invalid index: no crash
}

// Run must do the extra registration immediately after discoverHosts: having the function without
// wiring it up is the same as having no protection (the hosts found by liveness probing would be
// treated as ordinary hosts).
// discoverHosts needs the network to query subdomains, so the whole thing cannot be run here; the
// order in Run's source is checked directly instead.
func TestRunProtectsDiscoveredHostsRightAfterDiscovery(t *testing.T) {
	src, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	seeds := strings.Index(s, "seedsBefore := len(cfg.SeedURLs)")
	disc := strings.Index(s, "discoverHosts(ctx, cfg, opts, sink.Log)")
	prot := strings.Index(s, "protectDiscoveredHosts(cli, cfg, seedsBefore)")
	if seeds < 0 || disc < 0 || prot < 0 || !(seeds < disc && disc < prot) {
		t.Fatalf("engine.Run should first note the seed count, then call discoverHosts, then protectDiscoveredHosts: positions %d / %d / %d", seeds, disc, prot)
	}
}
