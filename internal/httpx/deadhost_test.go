package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// None of these tests touch the real network: they manufacture the various failures by replacing
// the Transport's dial function, or they use a fake local DNS server to make Go's own resolver give
// a genuine NXDOMAIN.
// Domains are always under .test (reserved by RFC 6761), so even if a dial is not intercepted it
// will not resolve to any real host.

// dialLog counts the Transport's dials per hostname. One attempt is one dial (when connections
// are not reused).
type dialLog struct {
	mu sync.Mutex
	n  map[string]int
}

func (d *dialLog) hit(host string) {
	d.mu.Lock()
	if d.n == nil {
		d.n = map[string]int{}
	}
	d.n[host]++
	d.mu.Unlock()
}

func (d *dialLog) get(host string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n[host]
}

// dialFunc is the signature of Transport.DialContext.
type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// newDeadHostClient builds a client authorised for *.example.test, with every dial handed to dial.
// Turn off the environment proxy: otherwise, when the machine has HTTP_PROXY set, dials detour via
// the proxy and the test is no longer deterministic.
func newDeadHostClient(t *testing.T, dial dialFunc, mut func(*config.Config)) *Client {
	t.Helper()
	c := newTestClient(t, "http://example.test/", func(cfg *config.Config) {
		cfg.Retries = 2
		if mut != nil {
			mut(cfg)
		}
	})
	tr := c.http.Transport.(*http.Transport)
	tr.Proxy = nil
	tr.DialContext = dial
	return c
}

// failingDial builds a dial function: errFor says which hostname fails to dial and what the
// failure looks like, while the other hosts (only live here) connect straight to liveAddr. Every
// dial is recorded in the log.
func failingDial(dials *dialLog, liveAddr string, errFor func(host string) error) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		dials.hit(host)
		if err := errFor(host); err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
		return (&net.Dialer{}).DialContext(ctx, network, liveAddr)
	}
}

func nxdomain(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func getReq(url string) *model.Request {
	return &model.Request{Method: http.MethodGet, URL: url}
}

func liveServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>live</html>"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A conclusive DNS "no such host" should not be retried.
//
// NXDOMAIN is retried as before (the same as before the change): a false NXDOMAIN is not rare, and
// the little stretch of time between backoff retries absorbs a network flap. Only three NXDOMAINs
// in a row count as a confirmation -- the first one pays the cost of the full three attempts, and
// only after that does the memory save anything.
func TestNoSuchHostIsRetriedLikeBefore(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), nil)

	_, err := c.Do(t.Context(), getReq("http://gone.example.test/a"))
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("the DNS no such host should be handed out as is, got %v", err)
	}
	if errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("the first failure is a real transport error, it should not be a fast failure: %v", err)
	}
	if got := dials.get("gone.example.test"); got != 3 {
		t.Errorf("the first time has to pay the full three attempts (the same as before the change), got %d dials", got)
	}
	if c.Sent() != 3 || c.Failures() != 3 {
		t.Errorf("should book 3 attempts and 3 failures, got sent=%d failures=%d", c.Sent(), c.Failures())
	}
}

// A single transient flap (the first dial gives NXDOMAIN, then it recovers) is absorbed by the
// backoff retries: the request succeeds and the host is not marked non-existent.
// What this one locks down is "no worse than before the change": before the change a retry could
// rescue it, and it still must.
func TestTransientNXDOMAINIsAbsorbedByRetry(t *testing.T) {
	live := liveServer(t)
	var dials dialLog
	var calls atomic.Int32
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		if calls.Add(1) == 1 {
			return nxdomain(h)
		}
		return nil
	}), nil)

	resp, err := c.Do(t.Context(), getReq("http://flap.example.test/"))
	if err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("a single transient NXDOMAIN should be rescued by a retry: %v", err)
	}
	if c.dead.size() != 0 {
		t.Error("a rescued host should not be marked non-existent")
	}
	if _, err := c.Do(t.Context(), getReq("http://flap.example.test/x")); err != nil {
		t.Errorf("later requests should succeed as usual: %v", err)
	}
}

// A host that has answered is never marked non-existent: even if a sustained stretch of false
// NXDOMAIN follows, every request is retried as usual and not one of them is silently dropped; it is
// usable again the moment it recovers. (Before the change it was retried; it must be the same now.)
func TestAnsweredHostIsNeverMarkedDead(t *testing.T) {
	live := liveServer(t)
	var dials dialLog
	var down atomic.Bool
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		if down.Load() {
			return nxdomain(h)
		}
		return nil
	}), nil)

	// Turn off keep-alive reuse: otherwise requests after the first success go straight down the old
	// connection and never re-resolve the domain
	c.http.Transport.(*http.Transport).DisableKeepAlives = true
	if _, err := c.Do(t.Context(), getReq("http://steady.example.test/")); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	for i := 0; i < 5; i++ {
		_, err := c.Do(t.Context(), getReq("http://steady.example.test/"))
		if err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("number %d: during a sustained false NXDOMAIN it should fail and retry as usual, not fast-fail: %v", i, err)
		}
	}
	if c.dead.size() != 0 {
		t.Error("a host that has answered should not be marked non-existent")
	}
	down.Store(false)
	if resp, err := c.Do(t.Context(), getReq("http://steady.example.test/")); err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("it should be usable the moment the network recovers: %v", err)
	}
}

// The scan target's own host never enters the set: an unreachable target should be a failure the
// user can see, not something silently remembered for a minute.
func TestScanTargetHostIsNeverMarkedDead(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), func(cfg *config.Config) {
		cfg.Targets = []string{"http://target.example.test/"}
		cfg.SeedURLs = []string{"http://seed.example.test/x"}
		cfg.AllowHosts = []string{"*.example.test"}
	})
	for _, h := range []string{"target.example.test", "seed.example.test"} {
		for i := 0; i < 2; i++ {
			if _, err := c.Do(t.Context(), getReq("http://"+h+"/")); errors.Is(err, ErrHostUnresolvable) {
				t.Fatalf("%s is a scan target/seed host, it should not be fast-failed", h)
			}
		}
		if got := dials.get(h); got != 6 {
			t.Errorf("%s: the two requests should each pay the full three attempts, 6 dials in all, got %d", h, got)
		}
	}
	if c.dead.size() != 0 {
		t.Error("the target host should not enter the set")
	}
}

// Once the answered set is full, no new dead domain is registered: when it cannot tell "who
// answered", it would rather fall back to the original behaviour than risk killing a live host by
// mistake.
func TestFullAnsweredSetDisablesDeadMarking(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), nil)
	for i := 0; i < maxAnsweredHosts+5; i++ {
		c.answered.add(fmt.Sprintf("h%d.example.test", i))
	}
	if !c.answered.full.Load() {
		t.Fatal("test precondition not met: the set should already be full")
	}
	for i := 0; i < 3; i++ {
		if _, err := c.Do(t.Context(), getReq("http://gone.example.test/")); errors.Is(err, ErrHostUnresolvable) {
			t.Fatal("once the set is full there should be no more fast failures")
		}
	}
	if c.dead.size() != 0 {
		t.Error("once the set is full no dead domain should be registered")
	}
}

// Remembering a domain that does not exist: later requests to the same hostname no longer dial,
// they fail outright with a distinguishable error, and they are still booked as "one attempt, one
// failure", consistent with how the other transport errors are counted.
//
// The rule once half-open probing is in: right after the memory is established one probe is allowed
// (the first later request asks once more, a single attempt), and after that every request in the
// stretch where the clock does not move (the injected clock) fails outright.
// The rule once the grace period is in: two full confirmations are needed before it is marked (each
// paying the full three attempts), with the clock passing deadHostGrace between the two.
func TestNoSuchHostIsRememberedAcrossRequests(t *testing.T) {
	live := liveServer(t)
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		// The hostname the dial function receives keeps the spelling from the URL (case, trailing dot),
		// so compare it the way DNS does
		if strings.EqualFold(strings.TrimSuffix(h, "."), "gone.example.test") {
			return nxdomain(h)
		}
		return nil
	}), nil)
	clk := simulate(c)

	confirmDead(t, c, clk, "gone.example.test")
	// Spend the one probe allowed right after the memory is established: it is a real single attempt
	// and returns the original DNS error instead of a fast failure
	_, probeErr := c.Do(t.Context(), getReq("http://gone.example.test/probe"))
	var pde *net.DNSError
	if !errors.As(probeErr, &pde) || !pde.IsNotFound || errors.Is(probeErr, ErrHostUnresolvable) {
		t.Fatalf("the first request right after the memory is established should be a probe (a real single attempt), got %v", probeErr)
	}
	sent, failed := c.Sent(), c.Failures()

	// Different path, different port, different case, trailing dot: all the same hostname
	for _, u := range []string{
		"http://gone.example.test/b?x=1",
		"http://gone.example.test:8080/c",
		"http://GONE.Example.Test/d",
		"http://gone.example.test./e",
	} {
		_, err := c.Do(t.Context(), getReq(u))
		if !errors.Is(err, ErrHostUnresolvable) {
			t.Errorf("%s should fast-fail with ErrHostUnresolvable, got %v", u, err)
		}
		var de *net.DNSError
		if !errors.As(err, &de) || !de.IsNotFound {
			t.Errorf("%s: the fast-failure error should still yield a DNSError with IsNotFound: %v", u, err)
		}
	}
	if got := dials.get("gone.example.test"); got != 7 {
		t.Errorf("a remembered domain should not dial again (only the 2×3 dials the confirmations paid plus 1 probe), %d dials in all", got)
	}
	if c.Sent() != sent+4 || c.Failures() != failed+4 {
		t.Errorf("each fast failure books 1 attempt and 1 failure, got sent=%d(+%d) failures=%d(+%d)",
			c.Sent(), c.Sent()-sent, c.Failures(), c.Failures()-failed)
	}

	// Other hostnames are not dragged in, including sibling hosts under the same parent domain
	resp, err := c.Do(t.Context(), getReq("http://live.example.test/"))
	if err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("a live host should not be affected: %v", err)
	}
	if _, err := c.Do(t.Context(), getReq("http://other-gone.example.test/")); errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("a sibling host that was never confirmed should not be fast-failed: %v", err)
	}
	if dials.get("other-gone.example.test") != 1 {
		t.Errorf("the sibling host should dial once as usual, got %d", dials.get("other-gone.example.test"))
	}
}

// A fast failure still spends budget (the hard cap must not be bypassed), but it does not spend a
// rate limit token -- no traffic goes out at all.
// A probe is a real single attempt and likewise spends only 1 budget unit (it stands in for the
// request that was going to be fast-failed anyway).
func TestFastFailKeepsBudgetCapAndSkipsRateLimit(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), func(cfg *config.Config) {
		cfg.RateLimit = 0 // no rate limit during confirmation (two full confirmations are 6 attempts in all, which would really wait on 5/sec tokens); the limiter is swapped in afterwards
	})
	clk := simulate(c)

	confirmDead(t, c, clk, "gone.example.test") // real attempts: the two requests are 6 units in all, after which it is remembered
	c.budget = c.Sent() + 2                     // only 2 units left: 1 for the probe, 1 for the fast failure right after it
	c.limiter = rate.NewLimiter(rate.Limit(5), 5)
	sent0 := c.Sent()

	_, err2 := c.Do(t.Context(), getReq("http://gone.example.test/2"))
	if errors.Is(err2, ErrHostUnresolvable) {
		t.Fatalf("the first request right after the memory is established is a probe (a real single attempt), it should not be a fast failure: %v", err2)
	}
	if c.Sent() != sent0+1 {
		t.Fatalf("the probe spends only 1 budget unit, want sent=%d, got %d", sent0+1, c.Sent())
	}
	// Spend every rate limit token: another real attempt after this would have to wait 200ms, so a
	// fast failure that queued up too would show
	c.limiter.AllowN(time.Now(), 5)
	start := time.Now()
	_, err3 := c.Do(t.Context(), getReq("http://gone.example.test/3"))
	_, err4 := c.Do(t.Context(), getReq("http://gone.example.test/4"))
	elapsed := time.Since(start)

	if !errors.Is(err3, ErrHostUnresolvable) {
		t.Errorf("the request after the probe should fast-fail: %v", err3)
	}
	if !errors.Is(err4, ErrBudgetExhausted) {
		t.Errorf("once the budget is used up it should report ErrBudgetExhausted, got %v", err4)
	}
	if c.Sent() != sent0+2 {
		t.Errorf("each fast failure still books 1 attempt, want sent=%d, got %d", sent0+2, c.Sent())
	}
	if elapsed > 150*time.Millisecond {
		t.Errorf("a fast failure should not queue on the rate limit (the tokens are spent, queuing would take 200ms), the two calls took %v", elapsed)
	}
}

// Connection refused is not a domain problem: all 3 attempts are made, and it is not marked "does
// not exist".
func TestRefusedHostKeepsAllAttempts(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return refusedErr() }), nil)

	for round := 1; round <= 2; round++ {
		_, err := c.Do(t.Context(), getReq("http://refused.example.test/"))
		if err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("round %d should be an ordinary connection failure, got %v", round, err)
		}
		if got := dials.get("refused.example.test"); got != 3*round {
			t.Errorf("after round %d the cumulative dials should be %d (3 attempts per round), got %d", round, 3*round, got)
		}
	}
	if c.Sent() != 6 || c.Failures() != 6 {
		t.Errorf("the bookkeeping should match before the change sent=6 failures=6, got sent=%d failures=%d", c.Sent(), c.Failures())
	}
}

// refusedErr builds a "connection refused" error with the same shape as a real dial failure.
func refusedErr() error {
	return &net.OpError{Op: "connect", Err: syscall.ECONNREFUSED}
}

// Temporary and timed-out DNS errors must be retried as before: they are not conclusive that "the
// domain does not exist".
// That holds even when IsNotFound is set at the same time -- as long as it is not cleanly
// conclusive, try a few more times the old way.
func TestTemporaryAndTimeoutDNSErrorsStillRetried(t *testing.T) {
	cases := map[string]func(host string) error{
		"temporary error": func(h string) error { return &net.DNSError{Err: "server misbehaving", Name: h, IsTemporary: true} },
		"timeout":         func(h string) error { return &net.DNSError{Err: "i/o timeout", Name: h, IsTimeout: true} },
		"does not exist but marked temporary": func(h string) error {
			return &net.DNSError{Err: "no such host", Name: h, IsNotFound: true, IsTemporary: true}
		},
		"does not exist but marked timeout": func(h string) error {
			return &net.DNSError{Err: "no such host", Name: h, IsNotFound: true, IsTimeout: true}
		},
		"text only, no flags": func(h string) error { return errors.New("lookup " + h + ": no such host") },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var dials dialLog
			c := newDeadHostClient(t, failingDial(&dials, "", mk), nil)
			_, err := c.Do(t.Context(), getReq("http://flaky.example.test/"))
			if err == nil || errors.Is(err, ErrHostUnresolvable) {
				t.Fatalf("should be an ordinary failure, got %v", err)
			}
			if got := dials.get("flaky.example.test"); got != 3 {
				t.Errorf("should keep 3 attempts, got %d dials", got)
			}
			// It must not be remembered either: another round still dials
			_, _ = c.Do(t.Context(), getReq("http://flaky.example.test/again"))
			if got := dials.get("flaky.example.test"); got != 6 {
				t.Errorf("what is not conclusive should not be remembered, after the second round the cumulative dials should be 6, got %d", got)
			}
			if c.Sent() != 6 || c.Failures() != 6 {
				t.Errorf("the bookkeeping should match before the change sent=6 failures=6, got sent=%d failures=%d", c.Sent(), c.Failures())
			}
		})
	}
}

// A WAF that resets connections, a TLS handshake that fails: all as before, every attempt really
// goes out, and no number of consecutive failures ever "trips a breaker" -- a breaker would silently
// drop a whole live host that a WAF is resetting.
func TestResetAndTLSFailuresNeverTripABreaker(t *testing.T) {
	// Close the connection the moment it is accepted
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var resets atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			resets.Add(1)
			_ = conn.Close()
		}
	}()

	// A TLS server that requires a client certificate: we present none, so the handshake is refused
	var tlsAccepts atomic.Int64
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tlsSrv.Listener = &countingListener{Listener: tlsSrv.Listener, n: &tlsAccepts}
	tlsSrv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0) // a refused handshake is expected here, do not flood the output
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	live := liveServer(t)
	var dials dialLog
	c := newDeadHostClient(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		dials.hit(host)
		target := live.Listener.Addr().String()
		switch host {
		case "reset.example.test":
			target = ln.Addr().String()
		case "tls.example.test":
			target = tlsSrv.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}, nil)

	const rounds = 6
	var wg sync.WaitGroup
	for i := 0; i < rounds; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := c.Do(t.Context(), getReq("http://reset.example.test/")); err == nil || errors.Is(err, ErrHostUnresolvable) {
				t.Errorf("a host being reset should be an ordinary failure, got %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := c.Do(t.Context(), getReq("https://tls.example.test/")); err == nil || errors.Is(err, ErrHostUnresolvable) {
				t.Errorf("a TLS handshake failure should be an ordinary failure, got %v", err)
			}
		}()
	}
	wg.Wait()

	if got := dials.get("reset.example.test"); got != rounds*3 {
		t.Errorf("a host being reset should dial on every attempt: want %d, got %d", rounds*3, got)
	}
	if got := dials.get("tls.example.test"); got != rounds*3 {
		t.Errorf("a host failing TLS should dial on every attempt: want %d, got %d", rounds*3, got)
	}
	if resets.Load() != int64(rounds*3) || tlsAccepts.Load() != int64(rounds*3) {
		t.Errorf("the servers should receive %d connections, got reset=%d tls=%d", rounds*3, resets.Load(), tlsAccepts.Load())
	}
	// After a run of consecutive failures, a live host is unaffected
	resp, err := c.Do(t.Context(), getReq("http://live.example.test/"))
	if err != nil || !strings.Contains(resp.Text(), "live") {
		t.Errorf("a live host should be reachable as usual: %v", err)
	}
	if c.Failures() != int64(rounds*2*3) {
		t.Errorf("the failure count should be %d, got %d", rounds*2*3, c.Failures())
	}
}

// countingListener counts the connections that are Accepted.
type countingListener struct {
	net.Listener
	n *atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

// fakeDNSServer starts a local UDP DNS server that answers only NXDOMAIN / SERVFAIL and returns
// its address. Query names beginning with "servfail." get SERVFAIL, all the others get NXDOMAIN;
// queries counts the query packets received.
func fakeDNSServer(t *testing.T, queries *atomic.Int64) string {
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
			// the question section: after the 12-byte header come length-prefixed labels,
			// terminated by a 0, then 4 more bytes (type + class)
			i := 12
			for i < n && buf[i] != 0 {
				i += int(buf[i]) + 1
			}
			end := i + 1 + 4
			if i >= n || end > n {
				continue
			}
			resp := append([]byte(nil), buf[:end]...)
			rcode := byte(3) // NXDOMAIN
			if strings.HasPrefix(string(buf[13:end]), "servfail") {
				rcode = 2 // SERVFAIL
			}
			resp[2] = 0x81                             // QR=1, RD=1
			resp[3] = 0x80 | rcode                     // RA=1 + RCODE
			copy(resp[6:12], []byte{0, 0, 0, 0, 0, 0}) // answer/authority/additional record counts zeroed
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

// Run the whole chain with Go's own resolver against a DNS server that really does answer NXDOMAIN,
// to prove the classification recognises the error a real resolver gives and not a DNSError made up
// inside the test:
//   - NXDOMAIN: three lookups every time as before; once a confirmation has crossed the grace period
//     and it has been marked, the first request is a probe (one lookup only), and after that
//     requests for the same name within the same probe gap produce no DNS query at all
//   - SERVFAIL: a temporary error, 3 attempts as before
func TestRealResolverNXDOMAINIsConfirmedThenFastFailed(t *testing.T) {
	var queries atomic.Int64
	dnsAddr := fakeDNSServer(t, &queries)
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
	}}
	dialer := &net.Dialer{Resolver: resolver}
	c := newDeadHostClient(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}, nil)
	clk := simulate(c)

	// How many queries one full lookup sends varies with the machine's DNS configuration (A/AAAA,
	// search domains), so measure it first and then assert in multiples
	perLookup := func(host string) int64 {
		queries.Store(0)
		_, _ = resolver.LookupHost(t.Context(), host)
		return queries.Load()
	}
	nx, sf := perLookup("gone.example.test"), perLookup("servfail.example.test")
	if nx == 0 || sf == 0 {
		t.Fatalf("the fake DNS received no query, test precondition not met: nx=%d sf=%d", nx, sf)
	}

	queries.Store(0)
	_, err := c.Do(t.Context(), getReq("http://gone.example.test/a"))
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound || de.IsTimeout || de.IsTemporary {
		t.Fatalf("a real resolver's NXDOMAIN should show up as a clean IsNotFound: %v", err)
	}
	if got := queries.Load(); got != 3*nx {
		t.Errorf("the first time has to pay the full three lookups (%d queries, the same as before the change), got %d sent", 3*nx, got)
	}
	// The second request inside the grace period: it pays the full three lookups just like the first
	// (this run of confirmations has not crossed the grace period yet, so no fast failure)
	_, err = c.Do(t.Context(), getReq("http://gone.example.test/a2"))
	if errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("there should be no fast failure inside the grace period: %v", err)
	}
	if got := queries.Load(); got != 6*nx {
		t.Errorf("a request inside the grace period should do three lookups as before: the cumulative total should be %d queries, got %d", 6*nx, got)
	}
	// Only a confirmation that crosses the grace period marks it; the first request after that is a
	// probe: one lookup only (no backoff retries), and a still-clean NXDOMAIN renews the memory
	clk.Advance(deadHostGrace)
	_, err = c.Do(t.Context(), getReq("http://gone.example.test/a3"))
	if errors.Is(err, ErrHostUnresolvable) || !c.dead.has("gone.example.test") {
		t.Fatalf("a confirmation that crosses the grace period should pay the full three lookups and mark it: dead=%v err=%v", c.dead.has("gone.example.test"), err)
	}
	if got := queries.Load(); got != 9*nx {
		t.Errorf("a confirmation that crosses the grace period should be three lookups: the cumulative total should be %d queries, got %d", 9*nx, got)
	}
	_, err = c.Do(t.Context(), getReq("http://gone.example.test/b"))
	if errors.Is(err, ErrHostUnresolvable) || !errors.As(err, &de) || !de.IsNotFound {
		t.Errorf("the probe should be a real lookup and get a clean NXDOMAIN: %v", err)
	}
	if got := queries.Load(); got != 10*nx {
		t.Errorf("the probe does one lookup only: the cumulative total should be %d queries, got %d", 10*nx, got)
	}
	_, err = c.Do(t.Context(), getReq("http://gone.example.test/c"))
	if !errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("a request for the same name within the probe gap should fast-fail: %v", err)
	}
	if got := queries.Load(); got != 10*nx {
		t.Errorf("a fast failure should produce no further DNS query, %d cumulative (should be %d)", got, 10*nx)
	}

	queries.Store(0)
	_, err = c.Do(t.Context(), getReq("http://servfail.example.test/a"))
	if err == nil || errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("SERVFAIL should be an ordinary failure: %v", err)
	}
	if got := queries.Load(); got != 3*sf {
		t.Errorf("SERVFAIL is a temporary error, it should do 3 lookups as before (%d queries), got %d", 3*sf, got)
	}
}
