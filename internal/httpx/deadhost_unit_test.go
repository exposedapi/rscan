package httpx

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// noSuchHost only accepts "the domain definitely does not exist": a DNSError with IsNotFound, and
// without IsTimeout / IsTemporary.
// Everything else is no definitive conclusion at all and is retried the old way -- and above all it must
// never be guessed from the error text.
func TestNoSuchHostClassification(t *testing.T) {
	wrap := func(err error) error {
		// the same layering http.Client actually returns: url.Error -> net.OpError -> DNSError
		return &url.Error{Op: "Get", URL: "http://x.test/", Err: &net.OpError{Op: "dial", Net: "tcp", Err: err}}
	}
	cases := []struct {
		name     string
		err      error
		wantOK   bool
		wantName string
	}{
		{"nil", nil, false, ""},
		{"NXDOMAIN", wrap(&net.DNSError{Err: "no such host", Name: "Gone.Example.TEST.", IsNotFound: true}), true, "gone.example.test"},
		{"NXDOMAIN with no hostname is still a definitive conclusion", wrap(&net.DNSError{Err: "no such host", IsNotFound: true}), true, ""},
		{"bare NXDOMAIN error", &net.DNSError{Err: "no such host", Name: "a.test", IsNotFound: true}, true, "a.test"},
		{"NXDOMAIN wrapped once more by fmt.Errorf", fmt.Errorf("crawl failed: %w", wrap(&net.DNSError{Name: "a.test", IsNotFound: true})), true, "a.test"},
		{"does not exist but flagged as a timeout", wrap(&net.DNSError{Name: "a.test", IsNotFound: true, IsTimeout: true}), false, ""},
		{"does not exist but flagged as temporary", wrap(&net.DNSError{Name: "a.test", IsNotFound: true, IsTemporary: true}), false, ""},
		{"temporary error", wrap(&net.DNSError{Err: "server misbehaving", Name: "a.test", IsTemporary: true}), false, ""},
		{"DNS timeout", wrap(&net.DNSError{Err: "i/o timeout", Name: "a.test", IsTimeout: true}), false, ""},
		{"DNSError with no flag at all", wrap(&net.DNSError{Err: "no such host", Name: "a.test"}), false, ""},
		{"no such host in the text only", errors.New("lookup a.test: no such host"), false, ""},
		{"ECONNREFUSED", wrap(syscall.ECONNREFUSED), false, ""},
		{"connection reset by peer", wrap(syscall.ECONNRESET), false, ""},
		{"EOF", wrap(io.EOF), false, ""},
		{"TLS record header error", wrap(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), false, ""},
		{"certificate verification error", wrap(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), false, ""},
		{"dial timeout", wrap(&net.OpError{Op: "dial", Err: timeoutErr{}}), false, ""},
	}
	for _, tc := range cases {
		name, ok := noSuchHost(tc.err)
		if ok != tc.wantOK || name != tc.wantName {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", tc.name, name, ok, tc.wantName, tc.wantOK)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

var _ net.Error = timeoutErr{}

// The set of domains confirmed non-existent must be bounded: once it is full no new one is registered
// (and no old one is evicted), a domain beyond that only loses the "later requests fail outright"
// layer of speed-up, and memory stays bounded throughout.
func TestDeadHostSetIsBounded(t *testing.T) {
	var d deadHosts
	if d.has("a.test") {
		t.Fatal("an empty set must not match")
	}
	for i := 0; i < maxDeadHosts+500; i++ {
		d.add(fmt.Sprintf("h%d.example.test", i))
	}
	if n := d.size(); n != maxDeadHosts {
		t.Fatalf("the set size should be capped at %d, got %d", maxDeadHosts, n)
	}
	if !d.has("h0.example.test") || !d.has(fmt.Sprintf("h%d.example.test", maxDeadHosts-1)) {
		t.Error("the domains registered before it was full should be kept")
	}
	if d.has(fmt.Sprintf("h%d.example.test", maxDeadHosts)) {
		t.Error("a domain after it is full must not be registered")
	}
	// registering one that is already there again does not change the size
	d.add("h1.example.test")
	if n := d.size(); n != maxDeadHosts {
		t.Errorf("the size should not change after a repeat registration, got %d", n)
	}
}

// fakeClock is a clock that can be moved by hand, so the "expired" assertions do not have to really
// wait.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

// The memory has a lifetime: a false NXDOMAIN (very common on Windows when the network jitters or DNS
// is unreachable) must not drop a live host for a whole scan round, so once it expires the host has to
// be given another chance.
func TestDeadHostEntriesExpire(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	d.add("a.example.test")
	clk.Advance(deadHostTTL - time.Second)
	if !d.has("a.example.test") {
		t.Error("it should match while it is still valid")
	}
	clk.Advance(2 * time.Second)
	if d.has("a.example.test") {
		t.Error("it must not match any more once expired")
	}
	if d.size() != 0 {
		t.Errorf("an expired entry should be cleared out, set size %d", d.size())
	}

	// confirming it again refreshes the lifetime
	d.add("b.example.test")
	clk.Advance(deadHostTTL - time.Second)
	d.add("b.example.test")
	clk.Advance(deadHostTTL - time.Second)
	if !d.has("b.example.test") {
		t.Error("registering it again should refresh the lifetime")
	}
}

// Once the set is full, expired entries have to make way for new ones, or old entries would hold their
// slots for ever.
func TestDeadHostFullSetEvictsOnlyExpired(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	for i := 0; i < maxDeadHosts; i++ {
		d.add(fmt.Sprintf("old%d.example.test", i))
	}
	d.add("fresh.example.test")
	if d.has("fresh.example.test") {
		t.Fatal("with the set full and no expired entry, a new domain must not squeeze out an old one")
	}
	clk.Advance(deadHostTTL + time.Second)
	d.add("fresh.example.test")
	if !d.has("fresh.example.test") {
		t.Error("once the old entries expire, a new domain should be able to register")
	}
	if n := d.size(); n != 1 {
		t.Errorf("expired entries should be cleared out on registration, the set size should be 1, got %d", n)
	}
}

// Several goroutines registering and querying at the same time: it must not crash (a concurrent map
// write is an outright fatal) and must not go over the cap either.
func TestDeadHostSetConcurrentUse(t *testing.T) {
	var d deadHosts
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				h := fmt.Sprintf("g%d-%d.example.test", g, i)
				d.add(h)
				_ = d.has(h)
				_ = d.has("nope.example.test")
			}
		}()
	}
	wg.Wait()
	if n := d.size(); n != maxDeadHosts {
		t.Errorf("after 16×500 different domains are registered concurrently it should be capped at exactly %d, got %d", maxDeadHosts, n)
	}
}

// A query on an empty set takes the lock-free fast path: this extra check must not slow down the
// ordinary scan that has no dead domains at all.
func TestDeadHostEmptySetIsCheap(t *testing.T) {
	var d deadHosts
	allocs := testing.AllocsPerRun(1000, func() { _ = d.has("a.example.test") })
	if allocs != 0 {
		t.Errorf("a query on an empty set should not allocate, got %v", allocs)
	}
	start := time.Now()
	for i := 0; i < 1_000_000; i++ {
		_ = d.has("a.example.test")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("1 million queries on an empty set took %v, the fast path is broken", el)
	}
}

func TestNormHost(t *testing.T) {
	for in, want := range map[string]string{
		"Gone.Example.TEST":  "gone.example.test",
		"gone.example.test.": "gone.example.test",
		"":                   "",
		".":                  "",
	} {
		if got := normHost(in); got != want {
			t.Errorf("normHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// requestHost takes the normalised hostname out of the request URL; if that cannot be parsed there is
// no hostname and the original path is taken.
func TestRequestHost(t *testing.T) {
	for in, want := range map[string]string{
		"http://Gone.Example.test:8080/a?b=1": "gone.example.test",
		"https://gone.example.test./":         "gone.example.test",
		"http://[::1]:80/":                    "::1",
		"://bad":                              "",
		"":                                    "",
	} {
		if got := requestHost(in); got != want {
			t.Errorf("requestHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// The blind window a false NXDOMAIN opens is narrowed by the probe: once the network recovers, the
// first request that reaches the probe time picks the host back up, with no need to wait for the
// memory to expire. (A freshly built memory is allowed one probe at once, so the case where recovery
// lands right after the confirmation is usable immediately too.)
func TestDeadHostRecoversAtTheProbeNotAtTTLExpiry(t *testing.T) {
	live := liveServer(t)
	var dials dialLog
	var down atomic.Bool
	down.Store(true)
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		if down.Load() {
			return nxdomain(h)
		}
		return nil
	}), nil)
	clk := simulate(c)

	confirmDead(t, c, clk, "blip.example.test") // while the network jitters: two full confirmations, crossing the grace period and being recorded
	// the jitter is over and the memory is far from expiring (the clock has not moved a second): the
	// first later request is the probe and picks the host back up
	down.Store(false)
	resp, err := c.Do(t.Context(), getReq("http://blip.example.test/"))
	if err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("the first request after recovery (the probe) should succeed: %v", err)
	}
	if c.dead.size() != 0 {
		t.Error("once the probe is answered the memory should be forgotten")
	}
	if !c.answered.has("blip.example.test") {
		t.Error("once the probe is answered it should be recorded as a host that answered")
	}
	if got := dials.get("blip.example.test"); got != 7 {
		t.Errorf("the whole run should dial 7 times (3 failures for each of the two confirmations + 1 probe), got %d", got)
	}
}

// Confirming after expiry that it really still does not exist: it pays the full three attempts just
// like the first time (backoff retries as usual), and the grace period starts over: it takes two more
// full confirmations crossing the grace period before it is remembered again.
func TestDeadHostReconfirmationRetriesLikeTheFirstTime(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), nil)
	clk := simulate(c)

	confirmDead(t, c, clk, "gone.example.test")
	clk.Advance(deadHostTTL + time.Second)
	_, err := c.Do(t.Context(), getReq("http://gone.example.test/"))
	if errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("after expiry it should go and ask once more instead of still failing fast: %v", err)
	}
	if c.Sent() != 9 || c.Failures() != 9 || dials.get("gone.example.test") != 9 {
		t.Errorf("re-confirmation should cost 3 attempts just like the first time: sent=%d failures=%d dials=%d", c.Sent(), c.Failures(), dials.get("gone.example.test"))
	}
	if c.dead.has("gone.example.test") {
		t.Error("the first confirmation after expiry is only a suspect (the grace period starts over), it must not be recorded again straight away")
	}
	// one more full confirmation crossing the grace period: remembered again. The first request after
	// that is the probe (one attempt), and the ones after that fail fast and no longer dial
	clk.Advance(deadHostGrace)
	if _, err := c.Do(t.Context(), getReq("http://gone.example.test/")); errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("a confirmation inside the grace period is still a full real request: %v", err)
	}
	if !c.dead.has("gone.example.test") {
		t.Fatal("once re-confirmation crosses the grace period it should be remembered again")
	}
	if _, err := c.Do(t.Context(), getReq("http://gone.example.test/")); errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("the first request after re-confirmation should be the probe: %v", err)
	}
	if _, err := c.Do(t.Context(), getReq("http://gone.example.test/")); !errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("after re-confirmation it should be remembered again: %v", err)
	}
	if got := dials.get("gone.example.test"); got != 13 {
		t.Errorf("once remembered it should not dial any more (9 for the confirmations + 3 for the re-confirmation + 1 probe), %d in total", got)
	}
}
