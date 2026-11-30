package httpx

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// This group of tests freezes the three fixtures the review found "worse than before the change":
//
//	B3     on a non-target host that never answered, an outage in which a whole retry round lands in NXDOMAIN (lasting longer than about 0.6 seconds)
//	B3d    the same kind of outage on a host a wildcard scan discovered alive (appended to cfg.SeedURLs only after New)
//	timed  one request every 50 milliseconds, a 1.5-second clean NXDOMAIN outage
//
// The control is "before the change" (BEFORE: NXDOMAIN is retried as usual and nothing is recorded):
// usable the moment the outage ends.
// The dead-domain memory (BASE) turned all three fixtures into "ok=0": once recorded, every request
// fails outright for 60 seconds.
// The half-open probing we have now has to match BEFORE on all three fixtures, while a genuinely dead
// domain is still far cheaper than under BEFORE.
//
// A scripted transport is used (it touches no network and dials nothing), and the time-dependent parts
// use an injected clock instead of really waiting.

// scriptedRT is a transport scripted by "host + which call on that host this is".
// script returning nil means answer 200; returning an error makes that call fail with that error.
type scriptedRT struct {
	mu     sync.Mutex
	calls  map[string]int // how many times each host was called
	total  int            // the total number of calls across all hosts (i.e. the attempts really sent)
	script func(host string, n int) error
}

func (s *scriptedRT) RoundTrip(r *http.Request) (*http.Response, error) {
	host := r.URL.Hostname()
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[host]++
	n := s.calls[host]
	s.total++
	s.mu.Unlock()
	if s.script != nil {
		if err := s.script(host, n); err != nil {
			return nil, err
		}
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}},
		Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
}

func (s *scriptedRT) count(host string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[host]
}

func (s *scriptedRT) totalCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}

// newScriptedClient builds a client that authorises *.example.test and allows at most three attempts
// per request, with the transport following the script.
func newScriptedClient(t *testing.T, script func(host string, n int) error, mut func(*config.Config)) (*Client, *scriptedRT) {
	t.Helper()
	c := newTestClient(t, "http://target.example.test/", func(cfg *config.Config) {
		cfg.Retries = 2
		cfg.AllowHosts = []string{"*.example.test"}
		cfg.MaxRequests = 100000
		if mut != nil {
			mut(cfg)
		}
	})
	rt := &scriptedRT{script: script}
	c.http.Transport = rt
	return c, rt
}

// doLoop sends n requests to the same host in sequence and counts the successes and the failures.
func doLoop(c *Client, host string, n int) (ok, fail int) {
	for i := 1; i <= n; i++ {
		resp, err := c.Do(context.Background(), getReq(fmt.Sprintf("http://%s/p%d", host, i)))
		if err == nil && resp.Status == 200 {
			ok++
		} else {
			fail++
		}
	}
	return ok, fail
}

// timeoutDNSErr builds a DNS timeout: it is not a clean NXDOMAIN, so it cannot count as a definitive
// conclusion that "the domain does not exist".
func timeoutDNSErr(host string) error {
	return &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
}

// B3: on a non-target host that never answered, DNS answers a false NXDOMAIN to the first 3 calls
// (exactly one full retry round) and then recovers.
// BEFORE: ok=999 fail=1 (all three attempts of the first request land in the outage, everything after
// that is fine), 1002 attempts in all.
// BASE:   ok=0 fail=1000 (once recorded, every request fails outright for 60 seconds, so only 3
// attempts were sent).
// Half-open probing: with the memory freshly built, the first later request is the probe, it gets an
// answer and the memory is forgotten -- matching BEFORE's numbers.
func TestOutageLongerThanRetryWindowRecoversLikeBefore(t *testing.T) {
	const host = "gone.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && n <= 3 {
			return nxdomain(h)
		}
		return nil
	}, nil)

	ok, fail := doLoop(c, host, 1000)
	if ok < 999 || fail > 1 {
		t.Errorf("it should be usable the moment the outage ends (BEFORE: ok=999 fail=1), got ok=%d fail=%d", ok, fail)
	}
	if rt.totalCalls() > 1002 || c.Sent() > 1002 {
		t.Errorf("the number of attempts must not exceed BEFORE's 1002, got rtCalls=%d sent=%d", rt.totalCalls(), c.Sent())
	}
	if c.dead.size() != 0 || !c.answered.has(host) {
		t.Errorf("after recovery the memory should be forgotten and it should be recorded as answered: dead=%d answered=%v", c.dead.size(), c.answered.has(host))
	}
}

// B3d: a host a wildcard scan discovered alive is appended to cfg.SeedURLs by discoverHosts only after
// New (engine.go calls httpx.New first and discoverHosts second), so the client cannot see it at New
// time.
// BEFORE: ok=999 fail=1. BASE: ok=0 fail=1000.
//
// This one does not call MarkAuthoritative and relies on the probe alone: even if the protection is
// not wired up, recovery must not be worse than BEFORE.
func TestLateSeedHostRecoversWithoutMarkAuthoritative(t *testing.T) {
	const host = "disc.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && n <= 3 {
			return nxdomain(h)
		}
		return nil
	}, nil)
	c.cfg.SeedURLs = append(c.cfg.SeedURLs, "http://"+host+"/") // appended after New, just as discoverHosts does

	ok, fail := doLoop(c, host, 1000)
	if ok < 999 || fail > 1 || rt.totalCalls() > 1002 {
		t.Errorf("BEFORE is ok=999 fail=1 with 1002 attempts in all, got ok=%d fail=%d rtCalls=%d", ok, fail, rt.totalCalls())
	}
}

// The same B3d, but with MarkAuthoritative called after the append, the way engine.go does it: this
// host is never recorded as non-existent from beginning to end, and not even a probe is needed -- the
// numbers are identical to BEFORE item for item (all three attempts of the first request land in the
// outage, everything after that is fine).
func TestMarkAuthoritativeProtectsLateSeedHostFromTheStart(t *testing.T) {
	const host = "disc.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && n <= 3 {
			return nxdomain(h)
		}
		return nil
	}, nil)
	c.cfg.SeedURLs = append(c.cfg.SeedURLs, "http://"+host+"/")
	c.MarkAuthoritative(c.cfg.SeedURLs[len(c.cfg.SeedURLs)-1:]...)

	if _, err := c.Do(t.Context(), getReq("http://"+host+"/first")); err == nil {
		t.Fatal("all three attempts of the first request land in the outage, so it should fail")
	}
	if c.dead.size() != 0 {
		t.Fatal("a seed host must not be recorded as non-existent (there is no need to pick it back up with a probe at all)")
	}
	ok, fail := doLoop(c, host, 999)
	if ok != 999 || fail != 0 || rt.totalCalls() != 1002 || c.Sent() != 1002 {
		t.Errorf("it should be identical to BEFORE (everything from the 2nd request on succeeds, 1002 attempts in all), got ok=%d fail=%d rtCalls=%d sent=%d",
			ok, fail, rt.totalCalls(), c.Sent())
	}
}

// A seed host (even one that permanently does not exist) pays the full three attempts on every request
// and nothing is recorded -- identical to BEFORE: a URL the user fed in being unreachable should be a
// failure the user can see, not something silently remembered.
func TestMarkAuthoritativeHostKeepsRetryingEveryRequest(t *testing.T) {
	const host = "disc.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error { return nxdomain(h) }, nil)
	c.MarkAuthoritative("http://" + host + "/")

	for i := 0; i < 4; i++ {
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/p%d", host, i))); err == nil {
			t.Fatal("a host that permanently does not exist should fail")
		}
	}
	if got := rt.count(host); got != 12 {
		t.Errorf("the 4 requests should each pay the full three attempts, 12 in all, got %d", got)
	}
	if c.dead.size() != 0 {
		t.Error("a seed host must not enter the list")
	}
}

// The open-loop timed fixture: 50 milliseconds after each request finishes the next one goes out, DNS
// answers a false NXDOMAIN for a while and then recovers on its own; the host never answered. The
// injected clock and the backoff stand-in make the result deterministic: the script decides "are we
// still inside the outage" by the clock, a failed request paying the full three attempts moves the
// clock 0.6 seconds (two backoffs, 0.2 + 0.4), and a fast failure or a probe moves it 0 seconds.
// The real-clock version (the one used in the review): a 1.5-second outage, BEFORE ok=90 fail=2, BASE
// ok=0 fail=108.

// openLoopRun runs the clock out over window on the terms above and returns (the successes, the
// failures, the moment of the first success).
// After each request it calls after (the moment it began, whether it succeeded); with none given, no
// callback happens.
func openLoopRun(t *testing.T, c *Client, clk *fakeClock, start time.Time, host string, interval, window time.Duration, after func(begin time.Duration, good bool)) (ok, fail int, firstOK time.Duration) {
	t.Helper()
	firstOK = -1
	for clk.Now().Sub(start) < window {
		begin := clk.Now().Sub(start)
		resp, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/t%d", host, begin/time.Millisecond)))
		good := err == nil && resp.Status == 200
		if good {
			ok++
			if firstOK < 0 {
				firstOK = begin
			}
		} else {
			fail++
		}
		if after != nil {
			after(begin, good)
		}
		clk.Advance(interval)
	}
	return ok, fail, firstOK
}

// beforeOpenLoop is what "before the change" scores on the same open-loop fixture: no memory at all,
// at most three attempts per request (0.2 seconds and 0.4 seconds apart), and the first attempt that
// lands after the outage ends succeeds. It returns the successes, the failures and the real attempt
// count, for asserting the "match".
func beforeOpenLoop(outage, interval, window time.Duration) (ok, fail, calls int) {
	offsets := []time.Duration{0, 200 * time.Millisecond, 600 * time.Millisecond}
	now := time.Duration(0)
	for now < window {
		done := false
		for a, off := range offsets {
			if now+off >= outage {
				now += off
				calls += a + 1
				done = true
				break
			}
		}
		if done {
			ok++
		} else {
			fail++
			now += offsets[len(offsets)-1]
			calls += len(offsets)
		}
		now += interval
	}
	return ok, fail, calls
}

// A short outage (within the range that is covered): this run of confirmations cannot outlast the
// grace period, so the host is never recorded as non-existent at all -- every request goes through the
// full retry exactly as it did before the change, the numbers match BEFORE item for item (the
// successes and the failures are both equal), and it is usable the moment the outage ends.
func TestShortOutageOpenLoopMatchesBeforeExactly(t *testing.T) {
	const (
		host     = "flap.example.test"
		interval = 50 * time.Millisecond
		window   = 6 * time.Second
	)
	// 1.5 seconds is the review's fixture; 2.4 seconds is close to the upper bound of "not lasting long
	// enough to be recorded" (see deadHostGrace)
	for _, outage := range []time.Duration{300 * time.Millisecond, 1500 * time.Millisecond, 2400 * time.Millisecond} {
		t.Run(outage.String(), func(t *testing.T) {
			var clk *fakeClock
			var start time.Time
			c, rt := newScriptedClient(t, func(h string, n int) error {
				if h == host && clk.Now().Sub(start) < outage {
					return nxdomain(h)
				}
				return nil
			}, nil)
			clk = simulate(c)
			start = clk.Now()

			marked := false
			ok, fail, _ := openLoopRun(t, c, clk, start, host, interval, window, func(time.Duration, bool) {
				marked = marked || c.dead.size() > 0
			})
			wantOK, wantFail, wantCalls := beforeOpenLoop(outage, interval, window)
			if ok != wantOK || fail != wantFail {
				t.Errorf("it should match BEFORE item for item (ok=%d fail=%d), got ok=%d fail=%d", wantOK, wantFail, ok, fail)
			}
			if marked {
				t.Errorf("an outage that did not outlast the grace period must not get the host recorded as non-existent")
			}
			if rt.totalCalls() != wantCalls {
				t.Errorf("the real attempt count should be identical to BEFORE (%d), got %d", wantCalls, rt.totalCalls())
			}
		})
	}
}

// A long outage (it outlasted the grace period, so the host was recorded as non-existent): recovery
// rests on the probe -- at most one probe gap plus one request interval after the outage ends,
// everything succeeds (matching BEFORE, with a slack of a few requests), and once it is remembered
// every failed attempt really sent is a probe, at most one per probe gap plus the one a freshly built
// memory is allowed: the cheapness for a genuinely dead domain is still there.
func TestLongFalseNXDOMAINRecoversWithinOneProbeGap(t *testing.T) {
	const (
		host     = "flap.example.test"
		interval = 50 * time.Millisecond
		outage   = 6 * time.Second
		window   = 12 * time.Second
	)
	var clk *fakeClock
	var start time.Time
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && clk.Now().Sub(start) < outage {
			return nxdomain(h)
		}
		return nil
	}, nil)
	clk = simulate(c)
	start = clk.Now()

	markedAt := time.Duration(-1)
	callsAtMark, okAfterMark := 0, 0
	okAfterOutage, requestsAfterOutage, lateFail := 0, 0, 0
	_, _, firstOK := openLoopRun(t, c, clk, start, host, interval, window, func(begin time.Duration, good bool) {
		if markedAt < 0 && c.dead.size() > 0 {
			markedAt, callsAtMark = begin, rt.totalCalls()
		} else if markedAt >= 0 && good {
			okAfterMark++
		}
		if begin >= outage {
			requestsAfterOutage++
			if good {
				okAfterOutage++
			}
			// one probe gap plus one request interval after the outage ends, not one should still fail
			if !good && begin >= outage+deadHostProbeGap+interval {
				lateFail++
			}
		}
	})
	if markedAt < 0 {
		t.Fatal("test precondition not met: an outage that outlasts the grace period should get the host recorded as non-existent")
	}
	if markedAt < deadHostGrace {
		t.Errorf("it must not be recorded within the grace period %v, but it was already recorded by the request at %v", deadHostGrace, markedAt)
	}

	// BEFORE recovers the moment the outage ends (all requestsAfterOutage requests succeed); a slack of
	// one probe gap is allowed
	slack := int(deadHostProbeGap/interval) + 1
	if okAfterOutage < requestsAfterOutage-slack || lateFail != 0 {
		t.Errorf("it should recover within one probe gap after the outage ends: of the %d requests after the outage only %d succeeded (%d fewer is allowed), %d failures later than the gap",
			requestsAfterOutage, okAfterOutage, slack, lateFail)
	}
	if firstOK < outage || firstOK > outage+deadHostProbeGap+interval {
		t.Errorf("the first success should fall within one probe gap after the outage ends (%v), got %v", outage, firstOK)
	}
	// once it is recorded every failed attempt really sent is a probe (the successful attempts do not
	// count): at most one per probe gap, plus the one a freshly built memory is allowed
	failedProbes := rt.totalCalls() - callsAtMark - okAfterMark
	maxProbes := 1 + int((outage-markedAt)/deadHostProbeGap) + 1
	t.Logf("%d requests after the outage, %d of them successful, first success at %v, recorded at %v, %d failed probes (cap %d)",
		requestsAfterOutage, okAfterOutage, firstOK, markedAt, failedProbes, maxProbes)
	if failedProbes > maxProbes {
		t.Errorf("the probes that failed during the outage should be at most %d (one per probe gap), got %d", maxProbes, failedProbes)
	}
}

// A genuinely dead domain is still far cheaper than under BEFORE (BASE's speed-up has to be kept): 200
// requests in a row to a host that permanently does not exist cost, under BEFORE, 3 attempts plus
// about 0.6 seconds of backoff per request (600 attempts and about two minutes in all); now only those
// few requests inside the grace period pay the full three (for a dead domain that keeps being
// requested: the confirmations have to span 2 seconds and each confirmation moves the clock 0.6
// seconds, so about 5 of them), after which each request only counts 1 budget unit, and the attempts
// really sent are no more than "one probe per probe gap".
func TestDeadHostStillCostsFarLessThanBefore(t *testing.T) {
	const (
		host   = "gone.example.test"
		n      = 200
		step   = 5 * time.Millisecond
		beCost = 3 * n // BEFORE's attempt count
	)
	c, rt := newScriptedClient(t, func(h string, k int) error { return nxdomain(h) }, nil)
	clk := simulate(c)

	fullPriced := 0
	for i := 0; i < n; i++ {
		before := rt.count(host)
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/p%d", host, i))); err == nil {
			t.Fatal("a dead domain should fail")
		}
		if rt.count(host)-before == 3 {
			fullPriced++ // it paid the full three attempts (inside the grace period, or the one at which it was recorded)
		}
		clk.Advance(step)
	}

	// the number of requests inside the grace period is bounded: each confirmation moves the clock 0.6
	// seconds and the span has to reach deadHostGrace
	maxFull := int(deadHostGrace/(600*time.Millisecond)) + 2
	if fullPriced > maxFull {
		t.Errorf("the requests paying the full three attempts inside the grace period should be at most %d, got %d", maxFull, fullPriced)
	}
	// the clock that passed after it was recorded: at most one probe per probe gap (+ the first
	// immediate probe)
	maxProbes := 1 + int(time.Duration(n)*step/deadHostProbeGap) + 1
	if got := rt.count(host); got > 3*fullPriced+maxProbes || got >= beCost/5 {
		t.Errorf("the real attempts should be far fewer than BEFORE's %d (at most 3×%d + %d probes), got %d", beCost, fullPriced, maxProbes, got)
	}
	if want := int64(3*fullPriced + (n - fullPriced)); c.Sent() != want {
		t.Errorf("the budget terms are unchanged: 3 units for a full request, 1 each for the rest, want %d, got %d", want, c.Sent())
	}
}

// A mixed error sequence does not count as "all three were clean NXDOMAINs": as soon as one of them is
// not (a timeout, a connection refused), whichever attempt it is, it cannot count as a confirmation
// (not even as a suspect). The review proved by mutation that nothing used to guard this: changing the
// condition "every one was NXDOMAIN" into "an NXDOMAIN was seen" left the whole suite green.
// N = a clean NXDOMAIN, T = a DNS timeout, R = connection refused; once the sequence is used up the
// transport goes back to normal.
// After the grace period, one full confirmation only records the host as a suspect (crossing the grace
// period again is needed before it is recorded), so the expectation for the control group NNN is
// "became a suspect".
func TestMixedErrorSequencesNeverConfirmDead(t *testing.T) {
	cases := []struct {
		seq         string
		wantSuspect bool
	}{
		{"NNN", true}, // control: only three clean NXDOMAINs count as one confirmation
		{"NNT", false},
		{"NTN", false},
		{"TNN", false},
		{"NNR", false},
		{"RNN", false},
		{"NRN", false},
	}
	for _, tc := range cases {
		t.Run(tc.seq, func(t *testing.T) {
			t.Parallel()
			const host = "mix.example.test"
			c, rt := newScriptedClient(t, func(h string, n int) error {
				if h != host || n > len(tc.seq) {
					return nil
				}
				switch tc.seq[n-1] {
				case 'N':
					return nxdomain(h)
				case 'T':
					return timeoutDNSErr(h)
				default:
					return refusedErr()
				}
			}, nil)

			if _, err := c.Do(t.Context(), getReq("http://"+host+"/first")); err == nil {
				t.Fatal("all three attempts fail, so the first request should fail")
			}
			if got := rt.count(host); got != 3 {
				t.Fatalf("it should pay the full three attempts, got %d", got)
			}
			if c.dead.size() != 0 {
				t.Fatalf("sequence %s: one confirmation (even a full one) must not be recorded as non-existent straight away", tc.seq)
			}
			if suspect := isSuspect(&c.dead, host); suspect != tc.wantSuspect {
				t.Fatalf("sequence %s: became a suspect = %v, want %v", tc.seq, suspect, tc.wantSuspect)
			}
			// the next request goes out as usual and succeeds (the transport has recovered)
			resp, err := c.Do(t.Context(), getReq("http://"+host+"/second"))
			if err != nil || resp.Status != 200 {
				t.Fatalf("the transport has recovered once the sequence is used up, so the next request should succeed: %v", err)
			}
			if got := rt.count(host); got != 4 {
				t.Errorf("the next request should succeed on a single attempt, %d in total", got)
			}
		})
	}
}
