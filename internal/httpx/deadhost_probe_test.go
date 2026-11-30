package httpx

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Mechanism tests for half-open probing: once "the domain does not exist" is remembered, most requests
// fail outright and one request every deadHostProbeGap is let out as a probe; a probe sends a single
// attempt with no backoff, and its result decides whether the memory stays or goes.
// The clock is always an injected fake clock, and the backoff wait is injected too (it only moves the
// clock the same length of time instead of really waiting), so no test in this group relies on really
// waiting.
// Being recorded as "does not exist" takes crossing the grace period first (see deadHostGrace): here
// confirmDead walks through that prelude (two full confirmations).

// funcRT lets a test stand a function in for the transport.
type funcRT func(r *http.Request) (*http.Response, error)

func (f funcRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const probeHost = "gone.example.test"

// simulate wires the injected clock to the backoff wait: the backoff does not really wait, it only
// moves the clock the same length of time (a failed request paying the full three attempts moves the
// clock 0.2 + 0.4 = 0.6 seconds, identical to the real thing). After that the clock only moves on a
// backoff or when the test itself advances it.
func simulate(c *Client) *fakeClock {
	clk := newFakeClock()
	c.dead.now = clk.Now
	c.sleep = func(ctx context.Context, d time.Duration) error {
		clk.Advance(d)
		return ctx.Err()
	}
	return clk
}

// confirmDead gets host recorded as "does not exist": two full confirmations (each paying the full
// three attempts), with the clock crossing the grace period between them.
// A request inside the grace period behaves as it did before the change: a real failure, not a fast
// failure; only the confirmation that crosses the grace period records it.
func confirmDead(t *testing.T, c *Client, clk *fakeClock, host string) {
	t.Helper()
	for i := 0; i < 2; i++ {
		if _, err := c.Do(t.Context(), getReq("http://"+host+"/confirm")); err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("test precondition not met: a confirmation request should be a real failure paying the full three attempts, got %v", err)
		}
		if i == 0 {
			if c.dead.has(host) || !isSuspect(&c.dead, host) {
				t.Fatalf("test precondition not met: after the first confirmation it should only be a suspect, not recorded already")
			}
			clk.Advance(deadHostGrace)
		}
	}
	if !c.dead.has(host) {
		t.Fatalf("test precondition not met: after the second confirmation crosses the grace period %s should already be recorded as non-existent", host)
	}
}

// isSuspect reports whether host has a suspect record right now (a confirmation inside the grace
// period).
func isSuspect(d *deadHosts, host string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.sm[host]
	return ok
}

// markedClient builds a client that already has probeHost recorded as "does not exist": the injected
// clock is frozen on the returned fakeClock, and the transport decides by down whether to answer a
// clean NXDOMAIN or to answer 200. On return the memory is freshly built and one probe is allowed at
// once; the attempts already paid for the confirmations are rt.count(probeHost) (the caller takes its
// own baseline).
func markedClient(t *testing.T) (*Client, *scriptedRT, *fakeClock, *atomic.Bool) {
	t.Helper()
	down := &atomic.Bool{}
	down.Store(true)
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == probeHost && down.Load() {
			return nxdomain(h)
		}
		return nil
	}, nil)
	clk := simulate(c)
	confirmDead(t, c, clk, probeHost)
	if rt.count(probeHost) != 6 || c.dead.suspectSize() != 0 {
		t.Fatalf("test precondition not met: two requests' full three attempts should have been paid and it should be remembered, calls=%d", rt.count(probeHost))
	}
	return c, rt, clk, down
}

func isCleanNXDOMAIN(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound && !de.IsTimeout && !de.IsTemporary
}

// With the memory freshly built, the first later request is the probe: one real single attempt (no
// backoff retry), returning the original DNS error and taking 1 budget unit; after the probe, every
// request inside the same probe gap fails outright and sends no attempt at all; the moment the gap is
// up, there is the next probe again.
func TestFirstRequestAfterConfirmationIsTheProbe(t *testing.T) {
	t.Parallel()
	c, rt, clk, _ := markedClient(t)
	base := rt.count(probeHost)
	sent0, fail0 := c.Sent(), c.Failures()

	_, err := c.Do(t.Context(), getReq("http://"+probeHost+"/probe"))
	if errors.Is(err, ErrHostUnresolvable) || !isCleanNXDOMAIN(err) {
		t.Fatalf("the probe should be one real attempt and get a clean NXDOMAIN, got %v", err)
	}
	if rt.count(probeHost) != base+1 {
		t.Fatalf("the probe sends a single attempt (no backoff retry), the total should be %d, got %d", base+1, rt.count(probeHost))
	}
	if c.Sent() != sent0+1 || c.Failures() != fail0+1 {
		t.Errorf("the probe takes 1 budget unit and counts 1 failure: sent %d->%d failures %d->%d", sent0, c.Sent(), fail0, c.Failures())
	}

	for i := 0; i < 20; i++ {
		if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/ff")); !errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("inside the probe gap it should fail outright, got %v", err)
		}
	}
	if rt.count(probeHost) != base+1 {
		t.Errorf("failing outright must send no attempt, total %d (should be %d)", rt.count(probeHost), base+1)
	}
	if c.Sent() != sent0+21 {
		t.Errorf("each outright failure still takes 1 budget unit, want %d, got %d", sent0+21, c.Sent())
	}

	clk.Advance(deadHostProbeGap - time.Millisecond)
	if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/early")); !errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("1 millisecond short of the probe gap it should still fail outright, got %v", err)
	}
	clk.Advance(time.Millisecond)
	if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/next")); errors.Is(err, ErrHostUnresolvable) || !isCleanNXDOMAIN(err) {
		t.Fatalf("the first request once the probe gap is reached should be the probe, got %v", err)
	}
	if rt.count(probeHost) != base+2 {
		t.Errorf("after the second probe the total should be %d, got %d", base+2, rt.count(probeHost))
	}
}

// The pace of the probes: one request every 10 milliseconds for a second, and the attempts really sent
// are only "one per probe gap" (about 10), not 100.
func TestProbesArePacedByTheProbeGap(t *testing.T) {
	t.Parallel()
	c, rt, clk, _ := markedClient(t)
	_, _ = c.Do(t.Context(), getReq("http://"+probeHost+"/burn")) // burn the probe a freshly built memory is allowed
	base := rt.count(probeHost)

	const step = 10 * time.Millisecond
	steps := int(time.Second / step)
	for i := 0; i < steps; i++ {
		clk.Advance(step)
		_, _ = c.Do(t.Context(), getReq("http://"+probeHost+"/x"))
	}
	probes := rt.count(probeHost) - base
	want := int(time.Second / deadHostProbeGap)
	if probes < want-1 || probes > want+1 {
		t.Errorf("there should be about %d probes in a second, got %d (%d requests)", want, probes, steps)
	}
}

// A probe that gets an answer: the memory is forgotten and the host is recorded as one that answered.
// After that, even another spell of false NXDOMAINs will not get it recorded as non-existent again (a
// host that answered always goes through the full retry, the same as before the change).
func TestProbeSuccessForgetsMemoryAndMarksAnswered(t *testing.T) {
	t.Parallel()
	c, rt, _, down := markedClient(t)
	base := rt.count(probeHost)
	down.Store(false)

	resp, err := c.Do(t.Context(), getReq("http://"+probeHost+"/probe"))
	if err != nil || resp.Status != 200 {
		t.Fatalf("the probe after recovery should succeed and hand the response to the caller: %v", err)
	}
	if c.dead.size() != 0 || !c.answered.has(probeHost) {
		t.Fatalf("once the probe is answered the memory should be forgotten and it should be recorded as answered: dead=%d answered=%v", c.dead.size(), c.answered.has(probeHost))
	}
	if rt.count(probeHost) != base+1 {
		t.Errorf("a successful probe sends a single attempt, the total should be %d, got %d", base+1, rt.count(probeHost))
	}

	// another sustained spell of false NXDOMAINs: every request pays the full three attempts as usual,
	// is not failed fast, and is not remembered again either
	down.Store(true)
	for i := 0; i < 2; i++ {
		if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/again")); err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("a host that answered should retry as usual and fail when it meets a false NXDOMAIN, got %v", err)
		}
	}
	if rt.count(probeHost) != base+1+6 || c.dead.size() != 0 {
		t.Errorf("a host that answered should pay the full three attempts on every request and not be remembered: calls=%d dead=%d", rt.count(probeHost), c.dead.size())
	}
}

// A probe that gets a clean NXDOMAIN again: the memory is refreshed. A dead domain that keeps being
// requested is not forgotten and then re-confirmed at the full three attempts just because the
// lifetime (60 seconds) ran out -- as long as somebody is still asking, every probe renews it (at a
// cost of one attempt each time).
func TestProbeNXDOMAINRefreshesTheMemory(t *testing.T) {
	t.Parallel()
	c, rt, clk, _ := markedClient(t)
	base := rt.count(probeHost)

	const rounds = 200
	step := 500 * time.Millisecond // larger than the probe gap: every request is a probe; 200 rounds make 100 seconds, far beyond the 60-second lifetime
	for i := 0; i < rounds; i++ {
		clk.Advance(step)
		if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/keep")); !isCleanNXDOMAIN(err) || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("round %d: the probe should get a clean NXDOMAIN, got %v", i, err)
		}
	}
	if !c.dead.has(probeHost) {
		t.Error("every NXDOMAIN probe should refresh the memory, so after 100 seconds it must not be forgotten")
	}
	if got := rt.count(probeHost); got != base+rounds {
		t.Errorf("each round sends a single attempt (the probe), want %d, got %d", base+rounds, got)
	}
	// nobody asks any more: it expires after one lifetime (the memory bound)
	clk.Advance(deadHostTTL + time.Second)
	if c.dead.has(probeHost) {
		t.Error("with no request touching it for more than one lifetime the memory should expire")
	}
}

// The probe got something other than a clean NXDOMAIN (connection refused here: DNS has recovered but
// the host is not up): that is no proof the domain still does not exist, so the memory is forgotten and
// this request goes on through the retries it has left (just as if there had been no memory); the next
// request pays the full three attempts as usual too.
func TestProbeOtherErrorForgetsMemoryAndRetriesLikeBefore(t *testing.T) {
	t.Parallel()
	c, rt, _, _ := markedClient(t)
	base := rt.count(probeHost)
	// DNS has recovered, but the host refuses the connection
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		rt.mu.Lock()
		rt.calls[r.URL.Hostname()]++
		rt.mu.Unlock()
		return nil, refusedErr()
	})

	_, err := c.Do(t.Context(), getReq("http://"+probeHost+"/probe"))
	if err == nil || errors.Is(err, ErrHostUnresolvable) || isCleanNXDOMAIN(err) {
		t.Fatalf("it should be an ordinary connection failure, got %v", err)
	}
	if got := rt.count(probeHost); got != base+3 {
		t.Errorf("the probe's first attempt was not an NXDOMAIN, so the request should go on through all three attempts (%d in all), got %d", base+3, got)
	}
	if c.dead.size() != 0 {
		t.Error("the probe could not confirm the domain still does not exist, so the memory should be forgotten")
	}
	if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/next")); err == nil || errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("the memory is forgotten, so the next request should attempt as usual and fail, got %v", err)
	}
	if got := rt.count(probeHost); got != base+3+3 || c.dead.size() != 0 {
		t.Errorf("the next request should pay the full three attempts and not be remembered again: calls=%d dead=%d", got, c.dead.size())
	}
}

// The probe's first attempt is not an NXDOMAIN (connection refused), yet the two attempts after it are
// clean NXDOMAINs for the same name: the "probe" identity must be dropped the moment the first attempt
// ends -- the other two are the ordinary retries this request goes on with, and the third attempt may
// no longer be skipped under "a probe that gets an NXDOMAIN for the same name knocks off early". The
// review proved by mutation that nothing used to guard this: deleting the probe = false in Do left the
// whole suite green (the request would return on the second attempt).
func TestProbeFlagIsClearedAfterTheFirstAttempt(t *testing.T) {
	t.Parallel()
	c, rt, _, _ := markedClient(t)
	base := rt.count(probeHost)
	var n atomic.Int32
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		rt.mu.Lock()
		rt.calls[r.URL.Hostname()]++
		rt.mu.Unlock()
		if n.Add(1) == 1 {
			return nil, refusedErr() // the probe's first attempt: DNS has recovered, the host refuses the connection
		}
		return nil, nxdomain(r.URL.Hostname()) // the two retries after it hit an NXDOMAIN for the same name again
	})

	_, err := c.Do(t.Context(), getReq("http://"+probeHost+"/probe"))
	if err == nil || errors.Is(err, ErrHostUnresolvable) || !isCleanNXDOMAIN(err) {
		t.Fatalf("it should return the last attempt's NXDOMAIN (a real attempt, not a fast failure), got %v", err)
	}
	if got := rt.count(probeHost); got != base+3 {
		t.Errorf("the probe's first attempt was not an NXDOMAIN, so the request should go through all three attempts (%d in all), got %d (knocked off early?)", base+3, got)
	}
	if c.dead.size() != 0 || isSuspect(&c.dead, probeHost) {
		t.Errorf("not every attempt of this request was a clean NXDOMAIN: the memory should be forgotten and no suspect should be left either: dead=%d suspect=%v", c.dead.size(), isSuspect(&c.dead, probeHost))
	}
}

// The name in the probe's DNS error does not match (here the host itself answered with a redirect, and
// the redirect target is another domain that NXDOMAINs): that says the probed host is alive itself, so
// it must not be refreshed as "still does not exist".
func TestProbeNXDOMAINForAnotherNameIsNotAConfirmation(t *testing.T) {
	t.Parallel()
	c, rt, _, _ := markedClient(t)
	base := rt.count(probeHost)
	const other = "other.example.test"
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		rt.mu.Lock()
		rt.calls[r.URL.Hostname()]++
		rt.mu.Unlock()
		return nil, nxdomain(other)
	})

	if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/redirect")); err == nil {
		t.Fatal("the redirect target does not exist, so the request should fail")
	}
	if c.dead.has(probeHost) {
		t.Error("the NXDOMAIN is about another name, so the probed host must not be refreshed and the memory should be forgotten")
	}
	if got := rt.count(probeHost); got != base+3 {
		t.Errorf("it is not a confirmation for this host, so the request should go through all three attempts (%d in all), got %d", base+3, got)
	}
	// all three were clean NXDOMAINs for the same dead name: the existing confirmation logic applies
	// (grace period as usual) and that name became a suspect
	if !isSuspect(&c.dead, other) || c.dead.has(other) {
		t.Error("all three attempts were NXDOMAINs for other, so the existing logic should record other as a suspect (inside the grace period it is not recorded as non-existent straight away)")
	}
}

// Only one of a set of concurrent requests turns into the probe: taking the probe slot happens under
// the one lock, and the rest fail outright, so they are not all sent out at once just because the
// probe has not come back yet.
func TestConcurrentRequestsProduceOneProbe(t *testing.T) {
	t.Parallel()
	c, rt, _, _ := markedClient(t)
	base := rt.count(probeHost)
	release := make(chan struct{})
	var inFlight atomic.Int32
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		rt.mu.Lock()
		rt.calls[r.URL.Hostname()]++
		rt.mu.Unlock()
		inFlight.Add(1)
		<-release // the probe never comes back, to see whether the other requests turn into probes too
		return nil, nxdomain(r.URL.Hostname())
	})

	const workers = 32
	var wg sync.WaitGroup
	var fastFailed atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Do(context.Background(), getReq("http://"+probeHost+"/c"))
			if errors.Is(err, ErrHostUnresolvable) {
				fastFailed.Add(1)
			}
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for fastFailed.Load() < workers-1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := fastFailed.Load(); got != workers-1 {
		close(release)
		wg.Wait()
		t.Fatalf("31 of the 32 concurrent requests should fail outright, got %d", got)
	}
	if got := inFlight.Load(); got != 1 {
		t.Errorf("while the probe has not come back, exactly 1 attempt should really be in flight, got %d", got)
	}
	close(release)
	wg.Wait()
	if got := rt.count(probeHost); got != base+1 {
		t.Errorf("the 32 concurrent requests should add only 1 real attempt (total %d), got %d", base+1, got)
	}
}

// A cancelled probe (the context is cancelled): it does not count as a probe result, the memory is
// kept as it was, and the host is probed again once the next probe time comes round.
func TestCancelledProbeKeepsTheMemory(t *testing.T) {
	t.Parallel()
	c, rt, clk, down := markedClient(t)
	base := rt.count(probeHost)
	live := c.http.Transport
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	fail0 := c.Failures()
	if _, err := c.Do(ctx, getReq("http://"+probeHost+"/cancel")); !errors.Is(err, context.Canceled) {
		t.Fatalf("it should fail because the context was cancelled, got %v", err)
	}
	if !c.dead.has(probeHost) {
		t.Error("a cancelled probe is not a probe result, so the memory should be kept")
	}
	if c.Failures() != fail0 {
		t.Errorf("a cancelled context is not counted as a transport failure: failures %d -> %d", fail0, c.Failures())
	}

	// the network recovers and the probe gap is over: the next request probes again, and the probe
	// succeeds
	c.http.Transport = live
	down.Store(false)
	clk.Advance(deadHostProbeGap)
	if resp, err := c.Do(t.Context(), getReq("http://"+probeHost+"/again")); err != nil || resp.Status != 200 {
		t.Fatalf("the probe after recovery should succeed: %v", err)
	}
	if c.dead.size() != 0 || rt.count(probeHost) != base+1 {
		t.Errorf("after success the memory should be forgotten: dead=%d calls=%d (should be %d)", c.dead.size(), rt.count(probeHost), base+1)
	}
}

// The unit semantics of deadHosts.admit / confirm / remove, nothing to do with Client.
func TestDeadHostAdmitVerdicts(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}

	if v := d.admit("a.example.test"); v != hostNotDead {
		t.Fatalf("a host with no memory should be hostNotDead, got %v", v)
	}
	d.add("a.example.test")
	if v := d.admit("a.example.test"); v != hostProbe {
		t.Fatalf("the first request for a freshly recorded host should be the probe, got %v", v)
	}
	if v := d.admit("a.example.test"); v != hostFailFast {
		t.Fatalf("the probe has just taken the slot, so the request right after it should fail outright, got %v", v)
	}
	clk.Advance(deadHostProbeGap - time.Millisecond)
	if v := d.admit("a.example.test"); v != hostFailFast {
		t.Fatalf("1 millisecond short of the gap it should fail outright, got %v", v)
	}
	clk.Advance(time.Millisecond)
	if v := d.admit("a.example.test"); v != hostProbe {
		t.Fatalf("the moment the gap is up it should be the probe, got %v", v)
	}

	// confirm refreshes; for a host that is not there it does not resurrect it
	clk.Advance(deadHostTTL - time.Second)
	d.confirm("a.example.test")
	clk.Advance(deadHostTTL - time.Second)
	if !d.has("a.example.test") {
		t.Error("confirm should extend the lifetime to one TTL from now")
	}
	d.confirm("never.example.test")
	if d.size() != 1 || d.has("never.example.test") {
		t.Error("confirm must not resurrect or newly create a memory that is not there")
	}

	// after remove it is hostNotDead and the mirror counter is back to zero
	d.remove("a.example.test")
	if v := d.admit("a.example.test"); v != hostNotDead || d.n.Load() != 0 {
		t.Errorf("after remove it should be hostNotDead with the mirror counter back to zero: %v n=%d", v, d.n.Load())
	}

	// expiry
	d.add("b.example.test")
	clk.Advance(deadHostTTL)
	if v := d.admit("b.example.test"); v != hostNotDead || d.size() != 0 {
		t.Errorf("after expiry it should be hostNotDead with the entry cleared out: %v size=%d", v, d.size())
	}
	// an empty hostname gets no verdict
	if v := d.admit(""); v != hostNotDead {
		t.Errorf("an empty hostname should be hostNotDead, got %v", v)
	}
}

// admit on an empty set takes the lock-free fast path: the ordinary scan with no dead domains must not
// allocate once more just because the probe mechanism was added.
func TestDeadHostAdmitEmptySetIsCheap(t *testing.T) {
	var d deadHosts
	if allocs := testing.AllocsPerRun(1000, func() { _ = d.admit("a.example.test") }); allocs != 0 {
		t.Errorf("admit on an empty set should not allocate, got %v", allocs)
	}
}

// A host that answered is registered normalised on DNS's terms (case-insensitive, a trailing dot does
// not count): otherwise, once a request written in the URL as Live.EXAMPLE.test. is answered, another
// name is the one recorded, and the NXDOMAIN DNS later reports for live.example.test would not
// recognise that it had answered.
// The answer is recorded the moment the HTTP response arrives (the URL is not parsed again for it any
// more), and the normalisation is done there too.
func TestAnsweredHostIsRecordedInDNSForm(t *testing.T) {
	c, _ := newScriptedClient(t, nil, nil)
	if _, err := c.Do(t.Context(), getReq("http://Live.EXAMPLE.test.:8080/x")); err != nil {
		t.Fatal(err)
	}
	if !c.answered.has("live.example.test") {
		t.Error("a host that answered should be registered under the normalised name live.example.test")
	}
	if n := c.answered.size(); n != 1 {
		t.Errorf("only 1 hostname should be registered, got %d", n)
	}
}
