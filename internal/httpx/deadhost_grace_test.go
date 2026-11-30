package httpx

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the grace period (deadHostGrace). The background is a usage pattern the review proved to
// be "worse than before the change": when a worker goroutine drains a queue in a closed loop (which
// is exactly how the crawler uses it), one fake clean NXDOMAIN outage (network jitter, a VPN dropping)
// only has to last through one full retry (about 0.6 seconds) for the host to be marked as
// non-existent, and the remaining requests in the queue then all fail within microseconds -- before
// the change every failing request blocked for about 0.6 seconds and only the handful that happened to
// arrive during the outage was lost (the review's numbers, the ok count over a closed loop of 300
// URLs, BEFORE | V4 | BASE: a 1 second outage with one worker goroutine 299 | 0 | 0, with eight
// 292 | 0 | 0; a 2 second outage 297 | 0 | 0 and 276 | 0 | 0; 5 seconds 292 | 0 | 0 and 236 | 0 | 0).
// Within the grace period the host is only a "suspect": a request pays the full three attempts on the
// same terms as before the change, so an outage no longer than the grace period behaves as it did
// before the change.
// An outage longer than the grace period will still lose the queued requests while a closed loop
// drains (a residual risk, see the comment on deadHostGrace); here we only guard its boundary.
//
// The fixture uses an injected clock and a backoff stand-in (simulate): a failing request that pays
// the full three attempts moves the clock 0.6 seconds and a fast failure moves it 0 seconds, so one
// worker goroutine draining several hundred requests and an outage of a few seconds are
// deterministic, do not really wait, and are unaffected by machine load.

// The two backoffs between the three attempts move the clock this far in total (0.2 + 0.4 seconds).
const fullRequestSpan = 600 * time.Millisecond

// beforeClosedLoop is the "before the change" number on the closed-loop fixture: one worker goroutine
// drains n requests in a row with no memory at all, each request gets at most three attempts (at 0,
// 0.2 and 0.6 seconds), and the first attempt that falls after the end of the outage succeeds. Returns
// the success count and the real attempt count.
// The outage is counted from the first contact (0 on the clock).
func beforeClosedLoop(outage time.Duration, n int) (ok, calls int) {
	offsets := []time.Duration{0, 200 * time.Millisecond, fullRequestSpan}
	now := time.Duration(0)
	for i := 0; i < n; i++ {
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
			now += fullRequestSpan
			calls += len(offsets)
		}
	}
	return ok, calls
}

// drainQueue drains the queue the way the crawler does: one worker goroutine that takes the next
// request as soon as the previous one failed. Returns the success count and the moment the host was
// first seen marked as non-existent (on the clock, counted from start; -1 if it was never marked).
func drainQueue(t *testing.T, c *Client, clk *fakeClock, start time.Time, host string, n int) (ok int, markedAt time.Duration) {
	t.Helper()
	markedAt = -1
	for i := 0; i < n; i++ {
		resp, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/q%d", host, i)))
		if err == nil && resp.Status == 200 {
			ok++
		}
		if markedAt < 0 && c.dead.size() > 0 {
			markedAt = clk.Now().Sub(start)
		}
	}
	return ok, markedAt
}

// outageClient builds a client where the host host answers with a clean NXDOMAIN within [0, outage) on
// the clock and recovers afterwards (the host has never answered and is not a target).
func outageClient(t *testing.T, host string, outage time.Duration, mut func(*Client)) (*Client, *scriptedRT, *fakeClock, time.Time) {
	t.Helper()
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
	if mut != nil {
		mut(c)
	}
	return c, rt, clk, start
}

// Closed-loop draining with an outage inside the range the grace period covers: the host is not marked
// as non-existent, every request runs the full retry just as before the change, and the success count
// equals BEFORE item for item (the review's 1 second and 2 second fixtures are among them). BASE
// cannot get a single success on these three fixtures (ok=0).
//
// This is where the upper bound comes from: the first confirmation completes at 0.6 seconds, after that
// every failing request moves the clock 0.6 seconds, and the confirmation span has to reach 2 seconds,
// so only the 5th request (completing at 3.0 seconds) can mark the host, and all three of its attempts
// have to fall inside the outage -- which happens only when the outage is longer than 3.0 seconds.
func TestClosedLoopOutageWithinGraceLosesOnlyWhatBeforeLoses(t *testing.T) {
	const n = 300
	for _, outage := range []time.Duration{time.Second, 2 * time.Second, 3 * time.Second} {
		t.Run(outage.String(), func(t *testing.T) {
			t.Parallel()
			c, rt, clk, start := outageClient(t, "other.example.test", outage, nil)
			ok, markedAt := drainQueue(t, c, clk, start, "other.example.test", n)

			wantOK, wantCalls := beforeClosedLoop(outage, n)
			if ok != wantOK {
				t.Errorf("the success count should equal BEFORE item for item (%d/%d), got %d/%d", wantOK, n, ok, n)
			}
			if markedAt >= 0 || c.dead.size() != 0 {
				t.Errorf("an outage that did not last past the grace period should not mark the host as non-existent (it was marked at %v)", markedAt)
			}
			// spends the same number of real attempts as BEFORE
			if rt.totalCalls() != wantCalls {
				t.Errorf("the attempt count should be identical to BEFORE (%d), got %d", wantCalls, rt.totalCalls())
			}
		})
	}
}

// A closed-loop outage longer than the grace period is a residual risk: here we only guard its
// boundary, we do not treat "losing the whole queue" as a requirement.
//   - it is never marked earlier than the grace period (the moment it is marked is at least
//     deadHostGrace away from the first confirmation);
//   - the requests before it is marked pay the full three attempts just like BEFORE (they do not
//     fast-fail right after the first request);
//   - as soon as the outage ends, a remembered host recovers by probe within one probe gap, and after
//     recovering it is recorded as answered.
//
// The numbers (the ok count over a closed loop of 300 URLs, the 5 second and 10 second outages of this
// fixture): BEFORE 292, 284; now the queue drains within microseconds of being marked and the outage
// has not ended at that point, so almost everything is lost -- before the change (V4/BASE) it was the
// same 0, only without the handful of successes inside the grace period.
func TestClosedLoopOutagePastTheGraceIsMarkedOnlyAfterItAndRecoversByProbe(t *testing.T) {
	const n = 300
	for _, outage := range []time.Duration{5 * time.Second, 10 * time.Second} {
		t.Run(outage.String(), func(t *testing.T) {
			t.Parallel()
			const host = "other.example.test"
			c, rt, clk, start := outageClient(t, host, outage, nil)
			ok, markedAt := drainQueue(t, c, clk, start, host, n)

			if markedAt < 0 {
				t.Fatal("test precondition not met: an outage longer than the grace period should mark the host as non-existent")
			}
			// the first confirmation completes at fullRequestSpan; the confirmation that marks it is at least deadHostGrace away from that
			if markedAt < fullRequestSpan+deadHostGrace {
				t.Errorf("it should not be marked inside the grace period: the first confirmation at %v, marked at %v, the span is less than %v", fullRequestSpan, markedAt, deadHostGrace)
			}
			wantOK, wantCalls := beforeClosedLoop(outage, n)
			t.Logf("outage %v: marked at %v, a closed loop of %d URLs succeeded %d times (BEFORE %d), %d real attempts (BEFORE %d)",
				outage, markedAt, n, ok, wantOK, rt.totalCalls(), wantCalls)

			// the outage is over and the probe gap has passed: the next request is a probe, it succeeds, the host recovers
			clk.Advance(outage + deadHostProbeGap)
			resp, err := c.Do(t.Context(), getReq("http://"+host+"/after"))
			if err != nil || resp.Status != 200 {
				t.Fatalf("the probe after the outage ends should succeed: %v", err)
			}
			if c.dead.size() != 0 || !c.answered.has(host) {
				t.Errorf("after recovering it should forget the memory and be recorded as answered: dead=%d answered=%v", c.dead.size(), c.answered.has(host))
			}
		})
	}
}

// Eight worker goroutines draining genuinely concurrently (a real clock): a 1.5 second clean NXDOMAIN
// outage, 300 URLs.
// BEFORE's numbers (the review, the same kind of fixture): 292 for a 1 second outage, 276 for a
// 2 second outage -- only the few dozen that happened to arrive during the outage are lost, and every
// failing request blocks for about 0.6 seconds. BASE gets ok=0 here (it is marked after the three
// attempts of the first request fail, and the queue drains within microseconds).
// The threshold leaves plenty of margin, only to separate "matching BEFORE's ~285" from "the whole
// queue lost, 0", so it is unaffected by how busy the machine is.
func TestClosedLoopEightWorkersWithinGraceLikeBefore(t *testing.T) {
	t.Parallel()
	const (
		host    = "other.example.test"
		n       = 300
		workers = 8
		outage  = 1500 * time.Millisecond
	)
	start := time.Now()
	c, _ := newScriptedClient(t, func(h string, k int) error {
		if h == host && time.Since(start) < outage {
			return nxdomain(h)
		}
		return nil
	}, nil)
	jobs := make(chan int, n)
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	var ok atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if resp, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/q%d", host, i))); err == nil && resp.Status == 200 {
					ok.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if got := ok.Load(); got < 240 {
		t.Errorf("closed-loop draining with a 1.5 second outage should match BEFORE (about 285/300), got only %d/%d successes", got, n)
	}
	if c.dead.size() != 0 {
		t.Error("an outage that did not last past the grace period should not mark the host as non-existent")
	}
}

// When the mark happens: sending requests in a row to a host that is permanently non-existent (each
// one moving the clock 0.6 seconds), it is marked only once the confirmation span has reached
// deadHostGrace; every request before that pays the full three attempts and does not fast-fail; only
// the requests after the mark cost 1 unit.
func TestMarkComesOnlyWhenConfirmationsSpanTheGrace(t *testing.T) {
	const host = "gone.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error { return nxdomain(h) }, nil)
	simulate(c)

	// the k-th request completes at k × 0.6 seconds on the clock and the first confirmation is at 0.6 seconds: the span of the k-th is (k-1) × 0.6 seconds
	wantMarkedAt := 1
	for time.Duration(wantMarkedAt-1)*fullRequestSpan < deadHostGrace {
		wantMarkedAt++
	}
	for k := 1; k <= wantMarkedAt+2; k++ {
		sent0 := c.Sent()
		_, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/p%d", host, k)))
		if err == nil {
			t.Fatal("a dead domain should fail")
		}
		switch {
		case k <= wantMarkedAt:
			if errors.Is(err, ErrHostUnresolvable) || c.Sent()-sent0 != 3 || rt.count(host) != 3*k {
				t.Fatalf("request %d: inside the grace period (including the one that marks it) it should pay the full three attempts: err=%v units=%d total attempts=%d", k, err, c.Sent()-sent0, rt.count(host))
			}
			if marked := c.dead.has(host); marked != (k == wantMarkedAt) {
				t.Fatalf("after request %d: marked = %v, want %v (request %d crosses the grace period)", k, marked, k == wantMarkedAt, wantMarkedAt)
			}
		case k == wantMarkedAt+1:
			// the memory has just been built: the first request after it is a probe, one attempt
			if errors.Is(err, ErrHostUnresolvable) || c.Sent()-sent0 != 1 || rt.count(host) != 3*wantMarkedAt+1 {
				t.Fatalf("the first request after the mark should be a single-attempt probe: err=%v units=%d", err, c.Sent()-sent0)
			}
		default:
			if !errors.Is(err, ErrHostUnresolvable) || c.Sent()-sent0 != 1 {
				t.Fatalf("the requests after the probe should fast-fail and count 1 unit: err=%v units=%d", err, c.Sent()-sent0)
			}
		}
	}
	if wantMarkedAt < 3 || wantMarkedAt > 6 {
		t.Errorf("the grace period should let 1 to 6 requests pay the full three attempts (2 seconds / 0.6 seconds), got %d", wantMarkedAt)
	}
}

// The boundary of deadHosts.confirmed: a hair short of the grace period does not mark, exactly reaching
// it does; after the mark the suspect record is cleared.
func TestConfirmedNeedsTheFullGrace(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	const h = "a.example.test"

	if d.confirmed(h) {
		t.Fatal("the first confirmation is only a suspect")
	}
	if !isSuspect(&d, h) || d.has(h) {
		t.Fatal("after the first confirmation it should be a suspect and not in the list")
	}
	clk.Advance(deadHostGrace - time.Nanosecond)
	if d.confirmed(h) || d.has(h) {
		t.Fatal("one nanosecond short of the grace period, it should not be marked")
	}
	clk.Advance(time.Nanosecond)
	if !d.confirmed(h) || !d.has(h) {
		t.Fatal("the span exactly reaches the grace period, it should be marked")
	}
	if isSuspect(&d, h) || d.suspectSize() != 0 || d.sn.Load() != 0 {
		t.Errorf("after the mark the suspect record should be cleared and the mirror counter reset to zero: suspect=%d sn=%d", d.suspectSize(), d.sn.Load())
	}
	// a host already in the list being confirmed again (another goroutine marked it first): no new suspect record
	if d.confirmed(h) || d.suspectSize() != 0 {
		t.Errorf("a host that is already marked should not get a new suspect record: suspect=%d", d.suspectSize())
	}
	// an empty hostname is not handled
	if d.confirmed("") || d.suspectSize() != 0 {
		t.Error("an empty hostname should not produce a record")
	}
}

// Two adjacent confirmations more than suspectTTL apart no longer count as one run of consecutive
// evidence: the suspect record is voided and the grace period is counted again from scratch.
// Two independent outages a long way apart must not be stitched into "crossed the grace period".
func TestSuspectGapLongerThanTheTTLRestartsTheGrace(t *testing.T) {
	const h = "a.example.test"
	t.Run("exactly suspectTTL apart still counts as consecutive", func(t *testing.T) {
		clk := newFakeClock()
		d := deadHosts{now: clk.Now}
		d.confirmed(h)
		clk.Advance(suspectTTL)
		if !d.confirmed(h) {
			t.Error("exactly suspectTTL apart (and already past the grace period) should count as consecutive and be marked")
		}
	})
	t.Run("every confirmation renews it (counted from the most recent, not the first)", func(t *testing.T) {
		clk := newFakeClock()
		d := deadHosts{now: clk.Now}
		d.confirmed(h)
		clk.Advance(deadHostGrace / 2) // a second confirmation inside the grace period: it only renews, it does not mark
		if d.confirmed(h) || d.has(h) {
			t.Fatal("a second confirmation inside the grace period should not mark")
		}
		// more than suspectTTL since the first confirmation, but not yet since the most recent one (the second): it still counts as consecutive, and the span reached the grace period long ago
		clk.Advance(suspectTTL - time.Second/2)
		if !d.confirmed(h) {
			t.Error("two adjacent confirmations less than suspectTTL apart are consecutive: counted from the most recent confirmation, it should be marked")
		}
	})
	t.Run("beyond suspectTTL it is counted again", func(t *testing.T) {
		clk := newFakeClock()
		d := deadHosts{now: clk.Now}
		d.confirmed(h)
		clk.Advance(suspectTTL + time.Nanosecond)
		if d.confirmed(h) || d.has(h) {
			t.Fatal("the first confirmation after the break is only a new suspect and should not be marked")
		}
		clk.Advance(deadHostGrace - time.Nanosecond)
		if d.confirmed(h) {
			t.Error("the grace period being counted again is not full, it should not be marked")
		}
		clk.Advance(time.Nanosecond)
		if !d.confirmed(h) {
			t.Error("the grace period being counted again is full, it should be marked")
		}
	})
}

// Dead hosts fed in batches (archive seeds, hosts discovered by wildcard): three requests arrive for
// each host at once (each paying one full confirmation, with a span short of the grace period), and
// then it has to wait for every other host to take a turn before its own turn comes round. The first
// request of the second round should mark it -- the suspect record has to last through the gap of that
// whole round.
// If the suspect record were valid for only a dozen-odd seconds, every round would be treated as a
// "start over", the host would never last past the grace period, and the whole speed-up for dead hosts
// would be lost (measured on archive seeds with 40 dead hosts: 1071 requests / 196 seconds with a TTL
// of 10 seconds, 751 / 99 seconds with a TTL of 10 minutes, 1226 / 246 seconds before the change).
func TestRoundRobinBatchesOfDeadHostsAreStillMarkedOnTheSecondRound(t *testing.T) {
	const hosts = 40
	c, _ := newScriptedClient(t, func(h string, n int) error { return nxdomain(h) }, nil)
	simulate(c)
	name := func(i int) string { return fmt.Sprintf("dead%d.example.test", i) }

	for i := 0; i < hosts; i++ {
		for k := 0; k < 3; k++ { // three per batch: 1.8 seconds on the clock, a span of 1.2 seconds < the grace period
			if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/r1-%d", name(i), k))); err == nil {
				t.Fatal("a dead domain should fail")
			}
		}
		if c.dead.has(name(i)) {
			t.Fatalf("the span of a batch of three in the first round is short of the grace period, %s should not be marked yet", name(i))
		}
	}
	if gap := time.Duration(hosts) * 3 * fullRequestSpan; gap < 60*time.Second {
		t.Fatalf("test precondition not met: the gap of one round should be more than a minute, got %v", gap)
	}
	for i := 0; i < hosts; i++ {
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/r2", name(i)))); err == nil {
			t.Fatal("a dead domain should fail")
		}
		if !c.dead.has(name(i)) {
			t.Fatalf("the first request of the second round should mark %s (the two batches of confirmations are one round apart, the span reached the grace period long ago)", name(i))
		}
	}
}

// The suspect records are bounded: once full, the expired ones are swept first; if it is still full, a
// new host is simply not tracked (falling back to the behaviour before the change: no mark), so memory
// is bounded whatever happens. A host that gets marked trades its own suspect record for an entry in
// the list, freeing a slot.
func TestSuspectRecordsAreBounded(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	for i := 0; i < maxSuspectHosts+500; i++ {
		d.confirmed(fmt.Sprintf("h%d.example.test", i))
	}
	if n := d.suspectSize(); n != maxSuspectHosts {
		t.Fatalf("the suspect records should be capped at %d, got %d", maxSuspectHosts, n)
	}
	if int(d.sn.Load()) != maxSuspectHosts {
		t.Errorf("the mirror counter should be identical to the record count: %d", d.sn.Load())
	}
	// an untracked host: no amount of confirmations can mark it (there is no telling whether they are consecutive), and it does not grow
	clk.Advance(deadHostGrace)
	late := fmt.Sprintf("h%d.example.test", maxSuspectHosts+100)
	for i := 0; i < 3; i++ {
		if d.confirmed(late) || d.has(late) {
			t.Fatal("an untracked host should not be marked")
		}
	}
	if d.suspectSize() != maxSuspectHosts {
		t.Errorf("it should not grow any further once full, got %d", d.suspectSize())
	}
	// a tracked host crossing the grace period: it is marked and its suspect record frees a slot
	if !d.confirmed("h0.example.test") || !d.has("h0.example.test") {
		t.Fatal("a tracked host that crosses the grace period should be marked")
	}
	if d.suspectSize() != maxSuspectHosts-1 {
		t.Errorf("after the mark one slot should be freed, got %d", d.suspectSize())
	}
	// after one suspectTTL every record that was not renewed has expired: they are swept in bulk when it fills up, and new hosts can be tracked again
	clk.Advance(suspectTTL + time.Second)
	late2 := late + ".again"
	d.confirmed(late)  // the freed slot is still enough (the one marked above): tracked straight away
	d.confirmed(late2) // now it is full again: this triggers the bulk sweep
	if !isSuspect(&d, late) || !isSuspect(&d, late2) {
		t.Error("once the expired records are swept, new hosts should be trackable")
	}
	if n := d.suspectSize(); n != 2 {
		t.Errorf("the expired records should be swept in bulk when it fills up, leaving only the 2 new ones, got %d", n)
	}
}

// When the list of domains confirmed non-existent is full (and still full after the expired ones are
// swept), a suspect host that has crossed the grace period cannot be registered: confirmed must return
// false (if it did not register, it must not say it did), the suspect record is left exactly as it was
// (not even first is touched), and the list does not exceed its limit; once a slot is freed, the next
// confirmation registers it immediately.
// (The review used a mutation to prove that nothing was testing this: make confirmed ignore a failure
// from addLocked and the whole suite still stays green -- the suspect record is deleted and yet it
// reports "registered".)
func TestFullDeadSetKeepsAPastGraceHostAsSuspect(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	for i := 0; i < maxDeadHosts; i++ {
		d.add(fmt.Sprintf("full%d.example.test", i))
	}
	if d.size() != maxDeadHosts {
		t.Fatalf("test precondition not met: the list should already be full, got %d", d.size())
	}
	const h = "late.example.test"
	if d.confirmed(h) || !isSuspect(&d, h) {
		t.Fatal("the first confirmation should only be a suspect")
	}
	d.mu.Lock()
	first := d.sm[h].first
	d.mu.Unlock()

	// none of the memories in the list has expired yet (deadHostTTL is one minute), but the grace period was crossed long ago: it cannot be registered
	for i := 0; i < 3; i++ {
		clk.Advance(deadHostGrace)
		if d.confirmed(h) {
			t.Fatalf("attempt %d: the list is full, confirmed should not report that it registered", i+2)
		}
		if d.has(h) || !isSuspect(&d, h) || d.sn.Load() != 1 {
			t.Fatalf("attempt %d: the list is full, a host past the grace period should still be a suspect and not in the list: has=%v suspect=%v sn=%d", i+2, d.has(h), isSuspect(&d, h), d.sn.Load())
		}
	}
	if d.size() != maxDeadHosts {
		t.Errorf("the list should not exceed its limit, got %d", d.size())
	}
	d.mu.Lock()
	got := d.sm[h].first
	d.mu.Unlock()
	if !got.Equal(first) {
		t.Errorf("a failed registration should not touch the start point of the suspect record: %v -> %v", first, got)
	}

	// a memory in the list expires and frees a slot (still within suspectTTL): the next confirmation registers immediately and the suspect record is released
	clk.Advance(deadHostTTL)
	if !d.confirmed(h) || !d.has(h) || isSuspect(&d, h) {
		t.Errorf("once a slot is freed it should register immediately: has=%v suspect=%v", d.has(h), isSuspect(&d, h))
	}
}

// With no suspect records (the vast majority of scans) forgetSuspect is a single atomic read: it grabs
// no lock and allocates nothing; when there are records it also sweeps the expired ones in bulk by TTL.
func TestForgetSuspectIsCheapAndSweepsExpired(t *testing.T) {
	var none deadHosts
	if allocs := testing.AllocsPerRun(1000, func() { none.forgetSuspect("a.example.test") }); allocs != 0 {
		t.Errorf("there should be no allocation when there are no suspect records, got %v", allocs)
	}

	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	for i := 0; i < 10; i++ {
		d.confirmed(fmt.Sprintf("h%d.example.test", i))
	}
	clk.Advance(suspectTTL + time.Second)
	d.forgetSuspect("whoever.example.test") // this record does not exist, but it sweeps the expired ones along the way
	if d.suspectSize() != 0 || d.sn.Load() != 0 {
		t.Errorf("the expired records should be swept in bulk and the mirror counter reset to zero: size=%d sn=%d", d.suspectSize(), d.sn.Load())
	}

	// void exactly one record
	d.confirmed("keep.example.test")
	d.confirmed("drop.example.test")
	d.forgetSuspect("drop.example.test")
	if isSuspect(&d, "drop.example.test") || !isSuspect(&d, "keep.example.test") || d.suspectSize() != 1 {
		t.Error("forgetSuspect should void only the one record it is given")
	}
	// the mirror counter is updated along with it: otherwise the fast path "a successful request grabs no lock when there are no suspect records" silently degenerates into one lock per response
	// (the review used a mutation to prove that nothing was testing this: delete the d.sn.Store inside forgetSuspect and the whole suite still stays green).
	if d.sn.Load() != 1 {
		t.Errorf("after voiding one record the mirror counter should be 1, got %d", d.sn.Load())
	}
	d.forgetSuspect("keep.example.test")
	if d.sn.Load() != 0 || d.suspectSize() != 0 {
		t.Errorf("after voiding the last record the mirror counter should be reset to zero: sn=%d size=%d", d.sn.Load(), d.suspectSize())
	}
}

// Several goroutines confirming and voiding at the same time: it must not crash (a concurrent map write
// is an outright fatal) and must not exceed the cap.
func TestSuspectConcurrentUse(t *testing.T) {
	var d deadHosts
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				h := fmt.Sprintf("g%d-%d.example.test", g, i)
				d.confirmed(h)
				d.confirmed(h)
				if i%3 == 0 {
					d.forgetSuspect(h)
				}
				_ = d.has(h)
			}
		}()
	}
	wg.Wait()
	if n := d.suspectSize(); n > maxSuspectHosts {
		t.Errorf("after concurrent confirmations the suspect records should not exceed %d, got %d", maxSuspectHosts, n)
	}
	if int(d.sn.Load()) != d.suspectSize() {
		t.Errorf("the mirror counter should be identical to the record count: sn=%d size=%d", d.sn.Load(), d.suspectSize())
	}
}

// The suspect record is voided when "the evidence broke off", and the grace period is counted from the
// start again:
//   - it answered (any HTTP response): a host that has answered is never marked as non-existent, and
//     the suspicion is cleared too;
//   - the result of this request is not "every attempt is a clean NXDOMAIN" (connection refused, a DNS
//     timeout, a mixed sequence): the suspicion is voided.
//     A DNS timeout is one of them, and that is deliberate (R5G, see deadhost_lossy_test.go: treating
//     it as neutral makes a fake outage on a resolver that drops packets lose the whole queue).
func TestSuspectIsClearedWhenTheEvidenceBreaks(t *testing.T) {
	const host = "sus.example.test"
	const (
		modeNX = iota
		modeRefused
		modeTimeout
		modeMixed // NX, NX, connection refused
		modeOK
	)
	var mode atomic.Int32
	var mixedCalls atomic.Int32
	c, _ := newScriptedClient(t, func(h string, n int) error {
		if h != host {
			return nil
		}
		switch mode.Load() {
		case modeNX:
			return nxdomain(h)
		case modeRefused:
			return refusedErr()
		case modeTimeout:
			return timeoutDNSErr(h)
		case modeMixed:
			if mixedCalls.Add(1)%3 == 0 {
				return refusedErr()
			}
			return nxdomain(h)
		}
		return nil
	}, nil)
	clk := simulate(c)
	do := func() error {
		_, err := c.Do(t.Context(), getReq("http://"+host+"/x"))
		return err
	}

	for _, broken := range []int{modeRefused, modeTimeout, modeMixed} {
		mode.Store(modeNX)
		if err := do(); err == nil || !isSuspect(&c.dead, host) {
			t.Fatalf("mode %d: after the first confirmation it should be a suspect: err=%v", broken, err)
		}
		clk.Advance(deadHostGrace) // had the earlier suspect record still stood, the next confirmation would have marked it
		mode.Store(int32(broken))
		mixedCalls.Store(0)
		if err := do(); err == nil {
			t.Fatalf("mode %d: should fail", broken)
		}
		if isSuspect(&c.dead, host) || c.dead.size() != 0 {
			t.Fatalf("mode %d: the evidence broke off, the suspect record should be voided: suspect=%v dead=%d", broken, isSuspect(&c.dead, host), c.dead.size())
		}
		// confirmations after that count the grace period again from scratch: this confirmation is only a new suspect, it is not marked just because "it is far enough from an earlier confirmation"
		mode.Store(modeNX)
		if err := do(); err == nil || c.dead.size() != 0 || !isSuspect(&c.dead, host) {
			t.Fatalf("mode %d: the first confirmation after the evidence broke off should only be a new suspect: err=%v dead=%d", broken, err, c.dead.size())
		}
		c.dead.forgetSuspect(host)
	}

	// it answered: the suspicion is cleared and it is recorded as answered; after that even a confirmation past the grace period will not mark it
	mode.Store(modeNX)
	if err := do(); err == nil || !isSuspect(&c.dead, host) {
		t.Fatalf("the confirmation before it answered should make it a suspect: %v", err)
	}
	mode.Store(modeOK)
	if err := do(); err != nil {
		t.Fatalf("the answer should succeed: %v", err)
	}
	if isSuspect(&c.dead, host) || !c.answered.has(host) {
		t.Fatalf("after it answered the suspicion should be cleared and it should be recorded as answered: suspect=%v answered=%v", isSuspect(&c.dead, host), c.answered.has(host))
	}
	mode.Store(modeNX)
	for i := 0; i < 3; i++ {
		clk.Advance(deadHostGrace)
		if err := do(); err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("a host that has answered should retry as usual on a fake NXDOMAIN and fail: %v", err)
		}
	}
	if c.dead.size() != 0 || isSuspect(&c.dead, host) {
		t.Errorf("a host that has answered is neither marked nor left as a suspect: dead=%d suspect=%v", c.dead.size(), isSuspect(&c.dead, host))
	}
}

// What broken evidence voids is the suspicion of "the name in the DNS error", not only of the host that
// was requested: the request lands on hop (alive, it answered with a redirect), the NXDOMAIN of far,
// the landing point of the redirect, comes up twice and the third time is a different error (connection
// refused) -- for far that run is not "every attempt is a clean NXDOMAIN", so the suspicion far had
// built up earlier can no longer count. Void the wrong one and the next confirmation past the grace
// period would wrongly mark far as non-existent.
// (The review used a mutation to prove that nothing was testing this: delete the
// forgetSuspect(deadName) inside Do and the whole suite still stays green.)
func TestSuspectOfTheNameInTheDNSErrorIsClearedWhenAHopBreaksTheEvidence(t *testing.T) {
	const hop, far = "hop.example.test", "far.example.test"
	var hopCalls atomic.Int32
	c, _ := newScriptedClient(t, func(h string, n int) error {
		switch h {
		case far:
			return nxdomain(far)
		case hop:
			if hopCalls.Add(1) <= 2 {
				return nxdomain(far) // the landing point of the redirect: the domain does not exist
			}
			return refusedErr()
		}
		return nil
	}, nil)
	clk := simulate(c)

	if _, err := c.Do(t.Context(), getReq("http://"+far+"/a")); err == nil || !isSuspect(&c.dead, far) {
		t.Fatalf("precondition: the first confirmation of a direct request to far should make it a suspect: err=%v", err)
	}
	clk.Advance(deadHostGrace) // had this suspect record still been there, the next confirmation for far would have marked it
	if _, err := c.Do(t.Context(), getReq("http://"+hop+"/b")); err == nil || errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("precondition: a request through hop should fail with the connection refused of the last attempt: %v", err)
	}
	if isSuspect(&c.dead, far) {
		t.Fatal("the error carries far's NXDOMAIN but not every attempt of this request was one: far's suspect record should be voided")
	}
	if _, err := c.Do(t.Context(), getReq("http://"+far+"/c")); err == nil || errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("far has only become a suspect again, this request should not fast-fail: %v", err)
	}
	if c.dead.size() != 0 || !isSuspect(&c.dead, far) {
		t.Errorf("the first confirmation after the void is only a new suspect and should not be marked: dead=%d suspect=%v", c.dead.size(), isSuspect(&c.dead, far))
	}
}

// A request to a suspect host retries just as before the change: if one of the three attempts succeeds
// the request succeeds (transient jitter is absorbed), and the host is not marked either.
func TestSuspectHostStillAbsorbsTransientNXDOMAIN(t *testing.T) {
	const host = "sus.example.test"
	var failing atomic.Bool
	failing.Store(true)
	var calls atomic.Int32
	c, _ := newScriptedClient(t, func(h string, n int) error {
		if h == host && failing.Load() {
			// all three attempts of the first request are NXDOMAIN; for later requests the first attempt is NXDOMAIN and the second one is fine
			if calls.Add(1) <= 3 || n%3 == 1 {
				return nxdomain(h)
			}
		}
		return nil
	}, nil)
	clk := simulate(c)

	if _, err := c.Do(t.Context(), getReq("http://"+host+"/a")); err == nil {
		t.Fatal("all three attempts of the first request are NXDOMAIN, it should fail")
	}
	clk.Advance(deadHostGrace)
	resp, err := c.Do(t.Context(), getReq("http://"+host+"/b"))
	if err != nil || resp.Status != 200 {
		t.Fatalf("a request to a suspect host should still absorb transient jitter by retrying: %v", err)
	}
	if c.dead.size() != 0 || isSuspect(&c.dead, host) {
		t.Errorf("the host that was rescued is neither marked nor left as a suspect: dead=%d suspect=%v", c.dead.size(), isSuspect(&c.dead, host))
	}
}

// A normal scan with no dead-domain suspicion pays nothing extra for this: a successful request only
// costs one more atomic read.
func TestHealthyRequestsDoNotTouchSuspectState(t *testing.T) {
	c, _ := newScriptedClient(t, nil, nil)
	for i := 0; i < 20; i++ {
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://h%d.example.test/", i))); err != nil {
			t.Fatal(err)
		}
	}
	if c.dead.sn.Load() != 0 || c.dead.suspectSize() != 0 || c.dead.size() != 0 {
		t.Error("a scan with only successful requests should have no suspect record and no dead domain")
	}
}
