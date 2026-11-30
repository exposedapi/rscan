package httpx

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// When the resolver drops packets, a DNS timeout / a temporary DNS failure counts as "the evidence
// broke off" (R5G).
//
// Background: R5F used to treat them as neutral (neither confirming nor voiding the suspect record), so
// that "a dead host hiding behind a resolver that drops packets" could be marked too and enjoy the
// speed-up. The R5F review proved this swap makes things worse: during a fake NXDOMAIN outage lasting
// about 3.2 seconds or more, if the resolver drops packets at the same time (Windows' WSATRY_AGAIN
// counts as a DNS error), the clean NXDOMAINs sandwiched inside the outage get strung into one run,
// cross the grace period and mark the host, and the queue being drained in a closed loop is wiped out
// within microseconds -- losing more than BASE and also more than before the change (24 of the 36 rows
// of the grid are below BASE; e.g. eight worker goroutines, a 3.5 second outage, p = 0.9, success count
// BEFORE 260 | BASE 260 | R5F 0). A genuinely dead host and "a fake outage on a resolver that drops
// packets" look exactly the same until the outage ends, and a local signal cannot tell them apart, so
// this is handled on a "better not to mark" basis: back to BASE's terms -- any request result that is
// not "every attempt is a clean NXDOMAIN" (including a DNS timeout or a temporary failure) voids the
// suspect record, and the grace period is counted again from scratch.
//
// The stated cost (already recorded in the comments in client.go): a dead host hiding behind a resolver
// that drops packets is not marked, every request pays the full three attempts as before, and the cost
// equals before the change (it is never worse), but there is no speed-up. With a clean resolver
// (p = 1) everything is as it was: it is marked and there is a speed-up.
//
// The fixture: an injected clock plus a "baton" scheduler (batonSched), which makes several worker
// goroutines alternate deterministically in virtual time -- no real waiting, unaffected by machine
// load, and on the same terms as the review's fixture under a real clock (a failing request that pays
// the full three attempts moves the clock 0.6 seconds, a fast failure moves it 0 seconds, and a DNS
// timeout itself costs no time).

func temporaryDNSErr(host string) error {
	return &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
}

// The random numbers for "every attempt" in the script: a linear congruential generator with a fixed
// seed (only the goroutine holding the baton uses it at any one moment, so no lock is needed).
// The seed first goes through a splitmix64 mix: adjacent small seeds fed straight into the linear
// congruential generator give almost identical first few numbers (measured: the first dozen or so
// draws of three seeds come out with the same sign), and the "three seeds" of the grid would then
// become one and the same seed.
type lossyDraw struct{ state uint64 }

func newLossyDraw(seed uint64) *lossyDraw {
	z := seed + 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return &lossyDraw{state: z ^ (z >> 31)}
}

func (l *lossyDraw) next() float64 {
	l.state = l.state*6364136223846793005 + 1442695040888963407
	return float64(l.state>>11) / float64(uint64(1)<<53)
}

// batonSched is a deterministic cooperative scheduler: only the goroutine holding the "baton" runs at
// any one moment, and when it calls sleep (the backoff) it queues itself by its wake time and hands the
// baton to whichever wakes earliest (moving the clock to that moment); a goroutine also hands the baton
// over when it finishes. The interleaving of W goroutines therefore depends only on virtual time, not
// on the operating system's scheduling.
type batonSched struct {
	mu  sync.Mutex
	clk *fakeClock
	q   batonQueue
	seq int
}

type batonWaiter struct {
	wake time.Time
	seq  int
	ch   chan struct{}
}

type batonQueue []*batonWaiter

func (q batonQueue) Len() int { return len(q) }
func (q batonQueue) Less(i, j int) bool {
	if q[i].wake.Equal(q[j].wake) {
		return q[i].seq < q[j].seq
	}
	return q[i].wake.Before(q[j].wake)
}
func (q batonQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *batonQueue) Push(x any)   { *q = append(*q, x.(*batonWaiter)) }
func (q *batonQueue) Pop() any {
	old := *q
	w := old[len(old)-1]
	*q = old[:len(old)-1]
	return w
}

func (s *batonSched) enqueueLocked(wake time.Time) *batonWaiter {
	s.seq++
	w := &batonWaiter{wake: wake, seq: s.seq, ch: make(chan struct{}, 1)}
	heap.Push(&s.q, w)
	return w
}

// handOffLocked hands the baton to the goroutine that wakes earliest and moves the clock to the moment
// it wakes (the clock only moves forward).
func (s *batonSched) handOffLocked() {
	if s.q.Len() == 0 {
		return
	}
	w := heap.Pop(&s.q).(*batonWaiter)
	if d := w.wake.Sub(s.clk.Now()); d > 0 {
		s.clk.Advance(d)
	}
	w.ch <- struct{}{}
}

// sleep is the backoff stand-in injected into Client.
func (s *batonSched) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	w := s.enqueueLocked(s.clk.Now().Add(d))
	s.handOffLocked()
	s.mu.Unlock()
	<-w.ch
	return ctx.Err()
}

// lossyOutageRun is the review's "closed-loop draining + a fake NXDOMAIN outage on a resolver that
// drops packets" fixture (the deterministic version): workers worker goroutines take n URLs from a
// shared queue and request them one by one against a non-target host that has never answered; the
// outage is counted from the first contact (0 on the clock), during it every attempt gets a clean
// NXDOMAIN with probability p and a DNS timeout otherwise (a temporary DNS failure when temporary is
// true); after that the host recovers.
// When authoritative is true the host is registered as a scan target -- a target never enters the
// dead-domain list, so the behaviour is exactly BEFORE (nothing is remembered, every request pays the
// full three attempts), which is used to give BEFORE's numbers on the same script. Returns the success
// count, the real attempt count and whether any host ended up marked.
func lossyOutageRun(t *testing.T, workers int, p float64, seed uint64, outage time.Duration, n int, temporary, authoritative bool) (ok, calls int, marked bool) {
	t.Helper()
	const host = "other.example.test"
	var clk *fakeClock
	var start time.Time
	draw := newLossyDraw(seed)
	c, rt := newScriptedClient(t, func(h string, k int) error {
		if h == host && clk.Now().Sub(start) < outage {
			if draw.next() < p {
				return nxdomain(h)
			}
			if temporary {
				return temporaryDNSErr(h)
			}
			return timeoutDNSErr(h)
		}
		return nil
	}, func(cfg *config.Config) {
		if authoritative {
			cfg.Targets = append(cfg.Targets, "http://"+host+"/")
		}
	})
	clk = newFakeClock()
	start = clk.Now()
	c.dead.now = clk.Now
	sched := &batonSched{clk: clk}
	c.sleep = sched.sleep

	next, okc := 0, 0 // only the goroutine holding the baton touches these
	var wg sync.WaitGroup
	sched.mu.Lock()
	for i := 0; i < workers; i++ {
		w := sched.enqueueLocked(start)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-w.ch
			for next < n {
				j := next
				next++
				resp, err := c.Do(context.Background(), getReq(fmt.Sprintf("http://%s/q%d", host, j)))
				if err == nil && resp.Status == 200 {
					okc++
				}
			}
			sched.mu.Lock()
			sched.handOffLocked()
			sched.mu.Unlock()
		}()
	}
	sched.handOffLocked()
	sched.mu.Unlock()
	wg.Wait()
	return okc, rt.totalCalls(), c.dead.size() > 0
}

// A fixture self-check: with one worker goroutine and BEFORE's terms (a target host is never marked
// dead), the success count and the attempt count of an outage equal beforeClosedLoop's closed form item
// for item (with a single goroutine the baton scheduler degenerates into sequential execution, and the
// clock moves exactly as it does with simulate); running the same script twice must give the same
// result (determinism).
func TestLossyOutageFixtureMatchesTheClosedFormBefore(t *testing.T) {
	const n = 300
	for _, outage := range []time.Duration{time.Second, 2 * time.Second, 5 * time.Second} {
		ok, calls, marked := lossyOutageRun(t, 1, 1.0, 1, outage, n, false, true)
		wantOK, wantCalls := beforeClosedLoop(outage, n)
		if ok != wantOK || calls != wantCalls || marked {
			t.Errorf("outage %v: the fixture's BEFORE should be identical to the closed form: ok %d/%d attempts %d/%d marked=%v", outage, ok, wantOK, calls, wantCalls, marked)
		}
	}
	a1, c1, _ := lossyOutageRun(t, 8, 0.7, 3, 5*time.Second, n, false, false)
	a2, c2, _ := lossyOutageRun(t, 8, 0.7, 3, 5*time.Second, n, false, false)
	if a1 != a2 || c1 != c2 {
		t.Errorf("the fixture must be deterministic: %d/%d and %d/%d", a1, c1, a2, c2)
	}
}

// The R5F review's grid (an outage of 3.2-10 seconds, p = 0.9 / 0.7 / 0.5, eight worker goroutines,
// three seeds, 300 URLs): when a DNS timeout is treated as neutral, the success count of these rows is
// 0 or far below BEFORE (e.g. 3.5 seconds, p = 0.9: BEFORE 260, R5F 0).
// After the revert (BASE's terms) the success count and the attempt count of every row are on par with
// BEFORE: a timeout from another goroutine almost always interrupts the run of clean confirmations.
// That is what this test guards, and it is where the mutation "a DNS timeout is neutral" would make it
// fail. A DNS timeout and a temporary DNS failure are each run once.
func TestLossyOutageGridWithEightWorkersNeverBelowBefore(t *testing.T) {
	const n = 300
	for _, o := range []float64{3.2, 3.5, 4, 5, 10} {
		outage := time.Duration(o * float64(time.Second))
		for _, p := range []float64{0.9, 0.7, 0.5} {
			for _, temporary := range []bool{false, true} {
				for seed := uint64(1); seed <= 3; seed++ {
					ok, calls, marked := lossyOutageRun(t, 8, p, seed, outage, n, temporary, false)
					bok, bcalls, _ := lossyOutageRun(t, 8, p, seed, outage, n, temporary, true)
					if ok < bok || calls > bcalls || marked {
						t.Errorf("eight goroutines outage %.1fs p=%.1f temporary failure=%v seed %d: must not be worse than BEFORE: successes %d/%d attempts %d/%d marked=%v",
							o, p, temporary, seed, ok, bok, calls, bcalls, marked)
					}
				}
			}
		}
	}
}

// The same grid with one worker goroutine. The attempt count must not exceed BEFORE on any row; the
// success count of the p = 0.5 rows is not below BEFORE (the probability of assembling a whole run of
// clean confirmations back to back is negligible).
// Some of the rows with a high p are below BEFORE -- this is a known, stated residual risk and is not
// brought in by this revert: it is exactly the residual risk the grace period design has anyway (with a
// clean resolver, p = 1, an outage longer than about 3.2 seconds already loses the whole queue when a
// single worker goroutine drains it in a closed loop, see deadHostGrace), and a resolver that drops
// packets only makes it happen with some probability; after the revert it is identical to BASE item for
// item (checked row by row during the implementation). The grid with eight goroutines does not have
// this problem (the previous test).
func TestLossyOutageGridWithOneWorker(t *testing.T) {
	const n = 300
	below, rows := 0, 0
	for _, o := range []float64{3.2, 3.5, 4, 5, 10} {
		outage := time.Duration(o * float64(time.Second))
		for _, p := range []float64{0.9, 0.7, 0.5} {
			for seed := uint64(1); seed <= 3; seed++ {
				ok, calls, _ := lossyOutageRun(t, 1, p, seed, outage, n, false, false)
				bok, bcalls, _ := lossyOutageRun(t, 1, p, seed, outage, n, false, true)
				rows++
				t.Logf("W1 outage %.1fs p=%.1f seed %d: successes %d (BEFORE %d) attempts %d (BEFORE %d)", o, p, seed, ok, bok, calls, bcalls)
				if calls > bcalls {
					t.Errorf("W1 outage %.1fs p=%.1f seed %d: the attempt count must not exceed BEFORE: %d/%d", o, p, seed, calls, bcalls)
				}
				if ok < bok {
					below++
					if p <= 0.5 {
						t.Errorf("W1 outage %.1fs p=%.1f seed %d: p<=0.5 should not be below BEFORE: successes %d/%d", o, p, seed, ok, bok)
					}
				}
			}
		}
	}
	t.Logf("the W1 grid has %d rows, %d of them with a success count below BEFORE (a known residual risk, the same as BASE)", rows, below)
}

// Control: a short fake NXDOMAIN outage (inside the range the grace period covers, <= 3 seconds) while
// the resolver is dropping packets at the same time, with one worker goroutine draining a closed loop,
// equals BEFORE item for item -- the success count and the real attempt count are both the same, and
// the host is not marked.
func TestShortLossyOutageStaysLikeBefore(t *testing.T) {
	const n = 300
	for _, outage := range []time.Duration{time.Second, 2 * time.Second, 3 * time.Second} {
		for _, p := range []float64{1.0, 0.9, 0.7} {
			for seed := uint64(1); seed <= 3; seed++ {
				ok, calls, marked := lossyOutageRun(t, 1, p, seed, outage, n, false, false)
				wantOK, wantCalls, _ := lossyOutageRun(t, 1, p, seed, outage, n, false, true)
				if ok != wantOK || calls != wantCalls || marked {
					t.Errorf("outage %v p=%.1f seed %d: should equal BEFORE item for item (ok %d/%d, attempts %d/%d) and should not be marked (marked=%v)",
						outage, p, seed, ok, wantOK, calls, wantCalls, marked)
				}
			}
		}
	}
}

// lossyDeadRun is the "a genuinely dead host behind a resolver that drops packets" fixture (the
// deterministic version): one worker goroutine gets one request every 5 milliseconds on the clock, n of
// them in total against a permanently dead host; every attempt gets a clean NXDOMAIN with probability p
// and a DNS timeout otherwise. When authoritative is true the host is registered as a target (BEFORE).
func lossyDeadRun(t *testing.T, p float64, seed uint64, n int, authoritative bool) (calls int, sent int64, elapsed time.Duration, dead int) {
	t.Helper()
	const host = "gone.example.test"
	const tick = 5 * time.Millisecond
	draw := newLossyDraw(seed)
	c, rt := newScriptedClient(t, func(h string, k int) error {
		if draw.next() < p {
			return nxdomain(h)
		}
		return timeoutDNSErr(h)
	}, func(cfg *config.Config) {
		if authoritative {
			cfg.Targets = append(cfg.Targets, "http://"+host+"/")
		}
	})
	clk := simulate(c)
	start := clk.Now()
	for i := 0; i < n; i++ {
		clk.Advance(tick)
		_, _ = c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/q%d", host, i)))
	}
	return rt.totalCalls(), c.Sent(), clk.Now().Sub(start), c.dead.size()
}

// The stated trade-off (R5G): when a dead host hides behind a resolver that drops packets, this host is
// not marked or is very hard to mark, the cost equals BEFORE (every request pays the full three
// attempts), and it is never more expensive than BEFORE -- the attempt count, Sent and the time spent
// on the clock all stay within BEFORE. With a clean resolver (p = 1) it is still marked and there is a
// speed-up (the control).
// Rows with not a single clean NXDOMAIN (p = 0) and rows with heavy packet loss (p = 0.5, 0.3) cannot
// assemble a whole run of clean confirmations, so they are exactly equal to BEFORE.
// This is the cost of reverting R5F's "a DNS timeout is neutral": R5F could make a dead host at p = 0.9
// cost only about a fifth of BEFORE, but the same change made a fake outage on a resolver that drops
// packets more dangerous.
func TestLossyResolverDeadHostCostsAtMostWhatBeforeCosts(t *testing.T) {
	const n = 200
	rows := []struct {
		p       float64
		exact   bool // not marked, equal to BEFORE item for item
		speedup bool // marked, attempt count <= 120 (BEFORE is 600)
	}{
		{1.0, false, true}, {0.97, false, false}, {0.9, false, false}, {0.7, false, false},
		{0.5, true, false}, {0.3, true, false}, {0.0, true, false},
	}
	for _, row := range rows {
		for seed := uint64(1); seed <= 5; seed++ {
			calls, sent, el, dead := lossyDeadRun(t, row.p, seed, n, false)
			bCalls, bSent, bEl, _ := lossyDeadRun(t, row.p, seed, n, true)
			if bCalls != 3*n {
				t.Fatalf("test precondition not met: BEFORE should be three attempts per request = %d, got %d", 3*n, bCalls)
			}
			t.Logf("p=%.2f seed %d: attempts %d (BEFORE %d), Sent %d (BEFORE %d), %.1fs on the clock (BEFORE %.1fs), list %d",
				row.p, seed, calls, bCalls, sent, bSent, el.Seconds(), bEl.Seconds(), dead)
			if calls > bCalls || sent > bSent || el > bEl {
				t.Errorf("p=%.2f seed %d: must not be worse than BEFORE: attempts %d/%d Sent %d/%d time taken %v/%v", row.p, seed, calls, bCalls, sent, bSent, el, bEl)
			}
			if row.exact && (calls != bCalls || sent != bSent || dead != 0) {
				t.Errorf("p=%.2f seed %d: should not be marked and should equal BEFORE item for item: attempts %d/%d Sent %d/%d list %d", row.p, seed, calls, bCalls, sent, bSent, dead)
			}
			if row.speedup && (calls > 120 || dead == 0) {
				t.Errorf("p=%.2f seed %d: on a clean resolver a dead host should be marked and get a speed-up: attempts %d list %d", row.p, seed, calls, dead)
			}
		}
	}
}

// Pins down treating a DNS timeout / a temporary DNS failure as "the evidence broke off" (R5G): the
// suspect record is voided after a request like that, and the grace period is counted again from
// scratch.
// Even if the previous confirmation has already crossed the grace period, a full clean NXDOMAIN
// confirmation immediately after it only makes the host a suspect again and cannot mark it right away;
// only one more clean confirmation another grace period later marks it.
// Every shape of "unclean" request has to be covered: all timeouts / temporary failures, NXDOMAINs with
// a timeout sandwiched in (the last one being a timeout), connection refused first and then a timeout
// (the last one being a DNS-layer error, the shape the review's mutation "only look at the last
// attempt" corresponds to), a timeout first and then connection refused, and connection refused (the
// control).
func TestDNSTimeoutOrTemporaryFailureClearsTheSuspect(t *testing.T) {
	const host = "sus.example.test"
	const (
		modeNX = iota
		modeTimeout
		modeTemporary
		modeNXNXTimeout
		modeRefusedNXTimeout
		modeNXTimeoutRefused
		modeRefused
	)
	cases := []struct {
		name string
		mode int32
	}{
		{"DNS timeout", modeTimeout},
		{"DNS temporary failure", modeTemporary},
		{"NX NX timeout", modeNXNXTimeout},
		{"connection refused NX timeout (the last one is a DNS-layer error)", modeRefusedNXTimeout},
		{"NX timeout connection refused", modeNXTimeoutRefused},
		{"connection refused (control)", modeRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mode atomic.Int32
			var k atomic.Int32
			c, _ := newScriptedClient(t, func(h string, n int) error {
				if h != host {
					return nil
				}
				switch mode.Load() {
				case modeNX:
					return nxdomain(h)
				case modeTimeout:
					return timeoutDNSErr(h)
				case modeTemporary:
					return temporaryDNSErr(h)
				case modeNXNXTimeout:
					if k.Add(1)%3 == 0 {
						return timeoutDNSErr(h)
					}
					return nxdomain(h)
				case modeRefusedNXTimeout:
					switch k.Add(1) % 3 {
					case 1:
						return refusedErr()
					case 2:
						return nxdomain(h)
					}
					return timeoutDNSErr(h)
				case modeNXTimeoutRefused:
					switch k.Add(1) % 3 {
					case 1:
						return nxdomain(h)
					case 2:
						return timeoutDNSErr(h)
					}
					return refusedErr()
				default:
					return refusedErr()
				}
			}, nil)
			clk := simulate(c)
			do := func() error {
				_, err := c.Do(t.Context(), getReq("http://"+host+"/x"))
				return err
			}

			mode.Store(modeNX)
			if err := do(); err == nil || !isSuspect(&c.dead, host) {
				t.Fatalf("the first confirmation should make it a suspect: %v", err)
			}
			clk.Advance(deadHostGrace) // had the original suspect record still stood, the next clean confirmation would have marked it

			mode.Store(tc.mode)
			k.Store(0)
			if err := do(); err == nil || errors.Is(err, ErrHostUnresolvable) {
				t.Fatalf("this request should fail with a real transport error: %v", err)
			}
			if isSuspect(&c.dead, host) || c.dead.sn.Load() != 0 {
				t.Fatalf("after a request that is not \"every attempt is a clean NXDOMAIN\" the suspect record should be voided: suspect=%v sn=%d", isSuspect(&c.dead, host), c.dead.sn.Load())
			}
			if c.dead.size() != 0 {
				t.Fatal("a request like this should not mark the host by itself")
			}

			// the grace period is counted again from scratch: a clean confirmation a grace period later only makes it a suspect again
			clk.Advance(deadHostGrace)
			mode.Store(modeNX)
			if err := do(); err == nil || errors.Is(err, ErrHostUnresolvable) || c.dead.has(host) || !isSuspect(&c.dead, host) {
				t.Fatalf("the first clean confirmation after the suspicion was voided should only make it a suspect again: err=%v dead=%v suspect=%v", err, c.dead.has(host), isSuspect(&c.dead, host))
			}
			// only one more clean confirmation another grace period later marks it
			clk.Advance(deadHostGrace)
			if err := do(); err == nil || !c.dead.has(host) {
				t.Fatalf("a clean confirmation another grace period later should mark it: err=%v dead=%v", err, c.dead.has(host))
			}
		})
	}
}
