package verify

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A fake browser: it only counts starts and stops, it starts no real process. What is being
// tested is the scheduling logic of the "generation change".
type fakeGens struct {
	mu       sync.Mutex
	started  int
	stopped  int
	attempts int // how many startup attempts there were (including the failed ones)
	failing  bool
	stopWork time.Duration // how long winding up one generation takes, simulating waiting for the process to exit and deleting the directory
	all      []*gen
}

func (f *fakeGens) start(context.Context) (*gen, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attempts++
	if f.failing {
		return nil, errors.New("will not start")
	}
	f.started++
	g := &gen{baseCtx: context.Background(), born: time.Now()}
	g.cleanup = func() {
		time.Sleep(f.stopWork)
		f.mu.Lock()
		f.stopped++
		f.mu.Unlock()
	}
	f.all = append(f.all, g)
	return g, nil
}

func (f *fakeGens) counts() (started, stopped int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started, f.stopped
}

func newTestPool(t *testing.T, afterTabs int64) (*genPool, *fakeGens) {
	t.Helper()
	oldTabs, oldAge, oldCap, oldRetry := recycleAfterTabs, recycleAfterAge, recycleProfileCap, recycleRetryAfter
	recycleAfterTabs, recycleAfterAge, recycleProfileCap, recycleRetryAfter = afterTabs, time.Hour, 1<<40, time.Minute
	t.Cleanup(func() {
		recycleAfterTabs, recycleAfterAge, recycleProfileCap, recycleRetryAfter = oldTabs, oldAge, oldCap, oldRetry
	})
	f := &fakeGens{}
	first, _ := f.start(nil)
	return newGenPool(context.Background(), first, f.start), f
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waited in vain for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Once the threshold number of tabs has been opened a new generation takes over; the old one is
// closed only after its tabs have been finished with and returned.
func TestRecycleAfterTabsStartsNewGenAndStopsOldOnlyWhenDrained(t *testing.T) {
	p, f := newTestPool(t, 3)
	first := p.cur

	var releases []func()
	for i := 0; i < 3; i++ {
		_, rel, err := p.acquire()
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, rel)
	}
	waitFor(t, "a new generation takes over", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.cur != first })

	// There are still 3 in-flight tabs resting on the old generation: it must not be closed.
	time.Sleep(50 * time.Millisecond)
	if _, stopped := f.counts(); stopped != 0 {
		t.Fatalf("the old generation still has in-flight tabs and should not have been closed, %d closed already", stopped)
	}
	// New tabs go to the new generation.
	g, rel, _ := p.acquire()
	if g == first {
		t.Fatal("after the generation change a new tab is still using the old generation")
	}
	rel()

	for _, r := range releases {
		r()
	}
	waitFor(t, "the old generation is closed once all its tabs have been returned", func() bool { _, s := f.counts(); return s == 1 })
	if started, _ := f.counts(); started != 2 {
		t.Errorf("2 generations should have been started in all (the initial one + one recycling), got %d", started)
	}
}

// With no in-flight tabs, the old generation is closed immediately after the change.
func TestRecycleStopsIdleOldGenImmediately(t *testing.T) {
	p, f := newTestPool(t, 1)
	_, rel, _ := p.acquire()
	rel()
	waitFor(t, "the old generation is closed", func() bool { _, s := f.counts(); return s == 1 })
}

// The change will not go through (because memory is short, for instance): the old one goes on
// being used, no error is reported, and it does not try over and over again before the retry
// interval is up.
func TestRecycleFailureKeepsServingAndBacksOff(t *testing.T) {
	p, f := newTestPool(t, 1)
	f.mu.Lock()
	f.failing = true
	f.mu.Unlock()

	clock := time.Now()
	p.now = func() time.Time { return clock }
	var logs atomic.Int32
	p.logf = func(string, ...any) { logs.Add(1) }

	first := p.cur
	for i := 0; i < 5; i++ {
		g, rel, err := p.acquire()
		if err != nil || g != first {
			t.Fatalf("when recycling fails the current generation should go on being used: err=%v", err)
		}
		rel()
	}
	waitFor(t, "one failure is logged", func() bool { return logs.Load() >= 1 })
	time.Sleep(50 * time.Millisecond)
	if logs.Load() != 1 {
		t.Errorf("it should not try over and over again within the retry interval, %d failure log lines", logs.Load())
	}
	f.mu.Lock()
	attempts := f.attempts
	f.mu.Unlock()
	if attempts != 2 { // one for the initial generation + one for the failed recycling; every acquire after that is inside the backoff period and should not try again
		t.Errorf("it should not try to start again within the backoff period, %d startup attempts in all (want 2)", attempts)
	}

	// The retry interval has passed and the browser will start again: this time the change succeeds.
	f.mu.Lock()
	f.failing = false
	f.mu.Unlock()
	clock = clock.Add(2 * time.Minute)
	_, rel, _ := p.acquire()
	rel()
	waitFor(t, "the generation change succeeds after the interval", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.cur != first })
}

// Many tab requests at the same time trigger only one recycling.
func TestRecycleTriggersOnlyOnceUnderConcurrency(t *testing.T) {
	p, f := newTestPool(t, 10)
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, rel, err := p.acquire(); err == nil {
				time.Sleep(time.Millisecond)
				rel()
			}
		}()
	}
	wg.Wait()
	// 200 tabs, threshold 10: several generations will come and go, but each of them changes only once, no generation produces two new ones.
	waitFor(t, "the winding up", func() bool {
		s, st := f.counts()
		p.mu.Lock()
		defer p.mu.Unlock()
		return st == s-1 && len(p.draining) == 0 && !p.recycling
	})
	started, stopped := f.counts()
	if stopped != started-1 {
		t.Errorf("%d generations were started and only 1 should be left in use, %d were closed", started, stopped)
	}
}

// It also changes once the lifetime is up.
func TestRecycleByAge(t *testing.T) {
	p, f := newTestPool(t, 1<<40)
	clock := time.Now()
	p.now = func() time.Time { return clock }
	p.cur.born = clock
	_, rel, _ := p.acquire()
	rel()
	if s, _ := f.counts(); s != 1 {
		t.Fatalf("it should not change before the time is up, %d generations started", s)
	}
	clock = clock.Add(2 * time.Hour)
	_, rel, _ = p.acquire()
	rel()
	waitFor(t, "the generation change once it is over age", func() bool { s, _ := f.counts(); return s == 2 })
}

// It also changes once the temporary directory has grown past the cap: it is measured every
// profileCheckEvery tabs.
func TestRecycleByProfileSize(t *testing.T) {
	p, f := newTestPool(t, 1<<40)
	oldEvery := profileCheckEvery
	profileCheckEvery = 2
	recycleProfileCap = 100
	t.Cleanup(func() { profileCheckEvery = oldEvery })
	p.sizeOf = func(*gen) int64 { return 1000 }

	for i := 0; i < 4; i++ {
		_, rel, _ := p.acquire()
		rel()
		time.Sleep(10 * time.Millisecond)
	}
	waitFor(t, "the generation change once the directory is over the limit", func() bool { s, _ := f.counts(); return s >= 2 })
}

// Closing: every generation (the current one and the ones still winding up) stops at once, and
// no tab can be opened afterwards; it may be closed repeatedly.
func TestCloseStopsEveryGeneration(t *testing.T) {
	p, f := newTestPool(t, 1)
	_, rel, _ := p.acquire() // holds the old generation down, so that it stops in draining
	waitFor(t, "the generation change", func() bool { s, _ := f.counts(); return s == 2 })
	_ = rel

	p.close()
	p.close()
	if _, stopped := f.counts(); stopped != 2 {
		t.Errorf("both generations should stop on close, %d generations were stopped", stopped)
	}
	if _, _, err := p.acquire(); !errors.Is(err, errBrowserClosed) {
		t.Errorf("opening a tab after the close should report errBrowserClosed, got %v", err)
	}
	rel() // returning after the close must cause no trouble (no repeated stop, no panic)
}

// The new browser happens to come up just as the pool is closed (the startup ignores the
// cancellation): close has to wait for the recycling in flight to wind up and stop the
// generation it has just started -- otherwise a browser still pops up after close returns and a
// temporary directory is left behind.
func TestCloseWaitsForAnInFlightRecycleAndStopsItsResult(t *testing.T) {
	oldTabs := recycleAfterTabs
	recycleAfterTabs = 1
	t.Cleanup(func() { recycleAfterTabs = oldTabs })

	f := &fakeGens{}
	first, _ := f.start(nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	p := newGenPool(context.Background(), first, func(c context.Context) (*gen, error) {
		close(entered)
		<-release // simulates a new browser that is very slow to start, and whose startup ignores the cancellation
		return f.start(c)
	})

	_, rel, _ := p.acquire()
	rel()
	<-entered
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(release)
	}()
	p.close() // must wait until the late new generation has come up and been stopped

	if s, st := f.counts(); s != 2 || st != 2 {
		t.Errorf("both generations should already be stopped when close returns: %d generations started, %d stopped", s, st)
	}
}

// The new browser has not come up yet when the pool is closed: the cancellation aborts the
// startup at once, and close does not sit waiting for a startup timeout.
func TestCloseAbortsASlowStartPromptly(t *testing.T) {
	oldTabs := recycleAfterTabs
	recycleAfterTabs = 1
	t.Cleanup(func() { recycleAfterTabs = oldTabs })

	f := &fakeGens{}
	first, _ := f.start(nil)
	entered := make(chan struct{})
	p := newGenPool(context.Background(), first, func(c context.Context) (*gen, error) {
		close(entered)
		<-c.Done() // responds to the cancellation just as a real startup would
		return nil, c.Err()
	})

	_, rel, _ := p.acquire()
	rel()
	<-entered
	done := make(chan struct{})
	go func() { p.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("close should cancel the startup in flight and return at once, but it got stuck")
	}
}

// The default values of the threshold parameters are nailed down: making them smaller would mean
// the browser being changed often even in an ordinary scan.
func TestRecycleDefaultsAreGenerous(t *testing.T) {
	if recycleAfterTabs < 1000 || recycleAfterAge < time.Hour || recycleProfileCap < 256<<20 {
		t.Errorf("the recycling thresholds are too small: tabs=%d age=%v cap=%d", recycleAfterTabs, recycleAfterAge, recycleProfileCap)
	}
}

// While in-flight tabs are still resting on the old generation, returning some of them must not
// stop it; it stops only once the last one has been returned.
func TestReleaseDoesNotStopARetiredGenWhileTabsRemain(t *testing.T) {
	p, f := newTestPool(t, 3)
	var rels []func()
	for i := 0; i < 3; i++ {
		_, rel, _ := p.acquire()
		rels = append(rels, rel)
	}
	waitFor(t, "the generation change", func() bool { s, _ := f.counts(); return s == 2 })

	rels[0]()
	rels[1]()
	time.Sleep(60 * time.Millisecond)
	if _, stopped := f.counts(); stopped != 0 {
		t.Fatalf("there is still 1 in-flight tab, the old generation should not have been stopped, %d stopped already", stopped)
	}
	rels[2]()
	waitFor(t, "it stops only after the last one has been returned", func() bool { _, s := f.counts(); return s == 1 })
}

// Calling the release function repeatedly must cause no trouble: it must not take the in-flight
// count down below zero, and it must not stop a generation that is still busy.
func TestReleaseIsIdempotent(t *testing.T) {
	p, f := newTestPool(t, 2)
	_, r1, _ := p.acquire()
	_, r2, _ := p.acquire() // the 2nd one: triggers the generation change, with both r1 and r2 still in flight on the old generation
	waitFor(t, "the generation change", func() bool { s, _ := f.counts(); return s == 2 })

	r1()
	r1() // returning r1 again: r2 is still in flight on the old generation
	r1()
	time.Sleep(60 * time.Millisecond)
	if _, stopped := f.counts(); stopped != 0 {
		t.Fatalf("repeated returns stopped the old generation while it was still in use (the in-flight count was taken below zero)")
	}
	r2()
	waitFor(t, "the old generation stops only after r2 has been returned", func() bool { _, s := f.counts(); return s == 1 })
}

// Closing has to wait for the background stops already dispatched to finish: when the close
// comes just as the last in-flight tab has been returned and the old generation is still winding
// up (waiting for the process to exit, deleting the temporary directory), both generations must
// have been cleared up by the time it returns.
func TestCloseWaitsForBackgroundStops(t *testing.T) {
	p, f := newTestPool(t, 1)
	f.mu.Lock()
	f.stopWork = 300 * time.Millisecond
	f.mu.Unlock()

	_, rel, _ := p.acquire() // threshold 1: triggers the generation change
	waitFor(t, "the generation change", func() bool { s, _ := f.counts(); return s == 2 })
	rel() // the old generation is empty, the background starts winding it up (it takes 300 ms)

	p.close()
	if s, st := f.counts(); s != 2 || st != 2 {
		t.Errorf("both generations should already be cleared up when close returns: %d generations started, %d cleared up", s, st)
	}
}
