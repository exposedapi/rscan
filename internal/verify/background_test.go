package verify

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsBackgroundMarker(t *testing.T) {
	if isBackground(context.Background()) {
		t.Fatal("a plain context should not carry the background mark")
	}
	ctx := WithBackground(context.Background())
	if !isBackground(ctx) {
		t.Fatal("after WithBackground it should carry the mark")
	}
	// a derived context inherits the mark (payload confirmation goes through the very same ctx)
	child, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if !isBackground(child) {
		t.Fatal("a child context should inherit the background mark")
	}
}

// The zero value imposes no limit: however many lanes are taken, each one succeeds immediately.
func TestLaneGateZeroValueIsUnlimited(t *testing.T) {
	var g laneGate
	var rels []func()
	for i := 0; i < 100; i++ {
		rel, err := g.acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		rels = append(rels, rel)
	}
	if g.running() != 100 {
		t.Fatalf("running=%d", g.running())
	}
	for _, r := range rels {
		r()
	}
	if g.running() != 0 {
		t.Fatalf("running=%d after release", g.running())
	}
}

// When the lanes are full it waits, and as soon as someone releases one the next is let through
// (no polling: the waiter here only sleeps on the channel).
func TestLaneGateBlocksUntilRelease(t *testing.T) {
	var g laneGate
	g.setLimit(2)
	r1, _ := g.acquire(context.Background())
	r2, _ := g.acquire(context.Background())

	got := make(chan func(), 1)
	go func() {
		rel, err := g.acquire(context.Background())
		if err != nil {
			t.Error(err)
			return
		}
		got <- rel
	}()
	select {
	case <-got:
		t.Fatal("the lanes are full, the third should not be let through")
	case <-time.After(80 * time.Millisecond):
	}
	r1()
	select {
	case rel := <-got:
		rel()
	case <-time.After(3 * time.Second):
		t.Fatal("the waiter was not woken after the release")
	}
	r2()
	// calling the release function twice must not drive the count negative
	r2()
	if g.running() != 0 {
		t.Fatalf("running=%d", g.running())
	}
}

func TestLaneGateContextCancelWhileWaiting(t *testing.T) {
	var g laneGate
	g.setLimit(1)
	rel, _ := g.acquire(context.Background())
	defer rel()

	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := g.acquire(ctx)
		errc <- err
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("should return the cancellation error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the waiter did not exit after the cancellation")
	}
	if g.running() != 1 {
		t.Fatalf("a cancelled waiter should not hold a lane: running=%d", g.running())
	}
}

// When the crawl ends the cap is lifted (setLimit(0)): everyone queued is let through at once.
func TestLaneGateLiftingLimitWakesEveryone(t *testing.T) {
	var g laneGate
	g.setLimit(1)
	rel, _ := g.acquire(context.Background())
	defer rel()

	const n = 6
	var wg sync.WaitGroup
	var passed atomic.Int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := g.acquire(context.Background())
			if err == nil {
				passed.Add(1)
				defer r()
				time.Sleep(20 * time.Millisecond)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	if passed.Load() != 0 {
		t.Fatalf("nobody should get through while the cap is not lifted: %d", passed.Load())
	}
	g.setLimit(0)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("not everyone queued got through after the cap was lifted")
	}
	if passed.Load() != n {
		t.Fatalf("passed=%d", passed.Load())
	}
}

// Stress: many goroutines grab 3 lanes over and over, and at any one moment never more than 3 are
// in the lanes.
func TestLaneGateNeverExceedsLimit(t *testing.T) {
	var g laneGate
	const limit = 3
	g.setLimit(limit)
	var cur, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				rel, err := g.acquire(context.Background())
				if err != nil {
					t.Error(err)
					return
				}
				c := cur.Add(1)
				for {
					p := peak.Load()
					if c <= p || peak.CompareAndSwap(p, c) {
						break
					}
				}
				time.Sleep(50 * time.Microsecond)
				cur.Add(-1)
				rel()
			}
		}()
	}
	wg.Wait()
	if peak.Load() > limit {
		t.Fatalf("peak %d exceeds the lane count %d", peak.Load(), limit)
	}
	if g.running() != 0 {
		t.Fatalf("running=%d", g.running())
	}
}

// Browser.visit's gate order: when the lanes are full a background page load is stuck on the lane
// (it never touches the tab pool), and a plain page load is unaffected.
func TestBrowserVisitBackgroundWaitsForLaneAndPlainDoesNot(t *testing.T) {
	p, _ := newTestPool(t, 1000)
	p.close() // once closed newTab returns errBrowserClosed at once, so what is tested is only the gate ahead of visit
	b := &Browser{sem: make(chan struct{}, 2), pool: p}
	b.SetBackgroundLanes(1)
	hold, err := b.lanes.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// A plain page load: it only fails once it reaches newTab, and is unaffected by the lanes.
	if _, err := b.Visit(context.Background(), "http://x.test/", ""); !errors.Is(err, errBrowserClosed) {
		t.Fatalf("a plain page load should not be held up by the lanes: %v", err)
	}

	// A background page load: while the lane is held it waits.
	errc := make(chan error, 1)
	go func() {
		_, err := b.Visit(WithBackground(context.Background()), "http://x.test/", "")
		errc <- err
	}()
	select {
	case err := <-errc:
		t.Fatalf("the lane is held, the background page load should not return: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	hold()
	select {
	case err := <-errc:
		if !errors.Is(err, errBrowserClosed) {
			t.Fatalf("after being let through it should reach newTab: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the background page load did not continue after the lane was released")
	}
	if b.lanes.running() != 0 {
		t.Fatalf("the lane should be released once the page load ends: %d", b.lanes.running())
	}
	// a ctx timeout while the lanes are full must be able to exit
	hold, _ = b.lanes.acquire(context.Background())
	defer hold()
	ctx, cancel := context.WithTimeout(WithBackground(context.Background()), 60*time.Millisecond)
	defer cancel()
	if _, err := b.Visit(ctx, "http://x.test/", ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a timeout while waiting for a lane should return the ctx error: %v", err)
	}
}

// After recycling produces a new generation onNewGen is called, and by the time it is called the
// new generation is already the current one.
func TestGenPoolCallsOnNewGenAfterSwitch(t *testing.T) {
	p, _ := newTestPool(t, 2)
	var mu sync.Mutex
	var seen []*gen
	curAtCall := make(chan bool, 4)
	p.onNewGen = func(g *gen) {
		mu.Lock()
		seen = append(seen, g)
		mu.Unlock()
		p.mu.Lock()
		curAtCall <- (p.cur == g)
		p.mu.Unlock()
	}
	for i := 0; i < 2; i++ {
		_, rel, err := p.acquire()
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
	select {
	case ok := <-curAtCall:
		if !ok {
			t.Fatal("by the time onNewGen is called the new generation should already be the current one")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("onNewGen was not called")
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("should call back exactly once: %d", n)
	}
	if got := len(p.allGens()); got < 1 {
		t.Fatalf("allGens=%d", got)
	}
	p.close()
}

// The background context: creation fails while the browser is not ready (a fake generation here)
// and the failure is remembered; after release no new one may be created.
func TestBackgroundContextFailureIsRememberedAndReleaseBlocksNewOnes(t *testing.T) {
	g := &gen{baseCtx: context.Background()}
	_, err := g.backgroundContextID()
	if !IsNoBackgroundContext(err) {
		t.Fatalf("should be errNoBackgroundContext: %v", err)
	}
	_, err2 := g.backgroundContextID()
	if err2 == nil || err2.Error() != err.Error() {
		t.Fatalf("the failure should be remembered: %v vs %v", err2, err)
	}
	g2 := &gen{baseCtx: context.Background()}
	g2.releaseBackgroundContext() // does not panic even though none was ever created
	if _, err := g2.backgroundContextID(); !IsNoBackgroundContext(err) {
		t.Fatalf("no new one may be created after release: %v", err)
	}
	if g2.hasBackgroundContext() {
		t.Fatal("should not hold a context")
	}
}
