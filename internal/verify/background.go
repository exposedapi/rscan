package verify

import (
	"context"
	"sync"
)

// The background page load mark and the "lane gate".
//
// Parallel DOM mode wants DOM detection to start before the crawl has finished, but browser tabs
// are the one pool (Browser.sem) shared by crawl rendering, DOM detection and payload
// confirmation. Without a constraint DOM grabs every tab and the crawl is slowed down.
// How it is done: a page load carrying the background mark passes the "lane gate" before it takes
// sem -- at most K background page loads are queued or running at any one moment, the rest wait
// outside the lanes, which guarantees crawl rendering always has a share of pool-K tabs.
// Page loads without the mark (the crawl, the default flow's DOM stage) do not go through the lane
// gate at all, and behave exactly as they did before.

type bgKey struct{}

// WithBackground returns a context carrying the "background page load" mark. The mark is inherited
// by every browser page load derived from this context (payload confirmation included), and it
// decides two things: the page load must pass the lane gate first, and the tab is opened in a
// separate browser context (see bgcontext.go).
func WithBackground(ctx context.Context) context.Context {
	return context.WithValue(ctx, bgKey{}, true)
}

// IsBackground reports whether ctx carries the background mark (the fake browser in the tests uses
// it to count the concurrency of background page loads).
func IsBackground(ctx context.Context) bool { return isBackground(ctx) }

// isBackground reports whether ctx carries the background mark.
func isBackground(ctx context.Context) bool {
	v, _ := ctx.Value(bgKey{}).(bool)
	return v
}

// laneGate limits how many background page loads are in the lanes at once. The zero value is
// usable: limit <= 0 means no limit.
//
// Waiting does not rely on polling: every release and every change of the cap closes the current
// broadcast channel to wake every waiter, and they then go back and check again.
type laneGate struct {
	mu    sync.Mutex
	limit int
	run   int
	ch    chan struct{} // only created when there are waiters; closed and cleared on release / cap change
}

// acquire takes one lane and returns the release function. When the lanes are full it waits until a
// slot frees up, the cap is lifted, or ctx is cancelled.
func (g *laneGate) acquire(ctx context.Context) (func(), error) {
	for {
		g.mu.Lock()
		if g.limit <= 0 || g.run < g.limit {
			g.run++
			g.mu.Unlock()
			return sync.OnceFunc(g.release), nil
		}
		if g.ch == nil {
			g.ch = make(chan struct{})
		}
		ch := g.ch
		g.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (g *laneGate) release() {
	g.mu.Lock()
	g.run--
	g.wakeLocked()
	g.mu.Unlock()
}

// setLimit changes the lane cap (n <= 0 means no limit) and wakes every waiter to judge again.
func (g *laneGate) setLimit(n int) {
	g.mu.Lock()
	if n < 0 {
		n = 0
	}
	g.limit = n
	g.wakeLocked()
	g.mu.Unlock()
}

func (g *laneGate) wakeLocked() {
	if g.ch != nil {
		close(g.ch)
		g.ch = nil
	}
}

// running returns how many background page loads currently hold a lane (for tests and statistics).
func (g *laneGate) running() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.run
}

// SetBackgroundLanes sets how many lanes page loads carrying the background mark may occupy at
// once; n <= 0 removes the limit.
func (b *Browser) SetBackgroundLanes(n int) { b.lanes.setLimit(n) }
