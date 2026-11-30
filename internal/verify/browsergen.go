package verify

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
)

// The conditions that trigger browser recycling.
//
// One big scan can run for a dozen hours or more, and throughout that time the same browser
// process stays alive: its disk cache and code cache only grow and never shrink (measured at
// about 0.2 GB an hour; one scan that ran for 13 hours reached a 1.95 GB temporary directory),
// and the memory of the process itself grows along with them. Tabs are opened fresh for each
// visit and closed as soon as they are done, and the login cookies and request headers from the
// configuration are set again on every visit (see authTasks), so changing the browser does not
// affect them. What is lost is what one generation of browser kept across its tabs: cookies set
// by the server while other hosts were being visited (a WAF's, for instance), the cache and
// localStorage -- after a generation change those are only there again the next time that host
// is visited. The thresholds are set very wide precisely so that this only happens in scans that
// really do run for a long time.
//
// The thresholds are set very wide: a scan of ordinary size never triggers one even once, only a
// really long-running one changes generation.
// Variables rather than constants: the tests turn them down.
var (
	// recycleAfterTabs is how many tabs one generation of browser opens at most.
	recycleAfterTabs int64 = 2500
	// recycleAfterAge is how long one generation of browser lives at most.
	recycleAfterAge = 3 * time.Hour
	// recycleProfileCap is how large the temporary user directory has to grow before a change.
	recycleProfileCap int64 = 768 << 20
	// profileCheckEvery is how many tabs are opened between measurements of the temporary directory's size (measuring a directory means traversing files, so it cannot be done too often).
	profileCheckEvery int64 = 250
	// recycleRetryAfter is how long to wait before trying again after changing the browser failed (because the system is short of memory and it will not start, for instance).
	recycleRetryAfter = 5 * time.Minute
)

var errBrowserClosed = errors.New("the browser is closed")

// gen is one "generation" of browser: one browser process tree, plus the temporary user
// directory that belongs to it alone.
//
// On recycling, newly opened tabs go to the new generation, and the old generation is not closed
// until its in-flight tabs have all finished -- so that no visit under way is ever cut off half
// way, and no new visit has to wait for the old browser to wind up.
type gen struct {
	baseCtx context.Context
	born    time.Time
	dir     string // the temporary user directory, used for measuring the size; empty means do not measure
	pid     int    // the browser's main process id; 0 means unknown

	tabs     atomic.Int64 // how many tabs this generation has opened so far
	oversize atomic.Bool  // the temporary directory has already gone past recycleProfileCap

	// The two fields below are protected by genPool.mu.
	inflight int
	retired  bool

	stopOnce sync.Once
	kill     func() // cancels the context, so that the browser process exits
	cleanup  func() // waits for the process to exit and deletes the temporary directory

	// The browser context dedicated to background visits (used by parallel DOM, see bgcontext.go), protected by bgMu.
	bgMu     sync.Mutex
	bgID     cdp.BrowserContextID
	bgErr    error
	bgClosed bool

	// The state of the default context -> background context cookie sync (bgcookies.go), protected by ckMu.
	ckMu    sync.Mutex
	ck      cookieSync
	ckDef   []*network.Cookie
	ckDefAt time.Time
}

// stop ends this generation: the browser is killed first, then the temporary directory is
// cleared up. It may be called repeatedly.
func (g *gen) stop() {
	g.stopOnce.Do(func() {
		if g.kill != nil {
			g.kill()
		}
		if g.cleanup != nil {
			g.cleanup()
		}
	})
}

// genPool manages "the current generation" and "the few old generations that are winding up".
type genPool struct {
	// ctx is the context used to start a new generation of browser: it is cancelled on close, a startup in flight is aborted with it, and there is no waiting around.
	ctx    context.Context
	cancel context.CancelFunc
	start  func(ctx context.Context) (*gen, error)
	sizeOf func(g *gen) int64 // measures the size of the temporary directory; when nil there is no recycling by size
	logf   func(format string, args ...any)
	now    func() time.Time
	// onNewGen is called once recycling has produced a new generation and made it the current one (p.mu is not held); it may be nil.
	// Parallel DOM's "lower the browser's priority" relies on it to apply the restriction to the new process tree.
	onNewGen func(g *gen)

	mu        sync.Mutex
	cur       *gen
	draining  map[*gen]struct{}
	closed    bool
	recycling bool
	retryAt   time.Time
	recycles  sync.WaitGroup // recycling in flight; close has to wait for it to wind up, so that no new browser pops up after the close
	stops     sync.WaitGroup // background stops already dispatched and not yet finished; close has to wait for these too, so that no temporary directory is still undeleted when it returns
}

func newGenPool(parent context.Context, first *gen, start func(context.Context) (*gen, error)) *genPool {
	ctx, cancel := context.WithCancel(parent)
	return &genPool{
		ctx:      ctx,
		cancel:   cancel,
		start:    start,
		cur:      first,
		draining: map[*gen]struct{}{},
		now:      time.Now,
		logf:     func(string, ...any) {},
	}
}

// acquire takes the current generation to open a tab on, and returns the release to call when
// the tab is done with.
//
// When a change is due, the change happens in the background (without blocking this visit): this
// visit uses the old one as before, and the switch only happens once the new one is up.
func (p *genPool) acquire() (*gen, func(), error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, errBrowserClosed
	}
	g := p.cur
	g.inflight++
	n := g.tabs.Add(1)
	spawn := false
	if !p.recycling && !p.now().Before(p.retryAt) && p.due(g, n) {
		p.recycling = true
		p.recycles.Add(1)
		spawn = true
	}
	p.mu.Unlock()

	if spawn {
		go p.recycle(g)
	}
	if p.sizeOf != nil && profileCheckEvery > 0 && n%profileCheckEvery == 0 {
		go func() {
			if p.sizeOf(g) >= recycleProfileCap {
				g.oversize.Store(true)
			}
		}()
	}
	// A return counts only once: calling it repeatedly (both wind-up paths calling it, for instance) must not take the in-flight count down below zero and stop a generation that is still busy.
	return g, sync.OnceFunc(func() { p.release(g) }), nil
}

// due judges whether this generation is due for a change. The caller must hold p.mu.
func (p *genPool) due(g *gen, tabs int64) bool {
	return tabs >= recycleAfterTabs || g.oversize.Load() || p.now().Sub(g.born) >= recycleAfterAge
}

func (p *genPool) release(g *gen) {
	p.mu.Lock()
	g.inflight--
	stopNow := g.retired && g.inflight == 0
	if stopNow {
		delete(p.draining, g)
		if p.closed {
			stopNow = false // on close they have all been stopped together already
		} else {
			p.stops.Add(1)
		}
	}
	p.mu.Unlock()
	if stopNow {
		go func() {
			defer p.stops.Done()
			g.stop()
		}()
	}
}

// recycle starts a new browser to take over from old. On failure the old one is kept and goes on
// being used, and it tries again a while later.
func (p *genPool) recycle(old *gen) {
	defer p.recycles.Done()
	ng, err := p.start(p.ctx)

	p.mu.Lock()
	p.recycling = false
	if err != nil || ng == nil {
		p.retryAt = p.now().Add(recycleRetryAfter)
		p.mu.Unlock()
		if err != nil && p.ctx.Err() == nil {
			p.logf("browser recycling failed, carrying on with the current one: %v", err)
		}
		return
	}
	if p.closed {
		p.mu.Unlock()
		ng.stop()
		return
	}
	if p.cur != old {
		// It has already been changed somewhere else (this should not happen, it is left in as a backstop): the one just started is of no use.
		p.mu.Unlock()
		ng.stop()
		return
	}
	p.cur = ng
	old.retired = true
	stopOld := old.inflight == 0
	if stopOld {
		p.stops.Add(1)
	} else {
		p.draining[old] = struct{}{}
	}
	p.mu.Unlock()

	if cb := p.onNewGen; cb != nil {
		cb(ng)
	}
	p.logf("browser recycled: the old one opened %d tabs and lived %s, a new one has taken over", old.tabs.Load(), p.now().Sub(old.born).Round(time.Second))
	if stopOld {
		go func() {
			defer p.stops.Done()
			old.stop()
		}()
	}
}

// close ends every generation at once (including the few old ones that are still winding up).
// Visits in flight fail because the context is cancelled, which is the same behaviour Close had
// before recycling existed.
func (p *genPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.cancel() // a new-browser startup in flight is aborted with it
	all := make([]*gen, 0, 1+len(p.draining))
	all = append(all, p.cur)
	for g := range p.draining {
		all = append(all, g)
	}
	p.draining = map[*gen]struct{}{}
	p.mu.Unlock()

	var wg sync.WaitGroup
	for _, g := range all {
		wg.Add(1)
		go func(g *gen) {
			defer wg.Done()
			g.stop()
		}(g)
	}
	wg.Wait()
	// Wait for the recycling in flight to wind up: when it finds the pool already closed it stops
	// the generation it has just started itself. Without the wait, a browser that was only just
	// stopped still pops up after close returns, and there is no time to clear its temporary directory.
	p.recycles.Wait()
	// Then wait for the background stops that have already been dispatched: when the close comes
	// just as the last in-flight tab has been returned and the old generation is still winding up,
	// then without the wait the process exits in the middle of deleting the temporary directory.
	p.stops.Wait()
}

// currentPID returns the process id of the current generation's browser main process (0 means
// unknown or already closed).
func (p *genPool) currentPID() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.cur == nil {
		return 0
	}
	return p.cur.pid
}

// allGens returns the current generation and the few old ones that are still winding up (a copy,
// usable outside the lock).
func (p *genPool) allGens() []*gen {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	out := make([]*gen, 0, 1+len(p.draining))
	if p.cur != nil {
		out = append(out, p.cur)
	}
	for g := range p.draining {
		out = append(out, g)
	}
	return out
}
