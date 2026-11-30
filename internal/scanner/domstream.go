package scanner

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// Parallel DOM mode (--parallel-dom).
//
// The aim: run DOM detection on "pages that have already been fetched" while the crawl is still
// running, so that DOM findings come out sooner and a scan stopped half way also has DOM results;
// but it must not test less because of this, must not test noticeably more, and must not slow down
// the crawl or the machine.
//
// The hard part is that some of the parameter names to be tested on each page are taken from "the
// names high in the site-wide ranking" (BuildDOMTargets), and those are only stable once the crawl
// is finished. How it is done (for the rationale see each constant and the replay figures in
// domstream_sim_test.go):
//   - a page whose names do not depend on the site-wide ranking (the names carried by the URL +
//     carried by the target + mined from the scripts already add up to 12) is released straight away;
//   - a page that depends on the ranking is only released once the ranking-relevant prefix has
//     "settled" (150 completed pages in a row with no change of membership); after release it only
//     does round one, with a static reserve list appended to the tail of the fragment (not one extra
//     page load, only extra findings reported, it does not count as coverage), and the query string
//     round is left until after the crawl ends; any final name that was not probed at its exact
//     position early gets one more fragment probe in the final stage (measured cost: +0.3% browser
//     page loads on a site whose ranking is stable, +2.7% on a site whose ranking is still drifting
//     late in the crawl);
//   - the regret latch: when the proportion of early-tested dependent pages that need a re-check is
//     too high, dependent pages are no longer released;
//   - after the crawl ends early detection continues (the names are final by then), until the DOM
//     stage at the end takes over -- the final stage tops up, per page and according to the ledger,
//     whatever was not done, and skips only what the ledger proves was done.
//
// Coverage is guaranteed by "construction", not by prediction: the final stage computes the final
// targets on the spot with BuildDOMTargets exactly as it is, checks the ledger one (position, name)
// at a time and tops up whatever is missing; a page with no ledger goes through scanDOMTarget
// exactly as it is. However badly the early stage does, the worst that comes of it is a few more
// page loads in the final stage.
//
// The crawl goroutines can never be held up here: completed pages are registered in the crawler as
// an append-only log, and this side takes from it by its own cursor.

// BrowserGovernor is parallel DOM's three knobs on the browser (verify.Browser implements it, and
// in tests it may be a fake).
type BrowserGovernor interface {
	// SetBackgroundLanes limits how many tabs the page loads carrying the background mark may
	// occupy at once; n <= 0 removes the limit.
	SetBackgroundLanes(n int)
	// SetOverlapLowPriority turns "lower the browser's scheduling priority during the overlap"
	// on / off.
	SetOverlapLowPriority(on bool)
	// ReleaseBackgroundContext destroys the browser context dedicated to background page loads.
	ReleaseBackgroundContext()
}

// Default parameters.
const (
	domStreamTick        = 250 * time.Millisecond
	domStreamQueueCap    = 4096
	domStreamMaxRecords  = 8192
	domDepCap            = 450
	domDepFrac           = 0.6
	domGovMin            = 30
	domGovTheta          = 0.2
	domGovEvery          = 2 * time.Second
	domEarlyFailHalt     = 5
	domStopWait          = 20 * time.Second
	domProgressEvery     = 60 * time.Second
	domWorkerIdleRecheck = 2 * time.Second
)

// DOMStreamOptions holds parallel DOM's parameters; a zero value takes the defaults above.
type DOMStreamOptions struct {
	// Pool is the size of the browser tab pool (cfg.BrowserPool), Concurrency is the crawl
	// concurrency (it decides how many lanes are given away).
	Pool, Concurrency int
	// CrawlUsesBrowser says the crawl stage renders pages with the browser too; otherwise the
	// crawl occupies no tab and DOM can use them all.
	CrawlUsesBrowser bool
	// Feed takes the injection points and completed pages added after the cursor, normally just
	// (*crawler.Crawler).DOMFeedSince.
	Feed func(pointCur, pageCur int) ([]*model.InjectionPoint, []crawler.DonePage, int, int)
	// Gov may be nil (tests). In production it is only assigned when the browser really exists
	// -- do not stuff a nil *verify.Browser in here.
	Gov BrowserGovernor

	Logf, Verbosef func(format string, args ...any)

	Gate GateParams

	QueueCap, MaxRecords, DepCap, GovMin, EarlyFailHalt int
	// DepFrac is the largest proportion of the absorbed page count that "pages whose names
	// depend on the site-wide ranking" may take during the overlap (a relative cap on top of
	// DepCap, protecting sites without many pages: on a site of only a few hundred pages the
	// absolute cap of 450 would equal the whole site). These pages are the only ones in early
	// detection that may spend one extra fragment top-up page load after the crawl ends (at most
	// one per page), so the extra page loads do not exceed DepFrac times the absorbed page count.
	DepFrac        float64
	GovTheta       float64
	Tick, StopWait time.Duration
	Now            func() time.Time
}

func (o *DOMStreamOptions) fill() {
	if o.Gate.Warmup <= 0 && o.Gate.Stable <= 0 {
		o.Gate = DefaultGate
	}
	if o.QueueCap <= 0 {
		o.QueueCap = domStreamQueueCap
	}
	if o.MaxRecords <= 0 {
		o.MaxRecords = domStreamMaxRecords
	}
	if o.DepCap <= 0 {
		o.DepCap = domDepCap
	}
	if o.DepFrac <= 0 {
		o.DepFrac = domDepFrac
	}
	if o.GovMin <= 0 {
		o.GovMin = domGovMin
	}
	if o.GovTheta <= 0 {
		o.GovTheta = domGovTheta
	}
	if o.EarlyFailHalt <= 0 {
		o.EarlyFailHalt = domEarlyFailHalt
	}
	if o.Tick <= 0 {
		o.Tick = domStreamTick
	}
	if o.StopWait <= 0 {
		o.StopWait = domStopWait
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Verbosef == nil {
		o.Verbosef = func(string, ...any) {}
	}
}

// overlapLanes computes how many tabs DOM may occupy at most during the overlap: when the crawl
// uses the browser too, a few are given away (1/5 of the concurrency, no more than half the pool,
// at least 1), which guarantees crawl rendering always has a share of pool-K tabs. The defaults
// (concurrency 10, pool 4) give 2.
// When the crawl does not use the browser, DOM can use them all.
func overlapLanes(pool, conc int, crawlUsesBrowser bool) int {
	if !crawlUsesBrowser {
		return pool
	}
	k := conc / 5
	k = min(k, pool/2)
	return max(k, 1)
}

// DOMStreamStats is parallel DOM's statistics about the process.
type DOMStreamStats struct {
	Absorbed     int64 // completed pages absorbed
	EarlyPages   int64 // pages that finished round one early
	EarlyIndep   int64 // of which the ones not depending on the site-wide ranking
	EarlyDep     int64 // of which the ones depending on the site-wide ranking
	EarlyDone    int64 // pages where the early stage did everything that was asked (the final stage mostly skips them outright)
	EarlyLoads   int64 // browser page loads started in the early stage (round one / top-up / message / query string)
	EarlyBlocked int64 // page loads blocked in the early stage (not counted in the global block statistics)
	EarlyFailed  int64 // page loads that failed in the early stage (an error or a timeout, the page state was not read)
	EarlyFinds   int64 // DOM findings newly registered in the early stage (up to Stop)
	QueueDropped int64 // pages left straight to the final stage because the queue was full
	Unreleased   int64 // the ones still in the queue, not released, when it stopped
	RecordsCap   int64 // pages that could not get a ledger once the ledger count was capped (left to the final stage)
	Panics       int64 // how many times a worker goroutine panicked (the ledger of the page concerned is voided)
	Queued       int   // the current queue length
	Records      int   // the current ledger count
	Latched      bool  // whether the regret latch has fired
	Halted       bool  // whether the early stage has been disabled by the block / failure threshold

	// The following are filled in by the final stage
	FinalSkipped    int64 // pages the ledger proves were done, skipped entirely
	FinalDelta      int64 // pages where only the gap was topped up
	FinalFresh      int64 // pages with no ledger, detected as a whole page by the default flow
	FinalDeltaLoads int64 // browser page loads spent topping up the gaps
	FinalR1         int64 // of which round one redone (the ones blocked / failed early)
	FinalFrag       int64 // of which fragment top-ups
	FinalMsg        int64 // of which message shapes
	FinalQuery      int64 // of which query string batches
	FinalStale      int64 // pages whose early-fetched cookies were stale, with round one redone in the default context
	FinalStaleDiff  int64 // of which the ones where the redo found behaviour different from that early round, so the whole page was retested
}

// earlyItem is a page waiting to be released. The names are not kept here: they are computed on
// the spot from the index as it stands at release time.
type earlyItem struct {
	key      string
	handlers []crawler.MessageHandler
	hseq     uint64
}

// fifo is a queue that comes out in the order it went in (a head index plus the occasional
// tidy-up, so popping is O(1)).
type fifo struct {
	items []*earlyItem
	head  int
}

func (q *fifo) push(it *earlyItem) { q.items = append(q.items, it) }

func (q *fifo) pop() *earlyItem {
	if q.head >= len(q.items) {
		return nil
	}
	it := q.items[q.head]
	q.items[q.head] = nil
	q.head++
	if q.head >= len(q.items) {
		q.items, q.head = nil, 0
	} else if q.head > 256 && q.head*2 > len(q.items) {
		q.items = append([]*earlyItem(nil), q.items[q.head:]...)
		q.head = 0
	}
	return it
}

func (q *fifo) len() int { return len(q.items) - q.head }

// DOMStream is parallel DOM's coordinator.
type DOMStream struct {
	sc    *Scanner
	opt   DOMStreamOptions
	wctx  context.Context // for the worker goroutines: the scan's ctx + the background mark, never cancelled by Stop
	lanes int

	absorbMu sync.Mutex // serialises absorb (the coordinator goroutine and CrawlEnded)
	pc, gc   int

	mu         sync.Mutex
	ix         *domIndex
	buckets    [domKeepN + 1]fifo
	queued     map[string]*earlyItem
	nQueued    int
	resumeQ    []resumeItem
	records    map[string]*domRecord
	depKeys    []string
	depCount   int
	latched    bool
	crawlEnded bool
	stopped    bool
	lastGov    int
	lastGovT   time.Time
	workers    int

	govMu   sync.Mutex
	lowered bool
	govDone bool

	// When noWorkers is true, CrawlEnded does not start extra worker goroutines: the replay
	// test drives pick / runWork synchronously itself.
	noWorkers bool

	halted       atomic.Bool
	consecFail   atomic.Int32
	blockedTotal atomic.Int32

	wmu sync.Mutex
	wch chan struct{}

	stopCh      chan struct{}
	wg          sync.WaitGroup
	quiesceOnce sync.Once
	stopCalls   atomic.Int32
	allDone     chan struct{} // every goroutine has exited (only exists after Quiesce)
	finished    chan struct{} // all of them exited and the separate context has been destroyed

	startFinds int
	lastProg   time.Time

	absorbed, earlyPages, earlyIndep, earlyDep, earlyDone, earlyLoads atomic.Int64
	earlyBlocked, earlyFailed, earlyFinds, queueDropped, unreleased   atomic.Int64
	recordsCap, panics                                                atomic.Int64
	finalSkipped, finalDelta, finalFresh, finalDeltaLoads             atomic.Int64
	finalR1, finalFrag, finalMsg, finalQuery                          atomic.Int64
	finalStale, finalStaleDiff                                        atomic.Int64
}

type resumeItem struct {
	key string
	rec *domRecord
}

// StartDOMStream starts parallel DOM. It returns nil when the conditions are not met (the caller
// then follows the default order).
func (s *Scanner) StartDOMStream(ctx context.Context, opt DOMStreamOptions) *DOMStream {
	if s.ver == nil || opt.Pool < 2 || opt.Feed == nil || ctx.Err() != nil {
		return nil
	}
	d := s.newDOMStream(ctx, opt)
	d.launch()
	return d
}

// newDOMStream only builds the object, it starts no goroutine (the replay test drives it step by
// step itself).
func (s *Scanner) newDOMStream(ctx context.Context, opt DOMStreamOptions) *DOMStream {
	opt.fill()
	d := &DOMStream{
		sc:       s,
		opt:      opt,
		wctx:     verify.WithBackground(ctx),
		lanes:    overlapLanes(opt.Pool, opt.Concurrency, opt.CrawlUsesBrowser),
		ix:       newDOMIndex(),
		queued:   map[string]*earlyItem{},
		records:  map[string]*domRecord{},
		wch:      make(chan struct{}),
		stopCh:   make(chan struct{}),
		finished: make(chan struct{}),
		lastProg: opt.Now(),
		lastGovT: opt.Now(),
	}
	d.startFinds = s.domFindingCount()
	return d
}

// launch puts the lane cap into effect and starts the coordinator goroutine and the overlap's
// worker goroutines.
func (d *DOMStream) launch() {
	if d.opt.Gov != nil {
		d.opt.Gov.SetBackgroundLanes(d.lanes)
	}
	d.mu.Lock()
	d.wg.Add(1 + d.lanes)
	d.workers = d.lanes
	d.mu.Unlock()
	go d.coordinate()
	for i := 0; i < d.lanes; i++ {
		go d.worker()
	}
}

// Lanes returns the number of tabs DOM occupies at most during the overlap.
func (d *DOMStream) Lanes() int {
	if d == nil {
		return 0
	}
	return d.lanes
}

// domFindingCount is the number of DOM findings registered so far (used only to count what the
// early stage produced).
func (s *Scanner) domFindingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, f := range s.findings {
		if f.Kind == model.KindDOM {
			n++
		}
	}
	return n
}

func (d *DOMStream) logf(format string, args ...any)     { d.opt.Logf(format, args...) }
func (d *DOMStream) verbosef(format string, args ...any) { d.opt.Verbosef(format, args...) }

// ---- wake-up ----

// wakeChan returns the current wake-up channel; a worker goroutine has to take it before pick, so
// that no wake-up is lost.
func (d *DOMStream) wakeChan() <-chan struct{} {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	return d.wch
}

func (d *DOMStream) wakeAll() {
	d.wmu.Lock()
	close(d.wch)
	d.wch = make(chan struct{})
	d.wmu.Unlock()
}

// ---- coordinator goroutine ----

func (d *DOMStream) coordinate() {
	defer d.wg.Done()
	t := time.NewTicker(d.opt.Tick)
	defer t.Stop()
	for {
		select {
		case <-d.wctx.Done():
			return
		case <-d.stopCh:
			return
		case <-t.C:
		}
		d.mu.Lock()
		ended := d.crawlEnded
		d.mu.Unlock()
		if !ended {
			d.absorb()
		}
		d.progress()
	}
}

func (d *DOMStream) progress() {
	now := d.opt.Now()
	if now.Sub(d.lastProg) < domProgressEvery {
		return
	}
	d.lastProg = now
	st := d.Stats()
	d.verbosef("parallel DOM progress: %d pages finished early, queue %d, %d browser page loads, %d findings in the early stage, failed/blocked %d/%d",
		st.EarlyDone, st.Queued, st.EarlyLoads, d.sc.domFindingCount()-d.startFinds, st.EarlyFailed, st.EarlyBlocked)
}

// feed takes a batch of new events; whatever goes wrong on the crawler's side must not drag the
// scan down (a panic is treated as disabling early detection).
func (d *DOMStream) feed() (pts []*model.InjectionPoint, pages []crawler.DonePage, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			d.verbosef("parallel DOM: error while reading the crawl events (%v), early detection disabled", r)
			d.halted.Store(true)
			pts, pages, ok = nil, nil, false
		}
	}()
	var np, ng int
	pts, pages, np, ng = d.opt.Feed(d.pc, d.gc)
	d.pc, d.gc = np, ng
	return pts, pages, true
}

// absorb absorbs the newly added injection points and completed pages, so the worker goroutines
// have work to do.
func (d *DOMStream) absorb() {
	d.absorbMu.Lock()
	defer d.absorbMu.Unlock()
	d.absorbLocked()
}

// absorbLocked requires the caller to hold absorbMu already.
func (d *DOMStream) absorbLocked() {
	pts, pages, ok := d.feed() // the lock for reading the crawler is taken outside d.mu, the two locks are never nested
	if !ok || (len(pts) == 0 && len(pages) == 0) {
		return
	}
	d.mu.Lock()
	if d.ix == nil || d.stopped {
		d.mu.Unlock()
		return
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				d.verbosef("parallel DOM: error while absorbing the crawl events (%v), early detection disabled", r)
				d.halted.Store(true)
			}
		}()
		for _, p := range pts {
			d.ix.AddPoint(p)
		}
		for _, p := range pages {
			d.ix.AddPage(p)
			d.absorbed.Add(1)
			key := stripFragment(p.URL)
			if it, ok := d.queued[key]; ok {
				// Already queued: only record the message handlers written later (the names
				// are computed on the spot at release time)
				if len(p.Handlers) > 0 && p.Seq >= it.hseq {
					it.handlers, it.hseq = p.Handlers, p.Seq
				}
				continue
			}
			if _, ok := d.records[key]; ok {
				continue
			}
			if d.nQueued >= d.opt.QueueCap {
				d.queueDropped.Add(1) // left to the final stage, not dropped
				continue
			}
			_, depth := d.ix.Plan(key, d.ix.MinedOf(key))
			it := &earlyItem{key: key, handlers: p.Handlers, hseq: p.Seq}
			d.buckets[depth].push(it)
			d.queued[key] = it
			d.nQueued++
		}
		d.ix.Rerank()
		d.governLocked()
	}()
	d.mu.Unlock()
	d.wakeAll()
}

// governLocked is the regret latch: after the pages that depend on the site-wide ranking have been
// detected early, the ranking prefix changes again, so it computes on the spot how many of them
// need a re-check. Once the proportion exceeds the threshold, dependent pages are no longer
// released (independent pages are unaffected). It only computes when the ranking prefix really did
// move and a full 2 seconds have passed since the last check. The caller must hold d.mu; it only
// reads the ledger's view, it does not take the ledger's lock.
func (d *DOMStream) governLocked() {
	if d.latched || d.crawlEnded || len(d.depKeys) < d.opt.GovMin {
		return
	}
	moved := false
	for k := 1; k <= domKeepN; k++ {
		if d.ix.lastChange[k] > d.lastGov {
			moved = true
			break
		}
	}
	now := d.opt.Now()
	if !moved || now.Sub(d.lastGovT) < domGovEvery {
		return
	}
	d.lastGov = d.ix.Pages()
	d.lastGovT = now
	owed := 0
	for _, k := range d.depKeys {
		rec := d.records[k]
		if rec == nil {
			continue
		}
		v := rec.snapshot()
		if !v.r1Done {
			continue
		}
		names, _ := d.ix.Plan(k, d.ix.MinedOf(k))
		for _, n := range names {
			if !fragCovered(v.frag, n) {
				owed++
				break
			}
		}
	}
	if float64(owed) > d.opt.GovTheta*float64(len(d.depKeys)) {
		d.latched = true
		d.logf("parallel DOM: the site-wide parameter-name ranking is still moving (%d/%d early-checked pages need a re-check), pages that depend on the ranking are no longer checked early, the rest is left to the post-crawl DOM stage", owed, len(d.depKeys))
	}
}

// ---- taking work ----

type domWork struct {
	key    string
	target DOMTarget
	rec    *domRecord
	o1     bool // the crawl had not ended yet when the work was taken
}

// targetFor builds a detection target for key from the current index (the same set of functions as
// in BuildDOMTargets). The caller must hold d.mu.
func (d *DOMStream) targetFor(key string, handlers []crawler.MessageHandler) (DOMTarget, int, []string) {
	mined := d.ix.MinedOf(key)
	_, depth := d.ix.Plan(key, mined)
	t := DOMTarget{URL: key, Params: mergeDOMNames(d.ix.OwnNames(key), mined, d.ix.Top(), domTargetParamKeep)}
	if len(handlers) > 0 {
		t.MsgShapes = BuildMessageShapes(handlers, msgShapeTaintPlaceholder)
	}
	return t, depth, mined
}

// pick chooses the next piece of work that can be done. Buckets of a smaller depth go first; a
// bucket of a depth greater than 0 is only released once the ranking prefix has settled (after the
// crawl ends no gate is set any more).
func (d *DOMStream) pick() (domWork, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped || d.halted.Load() || d.ix == nil {
		return domWork{}, false
	}
	// Resumed testing (only after the crawl ends): a page that already has a ledger catches up on
	// the query string round that was left. No new ledger is created, so the ledger count cap
	// does not apply.
	if len(d.resumeQ) > 0 {
		ri := d.resumeQ[0]
		d.resumeQ[0] = resumeItem{}
		d.resumeQ = d.resumeQ[1:]
		t, _, _ := d.targetFor(ri.key, ri.rec.handlers)
		return domWork{key: ri.key, target: t, rec: ri.rec}, true
	}
	if len(d.records) >= d.opt.MaxRecords {
		return domWork{}, false
	}
	for b := 0; b <= domKeepN; b++ {
		if b > 0 && !d.crawlEnded {
			if d.latched || d.depCount >= d.opt.DepCap ||
				float64(d.depCount) >= d.opt.DepFrac*float64(d.ix.Pages()) || !d.ix.Settled(d.opt.Gate, b) {
				continue
			}
		}
		q := &d.buckets[b]
		for {
			it := q.pop()
			if it == nil {
				break
			}
			if _, ok := d.records[it.key]; ok {
				delete(d.queued, it.key)
				d.nQueued--
				continue
			}
			t, depth, mined := d.targetFor(it.key, it.handlers)
			if depth != b {
				// The names it carries itself grew / the ranking moved, so its dependency
				// depth changed: put it into the new bucket and look at it again later
				d.buckets[depth].push(it)
				continue
			}
			delete(d.queued, it.key)
			d.nQueued--
			rec := &domRecord{dep: depth > 0, mined: mined, handlers: it.handlers}
			d.records[it.key] = rec
			if rec.dep {
				d.depKeys = append(d.depKeys, it.key)
				if !d.crawlEnded {
					d.depCount++
				}
			}
			return domWork{key: it.key, target: t, rec: rec, o1: !d.crawlEnded}, true
		}
	}
	return domWork{}, false
}

func (d *DOMStream) worker() {
	defer d.wg.Done()
	idle := time.NewTimer(domWorkerIdleRecheck)
	defer idle.Stop()
	for {
		if d.wctx.Err() != nil {
			return
		}
		select {
		case <-d.stopCh:
			return
		default:
		}
		wake := d.wakeChan()
		w, ok := d.pick()
		if ok {
			d.runWork(w)
			continue
		}
		if !idle.Stop() {
			select {
			case <-idle.C:
			default:
			}
		}
		idle.Reset(domWorkerIdleRecheck)
		select {
		case <-d.wctx.Done():
			return
		case <-d.stopCh:
			return
		case <-wake:
		case <-idle.C:
		}
	}
}

// lowerPriority lowers the browser priority the first time a worker goroutine takes work (once
// only, and never again after Stop).
func (d *DOMStream) lowerPriority() {
	if d.opt.Gov == nil {
		return
	}
	d.govMu.Lock()
	defer d.govMu.Unlock()
	if d.lowered || d.govDone || d.halted.Load() {
		return
	}
	d.lowered = true
	d.opt.Gov.SetOverlapLowPriority(true)
}

func (d *DOMStream) restorePriority() {
	if d.opt.Gov == nil {
		return
	}
	d.govMu.Lock()
	defer d.govMu.Unlock()
	if d.lowered {
		d.lowered = false
		d.opt.Gov.SetOverlapLowPriority(false)
	}
}

func (d *DOMStream) runWork(w domWork) {
	d.lowerPriority()
	rec := w.rec
	rec.mu.Lock()
	defer rec.mu.Unlock()

	ph := domPhase{
		early:          true,
		stop:           d.stopCh,
		abort:          d.halted.Load,
		onEarlyBlocked: d.noteEarlyBlocked,
		onEarlyFailed:  d.noteEarlyFailed,
		onEarlyOK:      func() { d.consecFail.Store(0) },
		onLoad:         func(domLoadKind) { d.earlyLoads.Add(1) },
	}
	if rec.dep && w.o1 {
		// The names depend on the site-wide ranking and the crawl is still running: the fragment
		// carries an extra reserve list, and the query string round is left until after the crawl ends
		ph.reserve = domReserveNames()
		ph.deferQuery = true
	}
	hadR1 := rec.r1Done
	complete := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				d.panics.Add(1)
				rec.poisoned = true
				rec.publishLocked()
				d.verbosef("parallel DOM: error while detecting %s (%v), this page is left to the post-crawl DOM stage for a whole-page retest", w.key, r)
			}
		}()
		complete = d.sc.scanDOMIncremental(d.wctx, w.target, rec, ph)
	}()
	if rec.r1Done && !hadR1 {
		d.earlyPages.Add(1)
		if rec.dep {
			d.earlyDep.Add(1)
		} else {
			d.earlyIndep.Add(1)
		}
	}
	if complete && !rec.poisoned && !rec.deferred {
		d.earlyDone.Add(1)
	}
	// The crawl has already ended but this page's query string round was left behind: add it to
	// the resume queue
	if v := rec.snapshot(); v.deferred && v.r1Done && !v.abandoned && !v.poisoned && v.blockedEarly == 0 {
		d.mu.Lock()
		if d.crawlEnded && !d.stopped && d.ix != nil {
			d.resumeQ = append(d.resumeQ, resumeItem{key: w.key, rec: rec})
		}
		d.mu.Unlock()
		d.wakeAll()
	}
}

func (d *DOMStream) noteEarlyBlocked() {
	d.earlyBlocked.Add(1)
	if int(d.blockedTotal.Add(1)) >= blockedThreshold {
		d.halt("parallel DOM: early detection was blocked by the WAF %d times, early detection stopped, the rest is left to the post-crawl DOM stage (which then decides by the default flow whether to give up)", blockedThreshold)
	}
}

func (d *DOMStream) noteEarlyFailed(err error) {
	d.earlyFailed.Add(1)
	if err != nil && verify.IsNoBackgroundContext(err) {
		d.halt("parallel DOM: could not create a separate browser context (%v), no early detection, running the default flow (DOM is checked after the crawl).", err)
		return
	}
	if n := int(d.consecFail.Add(1)); n >= d.opt.EarlyFailHalt {
		d.halt("parallel DOM: early detection failed %d times in a row (the browser is busy or not responding), early detection stopped, the rest is left to the post-crawl DOM stage", n)
	}
}

// halt disables early detection (once only): every page after it is left to the final stage; at
// the same time the browser priority is restored straight away, since no early detection is
// running any more and there is no reason to go on slowing the crawl down.
func (d *DOMStream) halt(format string, args ...any) {
	if !d.halted.CompareAndSwap(false, true) {
		return
	}
	d.logf(format, args...)
	d.restorePriority()
	d.wakeAll()
}

// ---- crawl ended ----

// CrawlEnded reports that the crawl has ended (idempotent). It absorbs events one last time, and
// the ranking at this moment is the final ranking; the gate / the dependency cap / the regret latch
// are all removed, every queued page and every target that only has injection points and no page
// event is released, the lane cap is removed and the worker goroutines are brought back up to
// strength. It waits for nothing -- early detection goes on running after the crawl ends, at the
// same time as the tail end of the reflected reconnaissance.
func (d *DOMStream) CrawlEnded() {
	if d == nil {
		return
	}
	d.absorbMu.Lock()
	d.mu.Lock()
	if d.crawlEnded || d.stopped {
		d.mu.Unlock()
		d.absorbMu.Unlock()
		return
	}
	d.mu.Unlock()
	if !d.halted.Load() {
		d.absorbLocked()
	}
	d.mu.Lock()
	if d.stopped || d.ix == nil {
		d.mu.Unlock()
		d.absorbMu.Unlock()
		return
	}
	d.crawlEnded = true
	func() {
		defer func() {
			if r := recover(); r != nil {
				d.verbosef("parallel DOM: error while tidying the queue at the end of the crawl (%v), early detection disabled", r)
				d.halted.Store(true)
			}
		}()
		// Targets that only have injection points and no page event (a form's submit URL and
		// the like): they are in the final targets too.
		var keys []string
		for key := range d.ix.own {
			if _, ok := d.records[key]; ok {
				continue
			}
			if _, ok := d.queued[key]; ok {
				continue
			}
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if d.nQueued >= d.opt.QueueCap {
				d.queueDropped.Add(1)
				continue
			}
			_, depth := d.ix.Plan(key, d.ix.MinedOf(key))
			it := &earlyItem{key: key}
			d.buckets[depth].push(it)
			d.queued[key] = it
			d.nQueued++
		}
		// The pages whose query string round the early stage left behind: the names are final
		// now, so resume testing
		var resume []string
		for key, rec := range d.records {
			v := rec.snapshot()
			if v.deferred && v.r1Done && !v.abandoned && !v.poisoned && v.blockedEarly == 0 {
				resume = append(resume, key)
			}
		}
		sort.Strings(resume)
		for _, key := range resume {
			d.resumeQ = append(d.resumeQ, resumeItem{key: key, rec: d.records[key]})
		}
	}()
	extra := 0
	if d.opt.Pool > d.workers && !d.noWorkers {
		extra = d.opt.Pool - d.workers
		d.wg.Add(extra)
		d.workers += extra
	}
	earlyDone, dep := d.earlyDone.Load(), d.earlyDep.Load()
	d.mu.Unlock()
	d.absorbMu.Unlock()

	if d.opt.Gov != nil {
		d.opt.Gov.SetBackgroundLanes(0)
	}
	for i := 0; i < extra; i++ {
		go d.worker()
	}
	d.logf("parallel DOM: the crawl has ended, %d pages were already tested early (%d of them depending on the site-wide parameter-name ranking); the tab occupancy cap is lifted, the remaining pages go on being tested, at the same time as the tail end of the reflected reconnaissance.", earlyDone, dep)
	d.wakeAll()
}

// ---- stopping ----

// Quiesce calls a stop without waiting: no new page is released, and a worker goroutine exits once
// it has finished the step it has in hand (no page load in flight is cancelled -- cancelling would
// treat a page load half way through a confirmation as a failure and record it with a lower
// confidence); the browser priority is restored and the lane cap removed straight away.
// A goroutine still on the step in hand holds the lock on that page's ledger, and the final stage
// waits for them when it takes the ledger lock, so the final stage can start immediately and does
// not have to sit idle until they are done (one "step" of a page may contain a run of payload
// confirmations lasting a dozen-odd seconds, and sitting idle would leave the other tabs spinning).
// The separate browser context is only destroyed once every goroutine has exited. Idempotent.
func (d *DOMStream) Quiesce() {
	if d == nil {
		return
	}
	d.quiesceOnce.Do(func() {
		d.mu.Lock()
		d.stopped = true
		close(d.stopCh)
		var left int64
		for i := range d.buckets {
			left += int64(d.buckets[i].len())
			d.buckets[i] = fifo{}
		}
		if len(d.records) >= d.opt.MaxRecords {
			d.recordsCap.Store(left) // the ledger count is capped: these pages could not get a ledger, they are left to the final stage
		}
		left += int64(len(d.resumeQ))
		d.unreleased.Store(left)
		d.queued, d.nQueued, d.resumeQ = map[string]*earlyItem{}, 0, nil
		d.depKeys = nil
		d.mu.Unlock()
		d.wakeAll()

		d.allDone = make(chan struct{})
		go func() { d.wg.Wait(); close(d.allDone) }()

		d.earlyFinds.Store(int64(d.sc.domFindingCount() - d.startFinds))
		if d.opt.Gov != nil {
			d.opt.Gov.SetBackgroundLanes(0)
		}
		d.restorePriority()
		d.govMu.Lock()
		d.govDone = true
		d.govMu.Unlock()
		d.mu.Lock()
		d.ix = nil // the index is no longer needed, let it go
		d.mu.Unlock()

		go func() {
			<-d.allDone
			if d.opt.Gov != nil {
				d.opt.Gov.ReleaseBackgroundContext()
			}
			close(d.finished)
		}()
	})
}

// Stop calls a stop and waits for the goroutines to exit. When Quiesce was not called first, the
// first call returns after waiting at most StopWait (a goroutine that has not finished goes on to
// complete the step it has in hand, and the final stage waits for them); when Quiesce was called
// first, or on the second and any later call (the fallback before the report is produced / when
// Run returns), it waits unconditionally until every one of them has exited. It is safe to call
// after ctx has been cancelled.
func (d *DOMStream) Stop() DOMStreamStats {
	if d == nil {
		return DOMStreamStats{}
	}
	bounded := !d.quiesced() && d.stopCalls.Add(1) == 1
	d.Quiesce()
	if bounded {
		timer := time.NewTimer(d.opt.StopWait)
		select {
		case <-d.allDone:
			<-d.finished // the context is destroyed right after they all exit, this waits for that to complete
		case <-timer.C:
		}
		timer.Stop()
	} else {
		<-d.finished
	}
	return d.Stats()
}

func (d *DOMStream) quiesced() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stopped
}

// Stats returns a snapshot of the current statistics (it can be called while running too).
func (d *DOMStream) Stats() DOMStreamStats {
	if d == nil {
		return DOMStreamStats{}
	}
	d.mu.Lock()
	queued, records, latched := d.nQueued, len(d.records), d.latched
	d.mu.Unlock()
	return DOMStreamStats{
		Absorbed:   d.absorbed.Load(),
		EarlyPages: d.earlyPages.Load(), EarlyIndep: d.earlyIndep.Load(), EarlyDep: d.earlyDep.Load(),
		EarlyDone: d.earlyDone.Load(), EarlyLoads: d.earlyLoads.Load(),
		EarlyBlocked: d.earlyBlocked.Load(), EarlyFailed: d.earlyFailed.Load(), EarlyFinds: d.earlyFinds.Load(),
		QueueDropped: d.queueDropped.Load(), Unreleased: d.unreleased.Load(),
		RecordsCap: d.recordsCap.Load(), Panics: d.panics.Load(),
		Queued: queued, Records: records, Latched: latched, Halted: d.halted.Load(),
		FinalSkipped: d.finalSkipped.Load(), FinalDelta: d.finalDelta.Load(), FinalFresh: d.finalFresh.Load(),
		FinalDeltaLoads: d.finalDeltaLoads.Load(), FinalR1: d.finalR1.Load(), FinalFrag: d.finalFrag.Load(),
		FinalMsg: d.finalMsg.Load(), FinalQuery: d.finalQuery.Load(),
		FinalStale: d.finalStale.Load(), FinalStaleDiff: d.finalStaleDiff.Load(),
	}
}

// recordFor returns the page's ledger (nil when there is none).
func (d *DOMStream) recordFor(key string) *domRecord {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.records[key]
}

// String is there to help with troubleshooting.
func (st DOMStreamStats) String() string {
	return fmt.Sprintf("early=%d(indep %d dep %d done %d) loads=%d blocked=%d failed=%d dropped=%d final skip=%d delta=%d fresh=%d",
		st.EarlyPages, st.EarlyIndep, st.EarlyDep, st.EarlyDone, st.EarlyLoads, st.EarlyBlocked, st.EarlyFailed,
		st.QueueDropped, st.FinalSkipped, st.FinalDelta, st.FinalFresh)
}
