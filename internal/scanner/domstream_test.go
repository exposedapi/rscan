package scanner

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
)

// ---- test harness ----

// fakeFeed simulates the crawler's log of completed pages: append-only, read by cursor.
type fakeFeed struct {
	mu    sync.Mutex
	pts   []*model.InjectionPoint
	pages []crawler.DonePage
	seq   uint64
}

func (f *fakeFeed) Feed(pc, gc int) ([]*model.InjectionPoint, []crawler.DonePage, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if pc < 0 || pc > len(f.pts) {
		pc = len(f.pts)
	}
	if gc < 0 || gc > len(f.pages) {
		gc = len(f.pages)
	}
	return append([]*model.InjectionPoint(nil), f.pts[pc:]...), append([]crawler.DonePage(nil), f.pages[gc:]...), len(f.pts), len(f.pages)
}

// page registers one completed page (when mined is non-empty it draws a Seq, same as the crawler).
func (f *fakeFeed) page(u string, mined []string, h []crawler.MessageHandler) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var seq uint64
	if len(mined) > 0 || len(h) > 0 {
		f.seq++
		seq = f.seq
	}
	f.pages = append(f.pages, crawler.DonePage{URL: u, Mined: mined, Handlers: h, Seq: seq})
}

func (f *fakeFeed) point(u, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pts = append(f.pts, dnPoint(u, name))
}

// finalTargets builds the final targets from the ground truth at crawl end (plain
// BuildDOMTargets).
func (f *fakeFeed) finalTargets() []DOMTarget {
	f.mu.Lock()
	defer f.mu.Unlock()
	var pages []string
	js := map[string][]string{}
	jsSeq := map[string]uint64{}
	hs := map[string][]crawler.MessageHandler{}
	hsSeq := map[string]uint64{}
	for _, p := range f.pages {
		pages = append(pages, p.URL)
		if len(p.Mined) > 0 && p.Seq >= jsSeq[p.URL] {
			js[p.URL], jsSeq[p.URL] = p.Mined, p.Seq
		}
		if len(p.Handlers) > 0 && p.Seq >= hsSeq[p.URL] {
			hs[p.URL], hsSeq[p.URL] = p.Handlers, p.Seq
		}
	}
	return BuildDOMTargets(pages, f.pts, js, hs)
}

type streamEnv struct {
	t    *testing.T
	f    *fakeDOM
	s    *Scanner
	feed *fakeFeed
	gov  *fakeGov
	opt  DOMStreamOptions
	d    *DOMStream
}

func newStreamEnv(t *testing.T) *streamEnv {
	t.Helper()
	f := newFakeDOM()
	s := newTestScanner(f)
	feed := &fakeFeed{}
	gov := &fakeGov{}
	return &streamEnv{t: t, f: f, s: s, feed: feed, gov: gov, opt: DOMStreamOptions{
		Pool: 4, Concurrency: 10, CrawlUsesBrowser: true,
		Feed: feed.Feed, Gov: gov,
		Tick:     5 * time.Millisecond,
		StopWait: 2 * time.Second,
		Gate:     GateParams{Warmup: 6, Stable: 12},
	}}
}

func (e *streamEnv) start(ctx context.Context) *DOMStream {
	e.t.Helper()
	e.d = e.s.StartDOMStream(ctx, e.opt)
	if e.d == nil {
		e.t.Fatal("StartDOMStream returned nil")
	}
	e.t.Cleanup(func() {
		e.d.Stop()
		e.d.Stop()
	})
	return e.d
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("cannot wait any longer for: %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func names(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%02d", prefix, i)
	}
	return out
}

func domURL(i int) string { return fmt.Sprintf("http://dom.test/s/p%03d", i) }

// A page that fills all 12 of its own names does not depend on the site-wide ranking, so it is
// detected early; in the wrap-up stage the ledger proves it is done and not one more visit is
// sent.
func TestStreamIndependentPagesRunEarlyAndFinalSkips(t *testing.T) {
	e := newStreamEnv(t)
	d := e.start(context.Background())
	const n = 8
	for i := 0; i < n; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("m%d_", i), 12), nil)
		// Each page uses its own sink name: at most 4 items are reported per "source -> sink"
		// pattern, so a shared sink would be folded
		e.f.vulns[domURL(i)] = []fakeVuln{{"location.hash:?" + fmt.Sprintf("m%d_03", i), fmt.Sprintf("sinkA%d", i)}, {"location.search:" + fmt.Sprintf("m%d_05", i), fmt.Sprintf("sinkB%d", i)}}
	}
	waitUntil(t, "independent pages done early", func() bool { return d.Stats().EarlyDone >= n })
	d.CrawlEnded()
	st := d.Stop()
	if st.EarlyIndep != n || st.EarlyDep != 0 {
		t.Fatalf("they should all be independent pages: %+v", st)
	}
	if lanes, prio, rel := e.gov.snapshot(); len(lanes) < 2 || lanes[0] != 2 || lanes[len(lanes)-1] != 0 || len(prio) != 2 || !prio[0] || prio[1] || rel != 1 {
		// Lanes: 2 at the start (concurrency 10 / 5), withdrawn at crawl end; priority first
		// lowered then restored; the context released once
		t.Fatalf("governance calls are wrong: lanes=%v prio=%v released=%d", lanes, prio, rel)
	}
	before := len(e.f.callLog())
	finds := len(e.s.Findings())
	if finds != 2*n {
		t.Fatalf("the early stage should find %d items, got %d (%q)", 2*n, finds, findingTuples(e.s.Findings()))
	}
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalSkipped != n || st.FinalDelta != 0 || st.FinalFresh != 0 {
		t.Fatalf("the wrap-up stage should skip everything: %+v", st)
	}
	if after := len(e.f.callLog()); after != before {
		t.Fatalf("the wrap-up stage should not visit any more: %d -> %d", before, after)
	}
	for _, c := range e.f.callLog() {
		if !c.BG && c.Kind != "confirm" {
			t.Fatalf("every visit from the early stage should carry the background mark: %s", c)
		}
	}
}

// Pages that depend on the ranking: they are not released before the ranking has settled; once
// it has settled only the first round is done (the fragment carries the reserve list, the query
// string is left for later), after the crawl ends the query string round is carried on with, and
// the wrap-up stage skips them.
func TestStreamDependentPagesWaitForGateThenDeferQuery(t *testing.T) {
	e := newStreamEnv(t)
	e.opt.Gate = GateParams{Warmup: 10, Stable: 20}
	d := e.start(context.Background())

	// 5 pages: not enough warm-up (10 are needed), not released
	for i := 0; i < 5; i++ {
		e.feed.page(domURL(i), []string{"alpha", "beta", "gamma"}, nil)
	}
	waitUntil(t, "absorb 5 pages", func() bool { return d.Stats().Absorbed >= 5 })
	time.Sleep(60 * time.Millisecond)
	if st := d.Stats(); st.EarlyPages != 0 || len(e.f.callLog()) != 0 {
		t.Fatalf("should not be released without enough warm-up: %+v calls=%d", st, len(e.f.callLog()))
	}
	// 40 more pages just like them: the ranking prefix is stable for long enough, so the dependent
	// pages are released
	for i := 5; i < 45; i++ {
		e.feed.page(domURL(i), []string{"alpha", "beta", "gamma"}, nil)
	}
	waitUntil(t, "dependent pages do the first round early", func() bool { return d.Stats().EarlyDep >= 3 })
	for _, c := range e.f.callLog() {
		if c.Kind == "visit" && !strings.Contains(c.URL, "#") {
			t.Fatalf("while the crawl is still running a dependent page should not do the query string round: %s", c)
		}
		if c.Kind == "vws" && strings.Contains(c.URL, "#?") {
			// The fragment of the first round carries the reserve list: redirect is a name in the
			// reserve list
			if !strings.Contains(c.URL, "redirect=") {
				t.Fatalf("the fragment of a dependent page's first round should carry the reserve list: %s", c.URL)
			}
		}
	}
	d.CrawlEnded()
	// Crawl ended: carry on with the query string round + release every page not yet released
	waitUntil(t, "everything done", func() bool {
		st := d.Stats()
		return st.EarlyDone >= 45 && st.Queued == 0
	})
	st := d.Stop()
	if st.Latched {
		t.Fatalf("the ranking is stable, the regret governor should not latch: %+v", st)
	}
	var sawQuery bool
	for _, c := range e.f.callLog() {
		if c.Kind == "visit" && !strings.Contains(c.URL, "#") {
			sawQuery = true
		}
	}
	if !sawQuery {
		t.Fatal("after the crawl ends the query string round should be carried on with")
	}
	targets := e.feed.finalTargets()
	n0 := len(e.f.callLog())
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalSkipped != 45 || st.FinalDelta+st.FinalFresh != 0 {
		t.Fatalf("when the names are stable the wrap-up stage should skip everything: %+v", st)
	}
	if len(e.f.callLog()) != n0 {
		t.Fatalf("the wrap-up stage should not visit any more")
	}
}

// The queue is full: the pages that overflow are left to the wrap-up stage outright (the whole
// page as before) and not one is lost; the (page, location, name) triples the wrap-up stage
// probes are a superset of the default flow's.
func TestStreamQueueOverflowIsDeferredNotDropped(t *testing.T) {
	e := newStreamEnv(t)
	e.opt.QueueCap = 3
	e.opt.Pool = 2 // one worker goroutine, processing a little slower
	e.f.latency = 3 * time.Millisecond
	d := e.start(context.Background())
	const n = 20
	for i := 0; i < n; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("o%d_", i), 12), nil)
		e.f.vulns[domURL(i)] = []fakeVuln{{"location.hash:?" + fmt.Sprintf("o%d_01", i), fmt.Sprintf("sink%d", i)}}
	}
	// Registered all at once, absorbed by the coordinating goroutine in one go: whatever exceeds
	// the queue capacity is recorded as overflow outright
	waitUntil(t, "absorb", func() bool { return d.Stats().Absorbed >= n })
	d.CrawlEnded()
	st := d.Stop()
	if st.QueueDropped == 0 {
		t.Fatalf("there should be overflow: %+v", st)
	}
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if got := st.FinalSkipped + st.FinalDelta + st.FinalFresh; got != n {
		t.Fatalf("the wrap-up stage should cover all %d pages: %+v", n, st)
	}
	// Control against the default flow
	g := newFakeDOM()
	for k, v := range e.f.vulns {
		g.vulns[k] = v
	}
	gs := newTestScanner(g)
	gs.ScanDOM(context.Background(), targets)
	if miss := diffKeys(g.probed(), e.f.probed()); len(miss) > 0 {
		t.Fatalf("the (page, location, name) triples probed should be a superset of the default flow's, missing: %v", miss)
	}
	if a, b := findingTuples(gs.Findings()), findingTuples(e.s.Findings()); strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("findings differ\ndefault %q\nparallel %q", a, b)
	}
}

// The early stage halts after being blocked 3 times in a row; it never touches the global block
// count; the steps that were blocked are redone by the wrap-up stage with the default semantics.
func TestStreamEarlyBlocksHaltAtThreshold(t *testing.T) {
	e := newStreamEnv(t)
	e.f.hook = func(idx int, c fakeCall) (res verifyRes, err error, ok bool) {
		if c.BG {
			return verifyRes{URL: "http://dom.test/blocked", Blocked: true}, nil, true
		}
		return verifyRes{}, nil, false
	}
	var logs []string
	var lmu sync.Mutex
	e.opt.Logf = func(f string, a ...any) { lmu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); lmu.Unlock() }
	d := e.start(context.Background())
	const n = 10
	for i := 0; i < n; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("b%d_", i), 12), nil)
	}
	waitUntil(t, "halted", func() bool { return d.Stats().Halted })
	d.CrawlEnded()
	st := d.Stop()
	if st.EarlyBlocked < blockedThreshold {
		t.Fatalf("blocked at least %d times: %+v", blockedThreshold, st)
	}
	// The switch is recorded per host; every page this fixture feeds in sits on the one host of
	// domURL.
	if e.s.Stats.Blocked.Load() != 0 || e.s.queryProbeDisabled(hostOf(domURL(0))) {
		t.Fatalf("the early stage should not touch the global block count / disable the query string probe: blocked=%d", e.s.Stats.Blocked.Load())
	}
	if _, prio, _ := e.gov.snapshot(); len(prio) != 2 || prio[1] {
		t.Fatalf("after halting the priority should be restored: %v", prio)
	}
	lmu.Lock()
	var halted bool
	for _, l := range logs {
		halted = halted || strings.Contains(l, "early detection was blocked by the WAF")
	}
	lmu.Unlock()
	if !halted {
		t.Fatalf("one halt log line should be recorded: %q", logs)
	}
	// Wrap-up stage: every page is redone with the default semantics (no background mark this
	// time, so the fake browser no longer blocks)
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalSkipped != 0 || st.FinalDelta+st.FinalFresh != n {
		t.Fatalf("every page that was blocked should be redone: %+v", st)
	}
	for _, tg := range targets {
		if tg.URL == "" {
			t.Fatal("the target is empty")
		}
	}
	if len(e.f.probed()) == 0 {
		t.Fatal("the wrap-up stage should have probed names")
	}
}

// The early stage halts after 5 consecutive failures; the pages that failed are not recorded in
// the ledger; a later success clears the consecutive counter (not tested here); the wrap-up stage
// redoes them, and the findings are identical to the default flow.
func TestStreamEarlyFailuresHaltAndFinalRedoes(t *testing.T) {
	e := newStreamEnv(t)
	failing := atomic.Bool{}
	failing.Store(true)
	e.f.hook = func(idx int, c fakeCall) (res verifyRes, err error, ok bool) {
		if c.BG && failing.Load() {
			if idx%2 == 0 {
				return verifyRes{}, fmt.Errorf("tab crashed"), true
			}
			return verifyRes{}, nil, true // timeout: nothing was read
		}
		return verifyRes{}, nil, false
	}
	d := e.start(context.Background())
	const n = 12
	for i := 0; i < n; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("f%d_", i), 12), nil)
		e.f.vulns[domURL(i)] = []fakeVuln{{"location.hash:?" + fmt.Sprintf("f%d_02", i), fmt.Sprintf("sink%d", i)}}
	}
	waitUntil(t, "halted", func() bool { return d.Stats().Halted })
	d.CrawlEnded()
	st := d.Stop()
	if st.EarlyFailed < int64(domEarlyFailHalt) || st.EarlyPages != 0 {
		t.Fatalf("halt after 5 consecutive failures, the pages that failed are not recorded in the ledger: %+v", st)
	}
	failing.Store(false)
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalSkipped != 0 {
		t.Fatalf("the pages that failed should not be skipped: %+v", st)
	}
	g := newFakeDOM()
	for k, v := range e.f.vulns {
		g.vulns[k] = v
	}
	gs := newTestScanner(g)
	gs.ScanDOM(context.Background(), targets)
	if a, b := findingTuples(gs.Findings()), findingTuples(e.s.Findings()); strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("findings differ\ndefault %q\nparallel %q", a, b)
	}
	if miss := diffKeys(g.probed(), e.f.probed()); len(miss) > 0 {
		t.Fatalf("the probe set should be a superset of the default flow's, missing: %v", miss)
	}
}

// Stop does not cancel the step in flight: a long payload confirmation that is told to stop is
// finished as usual, the finding is execution confirmed (not downgraded to "possible"), and there
// is exactly one; the context is destroyed only after the goroutines have exited; the wrap-up
// stage waits for the ledger lock instead of racing to redo the work.
func TestStreamStopDoesNotCancelInflightConfirm(t *testing.T) {
	e := newStreamEnv(t)
	e.opt.StopWait = 50 * time.Millisecond
	started := make(chan struct{})
	var once sync.Once
	var ctxErr atomic.Value
	e.f.confirm = func(ctx context.Context, rawURL, token string) (bool, error) {
		if !strings.Contains(rawURL, "/s/p000") {
			return false, nil
		}
		once.Do(func() { close(started) })
		select {
		case <-time.After(600 * time.Millisecond):
			return true, nil // slow, but confirmed in the end
		case <-ctx.Done():
			ctxErr.Store(ctx.Err())
			return false, ctx.Err()
		}
	}
	e.f.vulns[domURL(0)] = []fakeVuln{{"location.hash:?c00", "innerHTML"}}
	d := e.start(context.Background())
	e.feed.page(domURL(0), names("c", 12), nil)
	<-started

	t0 := time.Now()
	d.CrawlEnded()
	d.Stop()
	if el := time.Since(t0); el > 400*time.Millisecond {
		t.Fatalf("Stop waits at most StopWait, got %v", el)
	}
	if _, _, rel := e.gov.snapshot(); rel != 0 {
		t.Fatalf("a goroutine is still confirming, the context should not have been destroyed yet")
	}
	// Wrap-up stage: wait for the ledger lock, then find the ledger already done and skip
	targets := e.feed.finalTargets()
	st := e.s.ScanDOMResume(context.Background(), targets, d)
	// The first round in flight (including that long confirmation) finished and was recorded in the
	// ledger; the pollution / query string steps that never got their turn after it was told to stop
	// are topped up by the wrap-up stage, and the first round is not redone
	if st.FinalDelta != 1 || st.FinalR1 != 0 || st.FinalSkipped != 0 {
		t.Fatalf("it should only top up the gaps and not redo the first round: %+v", st)
	}
	d.Stop() // the second call waits unconditionally for everything to exit
	if _, _, rel := e.gov.snapshot(); rel != 1 {
		t.Fatalf("once everything has exited the context should be destroyed once: %d", rel)
	}
	if v := ctxErr.Load(); v != nil {
		t.Fatalf("Stop should not cancel the confirmation in flight: %v", v)
	}
	fs := e.s.Findings()
	if len(fs) != 1 || fs[0].Confidence != model.ConfConfirmed {
		t.Fatalf("there should be exactly one finding with execution confirmed: %q", findingTuples(fs))
	}
}

// ctx cancelled: the worker goroutines all exit, the goroutine count returns to near the
// baseline, and Stop is idempotent.
func TestStreamCancelLeavesNoGoroutines(t *testing.T) {
	for _, phase := range []string{"O1", "O2"} {
		t.Run(phase, func(t *testing.T) {
			runtime.GC()
			base := runtime.NumGoroutine()
			e := newStreamEnv(t)
			e.f.latency = 2 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			d := e.s.StartDOMStream(ctx, e.opt)
			for i := 0; i < 30; i++ {
				e.feed.page(domURL(i), names(fmt.Sprintf("g%d_", i), 12), nil)
			}
			waitUntil(t, "work started", func() bool { return d.Stats().EarlyLoads > 0 })
			if phase == "O2" {
				d.CrawlEnded()
			}
			cancel()
			done := make(chan struct{})
			go func() { d.Stop(); d.Stop(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("Stop did not return after the cancellation")
			}
			waitUntil(t, "goroutine count back to the baseline", func() bool {
				runtime.GC()
				return runtime.NumGoroutine() <= base+2
			})
		})
	}
}

// Concurrency cap: during the overlap the background visits do not exceed the lane count; after
// the crawl ends they do not exceed the browser pool.
func TestStreamConcurrencyBounds(t *testing.T) {
	e := newStreamEnv(t)
	e.f.latency = 4 * time.Millisecond
	d := e.start(context.Background())
	for i := 0; i < 40; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("k%d_", i), 12), nil)
	}
	waitUntil(t, "work done during the overlap", func() bool { return d.Stats().EarlyLoads >= 20 })
	if p := e.f.bgPeak.Load(); p > int32(d.Lanes()) {
		t.Fatalf("the peak of background visits during the overlap, %d, exceeds the lane count %d", p, d.Lanes())
	}
	d.CrawlEnded()
	waitUntil(t, "done", func() bool { return d.Stats().EarlyDone >= 40 })
	st := d.Stop()
	if p := e.f.peak.Load(); p > 4 {
		t.Fatalf("total concurrency %d exceeds the browser pool of 4", p)
	}
	if d.Lanes() != 2 {
		t.Fatalf("the default concurrency 10 / pool 4 should give away 2 lanes: %d", d.Lanes())
	}
	_ = st
}

func TestOverlapLanes(t *testing.T) {
	cases := []struct {
		pool, conc int
		browser    bool
		want       int
	}{
		{4, 10, true, 2}, {4, 4, true, 1}, {4, 1, true, 1}, {8, 40, true, 4}, {8, 10, true, 2},
		{2, 10, true, 1}, {2, 100, true, 1}, {4, 10, false, 4}, {6, 10, false, 6},
	}
	for _, c := range cases {
		if got := overlapLanes(c.pool, c.conc, c.browser); got != c.want {
			t.Errorf("overlapLanes(%d,%d,%v)=%d want %d", c.pool, c.conc, c.browser, got, c.want)
		}
	}
}

// A worker goroutine panics: the ledger is voided, the other pages are unaffected, and the
// wrap-up stage redoes the voided page in full.
func TestStreamWorkerPanicPoisonsRecord(t *testing.T) {
	e := newStreamEnv(t)
	e.f.hook = func(idx int, c fakeCall) (res verifyRes, err error, ok bool) {
		if c.BG && strings.Contains(c.URL, "/s/p001") {
			panic("boom")
		}
		return verifyRes{}, nil, false
	}
	e.f.vulns[domURL(1)] = []fakeVuln{{"location.hash:?w01", "innerHTML"}}
	d := e.start(context.Background())
	for i := 0; i < 4; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("w%d_", i), 12), nil)
	}
	e.feed.page(domURL(1), names("w", 12), nil)
	waitUntil(t, "done", func() bool { st := d.Stats(); return st.Panics >= 1 && st.EarlyDone >= 3 })
	d.CrawlEnded()
	st := d.Stop()
	if st.Panics != 1 {
		t.Fatalf("panic once: %+v", st)
	}
	targets := e.feed.finalTargets()
	st = e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalFresh != 1 || st.FinalSkipped != 3 {
		t.Fatalf("the voided page is redone in full, the rest are skipped: %+v", st)
	}
}

// The regret governor: if, among the dependent pages already tested early, the share that needs
// a re-check because the ranking changed afterwards is too high, dependent pages are no longer
// released.
func TestStreamRegretGovernorLatches(t *testing.T) {
	e := newStreamEnv(t)
	e.opt.Gate = GateParams{Warmup: 5, Stable: 8}
	e.opt.GovMin = 4
	var clock atomic.Int64
	e.opt.Now = func() time.Time { return time.Unix(1_000_000+clock.Load(), 0) }
	var logs []string
	var lmu sync.Mutex
	e.opt.Logf = func(f string, a ...any) { lmu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); lmu.Unlock() }
	d := e.start(context.Background())

	// First build a stable ranking (a1..a12) so that the dependent pages are released
	for i := 0; i < 30; i++ {
		e.feed.page(domURL(i), names("a", 3), nil) // only 3 script names: the other 9 slots come from the site-wide ranking
	}
	// The ranking takes shape at the moment the batch above is absorbed; another batch just like it
	// then lets it stay "unchanged for long enough"
	waitUntil(t, "first batch absorbed", func() bool { return d.Stats().Absorbed >= 30 })
	for i := 30; i < 60; i++ {
		e.feed.page(domURL(i), names("a", 3), nil)
	}
	waitUntil(t, "dependent pages released", func() bool { return d.Stats().EarlyDep >= 5 })
	// The pages after that bring in 20 new, higher-frequency names (each appearing on more pages),
	// replacing the whole ranking prefix
	clock.Store(10)
	for i := 100; i < 220; i++ {
		e.feed.page(domURL(i), names("z", 12), nil)
		clock.Add(1)
		time.Sleep(time.Millisecond)
	}
	waitUntil(t, "regret governor latched", func() bool { return d.Stats().Latched })
	lmu.Lock()
	ok := false
	for _, l := range logs {
		ok = ok || strings.Contains(l, "the site-wide parameter-name ranking is still moving")
	}
	lmu.Unlock()
	if !ok {
		t.Fatalf("one log line should be recorded when it latches: %q", logs)
	}
	d.CrawlEnded()
	st := d.Stop()
	if !st.Latched {
		t.Fatalf("%+v", st)
	}
}

func TestStreamStartAndStopAreSafe(t *testing.T) {
	e := newStreamEnv(t)
	if s := e.s.StartDOMStream(context.Background(), DOMStreamOptions{Pool: 1, Feed: e.feed.Feed}); s != nil {
		t.Fatal("not enabled when the pool has only 1 tab")
	}
	if s := e.s.StartDOMStream(context.Background(), DOMStreamOptions{Pool: 4}); s != nil {
		t.Fatal("not enabled when there is no Feed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s := e.s.StartDOMStream(ctx, e.opt); s != nil {
		t.Fatal("not enabled when ctx is already cancelled")
	}
	noVer := New(e.s.cfg, e.s.cli, nil)
	if s := noVer.StartDOMStream(context.Background(), e.opt); s != nil {
		t.Fatal("not enabled when there is no browser")
	}
	var nilStream *DOMStream
	nilStream.CrawlEnded()
	if st := nilStream.Stop(); st.EarlyDone != 0 {
		t.Fatal("Stop on a nil should return the zero value")
	}
	if st := nilStream.Stats(); st.Absorbed != 0 {
		t.Fatal("Stats on a nil should return the zero value")
	}

	d := e.start(context.Background())
	d.CrawlEnded()
	d.CrawlEnded() // idempotent
	d.Stop()
	d.Stop()
	d.CrawlEnded() // harmless after Stop
	_ = d.Stats()
}

// Pages with no ledger (d is nil) degrade to plain ScanDOM.
func TestScanDOMResumeWithNilStreamEqualsScanDOM(t *testing.T) {
	targets := []DOMTarget{{URL: domURL(0), Params: []string{"q"}}, {URL: domURL(1), Params: []string{"id"}}}
	mk := func() (*fakeDOM, *Scanner) {
		f := newFakeDOM()
		f.vulns[domURL(0)] = []fakeVuln{{"location.hash:?q", "innerHTML"}}
		return f, newTestScanner(f)
	}
	fa, sa := mk()
	fb, sb := mk()
	sa.ScanDOM(context.Background(), targets)
	sb.ScanDOMResume(context.Background(), targets, nil)
	if fmt.Sprint(len(fa.callLog())) != fmt.Sprint(len(fb.callLog())) ||
		strings.Join(findingTuples(sa.Findings()), "|") != strings.Join(findingTuples(sb.Findings()), "|") {
		t.Fatal("a nil stream should be equivalent to ScanDOM")
	}
}

// Targets that appear only after the crawl ends and have injection points only (a form's submit
// URL): they are released and tested through in the tail stretch.
func TestStreamPointOnlyTargetsAreReleasedAtCrawlEnd(t *testing.T) {
	e := newStreamEnv(t)
	d := e.start(context.Background())
	e.feed.page(domURL(0), names("p", 12), nil)
	for _, n := range names("po", 12) {
		e.feed.point("http://dom.test/form/submit", n)
	}
	waitUntil(t, "absorb", func() bool { return d.Stats().Absorbed >= 1 })
	time.Sleep(30 * time.Millisecond)
	d.CrawlEnded()
	waitUntil(t, "point targets done", func() bool { return d.Stats().EarlyDone >= 2 })
	d.Stop()
	targets := e.feed.finalTargets()
	st := e.s.ScanDOMResume(context.Background(), targets, d)
	if len(targets) != 2 || st.FinalSkipped != 2 {
		t.Fatalf("both targets should be skipped: targets=%d %+v", len(targets), st)
	}
}

// The target gains a name of its own after the page event (a form discovered only on a later
// page): the wrap-up stage only tops up the gap.
func TestStreamLateOwnNamesBecomeFinalDelta(t *testing.T) {
	e := newStreamEnv(t)
	e.f.vulns[domURL(0)] = []fakeVuln{{"location.hash:?late", "innerHTML"}, {"location.search:late", "innerHTML"}}
	d := e.start(context.Background())
	e.feed.page(domURL(0), names("q", 12), nil)
	waitUntil(t, "done early", func() bool { return d.Stats().EarlyDone >= 1 })
	// During the crawl one more parameter on this page is discovered (just imagine it as: a form on
	// another page points at it)
	e.feed.point(domURL(0), "late")
	waitUntil(t, "absorb", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.ix != nil && len(d.ix.OwnNames(domURL(0))) == 1
	})
	d.CrawlEnded()
	d.Stop()
	targets := e.feed.finalTargets()
	// 12 script names + late as its own: its own names come first and squeeze out the last script
	// name
	n0 := len(e.f.callLog())
	st := e.s.ScanDOMResume(context.Background(), targets, d)
	if st.FinalDelta != 1 || st.FinalFrag != 1 || st.FinalQuery != 1 {
		t.Fatalf("there should be one fragment top-up + one batch of query string top-up: %+v", st)
	}
	fs := strings.Join(findingTuples(e.s.Findings()), "\n")
	if !strings.Contains(fs, "location.hash:?late") || !strings.Contains(fs, "location.search:late") {
		t.Fatalf("the re-check should find the data flow on late: %s", fs)
	}
	if got := len(nonConfirm(e.f.callLog()[n0:])); got != 2 {
		t.Fatalf("topping up the gaps should take exactly two visits: %d", got)
	}
}

// Regression guard: a Feed on the crawl-goroutine side that is very slow, or that panics, must
// not drag the scan down.
func TestStreamFeedPanicHaltsButDoesNotCrash(t *testing.T) {
	e := newStreamEnv(t)
	var calls atomic.Int32
	e.opt.Feed = func(int, int) ([]*model.InjectionPoint, []crawler.DonePage, int, int) {
		if calls.Add(1) == 2 {
			panic("feed exploded")
		}
		return nil, nil, 0, 0
	}
	d := e.start(context.Background())
	waitUntil(t, "halted", func() bool { return d.Stats().Halted })
	d.CrawlEnded()
	d.Stop()
}

// Quiesce does not wait: with a long confirmation in hand it returns at once, so the wrap-up
// stage can start immediately and wait for that page's ledger lock; the Stop afterwards waits
// unconditionally for everything to exit, the separate context is destroyed only then, and there
// is exactly one finding with execution confirmed.
func TestStreamQuiesceDoesNotWaitAndStopWaitsForStragglers(t *testing.T) {
	e := newStreamEnv(t)
	started := make(chan struct{})
	var once sync.Once
	e.f.confirm = func(ctx context.Context, rawURL, token string) (bool, error) {
		if !strings.Contains(rawURL, "/s/p000") {
			return false, nil
		}
		once.Do(func() { close(started) })
		select {
		case <-time.After(500 * time.Millisecond):
			return true, nil
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	e.f.vulns[domURL(0)] = []fakeVuln{{"location.hash:?c00", "innerHTML"}}
	d := e.start(context.Background())
	e.feed.page(domURL(0), names("c", 12), nil)
	<-started

	t0 := time.Now()
	d.CrawlEnded()
	d.Quiesce()
	d.Quiesce() // idempotent
	if el := time.Since(t0); el > 200*time.Millisecond {
		t.Fatalf("Quiesce should not wait: %v", el)
	}
	if lanes, prio, rel := e.gov.snapshot(); rel != 0 || len(prio) != 2 || prio[1] || lanes[len(lanes)-1] != 0 {
		t.Fatalf("Quiesce should restore the priority and the lanes at once, but the context has to wait for the goroutines to exit: lanes=%v prio=%v released=%d", lanes, prio, rel)
	}
	st := e.s.ScanDOMResume(context.Background(), e.feed.finalTargets(), d)
	if st.FinalDelta != 1 || st.FinalR1 != 0 {
		t.Fatalf("the wrap-up stage should wait for the ledger lock and only top up the gaps: %+v", st)
	}
	d.Stop()
	if _, _, rel := e.gov.snapshot(); rel != 1 {
		t.Fatalf("by the time Stop returns every goroutine has exited, so the context should have been destroyed once: %d", rel)
	}
	if fs := e.s.Findings(); len(fs) != 1 || fs[0].Confidence != model.ConfConfirmed {
		t.Fatalf("there should be exactly one finding with execution confirmed: %q", findingTuples(fs))
	}
}
