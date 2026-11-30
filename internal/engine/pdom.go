package engine

import (
	"context"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/verify"
)

// The two small pieces of parallel DOM (--parallel-dom) on the engine side: whether it can be
// turned on, and the closing summary.
// They sit in a file of their own, so the default flow's Run only gains a few lines of wiring.

// parallelDOMBlocker returns the reason parallel DOM cannot be enabled (an empty string means it
// can).
//
// Conditions: there is a browser and DOM detection is not off; it is not "crawl first, then scan"
// (sequential mode); it is not verify mode (that sends attack payloads, and once they are
// interleaved with the crawl it is very hard to tell which step caused a problem); the browser tab
// pool is at least 2 (otherwise there is no slot to give away).
func parallelDOMBlocker(opts Options, cfg *config.Config, ver scanner.Verifier, browser *verify.Browser) string {
	switch {
	case !cfg.EnableDOM || ver == nil || browser == nil:
		return "no usable browser, or DOM detection is off"
	case opts.Sequential:
		return "crawl-first-then-scan was selected (sequential mode)"
	case opts.Confirm:
		return "verify mode (--confirm) does not run in parallel"
	case cfg.BrowserPool < 2:
		return "only 1 browser tab, no slot to give away"
	}
	return ""
}

// startParallelDOM starts parallel DOM if the conditions hold; nil means it was not enabled (the
// reason has already been logged).
// When it cannot be enabled the behaviour is exactly the same as without this option.
func startParallelDOM(ctx context.Context, opts Options, cfg *config.Config, ver scanner.Verifier, browser *verify.Browser,
	sc *scanner.Scanner, cw interface {
		EnableDOMFeed()
	}, feed scanner.DOMStreamOptions, sink Sink) *scanner.DOMStream {
	if !opts.ParallelDOM || ctx.Err() != nil {
		return nil
	}
	if reason := parallelDOMBlocker(opts, cfg, ver, browser); reason != "" {
		sink.Log("parallel DOM not enabled: %s, running the default flow (DOM is checked after the crawl).", reason)
		return nil
	}
	// Gov is assigned only when a browser really does exist: stuffing a nil *verify.Browser into an
	// interface yields a non-nil interface value, which only panics when it is called.
	feed.Gov = browser
	return launchParallelDOM(ctx, cfg, sc, cw, feed, sink)
}

// launchParallelDOM is the second half of the start-up (the conditions are already met and feed.Gov
// is in place): start the coordinator, switch on the crawler's finished-page registration, and say
// what was turned on.
// It is a function of its own so that engine-level tests can drive the same stretch of code with a
// fake browser.
func launchParallelDOM(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, cw interface {
	EnableDOMFeed()
}, feed scanner.DOMStreamOptions, sink Sink) *scanner.DOMStream {
	dom := sc.StartDOMStream(ctx, feed)
	if dom == nil {
		return nil
	}
	cw.EnableDOMFeed() // must happen before Run
	sink.Log("parallel DOM is on: already-crawled pages are checked early during the crawl so DOM results appear sooner (at most %d/%d browser tabs at a time, browser scheduling priority lowered, early detection runs in a separate browser context); pages not tested in time are completed after the crawl. The aim is coverage identical to the default flow, but pages whose behaviour depends on browser state (cookies, local storage) may produce extra or missing findings; the crawl may be a little slower.",
		dom.Lanes(), cfg.BrowserPool)
	return dom
}

// scanDOMFinal is the closing DOM stage when parallel DOM is on (the dom != nil branch in the
// engine's DOM section).
func scanDOMFinal(ctx context.Context, sc *scanner.Scanner, dom *scanner.DOMStream, targets []scanner.DOMTarget, sink Sink) {
	skipped, delta, fresh := sc.ClassifyFinal(targets, dom)
	sink.Log("checking for DOM XSS, %d pages in all (%d of them already finished early and skipped outright, %d only filling the gaps, %d still tested)...",
		len(targets), skipped, delta, fresh)
	st := sc.ScanDOMResume(ctx, targets, dom)
	if ctx.Err() == nil {
		logParallelDOMSummary(sink, st)
	}
}

// logParallelDOMSummary accounts for what parallel DOM did and what it topped up, once the closing
// stage has finished.
func logParallelDOMSummary(sink Sink, st scanner.DOMStreamStats) {
	share := 0.0
	if all := st.EarlyLoads + st.FinalDeltaLoads; all > 0 {
		share = 100 * float64(st.FinalDeltaLoads) / float64(all)
	}
	sink.Log("parallel DOM summary: %d pages finished early (%d browser visits, blocked %d times, failed %d times); %d pages had their gaps filled (%d visits: round one %d, fragment %d, query %d), the top-up visits are %.1f%% of all the DOM visits this time (an upper bound); %d pages overflowed the queue, records capped at %d pages.",
		st.EarlyDone, st.EarlyLoads, st.EarlyBlocked, st.EarlyFailed,
		st.FinalDelta, st.FinalDeltaLoads, st.FinalR1, st.FinalFrag, st.FinalQuery, share,
		st.QueueDropped, st.RecordsCap)
	if st.FinalStale > 0 {
		sink.Log("parallel DOM: on %d pages the cookies the separate context held during early detection were already stale, round one was redone in the default context, and of those %d behaved differently and had the whole page retested.", st.FinalStale, st.FinalStaleDiff)
	}
}
