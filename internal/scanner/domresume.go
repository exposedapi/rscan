package scanner

import (
	"context"
	"sync"
	"time"
)

// ScanDOMResume is the final DOM stage in parallel DOM mode.
//
// It walks exactly the same target list in exactly the same order as ScanDOM (the targets are still
// computed fresh by the untouched BuildDOMTargets, using the final site-wide ranking and the final
// own names), and for each page:
//   - no ledger (no time to test it early, the queue overflowed, the ledger hit its cap, not an HTML
//     page...): the untouched scanDOMTarget, the whole page as before;
//   - the ledger is voided (the early stage panicked on it): the same;
//   - the cookies the early stage's first round got are already out of date (other cookie names have
//     since appeared in the default context, see cookieStale):
//     redo the first round once with the default semantics and compare it with that early round; if
//     they are the same keep the ledger, if they differ retest the whole page;
//   - the ledger proves everything is done (domNeeds is false): skip it;
//   - everything else: scanDOMIncremental tops up what the ledger shows is missing -- the (location,
//     name) pairs the final names do not cover are topped up, and the steps the early stage had
//     blocked / failed are redone with the default semantics.
//
// The final stage uses the default context (no background marker), is not limited by lanes, and has
// its priority restored: the semantics are exactly the default flow.
// Taking the ledger lock waits for an early-stage goroutine that is still on the step it has in hand
// (there may still be one after the Stop timeout), so two executors never work on one ledger at once.
func (s *Scanner) ScanDOMResume(ctx context.Context, targets []DOMTarget, d *DOMStream) DOMStreamStats {
	if d == nil {
		s.ScanDOM(ctx, targets)
		return DOMStreamStats{}
	}
	if s.ver == nil {
		return d.Stats()
	}
	sem := make(chan struct{}, s.cfg.BrowserPool)
	var wg sync.WaitGroup

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t DOMTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			rec := d.recordFor(stripFragment(t.URL))
			if rec == nil {
				d.finalFresh.Add(1)
				s.scanDOMTarget(ctx, t)
				return
			}
			rec.mu.Lock()
			defer rec.mu.Unlock()
			if rec.poisoned {
				d.finalFresh.Add(1)
				s.scanDOMTarget(ctx, t)
				return
			}
			if d.cookieStale(ctx, t.URL, rec) {
				d.finalStale.Add(1)
				rec.reopenR1()
			}
			if !s.domNeeds(t, rec) {
				// Take a look before skipping: if that round was left undone only "because the
				// query string probe is disabled for this host", it has to be recorded faithfully
				// in the coverage record. On the default path this round reaches scanDOMIncremental
				// and gets noted there, while the final-stage gate skips it outright, so if it is
				// not topped up here nobody will ever note it (and the report would describe the
				// gap as clean).
				if s.domQueryRoundLost(t, rec) {
					s.queryRoundSkipped(hostOf(t.URL))
				}
				d.finalSkipped.Add(1)
				return
			}
			d.finalDelta.Add(1)
			s.scanDOMIncremental(ctx, t, rec, domPhase{onLoad: d.countFinalLoad})
			if rec.staleDiff {
				rec.staleDiff = false
				d.finalStaleDiff.Add(1)
			}
		}(t)
	}
	wg.Wait()
	return d.Stats()
}

// CookieViewer is the browser's answer to "which cookie names are in the default context now"
// (verify.Browser implements it, and in tests it can be a fake).
// When Gov does not implement it, no cookie-staleness judgement is made (without a separate context
// the problem does not arise).
type CookieViewer interface {
	DefaultCookieNames(ctx context.Context, pageURL string) ([]string, error)
}

// cookieStale decides, for a page whose first round was tested early, whether the cookies that first
// round got are already out of date: some cookie name that is now valid for this page in the default
// context was not in the hands of that early round. If it cannot be read (an error) it is treated as
// out of date -- better to redo the first round one more time than to risk "it was tested cold, so
// call it tested". The caller must hold rec.mu.
func (d *DOMStream) cookieStale(ctx context.Context, pageURL string, rec *domRecord) bool {
	if !rec.cookieKnown || !rec.r1Done || rec.abandoned {
		return false
	}
	cv, ok := d.opt.Gov.(CookieViewer)
	if !ok || d.opt.Gov == nil {
		return false
	}
	names, err := cv.DefaultCookieNames(ctx, pageURL)
	if err != nil {
		return true
	}
	for _, n := range names {
		if !containsName(rec.cookieR1, n) {
			return true
		}
	}
	return false
}

func (d *DOMStream) countFinalLoad(k domLoadKind) {
	d.finalDeltaLoads.Add(1)
	switch k {
	case loadR1:
		d.finalR1.Add(1)
	case loadFrag:
		d.finalFrag.Add(1)
	case loadMsg:
		d.finalMsg.Add(1)
	case loadQuery:
		d.finalQuery.Add(1)
	}
}

// ClassifyFinal estimates, before the final stage starts, how many pages will be skipped / have only
// their gaps topped up / be checked as a whole page; it is used only for the opening line in the log.
// A ledger that an early-stage goroutine is holding (the lock cannot be taken) counts as "gaps topped
// up".
func (s *Scanner) ClassifyFinal(targets []DOMTarget, d *DOMStream) (skipped, delta, fresh int) {
	for _, t := range targets {
		rec := d.recordFor(stripFragment(t.URL))
		if rec == nil {
			fresh++
			continue
		}
		if !rec.mu.TryLock() {
			delta++
			continue
		}
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stale := d.cookieStale(cctx, t.URL, rec)
		cancel()
		switch {
		case rec.poisoned:
			fresh++
		case stale:
			delta++
		case !s.domNeeds(t, rec):
			skipped++
		default:
			delta++
		}
		rec.mu.Unlock()
	}
	return skipped, delta, fresh
}
