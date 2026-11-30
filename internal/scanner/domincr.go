package scanner

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/verify"
)

// The "resumable" detection used by parallel DOM.
//
// scanDOMTarget (dom.go) does all of one page's detection in a single go, it cannot pause half way and it does not remember how far it got.
// Parallel DOM has to test part of a page before the crawl has ended and top up what is missing once the crawl is over, so it needs a ledger of "what has already been tested on this page":
// domRecord. scanDOMIncremental is the version that works from the ledger -- the same set of steps, the same order,
// recording in the ledger only once a step is done; a step that did not finish (an error, blocked, a timeout, a stop request) is not recorded and is picked up again next time.
//
// Deliberately not one byte of scanDOMTarget / ScanDOM / BuildDOMTargets is changed: the behaviour of the default flow is proved unchanged by the diff,
// while the behaviour of this file when "the ledger is empty and the phase is the default phase" is pinned identical to it by TestIncrementalMatchesDefault.

// domRecord is one page's detection ledger. Only one worker holds mu at any one time.
type domRecord struct {
	mu sync.Mutex

	dep       bool                     // during early detection its names depend on the site-wide ranking
	mined     []string                 // the script names at creation time (read-only slice header)
	handlers  []crawler.MessageHandler // the message handlers at creation time (read-only, used to rebuild the message shapes when resuming)
	r1Done    bool                     // round one (fragment + non-URL sources) is complete
	framework string                   // the front-end template framework seen in round one
	ppDone    bool                     // prototype-chain pollution probing is complete
	tmplDone  bool                     // template injection probing is complete (not needed when there is no framework)
	abandoned bool                     // under default semantics round one was blocked, gave up (like scanDOMTarget, nothing after it is done)
	reserved  bool                     // round one's fragment carried the static reserve list
	msgSig    string                   // the signature of the message shapes delivered in round one
	frag      []string                 // names already covered by the fragment probe (append only)
	query     []string                 // names already covered by the query string probe (append only)
	done      map[string]bool

	// The early phase's round one runs in a separate browser context, so the cookies it gets may be fewer than the default flow's (after the crawl, same profile directory).
	// When cookieKnown is true, cookieR1 is the cookie names visible to this page in the background context at that moment; if the final phase finds that
	// other names have since appeared in the default context (session / consent cookies that only turned up during the crawl), this page's round one is redone under default semantics
	// and the result compared with the early round: identical means the early ledger is kept, different means the page's behaviour depends on these cookies, so the whole page is retested.
	cookieKnown bool
	cookieR1    []string
	r1Obs       []r1Obs // round one's observations (which position a sink match is attributed to + the framework), used to compare with the redone round
	cmp         *r1Cmp  // the control attached while the final phase redoes round one
	staleDiff   bool    // the most recent redo of round one found different behaviour (whole page retested)

	blockedEarly int8  // how many times the early phase was blocked (not counted in the global block statistics)
	failedEarly  int8  // how many times the early phase failed
	loads        int32 // how many browser visits were started for this page
	poisoned     bool  // panicked during execution: the final phase treats it as having no ledger and starts the whole page again
	deferred     bool  // the previous round left the query string round for later

	// gmu protects view: the scheduler / the regret gate must not take mu while reading the ledger (one step by a worker may hold it for several seconds),
	// so every time a worker finishes a step it copies the few fields others need to see in here. Lock order: mu -> gmu, d.mu -> gmu.
	gmu  sync.Mutex
	view recView
}

// recView is the part of the ledger the scheduler gets to see.
type recView struct {
	r1Done, reserved, abandoned, poisoned, deferred bool
	blockedEarly                                    int8
	frag                                            []string
}

// publishLocked copies the current state over for the scheduler. The caller must hold r.mu.
func (r *domRecord) publishLocked() {
	r.gmu.Lock()
	r.view = recView{
		r1Done: r.r1Done, reserved: r.reserved, abandoned: r.abandoned,
		poisoned: r.poisoned, deferred: r.deferred, blockedEarly: r.blockedEarly,
		frag: r.frag[:len(r.frag):len(r.frag)],
	}
	r.gmu.Unlock()
}

func (r *domRecord) snapshot() recView {
	r.gmu.Lock()
	defer r.gmu.Unlock()
	return r.view
}

func containsName(list []string, n string) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// fragCovered decides whether a name has already been exactly covered by the fragment probe: it appeared at an "exact name" position in some fragment probe.
//
// In a round one that carried the static reserve list (rec.reserved), the reserve names are merely appended at the tail of the fragment: a page that only reads the fragment's prefix never sees them at all,
// so the reserve list can only report extra findings, it cannot count as "this name has been tested" -- for a name in the final list that only ever appeared in the reserve list,
// the final phase must still top up one fragment probe at the exact position (see domNeeds).
func fragCovered(frag []string, n string) bool {
	return containsName(frag, n)
}

// fragSeen is the loose "seen": an exact name, or, when the reserve list was carried, a name that falls inside the reserve list. It is only used, when comparing the observations of the early and the redone round,
// to decide whether a given position was probed on both sides; it is not used to decide coverage.
func fragSeen(frag []string, reserved bool, n string) bool {
	if containsName(frag, n) {
		return true
	}
	if reserved {
		_, ok := domReserveSet()[n]
		return ok
	}
	return false
}

// shapesSig is the signature of a set of message shapes (fmt prints map keys in sorted order, so it is stable).
func shapesSig(shapes []map[string]string) string {
	if len(shapes) == 0 {
		return ""
	}
	return fmt.Sprint(shapes)
}

// domLoadKind distinguishes which kind a browser visit is; used only for statistics.
type domLoadKind int

const (
	loadR1 domLoadKind = iota
	loadFrag
	loadMsg
	loadQuery
)

// domPhase describes the nature of this execution. The zero value is the default phase (used by the final phase): default semantics, no reserve list, no yielding.
type domPhase struct {
	// early true means the early phase: a step that was blocked / failed is not recorded in the ledger and does not touch the global block statistics or the host give-up count,
	// it is left for the final phase to redo under default semantics.
	early bool
	// When reserve is non-empty, the tail of round one's fragment additionally carries this list (only inside the fragment, no extra visit; it only reports extra findings, it does not count as coverage).
	reserve []string
	// deferQuery true means the query string round is not done (left until after the crawl ends, then done in one go on the final names).
	deferQuery bool
	// Closing stop means stop now: it is checked between steps, a step already in flight finishes as usual.
	stop <-chan struct{}
	// abort returning true means the whole early phase has been disabled (the blocked / failed count reached the threshold); it is handled like stop.
	abort func() bool

	onEarlyBlocked func()
	onEarlyFailed  func(err error)
	onEarlyOK      func()
	onLoad         func(kind domLoadKind)
}

func (ph *domPhase) load(k domLoadKind) {
	if ph.onLoad != nil {
		ph.onLoad(k)
	}
}

// interrupted reports whether the early phase has been stopped (it only takes effect for the early phase).
func (ph *domPhase) interrupted() bool {
	if !ph.early {
		return false
	}
	select {
	case <-ph.stop:
		return true
	default:
	}
	return ph.abort != nil && ph.abort()
}

type stepResult int

const (
	stepOK          stepResult = iota // the visit succeeded, the result can be processed
	stepBlocked                       // the visit succeeded but the page is the WAF's block page
	stepFailedEarly                   // a failure in the early phase: an error, or no page state was read (a timeout); this step does not count as done
	stepErr                           // an error under default semantics: like scanDOMTarget it counts as visited, but there is no result to process
)

// judgeVisit decides the result of one visit according to the phase, and at the same time records the failed / blocked ledger.
//
// The early phase's completion condition: err == nil and page state was read (res.URL non-empty) and it is not a block page.
// A timeout does not return an error inside Browser.visit, it returns a result that read nothing at all (URL empty) --
// the default flow treats that as "tested", the early phase cannot: otherwise, as soon as the machine gets busy, the early phase would record a large batch of pages
// as "fully tested" and the final phase would never top them up again.
func (s *Scanner) judgeVisit(ph *domPhase, rec *domRecord, res verify.VisitResult, err error) stepResult {
	if !ph.early {
		if err != nil {
			return stepErr
		}
		if res.Blocked {
			return stepBlocked
		}
		return stepOK
	}
	if err != nil || res.URL == "" {
		rec.failedEarly++
		if ph.onEarlyFailed != nil {
			ph.onEarlyFailed(err)
		}
		return stepFailedEarly
	}
	if res.Blocked {
		rec.blockedEarly++
		if ph.onEarlyBlocked != nil {
			ph.onEarlyBlocked()
		}
		return stepBlocked
	}
	if ph.onEarlyOK != nil {
		ph.onEarlyOK()
	}
	return stepOK
}

// scanDOMIncremental detects one page from the ledger and returns "everything it was asked to do is done". The caller must hold rec.mu.
//
// The steps and their order are identical to scanDOMTarget (S1 round one, S2 fragment top-up, S3 message shapes, S4 pollution / template, S5 query string),
// the only differences being: every step looks at the ledger first and does not redo what has been done; the ledger is recorded only once a step is done (the visit returned, the result was processed, ctx was not cancelled);
// the early phase's blocked / failed outcomes are neither recorded in the ledger nor touch the global statistics.
// abandonBlockedPage clears up the mess of "under default semantics this page's visit was blocked", item for item identical to the default path (dom.go:160-166):
// record one block and -- if this block takes that host exactly past the disable threshold -- faithfully record that this page really did lose the query string round.
//
// The consequence of dropping that second half is silent: the visit sequence, the finding count and the block count all show no difference, only the host list for
// "the query string round was skipped" in the coverage record loses one entry out of nowhere, and so the report calls a real coverage gap "clean".
// queryRoundSkipped itself only records in the ledger when the host really is disabled (the skip in queryprobe.go), so calling it unconditionally here
// does not over-record; that outer check is only "did this page have a query string round to lose in the first place".
func (s *Scanner) abandonBlockedPage(t DOMTarget, rec *domRecord, slots []slot, pageHost string) {
	s.noteBlocked(t.URL)
	if len(QueryProbeURL(t.URL, QuerySlots(slots))) > 0 {
		s.queryRoundSkipped(pageHost)
	}
	rec.abandoned = true
}

func (s *Scanner) scanDOMIncremental(ctx context.Context, t DOMTarget, rec *domRecord, ph domPhase) (complete bool) {
	if ctx.Err() != nil {
		return false
	}
	if rec.abandoned {
		return true
	}
	prefix := "xq" + detect.RandToken(8)
	slots := buildSlots(t, prefix, maxDOMParamsPerPage)
	if len(slots) == 0 {
		return true
	}
	// The query string probe's switch is kept per host (see queryprobe.go): both the verdict and the ledger need this page's host name.
	// It is hoisted to the top of the function because the block clean-up in S1/S2/S3 and S5's query string round all need it, matching the position at dom.go:135.
	pageHost := hostOf(t.URL)
	if rec.done == nil {
		rec.done = map[string]bool{}
	}
	defer rec.publishLocked()

	var fragNames, queryNames []string
	for _, sl := range slots {
		switch sl.kind {
		case slotFragmentQuery:
			fragNames = append(fragNames, sl.param)
		case slotQuery:
			if safeParamName(sl.param) {
				queryNames = append(queryNames, sl.param)
			}
		}
	}

	// ---- S1: round one ----
	//
	// Fragment probing + non-URL sources + prototype-chain pollution + template injection, the same as scanDOMTarget's round one.
	if !rec.r1Done {
		fragSlots := FragmentSlots(slots)
		nonURL := NonURLSlots(slots)
		all := slots
		var extra []slot
		if len(ph.reserve) > 0 {
			extra = reserveSlots(slots, prefix, ph.reserve)
			all = append(append([]slot(nil), slots...), extra...)
		}
		s.Stats.BrowserChecks.Add(1)
		rec.loads++
		ph.load(loadR1)
		src := SourceTaintsFor(nonURL)
		for _, sl := range nonURL {
			if sl.kind == slotPostMessage {
				src.MessageShapes = fillMessageShapes(t.MsgShapes, sl.probeValue())
				break
			}
		}
		// The early phase: ask the background context to report which cookie names it holds during this visit (see verify/bgcookies.go).
		vctx := ctx
		var cobs *verify.BGObserver
		if ph.early {
			cobs = verify.NewBGObserver()
			vctx = verify.WithBGObserver(ctx, cobs)
		}
		res, err := s.ver.VisitWithSources(vctx, reservedFragmentURL(t.URL, fragSlots, extra), prefix, src)
		if ctx.Err() != nil {
			return false
		}
		rec.cookieKnown, rec.cookieR1 = false, nil
		switch s.judgeVisit(&ph, rec, res, err) {
		case stepFailedEarly:
			return false
		case stepBlocked:
			if ph.early {
				return false
			}
			s.abandonBlockedPage(t, rec, slots, pageHost)
			rec.cmp = nil
			return true
		case stepOK:
			s.noteLibs(t.URL, res.Libs)
			s.processSinks(ctx, t.URL, all, res, rec.done)
			if ctx.Err() != nil {
				return false
			}
			rec.framework = res.Framework
			obsNow := r1Observations(all, res)
			if rec.cmp != nil && r1Differs(rec.cmp, obsNow, fragNames) {
				// The page's behaviour in the default context (carrying the state built up by the crawl) differs from the early round: that early ledger cannot be trusted,
				// so pollution / template / query string are all redone under default semantics.
				rec.ppDone, rec.tmplDone = false, false
				rec.query, rec.deferred = nil, false
				rec.staleDiff = true
			}
			rec.r1Obs = obsNow
			if cobs != nil {
				rec.cookieR1, rec.cookieKnown = cobs.Cookies()
			}
		case stepErr:
			// The default flow: a round one that errored does no pollution / template probing and goes straight to the query string round.
			rec.ppDone, rec.tmplDone = true, true
		}
		rec.cmp = nil
		rec.r1Done = true
		rec.reserved = len(extra) > 0
		rec.msgSig = shapesSig(t.MsgShapes)
		rec.frag = append(rec.frag, fragNames...)
		rec.publishLocked()
	}

	// ---- S2: fragment top-up ----
	//
	// Names in the final set to be tested that round one did not cover (the ranking changed later, the target later gained names of its own)
	// are topped up in one visit. The whole fragment position must be carried along: a script that reads the entire fragment gets the whole string.
	var missingFrag []string
	for _, n := range fragNames {
		if !fragCovered(rec.frag, n) {
			missingFrag = append(missingFrag, n)
		}
	}
	if len(missingFrag) > 0 {
		if ph.interrupted() {
			return false
		}
		var sel []slot
		for _, sl := range slots {
			if sl.kind == slotFragmentWhole || (sl.kind == slotFragmentQuery && containsName(missingFrag, sl.param)) {
				sel = append(sel, sl)
			}
		}
		s.Stats.BrowserChecks.Add(1)
		rec.loads++
		ph.load(loadFrag)
		res, err := s.ver.Visit(ctx, FragmentProbeURL(t.URL, sel), prefix)
		if ctx.Err() != nil {
			return false
		}
		switch s.judgeVisit(&ph, rec, res, err) {
		case stepFailedEarly:
			return false
		case stepBlocked:
			if ph.early {
				return false
			}
			s.abandonBlockedPage(t, rec, slots, pageHost)
			return true
		case stepOK:
			s.processSinks(ctx, t.URL, slots, res, rec.done)
			if ctx.Err() != nil {
				return false
			}
		}
		rec.frag = append(rec.frag, missingFrag...)
		rec.publishLocked()
	}

	// ---- S3: message shapes ----
	//
	// A page's message handlers are registered one by one during the crawl; shapes that only appeared / changed after round one
	// are delivered once on their own (only the message, no repeat of the other sources).
	if n := len(t.MsgShapes); n > 0 && rec.msgSig != shapesSig(t.MsgShapes) {
		if ph.interrupted() {
			return false
		}
		var pm slot
		for _, sl := range slots {
			if sl.kind == slotPostMessage {
				pm = sl
				break
			}
		}
		s.Stats.BrowserChecks.Add(1)
		rec.loads++
		ph.load(loadMsg)
		src := verify.SourceTaints{Message: pm.probeValue(), MessageShapes: fillMessageShapes(t.MsgShapes, pm.probeValue())}
		res, err := s.ver.VisitWithSources(ctx, stripFragment(t.URL), prefix, src)
		if ctx.Err() != nil {
			return false
		}
		switch s.judgeVisit(&ph, rec, res, err) {
		case stepFailedEarly:
			return false
		case stepBlocked:
			if ph.early {
				return false
			}
			s.abandonBlockedPage(t, rec, slots, pageHost)
			return true
		case stepOK:
			s.processSinks(ctx, t.URL, slots, res, rec.done)
			if ctx.Err() != nil {
				return false
			}
		}
		rec.msgSig = shapesSig(t.MsgShapes)
		rec.publishLocked()
	}

	// ---- S4: prototype-chain pollution / template injection ----
	//
	// The early phase uses the "report success or failure" variants (domincr_probes.go): a visit that errored / timed out / was blocked must not be recorded as done,
	// otherwise, as soon as the machine gets busy, the final phase would never top it up again. The default phase calls the default flow's functions as they are.
	if !rec.ppDone {
		if ph.interrupted() {
			return false
		}
		if ph.early {
			if !s.probePPEarly(ctx, &ph, rec, t.URL) {
				return false
			}
		} else {
			s.probePrototypePollution(ctx, t.URL)
		}
		if ctx.Err() != nil {
			return false
		}
		rec.ppDone = true
		rec.publishLocked()
	}
	if rec.framework != "" && !rec.tmplDone {
		if ph.interrupted() {
			return false
		}
		if ph.early {
			if !s.probeTemplateEarly(ctx, &ph, rec, t.URL, slots, rec.framework) {
				return false
			}
		} else {
			s.probeTemplateInjection(ctx, t.URL, slots, rec.framework)
		}
		if ctx.Err() != nil {
			return false
		}
		rec.tmplDone = true
		rec.publishLocked()
	}

	// ---- S5: the query string round ----
	//
	// This round really does go to the server, sent in small batches. Being blocked in the default phase is handled by the default flow (record one, possibly trip the stop-loss);
	// being blocked in the early phase is only recorded on this page's ledger and left for the final phase to redo.
	var missingQuery []string
	for _, n := range queryNames {
		if !containsName(rec.query, n) {
			missingQuery = append(missingQuery, n)
		}
	}
	if len(missingQuery) == 0 {
		rec.deferred = false
		return true
	}
	if ph.deferQuery {
		rec.deferred = true
		return true
	}
	rec.deferred = false
	// A round left undone because of the disable must be recorded in the list for "the query string round was skipped" (written the same way as dom.go:198-201),
	// otherwise in parallel mode this coverage gap is invisible in the report, which amounts to silently testing less. pageHost is taken at the top of the function.
	if s.queryProbeDisabled(pageHost) {
		s.queryRoundSkipped(pageHost)
		return true
	}
	var usable []slot
	for _, sl := range slots {
		if sl.kind == slotQuery && safeParamName(sl.param) && containsName(missingQuery, sl.param) {
			usable = append(usable, sl)
		}
	}
	complete = true
	for i := 0; i < len(usable); i += maxQueryProbeParams {
		if ctx.Err() != nil {
			return false
		}
		if s.queryProbeDisabled(pageHost) {
			s.queryRoundSkipped(pageHost)
			return true
		}
		if ph.interrupted() {
			return false
		}
		j := min(i+maxQueryProbeParams, len(usable))
		batch := usable[i:j]
		markCovered := func() {
			for _, sl := range batch {
				rec.query = append(rec.query, sl.param)
			}
			rec.publishLocked()
		}
		urls := QueryProbeURL(t.URL, batch)
		if len(urls) == 0 {
			markCovered()
			continue
		}
		u := urls[0]
		s.Stats.BrowserChecks.Add(1)
		rec.loads++
		ph.load(loadQuery)
		res, err := s.ver.Visit(ctx, u, prefix)
		if ctx.Err() != nil {
			return false
		}
		switch s.judgeVisit(&ph, rec, res, err) {
		case stepFailedEarly:
			complete = false
			continue
		case stepBlocked:
			if ph.early {
				complete = false
				continue
			}
			s.noteBlocked(u)
			markCovered()
			continue
		case stepErr:
			markCovered()
			continue
		}
		s.processSinks(ctx, t.URL, slots, res, rec.done)
		if ctx.Err() != nil {
			return false
		}
		markCovered()
	}
	return complete
}

// domNeeds decides whether the final phase still has work to do for this page. The caller must hold rec.mu.
//
// It returns false only when "the ledger proves everything is done": round one, pollution and template (when there is a framework) are all complete,
// every final name is covered by the fragment probe, no message shape was added, and the query string round (when it is not disabled) has tested every final name too.
// A page already given up on under default semantics (round one was blocked) needs nothing more either, the same as scanDOMTarget.
func (s *Scanner) domNeeds(t DOMTarget, rec *domRecord) bool {
	if rec.abandoned {
		return false
	}
	if !rec.r1Done || !rec.ppDone || (rec.framework != "" && !rec.tmplDone) {
		return true
	}
	names := dedupeNames(t.URL, t.Params, maxDOMParamsPerPage)
	for _, n := range names {
		if !fragCovered(rec.frag, n) {
			return true
		}
	}
	if len(t.MsgShapes) > 0 && rec.msgSig != shapesSig(t.MsgShapes) {
		return true
	}
	// This is only the "is there still work to do" verdict, not a round actually being skipped, so it checks without recording --
	// domNeeds is also called by ClassifyFinal as a pure classification predicate, and recording the ledger here would let log statistics change the ledger out of nowhere.
	// The real recording happens in scanDOMIncremental (disabled half way through) and at the final gate (see domQueryRoundLost).
	if !s.queryProbeDisabled(hostOf(t.URL)) {
		for _, n := range names {
			if safeParamName(n) && !containsName(rec.query, n) {
				return true
			}
		}
	}
	return false
}

// domQueryRoundLost decides whether this page is one where "only because the query string probe is disabled for this host was the query string round left undone".
// The caller must hold rec.mu.
//
// Its one and only reason to exist is to make up for a silent coverage gap: the final gate sees domNeeds false and skips this page,
// and domNeeds can be false for two reasons -- everything really is done, and "all that is left are query string names, but this host is disabled".
// The second one really is one round less tested, and if it is not recorded this host will not appear in the report's list for "the query string round was skipped",
// and so a real coverage gap gets called clean. The rec.abandoned path is not recorded here (abandonBlockedPage has already recorded it).
func (s *Scanner) domQueryRoundLost(t DOMTarget, rec *domRecord) bool {
	if rec.abandoned || !s.queryProbeDisabled(hostOf(t.URL)) {
		return false
	}
	for _, n := range dedupeNames(t.URL, t.Params, maxDOMParamsPerPage) {
		if safeParamName(n) && !containsName(rec.query, n) {
			return true
		}
	}
	return false
}

// ---- the fragment reserve list ----

var reserveCache struct {
	once sync.Once
	list []string
	set  map[string]struct{}
}

func initReserve() {
	reserveCache.once.Do(func() {
		set := map[string]struct{}{}
		var list []string
		add := func(n string) {
			if _, ok := set[n]; !ok {
				set[n] = struct{}{}
				list = append(list, n)
			}
		}
		for _, n := range crawler.KnownParamNames() {
			add(n)
		}
		for _, n := range commonFragmentParams {
			add(n)
		}
		sort.Strings(list)
		reserveCache.list, reserveCache.set = list, set
	})
}

// domReserveNames is the fragment reserve list: the high-value names the crawler recognises + a static fallback list, deduplicated and sorted, about 85 of them.
// For a page whose ranking has not settled yet (its names depend on the site-wide ranking), early detection appends them all at the tail of the fragment probe: the fragment is not sent to the server
// and costs no extra browser visit, so it can report a few more findings. But they are only a "bonus" probe, they do not count as coverage -- a page that only reads the fragment's prefix never sees the tail,
// so a name among the final names must still be probed once at its exact position (see fragCovered / domNeeds).
func domReserveNames() []string {
	initReserve()
	return reserveCache.list
}

func domReserveSet() map[string]struct{} {
	initReserve()
	return reserveCache.set
}

// reserveSlots appends, on top of slots, the names from the reserve list that do not appear yet, at fragment positions only.
// The taint suffixes carry on numbering from the existing positions; the suffix is only two letters, so it goes as far as 26*26.
func reserveSlots(slots []slot, prefix string, reserve []string) []slot {
	have := make(map[string]struct{}, len(slots))
	for _, sl := range slots {
		if sl.param != "" {
			have[sl.param] = struct{}{}
		}
	}
	var out []slot
	idx := len(slots)
	for _, n := range reserve {
		if _, ok := have[n]; ok {
			continue
		}
		if idx >= 26*26 {
			break
		}
		out = append(out, slot{kind: slotFragmentQuery, param: n, taint: prefix + taintSuffix(idx)})
		idx++
	}
	return out
}

// reservedFragmentURL builds round one's fragment probe URL.
//
// The exact-name part and the whole fragment part are byte for byte identical to FragmentProbeURL (it calls it directly), and the reserve list's key-value pairs
// are only appended at the end. That way, even if the page handles an over-long fragment inconsistently (truncation, refusal, a redirect), the earlier part
// is still the same as what the default flow sends out. With no reserve list it returns exactly FragmentProbeURL's result.
func reservedFragmentURL(base string, exact, extra []slot) string {
	u := FragmentProbeURL(base, exact)
	if len(extra) == 0 {
		return u
	}
	pairs := make([]string, 0, len(extra))
	for _, sl := range extra {
		pairs = append(pairs, sl.param+"="+sl.probeValue())
	}
	if strings.Contains(u, "#?") {
		return u + "&" + strings.Join(pairs, "&")
	}
	return u + "#?" + strings.Join(pairs, "&")
}

// ---- round one observations / control ----

// r1Obs is one observation from round one: the taint at some position flowed into some sink (label = how the report writes the position), or the page used some framework (label = "fw").
type r1Obs struct{ label, sink string }

// r1Cmp is the control attached while the final phase redoes round one: the early round's observations and the fragment names it probed at the time.
type r1Cmp struct {
	obs      []r1Obs
	frag     []string
	reserved bool
}

// r1Observations turns round one's result into a sorted, deduplicated list of observations (independent of the random prefix).
func r1Observations(slots []slot, res verify.VisitResult) []r1Obs {
	seen := map[r1Obs]struct{}{}
	for _, h := range res.Hits {
		sink := h.SinkName()
		if sink == "" {
			continue
		}
		sl, ok := attribute(slots, h.Value)
		if !ok {
			continue
		}
		seen[r1Obs{sl.Label(), sink}] = struct{}{}
	}
	if res.Framework != "" {
		seen[r1Obs{"fw", res.Framework}] = struct{}{}
	}
	out := make([]r1Obs, 0, len(seen))
	for o := range seen {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].label != out[j].label {
			return out[i].label < out[j].label
		}
		return out[i].sink < out[j].sink
	})
	return out
}

const fragLabelPrefix = "location.hash:?"

// r1Differs decides whether the observations of the redone round one (warm, the current final names) and the early round (cold) differ.
// Only positions probed on both sides are compared: a name in the fragment takes part in the comparison only if the early round saw it (the reserve list included) and this round's exact names contain it too;
// all other positions (the whole fragment, each non-URL source) always take part. The framework counts as one observation.
func r1Differs(c *r1Cmp, warm []r1Obs, warmFrag []string) bool {
	comparable := func(o r1Obs) bool {
		if !strings.HasPrefix(o.label, fragLabelPrefix) {
			return true
		}
		n := strings.TrimPrefix(o.label, fragLabelPrefix)
		return fragSeen(c.frag, c.reserved, n) && containsName(warmFrag, n)
	}
	set := func(list []r1Obs) map[r1Obs]struct{} {
		m := map[r1Obs]struct{}{}
		for _, o := range list {
			if comparable(o) {
				m[o] = struct{}{}
			}
		}
		return m
	}
	a, b := set(c.obs), set(warm)
	if len(a) != len(b) {
		return true
	}
	for o := range a {
		if _, ok := b[o]; !ok {
			return true
		}
	}
	return false
}

// reopenR1 makes the final phase redo round one for a page whose round one was tested early (default semantics, final names, no reserve list), and attaches the control.
// The caller must hold rec.mu.
func (rec *domRecord) reopenR1() {
	rec.cmp = &r1Cmp{obs: rec.r1Obs, frag: rec.frag, reserved: rec.reserved}
	rec.r1Done = false
	rec.frag, rec.reserved, rec.msgSig = nil, false, ""
	rec.cookieKnown, rec.cookieR1 = false, nil
	rec.staleDiff = false
}
