package scanner

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/verify"
)

const incPage = "http://dom.test/app/page"

// incFixture is one page / browser behaviour. Each fixture builds two completely identical worlds (a
// fake browser + a scanner), hands one to scanDOMTarget and one to scanDOMIncremental, and compares
// the visit sequences they issue.
type incFixture struct {
	name   string
	target DOMTarget
	setup  func(f *fakeDOM, s *Scanner)
}

func baseVulns(f *fakeDOM) {
	f.vulns[incPage] = []fakeVuln{
		{"location.hash:?q", "innerHTML"},
		{"location.search:q", "document.write"},
		{"location.hash", "eval"},
		{"window.name", "innerHTML"},
		{"postMessage", "innerHTML"},
		{"location.hash:?name", "location.href"},
	}
}

func incFixtures() []incFixture {
	t := DOMTarget{URL: incPage, Params: []string{"q", "id", "name", "page"}}
	return []incFixture{
		{name: "normal page", target: t, setup: func(f *fakeDOM, s *Scanner) { baseVulns(f) }},
		{name: "page with a framework", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			f.framework[incPage] = "Vue"
			f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
				if strings.Contains(c.URL, "%7B%7B") {
					return verify.VisitResult{URL: incPage, TemplateEval: true}, nil, true
				}
				return verify.VisitResult{}, nil, false
			}
		}},
		{name: "first round errors", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
				if idx == 0 {
					return verify.VisitResult{}, errors.New("boom"), true
				}
				return verify.VisitResult{}, nil, false
			}
		}},
		{name: "first round blocked", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
				if idx == 0 {
					return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
				}
				return verify.VisitResult{}, nil, false
			}
		}},
		{name: "host already polluted", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			f.polluted[incPage] = true
		}},
		{name: "the query string probe is disabled", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			// The switch is now recorded per host (see queryprobe.go), there is no global
			// "turn it all off" any more.
			// Driving the real state machine until this page's host reaches the threshold is
			// closer to the production path than setting the internal field directly.
			for i := 0; i < blockedThreshold; i++ {
				s.noteQueryProbeBlock(incPage)
			}
		}},
		{name: "query string batch blocked", target: DOMTarget{URL: incPage, Params: []string{"q", "a", "b", "c", "d", "e", "f"}},
			setup: func(f *fakeDOM, s *Scanner) {
				baseVulns(f)
				f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
					if c.Kind == "visit" && strings.Contains(c.URL, "?") && !strings.Contains(c.URL, "#") && strings.Contains(c.URL, "q=") {
						return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
					}
					return verify.VisitResult{}, nil, false
				}
			}},
		{name: "with message shapes", target: DOMTarget{URL: incPage, Params: []string{"q"},
			MsgShapes: []map[string]string{{"type": "x", "data": msgShapeTaintPlaceholder}}},
			setup: func(f *fakeDOM, s *Scanner) { baseVulns(f) }},
		{name: "the page's own query string and twenty names", target: DOMTarget{URL: incPage + "?a=1&b=2", Params: manyNames(20)},
			setup: func(f *fakeDOM, s *Scanner) { baseVulns(f) }},
		{name: "unsafe names in the query string", target: DOMTarget{URL: incPage, Params: []string{"f[0]", "q", "a b", "ok_1"}},
			setup: func(f *fakeDOM, s *Scanner) { baseVulns(f) }},
		// This fixture is the only one that reaches the "disabled half way through the query string
		// loop" branch: 12 safe names split into 3 batches (maxQueryProbeParams=4), with the host's
		// blocked counter first padded to one step below the threshold, so the first two batches
		// being blocked once each crosses blockedThreshold, and the disabled check before the third
		// batch really does fire and notes one queryRoundSkipped.
		//
		// Without it, the QueryProbeOffHosts() equivalence assertion in TestIncrementalMatchesDefault
		// would forever only be comparing "empty set vs empty set" -- delete the whole bookkeeping
		// statement inside the loop and the full short test suite still exits 0 (a false green).
		// The first round is blocked, and this block happens to push the host over the disable
		// threshold: this page did not even get the query string round done, the default path
		// (dom.go:160-166) notes one queryRoundSkipped, and the incremental path must do the same
		// (abandonBlockedPage). Without this fixture, deleting that piece of bookkeeping would not
		// turn any test red either.
		{name: "first round blocked and exactly at the threshold", target: DOMTarget{URL: incPage, Params: []string{"q", "a", "b"}},
			setup: func(f *fakeDOM, s *Scanner) {
				baseVulns(f)
				for i := 0; i < blockedThreshold-1; i++ {
					s.noteQueryProbeBlock(incPage)
				}
				f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
					if idx == 0 {
						return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
					}
					return verify.VisitResult{}, nil, false
				}
			}},
		{name: "query string disabled half way through", target: DOMTarget{URL: incPage, Params: manyNames(12)},
			setup: func(f *fakeDOM, s *Scanner) {
				baseVulns(f)
				for i := 0; i < blockedThreshold-2; i++ {
					s.noteQueryProbeBlock(incPage)
				}
				f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
					if c.Kind == "visit" && strings.Contains(c.URL, "?") && !strings.Contains(c.URL, "#") {
						return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
					}
					return verify.VisitResult{}, nil, false
				}
			}},
	}
}

func manyNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "nm" + string(rune('a'+i))
	}
	return out
}

// The most important equivalence test: when the ledger is empty and the stage is the default stage,
// the browser visit sequence scanDOMIncremental issues (kind, URL, source) is identical to
// scanDOMTarget's line by line, the findings are identical and the statistics are identical.
// For a page with no ledger the final stage takes the equivalent of this path, and it must not do
// anything more or anything less than the default flow.
func TestIncrementalMatchesDefault(t *testing.T) {
	for _, fx := range incFixtures() {
		t.Run(fx.name, func(t *testing.T) {
			fa, fb := newFakeDOM(), newFakeDOM()
			sa, sb := newTestScanner(fa), newTestScanner(fb)
			fx.setup(fa, sa)
			fx.setup(fb, sb)

			sa.scanDOMTarget(context.Background(), fx.target)

			rec := &domRecord{}
			rec.mu.Lock()
			done := sb.scanDOMIncremental(context.Background(), fx.target, rec, domPhase{})
			rec.mu.Unlock()

			ca, cb := fa.callStrings(), fb.callStrings()
			if !reflect.DeepEqual(ca, cb) {
				t.Fatalf("visit sequences differ\ndefault:\n  %s\nincremental:\n  %s", strings.Join(ca, "\n  "), strings.Join(cb, "\n  "))
			}
			ta, tb := findingTuples(sa.Findings()), findingTuples(sb.Findings())
			if !reflect.DeepEqual(ta, tb) {
				t.Fatalf("findings differ\ndefault %q\nincremental %q", ta, tb)
			}
			// The query string switch is recorded per host, so compare by this page's host.
			qpHost := hostOf(fx.target.URL)
			if sa.Stats.BrowserChecks.Load() != sb.Stats.BrowserChecks.Load() ||
				sa.Stats.Blocked.Load() != sb.Stats.Blocked.Load() ||
				sa.queryProbeDisabled(qpHost) != sb.queryProbeDisabled(qpHost) {
				t.Fatalf("statistics differ: checks %d/%d blocked %d/%d", sa.Stats.BrowserChecks.Load(), sb.Stats.BrowserChecks.Load(),
					sa.Stats.Blocked.Load(), sb.Stats.Blocked.Load())
			}
			// The coverage ledger for "the query string round was skipped" must be identical on the
			// two paths too: if the incremental path fails to note queryRoundSkipped, this coverage
			// gap vanishes into thin air in the report under parallel mode, while neither the visit
			// sequence nor the finding count shows any difference.
			offA, totA := sa.QueryProbeOffHosts()
			offB, totB := sb.QueryProbeOffHosts()
			if !reflect.DeepEqual(offA, offB) || totA != totB {
				t.Fatalf("the ledger of skipped query string rounds differs: default %q/%d, incremental %q/%d", offA, totA, offB, totB)
			}
			if len(ca) == 0 {
				t.Fatal("the fixture produced no visit at all, the test is meaningless")
			}
			if !done {
				t.Errorf("the default stage should return done")
			}
			// A finished ledger: running it again should produce no visit at all, and the final stage judges that nothing more is needed
			n := len(fb.callLog())
			rec.mu.Lock()
			sb.scanDOMIncremental(context.Background(), fx.target, rec, domPhase{})
			needs := sb.domNeeds(fx.target, rec)
			rec.mu.Unlock()
			if len(fb.callLog()) != n {
				t.Errorf("running a finished ledger again should produce no visit: %d more", len(fb.callLog())-n)
			}
			if needs {
				t.Errorf("domNeeds should be false for a finished ledger")
			}
		})
	}
}

// The early stage's first round errors: this step does not count as done and nothing is noted in the
// ledger; the default stage that follows redoes the whole thing, and the sequence is identical to the
// default flow.
func TestEarlyFirstRoundErrorIsRedoneWithDefaultSemantics(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	f := newFakeDOM()
	baseVulns(f)
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		if idx == 0 {
			return verify.VisitResult{}, errors.New("tab died"), true
		}
		return verify.VisitResult{}, nil, false
	}
	s := newTestScanner(f)
	var failed int
	rec := &domRecord{}
	rec.mu.Lock()
	done := s.scanDOMIncremental(context.Background(), target, rec, domPhase{early: true, onEarlyFailed: func(error) { failed++ }})
	rec.mu.Unlock()
	if done || rec.r1Done || rec.failedEarly != 1 || failed != 1 {
		t.Fatalf("an error in the early stage should not count as done: done=%v r1=%v failed=%d/%d", done, rec.r1Done, rec.failedEarly, failed)
	}
	if len(f.callLog()) != 1 {
		t.Fatalf("there should be no further visit after a failure: %d times", len(f.callLog()))
	}
	if s.Stats.Blocked.Load() != 0 {
		t.Fatalf("a failure should not be counted as blocked")
	}
	if len(s.Findings()) != 0 {
		t.Fatalf("nothing has been found yet")
	}

	// the default stage redoes it
	rec.mu.Lock()
	done = s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
	rec.mu.Unlock()
	if !done || !rec.r1Done {
		t.Fatalf("the default stage should get it done: done=%v r1=%v", done, rec.r1Done)
	}
	// the redone stretch (with the 1 failed first attempt removed) is identical to a clean default-flow sequence
	g := newFakeDOM()
	baseVulns(g)
	gs := newTestScanner(g)
	gs.scanDOMTarget(context.Background(), target)
	if got, want := f.callStrings()[1:], g.callStrings(); !reflect.DeepEqual(got, want) {
		t.Fatalf("the redone sequence differs from the default flow\n got  %q\n want %q", got, want)
	}
	if !reflect.DeepEqual(findingTuples(s.Findings()), findingTuples(gs.Findings())) {
		t.Fatalf("findings differ from the default flow")
	}
}

// The early stage "could not read the page state" (a timeout: the result's URL is empty and the error
// is empty) likewise does not count as done -- the default flow treats it as tested.
func TestEarlyEmptyStateIsNotDone(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q"}}
	f := newFakeDOM()
	baseVulns(f)
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		if idx == 0 {
			return verify.VisitResult{}, nil, true // timeout: nothing was read at all
		}
		return verify.VisitResult{}, nil, false
	}
	s := newTestScanner(f)
	rec := &domRecord{}
	rec.mu.Lock()
	done := s.scanDOMIncremental(context.Background(), target, rec, domPhase{early: true})
	needs := s.domNeeds(target, rec)
	rec.mu.Unlock()
	if done || rec.r1Done || rec.failedEarly != 1 || !needs {
		t.Fatalf("an empty state should not count as done: done=%v r1=%v failed=%d needs=%v", done, rec.r1Done, rec.failedEarly, needs)
	}

	// The default stage meeting the same empty state: treat it as tested, just like scanDOMTarget (keeping the default semantics)
	f2 := newFakeDOM()
	baseVulns(f2)
	f2.hook = f.hook
	s2 := newTestScanner(f2)
	rec2 := &domRecord{}
	rec2.mu.Lock()
	done2 := s2.scanDOMIncremental(context.Background(), target, rec2, domPhase{})
	rec2.mu.Unlock()
	if !done2 || !rec2.r1Done {
		t.Fatalf("under the default stage an empty state counts as done by the default semantics: done=%v r1=%v", done2, rec2.r1Done)
	}
}

// Blocked in the early stage: it does not touch the global blocked statistics, the host give-up
// counter or the query string disable; it only makes one note in the ledger; the final stage redoes it
// with the default semantics (only then is it counted globally, and the page is given up on just as
// scanDOMTarget does).
func TestEarlyBlockedIsIsolatedFromGlobalCounters(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q"}}
	f := newFakeDOM()
	baseVulns(f)
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
	}
	s := newTestScanner(f)
	blocked := 0
	for i := 0; i < 5; i++ { // far beyond the default threshold of three
		rec := &domRecord{}
		rec.mu.Lock()
		done := s.scanDOMIncremental(context.Background(), target, rec, domPhase{early: true, onEarlyBlocked: func() { blocked++ }})
		rec.mu.Unlock()
		if done || rec.r1Done || rec.blockedEarly != 1 || rec.abandoned {
			t.Fatalf("blocked early: done=%v r1=%v blocked=%d abandoned=%v", done, rec.r1Done, rec.blockedEarly, rec.abandoned)
		}
	}
	if blocked != 5 {
		t.Fatalf("the callback should fire every time: %d", blocked)
	}
	if s.Stats.Blocked.Load() != 0 {
		t.Fatalf("being blocked in the early stage should not be counted into the global blocked statistics: %d", s.Stats.Blocked.Load())
	}
	if s.queryProbeDisabled(hostOf(incPage)) {
		t.Fatal("being blocked in the early stage should not disable the query string probe")
	}
	if s.guard != nil && s.guard.isDown(incPage) {
		t.Fatal("being blocked in the early stage should not trigger giving up on the host")
	}

	// The final stage by the default semantics: count one block and give up
	rec := &domRecord{}
	rec.mu.Lock()
	done := s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
	rec.mu.Unlock()
	if !done || !rec.abandoned || s.Stats.Blocked.Load() != 1 {
		t.Fatalf("being blocked in the default stage should give up and count it: done=%v abandoned=%v blocked=%d", done, rec.abandoned, s.Stats.Blocked.Load())
	}
	if s.domNeeds(target, rec) {
		t.Fatal("a page already given up on is no longer needed in the final stage")
	}
}

// The target gained names later on (the ranking changed / it has more own names): the top-up only
// tests the fragment positions of the new names, the query string only tests the new names, and what
// has already been tested is not repeated.
func TestFragmentAndQueryDeltaCoverOnlyMissingNames(t *testing.T) {
	f := newFakeDOM()
	baseVulns(f)
	f.vulns[incPage] = append(f.vulns[incPage], fakeVuln{"location.hash:?late", "innerHTML"}, fakeVuln{"location.search:late", "innerHTML"})
	s := newTestScanner(f)
	early := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	rec := &domRecord{}
	rec.mu.Lock()
	if !s.scanDOMIncremental(context.Background(), early, rec, domPhase{early: true}) {
		t.Fatal("the early stage should get it done")
	}
	rec.mu.Unlock()
	n0 := len(f.callLog())
	if got := f.probed()[incPage+"|location.hash|late"]; got {
		t.Fatal("late is not in the names yet")
	}

	final := DOMTarget{URL: incPage, Params: []string{"q", "id", "late"}}
	rec.mu.Lock()
	needs := s.domNeeds(final, rec)
	done := s.scanDOMIncremental(context.Background(), final, rec, domPhase{})
	rec.mu.Unlock()
	if !needs || !done {
		t.Fatalf("it should need a top-up and get it done: needs=%v done=%v", needs, done)
	}
	delta := nonConfirm(f.callLog()[n0:])
	if len(delta) != 2 {
		t.Fatalf("there should be only two more visits (a fragment top-up + one batch of query string): %v", delta)
	}
	if delta[0].Kind != "visit" || !strings.Contains(delta[0].URL, "#?late=") || strings.Contains(delta[0].URL, "id=") || strings.Contains(delta[0].URL, "q=") {
		t.Errorf("the fragment top-up should carry only the whole fragment and late: %s", delta[0].URL)
	}
	// the whole-fragment position must be there: the pair whose key and value are the same
	if !regexpHas(delta[0].URL, `(P[a-z]{2}<x>)=P[a-z]{2}<x>$`) {
		t.Errorf("the fragment top-up must carry the whole-fragment position: %s", delta[0].URL)
	}
	if !strings.Contains(delta[1].URL, "late=") || strings.Contains(delta[1].URL, "q=") || strings.Contains(delta[1].URL, "id=") {
		t.Errorf("the query string top-up should test only late: %s", delta[1].URL)
	}
	// the top-up test found the two data flows on late
	got := findingTuples(s.Findings())
	var seenHash, seenSearch bool
	for _, g := range got {
		seenHash = seenHash || strings.Contains(g, "location.hash:?late")
		seenSearch = seenSearch || strings.Contains(g, "location.search:late")
	}
	if !seenHash || !seenSearch {
		t.Errorf("the top-up test should find the data flows on late: %q", got)
	}
	rec.mu.Lock()
	again := s.domNeeds(final, rec)
	rec.mu.Unlock()
	if again {
		t.Error("after the top-up it should no longer be needed")
	}
}

// A message shape only appears later: only one extra message is posted, the first round is not redone.
func TestMessageShapeDeltaIsOneVisit(t *testing.T) {
	f := newFakeDOM()
	baseVulns(f)
	s := newTestScanner(f)
	early := DOMTarget{URL: incPage, Params: []string{"q"}}
	rec := &domRecord{}
	rec.mu.Lock()
	s.scanDOMIncremental(context.Background(), early, rec, domPhase{early: true})
	rec.mu.Unlock()
	n0 := len(f.callLog())

	final := early
	final.MsgShapes = []map[string]string{{"type": "x", "data": msgShapeTaintPlaceholder}}
	rec.mu.Lock()
	needs := s.domNeeds(final, rec)
	s.scanDOMIncremental(context.Background(), final, rec, domPhase{})
	rec.mu.Unlock()
	delta := nonConfirm(f.callLog()[n0:])
	if !needs || len(delta) != 1 || delta[0].Kind != "vws" || !strings.Contains(delta[0].Src, "message|shapes=1") || strings.Contains(delta[0].URL, "#") {
		t.Fatalf("there should be exactly one visit that only posts a message: needs=%v %v", needs, delta)
	}
}

// The reserve list: the extra names a page that depends on the ranking carries in its fragment during
// early detection, so that when they later become final names no fragment top-up is needed; the front
// part of the URL is byte-identical to the default flow's fragment probe, and the key-value pairs of
// the reserve names are only appended at the end.
func TestReservedFragmentLayoutAndCoverage(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	slots := buildSlots(target, "xqABCDEFGH", maxDOMParamsPerPage)
	exact := FragmentSlots(slots)
	extra := reserveSlots(slots, "xqABCDEFGH", domReserveNames())
	if len(extra) < 50 || len(extra) > 100 {
		t.Fatalf("the reserve list should be a few dozen names: %d", len(extra))
	}
	t.Logf("the reserve list has %d names in all, %d appended on this page", len(domReserveNames()), len(extra))
	def := FragmentProbeURL(target.URL, exact)
	got := reservedFragmentURL(target.URL, exact, extra)
	if !strings.HasPrefix(got, def+"&") {
		t.Fatalf("the front part must be byte-identical to the default fragment probe\n default  %s\n reserved %s", def, got[:min(len(got), len(def)+30)])
	}
	tail := strings.TrimPrefix(got, def+"&")
	if strings.Count(tail, "&")+1 != len(extra) {
		t.Fatalf("the number of appended key-value pairs is wrong: %d vs %d", strings.Count(tail, "&")+1, len(extra))
	}
	for _, sl := range extra {
		if sl.kind != slotFragmentQuery || strings.Contains(def, sl.param+"=") && containsName([]string{"q", "id"}, sl.param) {
			t.Fatalf("the reserve list should not repeat an exact name: %v", sl)
		}
	}
	// the taint suffixes are all different from each other
	seen := map[string]bool{}
	for _, sl := range append(append([]slot(nil), slots...), extra...) {
		if seen[sl.taint] {
			t.Fatalf("duplicate taint: %s", sl.taint)
		}
		seen[sl.taint] = true
	}
	// with no reserve list it is FragmentProbeURL itself
	if reservedFragmentURL(target.URL, exact, nil) != def {
		t.Fatal("with no reserve list it should be completely identical to the default")
	}

	// Coverage: after the first round has run with a reserve list, a final name that falls inside the reserve list (redirect) needs no fragment top-up
	f := newFakeDOM()
	f.vulns[incPage] = []fakeVuln{{"location.hash:?redirect", "location.href"}}
	s := newTestScanner(f)
	rec := &domRecord{dep: true}
	rec.mu.Lock()
	ph := domPhase{early: true, reserve: domReserveNames(), deferQuery: true}
	if !s.scanDOMIncremental(context.Background(), target, rec, ph) {
		t.Fatal("the early stage should return done (the query string round is left over)")
	}
	rec.mu.Unlock()
	if !rec.reserved || !rec.deferred {
		t.Fatalf("it should note the reserve list and the query string round left over: reserved=%v deferred=%v", rec.reserved, rec.deferred)
	}
	// the data flow on a reserve name is indeed reported
	if tuples := findingTuples(s.Findings()); len(tuples) != 1 || !strings.Contains(tuples[0], "location.hash:?redirect") {
		t.Fatalf("the data flow on a reserve name should be found: %q", tuples)
	}
	// only one visit (the first round), the query string was not done
	if n := len(f.callLog()); n < 1 || f.callLog()[0].Kind != "vws" {
		t.Fatalf("calls=%v", f.callStrings())
	}
	for _, c := range f.callLog() {
		if c.Kind == "visit" && !strings.Contains(c.URL, "#") {
			t.Fatalf("there should be no query string visit while the query string round is left over: %s", c.URL)
		}
	}
	final := DOMTarget{URL: incPage, Params: []string{"q", "id", "redirect", "lang"}}
	rec.mu.Lock()
	var missingFrag []string
	for _, n := range dedupeNames(final.URL, final.Params, maxDOMParamsPerPage) {
		if !fragCovered(rec.frag, n) {
			missingFrag = append(missingFrag, n)
		}
	}
	needs := s.domNeeds(final, rec)
	rec.mu.Unlock()
	// The reserve list only reports extra findings, it does not count as coverage: redirect / lang, which only appeared in the reserve list, still need one fragment probe at the exact position.
	if !reflect.DeepEqual(missingFrag, []string{"redirect", "lang"}) && !reflect.DeepEqual(missingFrag, []string{"lang", "redirect"}) {
		t.Errorf("redirect / lang were only tested in the reserve list, so exact fragment coverage should still be missing: %v", missingFrag)
	}
	if !needs {
		t.Error("neither the fragment top-up nor the query string round has been done, so the final stage should need it")
	}
	// Continuing: no reserve list any more; first one fragment top-up (containing only the missing names + the whole fragment), then the query string round; the first round is not redone
	n0 := len(f.callLog())
	rec.mu.Lock()
	done := s.scanDOMIncremental(context.Background(), final, rec, domPhase{early: true})
	rec.mu.Unlock()
	if !done || s.domNeeds(final, rec) {
		t.Fatalf("after continuing it should be done")
	}
	frags := 0
	for _, c := range f.callLog()[n0:] {
		if c.Kind == "vws" {
			t.Fatalf("continuing should not redo the first round: %s", c)
		}
		if strings.Contains(c.URL, "#") && c.Kind == "visit" && !strings.Contains(c.URL, "__rscanPP__") {
			frags++
			if !strings.Contains(c.URL, "redirect=") || !strings.Contains(c.URL, "lang=") {
				t.Fatalf("the fragment top-up visit should carry the missing names: %s", c)
			}
		}
	}
	if frags != 1 {
		t.Fatalf("there should be exactly one fragment top-up: %d, calls=%v", frags, f.callStrings()[n0:])
	}
}

// The reserve list's blind spot: the page reads only the front part of the fragment (it takes the
// first 300 characters, say), so it cannot see the reserve names at the tail at all.
// When such a name later shows up in the final list, the default flow probes at the exact position and
// finds it; parallel DOM must top up that one probe too.
func TestReserveOnlyNameIsStillProbedExactly(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	f := newFakeDOM()
	f.vulns[incPage] = []fakeVuln{{"location.hash:?callback", "eval"}}
	// the page reads only the first 300 characters of the fragment: the reserve list is appended at the tail, out of sight
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		i := strings.IndexByte(c.URL, '#')
		if i < 0 || len(c.URL)-i-1 <= 300 {
			return verify.VisitResult{}, nil, false
		}
		cut := c.URL[:i+1+300]
		res := f.model(cut, verify.SourceTaints{})
		res.URL = c.URL
		return res, nil, true
	}
	s := newTestScanner(f)
	rec := &domRecord{dep: true}
	rec.mu.Lock()
	s.scanDOMIncremental(context.Background(), target, rec, domPhase{early: true, reserve: domReserveNames(), deferQuery: true})
	rec.mu.Unlock()
	if n := len(s.Findings()); n != 0 {
		t.Fatalf("the page cannot see the reserve names at the tail, so the early stage should have no finding: %d", n)
	}
	final := DOMTarget{URL: incPage, Params: []string{"q", "id", "callback"}}
	rec.mu.Lock()
	needs := s.domNeeds(final, rec)
	s.scanDOMIncremental(context.Background(), final, rec, domPhase{})
	rec.mu.Unlock()
	if !needs {
		t.Fatal("callback was only tested in the reserve list, so the final stage must top it up again")
	}
	got := findingTuples(s.Findings())
	if len(got) != 1 || !strings.Contains(got[0], "location.hash:?callback") {
		t.Fatalf("the data flow on callback should be found (the default flow finds it): %q", got)
	}
	// compare with the default flow
	g := newFakeDOM()
	g.vulns = f.vulns
	g.hook = f.hook
	gs := newTestScanner(g)
	gs.scanDOMTarget(context.Background(), final)
	if want := findingTuples(gs.Findings()); !reflect.DeepEqual(got, want) {
		t.Fatalf("the findings should be identical to the default flow\n got  %q\n want %q", got, want)
	}
}

// Stop: when the early stage sees stop between two steps it returns not done, and the ledger stays
// consistent (the steps already done are already noted, the ones not done are not).
func TestEarlyStopBetweenSteps(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: manyNames(12)}
	f := newFakeDOM()
	baseVulns(f)
	s := newTestScanner(f)
	stop := make(chan struct{})
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		if idx == 0 {
			close(stop) // stopped while the first round is in progress: this step is finished as usual
		}
		return verify.VisitResult{}, nil, false
	}
	rec := &domRecord{}
	rec.mu.Lock()
	done := s.scanDOMIncremental(context.Background(), target, rec, domPhase{early: true, stop: stop})
	rec.mu.Unlock()
	if done {
		t.Fatal("being stopped should not return done")
	}
	if !rec.r1Done {
		t.Fatal("the first round in flight should be finished and noted in the ledger")
	}
	if rec.ppDone || len(rec.query) != 0 {
		t.Fatalf("after the stop it should not carry on further: pp=%v query=%d", rec.ppDone, len(rec.query))
	}
	// The payload confirmation inside this first-round step (replaying a non-URL source with vws) is
	// part of the step in flight; the pollution probe / query string that come after are all visits,
	// and there should not be a single one.
	for _, c := range f.callLog() {
		if c.Kind == "visit" {
			t.Fatalf("there should be no further visit after the stop: %s", c)
		}
	}
	// The final stage carries on and finishes it; the total visit sequence = the default flow's sequence (the first round is only done once)
	rec.mu.Lock()
	done = s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
	rec.mu.Unlock()
	g := newFakeDOM()
	baseVulns(g)
	gs := newTestScanner(g)
	gs.scanDOMTarget(context.Background(), target)
	if !done || !reflect.DeepEqual(f.callStrings(), g.callStrings()) {
		t.Fatalf("the total sequence after carrying on should be identical to the default flow\n got  %q\n want %q", f.callStrings(), g.callStrings())
	}
}

// ctx cancellation: cancelled before the step in flight is finished, so this step is not noted in the
// ledger (the whole scan is over, nobody will read it again).
func TestCancelMidStepDoesNotMarkDone(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q"}}
	f := newFakeDOM()
	baseVulns(f)
	s := newTestScanner(f)
	ctx, cancel := context.WithCancel(context.Background())
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		cancel()
		return verify.VisitResult{URL: incPage}, nil, true
	}
	rec := &domRecord{}
	rec.mu.Lock()
	done := s.scanDOMIncremental(ctx, target, rec, domPhase{early: true})
	rec.mu.Unlock()
	if done || rec.r1Done {
		t.Fatalf("after cancellation this step should not be noted in the ledger: done=%v r1=%v", done, rec.r1Done)
	}
}

// Background context creation failed (errNoBackgroundContext): it must be identified and reported
// through the callback, and the page is not noted in the ledger.
func TestEarlyNoBackgroundContextIsReported(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q"}}
	f := newFakeDOM()
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		return verify.VisitResult{}, wrapNoCtx(), true
	}
	s := newTestScanner(f)
	var got error
	rec := &domRecord{}
	rec.mu.Lock()
	s.scanDOMIncremental(context.Background(), target, rec, domPhase{early: true, onEarlyFailed: func(err error) { got = err }})
	rec.mu.Unlock()
	if got == nil || !verify.IsNoBackgroundContext(got) || rec.r1Done {
		t.Fatalf("it should call back and identify it: err=%v r1=%v", got, rec.r1Done)
	}
}

// The individual branches of domNeeds.
func TestDomNeedsBranches(t *testing.T) {
	s := newTestScanner(newFakeDOM())
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	names := dedupeNames(target.URL, target.Params, maxDOMParamsPerPage)
	full := func() *domRecord {
		return &domRecord{r1Done: true, ppDone: true, tmplDone: true,
			frag: append([]string(nil), names...), query: append([]string(nil), names...)}
	}
	cases := []struct {
		name string
		mod  func(r *domRecord)
		want bool
	}{
		{"all done", func(r *domRecord) {}, false},
		{"gave up on", func(r *domRecord) { r.abandoned = true; r.r1Done = false }, false},
		{"first round not done", func(r *domRecord) { r.r1Done = false }, true},
		{"pollution not done", func(r *domRecord) { r.ppDone = false }, true},
		{"has a framework but template not done", func(r *domRecord) { r.framework = "Vue"; r.tmplDone = false }, true},
		{"missing fragment name", func(r *domRecord) { r.frag = r.frag[:len(r.frag)-1] }, true},
		{"the reserve list does not count as fragment coverage", func(r *domRecord) { r.frag = nil; r.reserved = true }, true}, // a reserve name only reports extra findings, the exact position still needs a top-up
		{"missing query string name", func(r *domRecord) { r.query = r.query[:len(r.query)-1] }, true},
	}
	for _, c := range cases {
		r := full()
		c.mod(r)
		if got := s.domNeeds(target, r); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// When the query string probe is disabled, query string names are not required (the switch is recorded per host, so push this target's host to the threshold)
	for i := 0; i < blockedThreshold; i++ {
		s.noteQueryProbeBlock(target.URL)
	}
	r := full()
	r.query = nil
	if s.domNeeds(target, r) {
		t.Error("query string names should not be required when the query string probe is disabled")
	}
}

func regexpHas(s, pattern string) bool {
	return regexp.MustCompile(pattern).MatchString(s)
}

func wrapNoCtx() error {
	return fmt.Errorf("%w: browser not ready", verify.ErrNoBackgroundContext)
}

func nonConfirm(calls []fakeCall) []fakeCall {
	var out []fakeCall
	for _, c := range calls {
		if c.Kind != "confirm" {
			out = append(out, c)
		}
	}
	return out
}
