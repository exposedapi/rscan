package scanner

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// The difference in cookie state between the separate context (the early phase) and the default context (the final phase): when a page's script depends on a cookie that only turns up during the crawl,
// the early round is "cold", and the final phase must notice it and correct it (see cookieR1 / reopenR1 / r1Differs in domincr.go).

const gatedPage = "http://dom.test/gated"

func gatedTarget() DOMTarget {
	return DOMTarget{URL: gatedPage, Params: []string{"gt_0", "gt_1", "q"}}
}

func gatedFake(jar, bgJar []string) *fakeDOM {
	f := newFakeDOM()
	f.vulns[gatedPage] = []fakeVuln{{"location.hash:?gt_0", "innerHTML"}}
	f.gate = map[string]string{gatedPage: "sid"}
	f.setJars(jar, bgJar)
	return f
}

// Build a DOMStream carrying just one ledger entry, used to drive ScanDOMResume.
func streamWithRecord(s *Scanner, key string, rec *domRecord, gov BrowserGovernor) *DOMStream {
	d := s.newDOMStream(context.Background(), DOMStreamOptions{Pool: 4, Concurrency: 10, Gov: gov})
	d.records[key] = rec
	return d
}

func earlyRun(t *testing.T, s *Scanner, target DOMTarget, rec *domRecord) bool {
	t.Helper()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return s.scanDOMIncremental(verify.WithBackground(context.Background()), target, rec, domPhase{early: true})
}

// The gate-first case in miniature: the early round tests in a separate context with no sid, so the page exposes nothing; the final phase finds sid in the default context,
// round one is redone in the default context, the behaviour differs -> the whole page is retested, and the result is identical to the default flow.
func TestStaleCookieRedoesPageAndMatchesDefault(t *testing.T) {
	target := gatedTarget()
	f := gatedFake(nil, nil) // during the crawl the default context does not have sid yet
	s := newTestScanner(f)
	rec := &domRecord{}
	if !earlyRun(t, s, target, rec) {
		t.Fatal("the early phase should be done")
	}
	if len(s.Findings()) != 0 {
		t.Fatalf("with no sid the page exposes no data flow: %q", findingTuples(s.Findings()))
	}
	if !rec.cookieKnown || len(rec.cookieR1) != 0 {
		t.Fatalf("should record that the early round held no cookie at all: known=%v %v", rec.cookieKnown, rec.cookieR1)
	}
	if s.domNeeds(target, rec) {
		t.Fatal("without the cookie verdict the ledger says everything is done -- this is exactly the case the stale-cookie verdict exists to make up for")
	}

	// afterwards crawl rendering seeds sid into the default context
	f.setJars([]string{"sid"}, nil)
	gov := &cookieGov{fakeGov: &fakeGov{}, names: func(string) ([]string, error) { return []string{"sid"}, nil }}
	d := streamWithRecord(s, stripFragment(target.URL), rec, gov)
	st := s.ScanDOMResume(context.Background(), []DOMTarget{target}, d)
	if st.FinalStale != 1 || st.FinalStaleDiff != 1 || st.FinalSkipped != 0 {
		t.Fatalf("should be judged stale and the whole page retested: %+v", st)
	}

	g := gatedFake([]string{"sid"}, nil)
	gs := newTestScanner(g)
	gs.scanDOMTarget(context.Background(), target)
	want := findingTuples(gs.Findings())
	if got := findingTuples(s.Findings()); !reflect.DeepEqual(got, want) || len(want) != 1 {
		t.Fatalf("findings should be identical to the default flow\ngot  %q\nwant %q", got, want)
	}
}

// The cookie is stale but the page's behaviour is no different: only one extra round one (redone in the default context), the ledger is kept, pollution / query string are not redone.
func TestStaleCookieSameBehaviourCostsOneLoad(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id", "name"}}
	f := newFakeDOM()
	baseVulns(f)
	f.setJars(nil, nil)
	s := newTestScanner(f)
	rec := &domRecord{}
	if !earlyRun(t, s, target, rec) {
		t.Fatal("the early phase should be done")
	}
	before := len(nonConfirm(f.callLog()))
	nFind := len(s.Findings())

	f.setJars([]string{"_ga"}, nil)
	gov := &cookieGov{fakeGov: &fakeGov{}, names: func(string) ([]string, error) { return []string{"_ga"}, nil }}
	d := streamWithRecord(s, stripFragment(target.URL), rec, gov)
	st := s.ScanDOMResume(context.Background(), []DOMTarget{target}, d)
	if st.FinalStale != 1 || st.FinalStaleDiff != 0 {
		t.Fatalf("stale but the behaviour is the same: %+v", st)
	}
	delta := nonConfirm(f.callLog())[before:]
	if len(delta) != 1 || delta[0].Kind != "vws" || delta[0].BG {
		t.Fatalf("should be exactly one round one in the default context: %v", delta)
	}
	if len(s.Findings()) != nFind {
		t.Fatalf("the same behaviour should not add findings: %d -> %d", nFind, len(s.Findings()))
	}
	if st.FinalSkipped != 0 || st.FinalDelta != 1 {
		t.Fatalf("should count as topping up the gap only: %+v", st)
	}
}

// The cookie is not stale (the early round already had every name in the default context): skipped as usual, not one extra visit.
func TestFreshCookieIsSkipped(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id", "name"}}
	f := newFakeDOM()
	baseVulns(f)
	f.setJars([]string{"sid", "lang"}, []string{"lang", "sid", "extra"})
	s := newTestScanner(f)
	rec := &domRecord{}
	if !earlyRun(t, s, target, rec) {
		t.Fatal("the early phase should be done")
	}
	n := len(f.callLog())
	gov := &cookieGov{fakeGov: &fakeGov{}, names: func(string) ([]string, error) { return []string{"lang", "sid"}, nil }}
	d := streamWithRecord(s, stripFragment(target.URL), rec, gov)
	st := s.ScanDOMResume(context.Background(), []DOMTarget{target}, d)
	if st.FinalStale != 0 || st.FinalSkipped != 1 || len(f.callLog()) != n {
		t.Fatalf("not stale should mean skipped outright: %+v, extra visits %d", st, len(f.callLog())-n)
	}
}

// The default context's cookies cannot be read: treat it as stale (better one extra round one than not). A browser with no observer (a fake one / no separate context) does not make this verdict at all.
func TestCookieViewerErrorIsConservativeAndUnknownIsIgnored(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id", "name"}}
	f := newFakeDOM()
	baseVulns(f)
	f.setJars(nil, nil)
	s := newTestScanner(f)
	rec := &domRecord{}
	earlyRun(t, s, target, rec)
	gov := &cookieGov{fakeGov: &fakeGov{}, names: func(string) ([]string, error) { return nil, errors.New("cdp down") }}
	d := streamWithRecord(s, stripFragment(target.URL), rec, gov)
	st := s.ScanDOMResume(context.Background(), []DOMTarget{target}, d)
	if st.FinalStale != 1 {
		t.Fatalf("unreadable is treated as stale: %+v", st)
	}

	// no separate-context simulation (the observer was never fed): cookieKnown is false, no verdict
	f2 := newFakeDOM()
	baseVulns(f2)
	s2 := newTestScanner(f2)
	rec2 := &domRecord{}
	earlyRun(t, s2, target, rec2)
	if rec2.cookieKnown {
		t.Fatal("when nobody reports cookie names it should not pretend to know")
	}
	d2 := streamWithRecord(s2, stripFragment(target.URL), rec2, gov)
	st2 := s2.ScanDOMResume(context.Background(), []DOMTarget{target}, d2)
	if st2.FinalStale != 0 || st2.FinalSkipped != 1 {
		t.Fatalf("an unknown state makes no cookie verdict: %+v", st2)
	}
}

func TestR1DiffersComparesOnlyCommonSlots(t *testing.T) {
	cold := &r1Cmp{
		obs:  []r1Obs{{"location.hash:?a", "innerHTML"}, {"location.hash:?only_reserve", "eval"}, {"fw", "Vue"}},
		frag: []string{"a", "b"}, reserved: false,
	}
	same := []r1Obs{{"location.hash:?a", "innerHTML"}, {"location.hash:?new_final", "eval"}, {"fw", "Vue"}}
	// only_reserve is not among the cold round's exact names (and with reserved=false it was never seen either) -> does not take part; new_final was never tested cold -> does not take part
	if r1Differs(cold, same, []string{"a", "b", "new_final"}) {
		t.Fatal("only positions probed on both sides are compared")
	}
	if !r1Differs(cold, []r1Obs{{"fw", "Vue"}}, []string{"a", "b"}) {
		t.Fatal("the data flow on a is gone in the redone round -> different")
	}
	if !r1Differs(cold, []r1Obs{{"location.hash:?a", "innerHTML"}, {"fw", "Angular"}}, []string{"a", "b"}) {
		t.Fatal("the framework changed -> different")
	}
	if !r1Differs(cold, []r1Obs{{"location.hash:?a", "innerHTML"}, {"fw", "Vue"}, {"window.name", "eval"}}, []string{"a", "b"}) {
		t.Fatal("an extra data flow from a non-URL source -> different")
	}
	// a cold round carrying the reserve list: an observation on a reserve name takes part in the comparison (as long as this round's exact names contain it too)
	coldR := &r1Cmp{obs: []r1Obs{{"location.hash:?callback", "eval"}}, frag: []string{"a"}, reserved: true}
	if !r1Differs(coldR, nil, []string{"a", "callback"}) {
		t.Fatal("callback was seen cold (via the reserve list) and this round probed it too, but this round has none -> different")
	}
	if r1Differs(coldR, nil, []string{"a"}) {
		t.Fatal("this round did not probe callback, so it does not take part in the comparison")
	}
}

// ---- pollution / template probing must not record a failure as done ----

func ppFailHook(mode string) func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
	return func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		if !c.BG || !strings.Contains(c.URL, "__rscanPP__") {
			return verify.VisitResult{}, nil, false
		}
		switch mode {
		case "error":
			return verify.VisitResult{}, errors.New("busy"), true
		case "empty":
			return verify.VisitResult{}, nil, true
		case "blocked":
			return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
		}
		return verify.VisitResult{}, nil, false
	}
}

func TestEarlyPrototypePollutionFailureIsNotDone(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	for _, mode := range []string{"error", "empty", "blocked"} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeDOM()
			f.polluted[incPage] = true
			f.hook = ppFailHook(mode)
			s := newTestScanner(f)
			rec := &domRecord{}
			if earlyRun(t, s, target, rec) {
				t.Fatal("pollution probing failed, the early phase should not return done")
			}
			if rec.ppDone {
				t.Fatal("a failure must not be recorded as done")
			}
			if mode == "blocked" && rec.blockedEarly == 0 || mode != "blocked" && rec.failedEarly == 0 {
				t.Fatalf("should count towards the early phase's failed / blocked: failed=%d blocked=%d", rec.failedEarly, rec.blockedEarly)
			}
			if len(s.Findings()) != 0 {
				t.Fatalf("a failed probe should have no findings: %q", findingTuples(s.Findings()))
			}
			rec.mu.Lock()
			needs := s.domNeeds(target, rec)
			s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
			rec.mu.Unlock()
			if !needs {
				t.Fatal("the final phase must still have work to do")
			}
			g := newFakeDOM()
			g.polluted[incPage] = true
			gs := newTestScanner(g)
			gs.scanDOMTarget(context.Background(), target)
			want := findingTuples(gs.Findings())
			if got := findingTuples(s.Findings()); !reflect.DeepEqual(got, want) || len(want) == 0 {
				t.Fatalf("the final phase should top up the default flow's findings\ngot  %q\nwant %q", got, want)
			}
		})
	}
}

func TestEarlyTemplateFailureIsNotDone(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	mk := func(mode string) (*fakeDOM, func(idx int, c fakeCall) (verify.VisitResult, error, bool)) {
		f := newFakeDOM()
		f.framework[incPage] = "Vue"
		eval := func(c fakeCall) bool { return strings.Contains(c.URL, "%7B%7B") }
		return f, func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
			if !eval(c) {
				return verify.VisitResult{}, nil, false
			}
			if c.BG {
				switch mode {
				case "error":
					return verify.VisitResult{}, errors.New("busy"), true
				case "empty":
					return verify.VisitResult{}, nil, true
				}
			}
			return verify.VisitResult{URL: incPage, TemplateEval: true}, nil, true
		}
	}
	for _, mode := range []string{"error", "empty"} {
		t.Run(mode, func(t *testing.T) {
			f, hook := mk(mode)
			f.hook = hook
			s := newTestScanner(f)
			rec := &domRecord{}
			if earlyRun(t, s, target, rec) {
				t.Fatal("template probing failed, the early phase should not return done")
			}
			if rec.tmplDone || rec.failedEarly == 0 {
				t.Fatalf("a failure must not be recorded as done: tmplDone=%v failed=%d", rec.tmplDone, rec.failedEarly)
			}
			rec.mu.Lock()
			needs := s.domNeeds(target, rec)
			s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
			rec.mu.Unlock()
			if !needs {
				t.Fatal("the final phase must still have work to do")
			}
			g, ghook := mk("none")
			g.hook = ghook
			gs := newTestScanner(g)
			gs.scanDOMTarget(context.Background(), target)
			want := findingTuples(gs.Findings())
			got := findingTuples(s.Findings())
			if !reflect.DeepEqual(got, want) || len(want) == 0 {
				t.Fatalf("the final phase should top up the default flow's findings\ngot  %q\nwant %q", got, want)
			}
		})
	}
}

// The early variants and the default functions register the same findings for the same browser results (field by field, apart from the random parts).
func TestEarlyProbesReportSameFindingsAsDefault(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	setup := func() (*fakeDOM, *Scanner) {
		f := newFakeDOM()
		baseVulns(f)
		f.polluted[incPage] = true
		f.framework[incPage] = "Vue"
		f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
			if strings.Contains(c.URL, "%7B%7B") {
				return verify.VisitResult{URL: incPage, TemplateEval: true}, nil, true
			}
			return verify.VisitResult{}, nil, false
		}
		return f, newTestScanner(f)
	}
	f1, s1 := setup()
	rec := &domRecord{}
	if !earlyRun(t, s1, target, rec) {
		t.Fatal("the early phase should be done")
	}
	_, s2 := setup()
	s2.scanDOMTarget(context.Background(), target)

	norm := func(fs []*model.Finding) []model.Finding {
		var out []model.Finding
		for _, f := range fs {
			c := *f
			c.URL, c.CURL, c.Evidence, c.TriggerURL = normURL(c.URL), normURL(c.CURL), normURL(c.Evidence), normURL(c.TriggerURL)
			c.ProbeURL, c.FinalURL = normURL(c.ProbeURL), normURL(c.FinalURL)
			c.ID, c.DetectedAt = "", time.Time{}
			out = append(out, c)
		}
		sort.Slice(out, func(i, j int) bool {
			x, y := out[i], out[j]
			return x.Param+"|"+x.DOMSink+"|"+x.DOMSource+"|"+x.URL < y.Param+"|"+y.DOMSink+"|"+y.DOMSource+"|"+y.URL
		})
		return out
	}
	a, b := norm(s1.Findings()), norm(s2.Findings())
	if len(a) != len(b) || len(a) < 3 {
		t.Fatalf("the finding counts should be identical and include pollution / template: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if !reflect.DeepEqual(a[i], b[i]) {
			t.Errorf("entry %d differs\n early   %+v\n default %+v", i, a[i], b[i])
		}
	}
	_ = f1
}
