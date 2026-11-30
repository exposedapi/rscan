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

// 独立上下文 (提前阶段) 与默认上下文 (收尾阶段) 的 cookie 状态差异: 页面脚本依赖抓取过程中才冒出来的 cookie 时,
// 提前那一轮是"冷"的, 收尾阶段必须发现并纠正 (见 domincr.go 的 cookieR1 / reopenR1 / r1Differs)。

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

// 造一个只带一条账的 DOMStream, 用来驱动 ScanDOMResume。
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

// gate-first 的缩影: 提前那一轮在没有 sid 的独立上下文里测, 页面什么都没暴露; 收尾阶段发现默认上下文里有 sid,
// 第一轮在默认上下文重做, 行为不同 -> 整页重测, 结果与默认流程一致。
func TestStaleCookieRedoesPageAndMatchesDefault(t *testing.T) {
	target := gatedTarget()
	f := gatedFake(nil, nil) // 抓取过程中默认上下文还没有 sid
	s := newTestScanner(f)
	rec := &domRecord{}
	if !earlyRun(t, s, target, rec) {
		t.Fatal("提前阶段应当做完")
	}
	if len(s.Findings()) != 0 {
		t.Fatalf("没有 sid 时页面不暴露数据流: %q", findingTuples(s.Findings()))
	}
	if !rec.cookieKnown || len(rec.cookieR1) != 0 {
		t.Fatalf("应当记下提前那一轮手里没有任何 cookie: known=%v %v", rec.cookieKnown, rec.cookieR1)
	}
	if s.domNeeds(target, rec) {
		t.Fatal("没有 cookie 判断时账上全部做完 -- 这正是要靠 cookie 过时判断补救的情形")
	}

	// 之后抓取渲染把 sid 种进了默认上下文
	f.setJars([]string{"sid"}, nil)
	gov := &cookieGov{fakeGov: &fakeGov{}, names: func(string) ([]string, error) { return []string{"sid"}, nil }}
	d := streamWithRecord(s, stripFragment(target.URL), rec, gov)
	st := s.ScanDOMResume(context.Background(), []DOMTarget{target}, d)
	if st.FinalStale != 1 || st.FinalStaleDiff != 1 || st.FinalSkipped != 0 {
		t.Fatalf("应当判过时并整页重测: %+v", st)
	}

	g := gatedFake([]string{"sid"}, nil)
	gs := newTestScanner(g)
	gs.scanDOMTarget(context.Background(), target)
	want := findingTuples(gs.Findings())
	if got := findingTuples(s.Findings()); !reflect.DeepEqual(got, want) || len(want) != 1 {
		t.Fatalf("应当与默认流程发现一致\ngot  %q\nwant %q", got, want)
	}
}

// cookie 过时、但页面行为没有差别: 只多一次第一轮 (在默认上下文重做), 账保留, 不重做污染 / 查询串。
func TestStaleCookieSameBehaviourCostsOneLoad(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id", "name"}}
	f := newFakeDOM()
	baseVulns(f)
	f.setJars(nil, nil)
	s := newTestScanner(f)
	rec := &domRecord{}
	if !earlyRun(t, s, target, rec) {
		t.Fatal("提前阶段应当做完")
	}
	before := len(nonConfirm(f.callLog()))
	nFind := len(s.Findings())

	f.setJars([]string{"_ga"}, nil)
	gov := &cookieGov{fakeGov: &fakeGov{}, names: func(string) ([]string, error) { return []string{"_ga"}, nil }}
	d := streamWithRecord(s, stripFragment(target.URL), rec, gov)
	st := s.ScanDOMResume(context.Background(), []DOMTarget{target}, d)
	if st.FinalStale != 1 || st.FinalStaleDiff != 0 {
		t.Fatalf("过时但行为相同: %+v", st)
	}
	delta := nonConfirm(f.callLog())[before:]
	if len(delta) != 1 || delta[0].Kind != "vws" || delta[0].BG {
		t.Fatalf("应当恰好一次默认上下文里的第一轮: %v", delta)
	}
	if len(s.Findings()) != nFind {
		t.Fatalf("行为相同不该多出发现: %d -> %d", nFind, len(s.Findings()))
	}
	if st.FinalSkipped != 0 || st.FinalDelta != 1 {
		t.Fatalf("按只补缺口算: %+v", st)
	}
}

// cookie 没有过时 (默认上下文里的名字提前那一轮都有): 照旧跳过, 一次额外访问都没有。
func TestFreshCookieIsSkipped(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id", "name"}}
	f := newFakeDOM()
	baseVulns(f)
	f.setJars([]string{"sid", "lang"}, []string{"lang", "sid", "extra"})
	s := newTestScanner(f)
	rec := &domRecord{}
	if !earlyRun(t, s, target, rec) {
		t.Fatal("提前阶段应当做完")
	}
	n := len(f.callLog())
	gov := &cookieGov{fakeGov: &fakeGov{}, names: func(string) ([]string, error) { return []string{"lang", "sid"}, nil }}
	d := streamWithRecord(s, stripFragment(target.URL), rec, gov)
	st := s.ScanDOMResume(context.Background(), []DOMTarget{target}, d)
	if st.FinalStale != 0 || st.FinalSkipped != 1 || len(f.callLog()) != n {
		t.Fatalf("没过时就该直接跳过: %+v, 额外访问 %d", st, len(f.callLog())-n)
	}
}

// 读不出默认上下文的 cookie: 按过时处理 (宁可多测一次第一轮)。没有观察者的浏览器 (假的 / 没有独立上下文) 则不做这个判断。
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
		t.Fatalf("读不出来按过时处理: %+v", st)
	}

	// 没有独立上下文模拟 (观察者没被喂): cookieKnown 为假, 不做判断
	f2 := newFakeDOM()
	baseVulns(f2)
	s2 := newTestScanner(f2)
	rec2 := &domRecord{}
	earlyRun(t, s2, target, rec2)
	if rec2.cookieKnown {
		t.Fatal("没人报告 cookie 名时不该假装知道")
	}
	d2 := streamWithRecord(s2, stripFragment(target.URL), rec2, gov)
	st2 := s2.ScanDOMResume(context.Background(), []DOMTarget{target}, d2)
	if st2.FinalStale != 0 || st2.FinalSkipped != 1 {
		t.Fatalf("未知状态不做 cookie 判断: %+v", st2)
	}
}

func TestR1DiffersComparesOnlyCommonSlots(t *testing.T) {
	cold := &r1Cmp{
		obs:  []r1Obs{{"location.hash:?a", "innerHTML"}, {"location.hash:?only_reserve", "eval"}, {"fw", "Vue"}},
		frag: []string{"a", "b"}, reserved: false,
	}
	same := []r1Obs{{"location.hash:?a", "innerHTML"}, {"location.hash:?new_final", "eval"}, {"fw", "Vue"}}
	// only_reserve 冷着时不在精确名字里 (reserved=false 也没见过) -> 不参与; new_final 冷着没测过 -> 不参与
	if r1Differs(cold, same, []string{"a", "b", "new_final"}) {
		t.Fatal("只比两边都探测过的位置")
	}
	if !r1Differs(cold, []r1Obs{{"fw", "Vue"}}, []string{"a", "b"}) {
		t.Fatal("a 上的数据流在重做的那一轮没了 -> 不同")
	}
	if !r1Differs(cold, []r1Obs{{"location.hash:?a", "innerHTML"}, {"fw", "Angular"}}, []string{"a", "b"}) {
		t.Fatal("框架变了 -> 不同")
	}
	if !r1Differs(cold, []r1Obs{{"location.hash:?a", "innerHTML"}, {"fw", "Vue"}, {"window.name", "eval"}}, []string{"a", "b"}) {
		t.Fatal("非 URL 来源多出的数据流 -> 不同")
	}
	// 带保留名单的冷轮: 保留名上的观察参与比较 (只要这一轮的精确名字里也有它)
	coldR := &r1Cmp{obs: []r1Obs{{"location.hash:?callback", "eval"}}, frag: []string{"a"}, reserved: true}
	if !r1Differs(coldR, nil, []string{"a", "callback"}) {
		t.Fatal("callback 冷着见过 (保留名单) 且这一轮也探测了, 但这一轮没有 -> 不同")
	}
	if r1Differs(coldR, nil, []string{"a"}) {
		t.Fatal("这一轮没探测 callback, 不参与比较")
	}
}

// ---- 污染 / 模板探测不能把失败记成做完 ----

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
				t.Fatal("污染探测失败, 提前阶段不该返回做完")
			}
			if rec.ppDone {
				t.Fatal("失败不能记成做完")
			}
			if mode == "blocked" && rec.blockedEarly == 0 || mode != "blocked" && rec.failedEarly == 0 {
				t.Fatalf("应当计入提前阶段的失败 / 被拦: failed=%d blocked=%d", rec.failedEarly, rec.blockedEarly)
			}
			if len(s.Findings()) != 0 {
				t.Fatalf("失败的探测不该有发现: %q", findingTuples(s.Findings()))
			}
			rec.mu.Lock()
			needs := s.domNeeds(target, rec)
			s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
			rec.mu.Unlock()
			if !needs {
				t.Fatal("收尾阶段必须还要做")
			}
			g := newFakeDOM()
			g.polluted[incPage] = true
			gs := newTestScanner(g)
			gs.scanDOMTarget(context.Background(), target)
			want := findingTuples(gs.Findings())
			if got := findingTuples(s.Findings()); !reflect.DeepEqual(got, want) || len(want) == 0 {
				t.Fatalf("收尾阶段应当补出默认流程的发现\ngot  %q\nwant %q", got, want)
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
				t.Fatal("模板探测失败, 提前阶段不该返回做完")
			}
			if rec.tmplDone || rec.failedEarly == 0 {
				t.Fatalf("失败不能记成做完: tmplDone=%v failed=%d", rec.tmplDone, rec.failedEarly)
			}
			rec.mu.Lock()
			needs := s.domNeeds(target, rec)
			s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
			rec.mu.Unlock()
			if !needs {
				t.Fatal("收尾阶段必须还要做")
			}
			g, ghook := mk("none")
			g.hook = ghook
			gs := newTestScanner(g)
			gs.scanDOMTarget(context.Background(), target)
			want := findingTuples(gs.Findings())
			got := findingTuples(s.Findings())
			if !reflect.DeepEqual(got, want) || len(want) == 0 {
				t.Fatalf("收尾阶段应当补出默认流程的发现\ngot  %q\nwant %q", got, want)
			}
		})
	}
}

// 提前变体与默认函数对同样的浏览器结果登记同样的发现 (逐字段, 除随机部分外)。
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
		t.Fatal("提前阶段应当做完")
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
		t.Fatalf("发现数应当一致且包含污染 / 模板: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if !reflect.DeepEqual(a[i], b[i]) {
			t.Errorf("第 %d 条不同\n early   %+v\n default %+v", i, a[i], b[i])
		}
	}
	_ = f1
}
