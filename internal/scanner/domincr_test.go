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

// incFixture 是一种页面 / 浏览器行为。每个夹具造出两份完全一样的世界 (假浏览器 + 扫描器),
// 一份交给 scanDOMTarget, 一份交给 scanDOMIncremental, 比较它们发出的访问序列。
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
		{name: "正常页面", target: t, setup: func(f *fakeDOM, s *Scanner) { baseVulns(f) }},
		{name: "有框架的页面", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			f.framework[incPage] = "Vue"
			f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
				if strings.Contains(c.URL, "%7B%7B") {
					return verify.VisitResult{URL: incPage, TemplateEval: true}, nil, true
				}
				return verify.VisitResult{}, nil, false
			}
		}},
		{name: "第一轮出错", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
				if idx == 0 {
					return verify.VisitResult{}, errors.New("boom"), true
				}
				return verify.VisitResult{}, nil, false
			}
		}},
		{name: "第一轮被拦", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
				if idx == 0 {
					return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
				}
				return verify.VisitResult{}, nil, false
			}
		}},
		{name: "主机已被污染", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			f.polluted[incPage] = true
		}},
		{name: "查询串探测被停用", target: t, setup: func(f *fakeDOM, s *Scanner) {
			baseVulns(f)
			// 开关现在按主机记 (见 queryprobe.go), 没有全局的"一把关掉"了。
			// 走真实状态机把这个页面的主机记到阈值, 比直接改内部字段更接近生产路径。
			for i := 0; i < blockedThreshold; i++ {
				s.noteQueryProbeBlock(incPage)
			}
		}},
		{name: "查询串批次被拦", target: DOMTarget{URL: incPage, Params: []string{"q", "a", "b", "c", "d", "e", "f"}},
			setup: func(f *fakeDOM, s *Scanner) {
				baseVulns(f)
				f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
					if c.Kind == "visit" && strings.Contains(c.URL, "?") && !strings.Contains(c.URL, "#") && strings.Contains(c.URL, "q=") {
						return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
					}
					return verify.VisitResult{}, nil, false
				}
			}},
		{name: "带消息形状", target: DOMTarget{URL: incPage, Params: []string{"q"},
			MsgShapes: []map[string]string{{"type": "x", "data": msgShapeTaintPlaceholder}}},
			setup: func(f *fakeDOM, s *Scanner) { baseVulns(f) }},
		{name: "页面自带查询串和二十个名字", target: DOMTarget{URL: incPage + "?a=1&b=2", Params: manyNames(20)},
			setup: func(f *fakeDOM, s *Scanner) { baseVulns(f) }},
		{name: "查询串里有不安全的名字", target: DOMTarget{URL: incPage, Params: []string{"f[0]", "q", "a b", "ok_1"}},
			setup: func(f *fakeDOM, s *Scanner) { baseVulns(f) }},
		// 这个夹具是唯一能走到"查询串循环里中途被停用"那条分支的: 12 个安全名字分成 3 批
		// (maxQueryProbeParams=4), 先把主机的拦截计数垫到阈值前一步, 前两批各被拦一次就跨过
		// blockedThreshold, 于是第三批之前的停用判定真的命中并记一次 queryRoundSkipped。
		//
		// 没有它的话, TestIncrementalMatchesDefault 里那条 QueryProbeOffHosts() 等价断言
		// 永远只是在比"空集 vs 空集" —— 把循环里的记账整句删掉, 全套短测试照样 exit 0 (假绿)。
		// 第一轮被拦, 而且这次拦截刚好让该主机跨过停用阈值: 这一页连查询串那轮都没做成,
		// 默认路径 (dom.go:160-166) 会记一次 queryRoundSkipped, 增量路径必须一样
		// (abandonBlockedPage)。没有这个夹具的话, 那处记账删掉也没有任何测试会红。
		{name: "第一轮被拦且刚好到阈值", target: DOMTarget{URL: incPage, Params: []string{"q", "a", "b"}},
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
		{name: "查询串做到一半被停用", target: DOMTarget{URL: incPage, Params: manyNames(12)},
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

// 最重要的等价测试: 账是空的、阶段是默认阶段时, scanDOMIncremental 发出的浏览器访问序列
// (种类、地址、来源) 与 scanDOMTarget 逐条一致, 发现一致, 统计一致。
// 收尾阶段对没有账的页面就走这条路径的等价物, 它不能比默认流程多做或少做任何事。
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
				t.Fatalf("访问序列不一致\n默认:\n  %s\n增量:\n  %s", strings.Join(ca, "\n  "), strings.Join(cb, "\n  "))
			}
			ta, tb := findingTuples(sa.Findings()), findingTuples(sb.Findings())
			if !reflect.DeepEqual(ta, tb) {
				t.Fatalf("发现不一致\n默认 %q\n增量 %q", ta, tb)
			}
			// 查询串开关按主机记, 所以按这个页面的主机比。
			qpHost := hostOf(fx.target.URL)
			if sa.Stats.BrowserChecks.Load() != sb.Stats.BrowserChecks.Load() ||
				sa.Stats.Blocked.Load() != sb.Stats.Blocked.Load() ||
				sa.queryProbeDisabled(qpHost) != sb.queryProbeDisabled(qpHost) {
				t.Fatalf("统计不一致: checks %d/%d blocked %d/%d", sa.Stats.BrowserChecks.Load(), sb.Stats.BrowserChecks.Load(),
					sa.Stats.Blocked.Load(), sb.Stats.Blocked.Load())
			}
			// "被省掉了查询串轮"的覆盖账两条路径也必须一致: 增量路径漏记 queryRoundSkipped 的话,
			// 并行模式下这个覆盖缺口在报告里会凭空消失, 而访问序列和发现数都看不出差别。
			offA, totA := sa.QueryProbeOffHosts()
			offB, totB := sb.QueryProbeOffHosts()
			if !reflect.DeepEqual(offA, offB) || totA != totB {
				t.Fatalf("查询串轮被省掉的账不一致: 默认 %q/%d, 增量 %q/%d", offA, totA, offB, totB)
			}
			if len(ca) == 0 {
				t.Fatal("夹具没有产生任何访问, 测试没有意义")
			}
			if !done {
				t.Errorf("默认阶段应当返回做完")
			}
			// 做完的账: 再跑一遍不该有任何访问, 收尾阶段也判定不需要再做
			n := len(fb.callLog())
			rec.mu.Lock()
			sb.scanDOMIncremental(context.Background(), fx.target, rec, domPhase{})
			needs := sb.domNeeds(fx.target, rec)
			rec.mu.Unlock()
			if len(fb.callLog()) != n {
				t.Errorf("做完的账再跑一遍不该有访问: 多了 %d 次", len(fb.callLog())-n)
			}
			if needs {
				t.Errorf("做完的账 domNeeds 应为假")
			}
		})
	}
}

// 提前阶段第一轮出错: 这一步不算做完, 不记账; 随后的默认阶段整个重做, 序列和默认流程一致。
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
		t.Fatalf("提前阶段出错应当不算做完: done=%v r1=%v failed=%d/%d", done, rec.r1Done, rec.failedEarly, failed)
	}
	if len(f.callLog()) != 1 {
		t.Fatalf("失败之后不该继续访问: %d 次", len(f.callLog()))
	}
	if s.Stats.Blocked.Load() != 0 {
		t.Fatalf("失败不该计入拦截")
	}
	if len(s.Findings()) != 0 {
		t.Fatalf("还没测出任何东西")
	}

	// 默认阶段重做
	rec.mu.Lock()
	done = s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
	rec.mu.Unlock()
	if !done || !rec.r1Done {
		t.Fatalf("默认阶段应当把它做完: done=%v r1=%v", done, rec.r1Done)
	}
	// 重做的这一段 (去掉第一次失败的那 1 次) 和一份干净的默认流程序列一致
	g := newFakeDOM()
	baseVulns(g)
	gs := newTestScanner(g)
	gs.scanDOMTarget(context.Background(), target)
	if got, want := f.callStrings()[1:], g.callStrings(); !reflect.DeepEqual(got, want) {
		t.Fatalf("重做的序列与默认流程不一致\n got  %q\n want %q", got, want)
	}
	if !reflect.DeepEqual(findingTuples(s.Findings()), findingTuples(gs.Findings())) {
		t.Fatalf("发现与默认流程不一致")
	}
}

// 提前阶段"没读到页面状态" (超时: 结果的 URL 为空、错误为空) 同样不算做完 —— 默认流程把它当测过了。
func TestEarlyEmptyStateIsNotDone(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q"}}
	f := newFakeDOM()
	baseVulns(f)
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		if idx == 0 {
			return verify.VisitResult{}, nil, true // 超时: 什么都没读到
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
		t.Fatalf("空状态应当不算做完: done=%v r1=%v failed=%d needs=%v", done, rec.r1Done, rec.failedEarly, needs)
	}

	// 默认阶段遇到同样的空状态: 和 scanDOMTarget 一样当作测过 (保持默认语义)
	f2 := newFakeDOM()
	baseVulns(f2)
	f2.hook = f.hook
	s2 := newTestScanner(f2)
	rec2 := &domRecord{}
	rec2.mu.Lock()
	done2 := s2.scanDOMIncremental(context.Background(), target, rec2, domPhase{})
	rec2.mu.Unlock()
	if !done2 || !rec2.r1Done {
		t.Fatalf("默认阶段下空状态按默认语义算做完: done=%v r1=%v", done2, rec2.r1Done)
	}
}

// 提前阶段被拦: 不碰全局拦截统计、主机放弃计数和查询串停用; 只在账上记一笔; 收尾阶段按默认语义重做
// (这时才计入全局, 并且和 scanDOMTarget 一样放弃这个页面)。
func TestEarlyBlockedIsIsolatedFromGlobalCounters(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q"}}
	f := newFakeDOM()
	baseVulns(f)
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		return verify.VisitResult{URL: incPage, Blocked: true}, nil, true
	}
	s := newTestScanner(f)
	blocked := 0
	for i := 0; i < 5; i++ { // 远超默认的三次阈值
		rec := &domRecord{}
		rec.mu.Lock()
		done := s.scanDOMIncremental(context.Background(), target, rec, domPhase{early: true, onEarlyBlocked: func() { blocked++ }})
		rec.mu.Unlock()
		if done || rec.r1Done || rec.blockedEarly != 1 || rec.abandoned {
			t.Fatalf("提前被拦: done=%v r1=%v blocked=%d abandoned=%v", done, rec.r1Done, rec.blockedEarly, rec.abandoned)
		}
	}
	if blocked != 5 {
		t.Fatalf("回调应当每次都触发: %d", blocked)
	}
	if s.Stats.Blocked.Load() != 0 {
		t.Fatalf("提前阶段被拦不该计入全局拦截统计: %d", s.Stats.Blocked.Load())
	}
	if s.queryProbeDisabled(hostOf(incPage)) {
		t.Fatal("提前阶段被拦不该停用查询串探测")
	}
	if s.guard != nil && s.guard.isDown(incPage) {
		t.Fatal("提前阶段被拦不该触发主机放弃")
	}

	// 收尾阶段按默认语义: 计一次拦截并放弃
	rec := &domRecord{}
	rec.mu.Lock()
	done := s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
	rec.mu.Unlock()
	if !done || !rec.abandoned || s.Stats.Blocked.Load() != 1 {
		t.Fatalf("默认阶段被拦应当放弃并计数: done=%v abandoned=%v blocked=%d", done, rec.abandoned, s.Stats.Blocked.Load())
	}
	if s.domNeeds(target, rec) {
		t.Fatal("已放弃的页面收尾阶段不再需要")
	}
}

// 目标后来多了名字 (排名变了 / 自带名字多了): 补缺只测新名字的片段位置, 查询串只测新名字,
// 已经测过的不重复。
func TestFragmentAndQueryDeltaCoverOnlyMissingNames(t *testing.T) {
	f := newFakeDOM()
	baseVulns(f)
	f.vulns[incPage] = append(f.vulns[incPage], fakeVuln{"location.hash:?late", "innerHTML"}, fakeVuln{"location.search:late", "innerHTML"})
	s := newTestScanner(f)
	early := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	rec := &domRecord{}
	rec.mu.Lock()
	if !s.scanDOMIncremental(context.Background(), early, rec, domPhase{early: true}) {
		t.Fatal("提前阶段应当做完")
	}
	rec.mu.Unlock()
	n0 := len(f.callLog())
	if got := f.probed()[incPage+"|location.hash|late"]; got {
		t.Fatal("late 还不在名字里")
	}

	final := DOMTarget{URL: incPage, Params: []string{"q", "id", "late"}}
	rec.mu.Lock()
	needs := s.domNeeds(final, rec)
	done := s.scanDOMIncremental(context.Background(), final, rec, domPhase{})
	rec.mu.Unlock()
	if !needs || !done {
		t.Fatalf("应当需要补缺并做完: needs=%v done=%v", needs, done)
	}
	delta := nonConfirm(f.callLog()[n0:])
	if len(delta) != 2 {
		t.Fatalf("应当只多两次访问 (片段补缺 + 一批查询串): %v", delta)
	}
	if delta[0].Kind != "visit" || !strings.Contains(delta[0].URL, "#?late=") || strings.Contains(delta[0].URL, "id=") || strings.Contains(delta[0].URL, "q=") {
		t.Errorf("片段补缺只该带整段片段和 late: %s", delta[0].URL)
	}
	// 整段片段的位置必须在: 键值相同的那一对
	if !regexpHas(delta[0].URL, `(P[a-z]{2}<x>)=P[a-z]{2}<x>$`) {
		t.Errorf("片段补缺必须带整段片段那一位置: %s", delta[0].URL)
	}
	if !strings.Contains(delta[1].URL, "late=") || strings.Contains(delta[1].URL, "q=") || strings.Contains(delta[1].URL, "id=") {
		t.Errorf("查询串补缺只该测 late: %s", delta[1].URL)
	}
	// 补测发现了 late 上的两条数据流
	got := findingTuples(s.Findings())
	var seenHash, seenSearch bool
	for _, g := range got {
		seenHash = seenHash || strings.Contains(g, "location.hash:?late")
		seenSearch = seenSearch || strings.Contains(g, "location.search:late")
	}
	if !seenHash || !seenSearch {
		t.Errorf("补测应当发现 late 上的数据流: %q", got)
	}
	rec.mu.Lock()
	again := s.domNeeds(final, rec)
	rec.mu.Unlock()
	if again {
		t.Error("补完之后不该再需要")
	}
}

// 消息形状后来才多出来: 只补投一次消息, 不重做第一轮。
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
		t.Fatalf("应当恰好一次只投消息的访问: needs=%v %v", needs, delta)
	}
}

// 保留名单: 依赖排名的页面提前检测时片段里多带的名字, 之后成为最终名字也不用再补片段;
// URL 的前面部分和默认流程的片段探针逐字节相同, 保留名字的键值对只追加在最后。
func TestReservedFragmentLayoutAndCoverage(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	slots := buildSlots(target, "xqABCDEFGH", maxDOMParamsPerPage)
	exact := FragmentSlots(slots)
	extra := reserveSlots(slots, "xqABCDEFGH", domReserveNames())
	if len(extra) < 50 || len(extra) > 100 {
		t.Fatalf("保留名单应当是几十个名字: %d", len(extra))
	}
	t.Logf("保留名单共 %d 个名字, 本页追加 %d 个", len(domReserveNames()), len(extra))
	def := FragmentProbeURL(target.URL, exact)
	got := reservedFragmentURL(target.URL, exact, extra)
	if !strings.HasPrefix(got, def+"&") {
		t.Fatalf("前面部分必须与默认片段探针逐字节相同\n default  %s\n reserved %s", def, got[:min(len(got), len(def)+30)])
	}
	tail := strings.TrimPrefix(got, def+"&")
	if strings.Count(tail, "&")+1 != len(extra) {
		t.Fatalf("追加的键值对个数不对: %d vs %d", strings.Count(tail, "&")+1, len(extra))
	}
	for _, sl := range extra {
		if sl.kind != slotFragmentQuery || strings.Contains(def, sl.param+"=") && containsName([]string{"q", "id"}, sl.param) {
			t.Fatalf("保留名单里不该重复精确名字: %v", sl)
		}
	}
	// 污点后缀互不相同
	seen := map[string]bool{}
	for _, sl := range append(append([]slot(nil), slots...), extra...) {
		if seen[sl.taint] {
			t.Fatalf("污点重复: %s", sl.taint)
		}
		seen[sl.taint] = true
	}
	// 没有保留名单时就是 FragmentProbeURL 本身
	if reservedFragmentURL(target.URL, exact, nil) != def {
		t.Fatal("无保留名单时应当与默认完全一致")
	}

	// 覆盖: 带保留名单跑过第一轮后, 最终名字里落在保留名单里的 (redirect) 不需要片段补缺
	f := newFakeDOM()
	f.vulns[incPage] = []fakeVuln{{"location.hash:?redirect", "location.href"}}
	s := newTestScanner(f)
	rec := &domRecord{dep: true}
	rec.mu.Lock()
	ph := domPhase{early: true, reserve: domReserveNames(), deferQuery: true}
	if !s.scanDOMIncremental(context.Background(), target, rec, ph) {
		t.Fatal("提前阶段应当返回做完 (查询串轮留着)")
	}
	rec.mu.Unlock()
	if !rec.reserved || !rec.deferred {
		t.Fatalf("应当记下保留名单和留下的查询串轮: reserved=%v deferred=%v", rec.reserved, rec.deferred)
	}
	// 保留名字上的数据流确实被报了
	if tuples := findingTuples(s.Findings()); len(tuples) != 1 || !strings.Contains(tuples[0], "location.hash:?redirect") {
		t.Fatalf("保留名字上的数据流应当被发现: %q", tuples)
	}
	// 只有一次访问 (第一轮), 查询串没做
	if n := len(f.callLog()); n < 1 || f.callLog()[0].Kind != "vws" {
		t.Fatalf("calls=%v", f.callStrings())
	}
	for _, c := range f.callLog() {
		if c.Kind == "visit" && !strings.Contains(c.URL, "#") {
			t.Fatalf("留着查询串轮时不该有查询串访问: %s", c.URL)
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
	// 保留名单只多报发现, 不算覆盖: 只在保留名单里出现过的 redirect / lang 仍要补一次精确位置的片段探针。
	if !reflect.DeepEqual(missingFrag, []string{"redirect", "lang"}) && !reflect.DeepEqual(missingFrag, []string{"lang", "redirect"}) {
		t.Errorf("redirect / lang 只在保留名单里测过, 仍应缺精确的片段覆盖: %v", missingFrag)
	}
	if !needs {
		t.Error("片段补缺和查询串轮都还没做, 收尾阶段应当需要")
	}
	// 续测: 不再带保留名单; 先补一次片段 (只含缺的名字 + 整段片段), 再做查询串轮; 不重做第一轮
	n0 := len(f.callLog())
	rec.mu.Lock()
	done := s.scanDOMIncremental(context.Background(), final, rec, domPhase{early: true})
	rec.mu.Unlock()
	if !done || s.domNeeds(final, rec) {
		t.Fatalf("续测之后应当做完")
	}
	frags := 0
	for _, c := range f.callLog()[n0:] {
		if c.Kind == "vws" {
			t.Fatalf("续测不该重做第一轮: %s", c)
		}
		if strings.Contains(c.URL, "#") && c.Kind == "visit" && !strings.Contains(c.URL, "__rscanPP__") {
			frags++
			if !strings.Contains(c.URL, "redirect=") || !strings.Contains(c.URL, "lang=") {
				t.Fatalf("补缺的片段访问应当带上缺的名字: %s", c)
			}
		}
	}
	if frags != 1 {
		t.Fatalf("应当恰好一次片段补缺: %d, calls=%v", frags, f.callStrings()[n0:])
	}
}

// 保留名单的盲区: 页面只读片段的前一段 (比如截取前 300 个字符), 尾部的保留名字它根本看不到。
// 最终名单里后来出现这样的名字时, 默认流程会在精确位置探测并发现; 并行 DOM 也必须补这一次探测。
func TestReserveOnlyNameIsStillProbedExactly(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: []string{"q", "id"}}
	f := newFakeDOM()
	f.vulns[incPage] = []fakeVuln{{"location.hash:?callback", "eval"}}
	// 页面只读片段的前 300 个字符: 保留名单追加在尾部, 看不到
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
		t.Fatalf("尾部的保留名字页面看不到, 提前阶段不该有发现: %d", n)
	}
	final := DOMTarget{URL: incPage, Params: []string{"q", "id", "callback"}}
	rec.mu.Lock()
	needs := s.domNeeds(final, rec)
	s.scanDOMIncremental(context.Background(), final, rec, domPhase{})
	rec.mu.Unlock()
	if !needs {
		t.Fatal("callback 只在保留名单里测过, 收尾阶段必须再补")
	}
	got := findingTuples(s.Findings())
	if len(got) != 1 || !strings.Contains(got[0], "location.hash:?callback") {
		t.Fatalf("应当发现 callback 上的数据流 (默认流程会发现): %q", got)
	}
	// 与默认流程比
	g := newFakeDOM()
	g.vulns = f.vulns
	g.hook = f.hook
	gs := newTestScanner(g)
	gs.scanDOMTarget(context.Background(), final)
	if want := findingTuples(gs.Findings()); !reflect.DeepEqual(got, want) {
		t.Fatalf("应当与默认流程发现一致\n got  %q\n want %q", got, want)
	}
}

// 叫停: 提前阶段在两步之间看到 stop 就返回未做完, 账保持一致 (已做完的步骤已记账, 没做的没记)。
func TestEarlyStopBetweenSteps(t *testing.T) {
	target := DOMTarget{URL: incPage, Params: manyNames(12)}
	f := newFakeDOM()
	baseVulns(f)
	s := newTestScanner(f)
	stop := make(chan struct{})
	f.hook = func(idx int, c fakeCall) (verify.VisitResult, error, bool) {
		if idx == 0 {
			close(stop) // 第一轮进行中被叫停: 这一步照常做完
		}
		return verify.VisitResult{}, nil, false
	}
	rec := &domRecord{}
	rec.mu.Lock()
	done := s.scanDOMIncremental(context.Background(), target, rec, domPhase{early: true, stop: stop})
	rec.mu.Unlock()
	if done {
		t.Fatal("被叫停不该返回做完")
	}
	if !rec.r1Done {
		t.Fatal("在途的第一轮应当做完并记账")
	}
	if rec.ppDone || len(rec.query) != 0 {
		t.Fatalf("叫停之后不该继续往下做: pp=%v query=%d", rec.ppDone, len(rec.query))
	}
	// 第一轮这一步里的载荷确认 (用 vws 重放非 URL 来源) 属于在途的一步; 之后的污染探测 / 查询串
	// 都是 visit, 一个都不该有。
	for _, c := range f.callLog() {
		if c.Kind == "visit" {
			t.Fatalf("叫停之后不该再有访问: %s", c)
		}
	}
	// 收尾阶段接着做完, 总访问序列 = 默认流程的序列 (第一轮只做一次)
	rec.mu.Lock()
	done = s.scanDOMIncremental(context.Background(), target, rec, domPhase{})
	rec.mu.Unlock()
	g := newFakeDOM()
	baseVulns(g)
	gs := newTestScanner(g)
	gs.scanDOMTarget(context.Background(), target)
	if !done || !reflect.DeepEqual(f.callStrings(), g.callStrings()) {
		t.Fatalf("续做之后的总序列应当与默认流程一致\n got  %q\n want %q", f.callStrings(), g.callStrings())
	}
}

// ctx 取消: 在途一步做完之前取消, 这一步不记账 (整个扫描都结束了, 不会有人再读)。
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
		t.Fatalf("取消之后这一步不该记账: done=%v r1=%v", done, rec.r1Done)
	}
}

// 后台上下文创建失败 (errNoBackgroundContext) 要被识别并回调, 页面不记账。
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
		t.Fatalf("应当回调并识别: err=%v r1=%v", got, rec.r1Done)
	}
}

// domNeeds 的各个分支。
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
		{"全部做完", func(r *domRecord) {}, false},
		{"已放弃", func(r *domRecord) { r.abandoned = true; r.r1Done = false }, false},
		{"第一轮没做", func(r *domRecord) { r.r1Done = false }, true},
		{"污染没做", func(r *domRecord) { r.ppDone = false }, true},
		{"有框架没做模板", func(r *domRecord) { r.framework = "Vue"; r.tmplDone = false }, true},
		{"缺片段名字", func(r *domRecord) { r.frag = r.frag[:len(r.frag)-1] }, true},
		{"保留名单不算覆盖片段", func(r *domRecord) { r.frag = nil; r.reserved = true }, true}, // 保留名只多报发现, 精确位置仍要补
		{"缺查询串名字", func(r *domRecord) { r.query = r.query[:len(r.query)-1] }, true},
	}
	for _, c := range cases {
		r := full()
		c.mod(r)
		if got := s.domNeeds(target, r); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// 查询串被停用时不要求查询串名字 (开关按主机记, 把这个目标的主机记到阈值)
	for i := 0; i < blockedThreshold; i++ {
		s.noteQueryProbeBlock(target.URL)
	}
	r := full()
	r.query = nil
	if s.domNeeds(target, r) {
		t.Error("查询串停用时不该要求查询串名字")
	}
}

func regexpHas(s, pattern string) bool {
	return regexp.MustCompile(pattern).MatchString(s)
}

func wrapNoCtx() error {
	return fmt.Errorf("%w: 浏览器未就绪", verify.ErrNoBackgroundContext)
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
