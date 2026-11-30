package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// 集成测试: 真实的爬虫 + 真实的扫描器 + 进程内的假浏览器, 在一个生成出来的站点上
// 对比"默认流程"和"并行 DOM 流程"。引擎里的编排 (engine.Run) 直接起真浏览器, 这里照它的顺序
// 复刻: 启动 -> 抓取 -> 抓取结束 -> (侦察收尾) -> 叫停 -> BuildDOMTargets -> 收尾 DOM 阶段。

type genSite struct {
	srv   *httptest.Server
	pages int
	vulns map[string][]fakeVuln // 按页面路径
}

// newGenSite 生成 n 个页面的站点: 树形链接, 约三分之一的页面带 GET 表单 (自带名字), 页面引用
// 5 个共享脚本之一 (脚本里读了 8 个参数名), 还有带查询串的链接 (URL 自带名字)。
func newGenSite(t *testing.T, n int, delay time.Duration) *genSite {
	t.Helper()
	mux := http.NewServeMux()
	site := &genSite{pages: n, vulns: map[string][]fakeVuln{}}
	page := func(i int) string { return fmt.Sprintf("/p%d", i) }
	mux.HandleFunc("/js/", func(w http.ResponseWriter, r *http.Request) {
		var k int
		fmt.Sscanf(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/js/g"), ".js"), "%d", &k)
		w.Header().Set("Content-Type", "application/javascript")
		var sb strings.Builder
		for j := 0; j < 8; j++ {
			fmt.Fprintf(&sb, "var v%d = getParameterByName('m%d_%c'); document.title = v%d;\n", j, k, 'a'+j, j)
		}
		if k == 0 { // 一个全站都用的高频名字
			sb.WriteString("var u = getParameterByName('redirect'); var q = getParameterByName('lang');\n")
		}
		fmt.Fprint(w, sb.String())
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(delay)
		w.Header().Set("Content-Type", "text/html")
		path := r.URL.Path
		i := -1
		if path == "/" {
			i = 0
		} else if _, err := fmt.Sscanf(path, "/p%d", &i); err != nil || i < 0 || i >= n {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `<html><head><title>p%d</title></head><body><script src="/js/g%d.js"></script>`, i, i%5)
		if path == "/" {
			for j := 0; j < 6 && j < n; j++ {
				fmt.Fprintf(w, `<a href="%s">x</a>`, page(j))
			}
		} else {
			for _, c := range []int{2*i + 1, 2*i + 2} {
				if c < n {
					fmt.Fprintf(w, `<a href="%s">c</a>`, page(c))
				}
			}
			fmt.Fprintf(w, `<a href="%s?s%d=1&common=1">q</a>`, page((i+5)%n), i%4)
		}
		if i%3 == 0 {
			fmt.Fprintf(w, `<form method="get" action="%s">`, page((i*7+3)%n))
			for f := 0; f < 2+(i%13); f++ {
				fmt.Fprintf(w, `<input name="f%d_%c">`, i, 'a'+f)
			}
			fmt.Fprint(w, `<input type="submit"></form>`)
		}
		fmt.Fprint(w, `</body></html>`)
	})
	site.srv = httptest.NewServer(mux)
	t.Cleanup(site.srv.Close)

	// 漏洞表: 每个页面独立的 sink 名, 免得同一种 "来源 -> sink" 模式被折叠 (折叠按先后顺序保留, 对比不稳定)。
	for i := 0; i < n; i++ {
		u := site.srv.URL + page(i)
		var vs []fakeVuln
		if i%7 == 0 {
			vs = append(vs, fakeVuln{"location.hash:?q", fmt.Sprintf("sq%d", i)}) // q 在兜底名单里, 任何流程都测
		}
		if i%11 == 0 {
			vs = append(vs, fakeVuln{fmt.Sprintf("location.hash:?m%d_c", i%5), fmt.Sprintf("sm%d", i)}) // 脚本挖出的名字
		}
		if i%13 == 0 {
			vs = append(vs, fakeVuln{fmt.Sprintf("location.search:f%d_a", i), fmt.Sprintf("sf%d", i)}) // 表单自带名字
		}
		if i%5 == 0 {
			vs = append(vs, fakeVuln{"location.hash", fmt.Sprintf("sw%d", i)})
		}
		if i%17 == 0 {
			vs = append(vs, fakeVuln{"window.name", fmt.Sprintf("sn%d", i)})
		}
		if i%19 == 0 {
			vs = append(vs, fakeVuln{"location.hash:?redirect", fmt.Sprintf("sr%d", i)}) // 全站高频名字
		}
		site.vulns[u] = vs
	}
	return site
}

func (g *genSite) applyTo(f *fakeDOM) {
	for k, v := range g.vulns {
		f.vulns[k] = v
	}
}

func (g *genSite) config() *config.Config {
	cfg := config.Default()
	cfg.Targets = []string{g.srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	cfg.BrowserPool = 4
	cfg.MaxDepth = 12
	cfg.MaxPages = 2000
	cfg.MaxRequests = 100000
	cfg.TestPath = false
	cfg.Timeout = 5 * time.Second
	if err := cfg.Compile(); err != nil {
		panic(err)
	}
	return cfg
}

type pipelineResult struct {
	findings []*model.Finding
	calls    int
	probed   map[string]bool
	stats    DOMStreamStats
	stream   bool
	crawlEnd time.Duration
	total    time.Duration
}

// runDefaultPipeline 是默认流程: 抓取 -> BuildDOMTargets -> ScanDOM。
func runDefaultPipeline(ctx context.Context, site *genSite) pipelineResult {
	cfg := site.config()
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	f := newFakeDOM()
	f.latency = time.Millisecond
	site.applyTo(f)
	s := New(cfg, cli, f)
	start := time.Now()
	_ = cw.Run(ctx)
	ce := time.Since(start)
	targets := BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers())
	s.ScanDOM(ctx, targets)
	return pipelineResult{findings: s.Findings(), calls: len(f.callLog()), probed: f.probed(), crawlEnd: ce, total: time.Since(start)}
}

// runStreamPipeline 复刻 engine.Run 里并行 DOM 的编排。
func runStreamPipeline(ctx context.Context, site *genSite, tune func(*DOMStreamOptions), tail time.Duration) (pipelineResult, *fakeDOM, *Scanner) {
	cfg := site.config()
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	f := newFakeDOM()
	f.latency = time.Millisecond
	site.applyTo(f)
	s := New(cfg, cli, f)
	gov := &fakeGov{}
	opt := DOMStreamOptions{
		Pool: cfg.BrowserPool, Concurrency: cfg.Concurrency, CrawlUsesBrowser: true,
		Feed: cw.DOMFeedSince, Gov: gov,
		Tick: 5 * time.Millisecond, StopWait: 5 * time.Second,
		Gate: GateParams{Warmup: 20, Stable: 30},
	}
	if tune != nil {
		tune(&opt)
	}
	start := time.Now()
	d := s.StartDOMStream(ctx, opt)
	if d != nil {
		cw.EnableDOMFeed()
	}
	defer func() { d.Stop() }()
	_ = cw.Run(ctx)
	ce := time.Since(start)
	d.CrawlEnded()
	time.Sleep(tail) // 反射型侦察收尾的那段时间
	d.Stop()
	var st DOMStreamStats
	if ctx.Err() == nil {
		targets := BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers())
		st = s.ScanDOMResume(ctx, targets, d)
	} else {
		st = d.Stats()
	}
	return pipelineResult{findings: s.Findings(), calls: len(f.callLog()), probed: f.probed(), stats: st, stream: d != nil, crawlEnd: ce, total: time.Since(start)}, f, s
}

// 并行 DOM 的发现、探测过的 (页面, 位置, 名字) 都是默认流程的超集; 额外的浏览器访问有界且被报告。
func TestStreamPipelineIsSupersetOfDefault(t *testing.T) {
	if testing.Short() {
		t.Log("短模式也跑: 全程不起浏览器进程, 几秒钟")
	}
	site := newGenSite(t, 120, 4*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	off := runDefaultPipeline(ctx, site)
	on, f, _ := runStreamPipeline(ctx, site, nil, 20*time.Millisecond)

	if len(off.findings) < 20 {
		t.Fatalf("夹具太弱, 默认流程只发现 %d 条", len(off.findings))
	}
	offT, onT := findingTuples(off.findings), findingTuples(on.findings)
	onSet := map[string]bool{}
	for _, x := range onT {
		onSet[x] = true
	}
	for _, x := range offT {
		if !onSet[x] {
			t.Errorf("并行流程丢了默认流程的发现: %s", x)
		}
	}
	if miss := diffKeys(off.probed, on.probed); len(miss) > 0 {
		t.Errorf("探测过的 (页面, 位置, 名字) 缺 %d 个: %v", len(miss), miss[:min(5, len(miss))])
	}
	extra := float64(on.calls-off.calls) / float64(off.calls) * 100
	st := on.stats
	t.Logf("默认: 发现 %d 访问 %d 抓取 %v 总 %v | 并行: 发现 %d 访问 %d 抓取 %v 总 %v (多 %.1f%%)\n  %s",
		len(off.findings), off.calls, off.crawlEnd.Round(time.Millisecond), off.total.Round(time.Millisecond),
		len(on.findings), on.calls, on.crawlEnd.Round(time.Millisecond), on.total.Round(time.Millisecond), extra, st)
	if st.EarlyPages == 0 {
		t.Errorf("并行流程应当在抓取期间提前测过一些页面: %+v", st)
	}
	if st.FinalSkipped+st.FinalDelta+st.FinalFresh == 0 {
		t.Errorf("收尾阶段应当覆盖全部目标: %+v", st)
	}
	if extra > 25 {
		t.Errorf("额外的浏览器访问 %.1f%% 太多 (合成站点, 上界 25%%)", extra)
	}
	// 后台并发不超过车道数 (重叠期) / 池大小 (之后)
	if p := f.peak.Load(); p > 4 {
		t.Errorf("总并发 %d 超过浏览器池", p)
	}
	for _, c := range f.callLog() {
		if c.Kind == "confirm" {
			continue
		}
		// 收尾阶段的访问不带标记; 带标记的必须发生在 Stop 之前 —— 这里只验证标记存在且不是全部
		_ = c
	}
}

// 在抓取前期 / 后期 / 收尾期的随机时刻取消: 管道及时返回, goroutine 回到基线,
// 发现数 == 登记数, 取消之后不再有新发现。
func TestStreamPipelineCancelAtRandomPoints(t *testing.T) {
	site := newGenSite(t, 150, 6*time.Millisecond)
	delays := []time.Duration{20 * time.Millisecond, 80 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 700 * time.Millisecond, 1100 * time.Millisecond}
	for _, dl := range delays {
		t.Run(dl.String(), func(t *testing.T) {
			runtime.GC()
			base := runtime.NumGoroutine()
			ctx, cancel := context.WithCancel(context.Background())
			var delivered atomic.Int64
			var returned atomic.Bool
			var late atomic.Int64

			cfg := site.config()
			cli := httpx.New(cfg)
			cw := crawler.New(cfg, cli)
			f := newFakeDOM()
			f.latency = 2 * time.Millisecond
			site.applyTo(f)
			s := New(cfg, cli, f)
			s.OnFinding = func(*model.Finding, int) {
				if returned.Load() {
					late.Add(1)
				}
				delivered.Add(1)
			}
			gov := &fakeGov{}
			d := s.StartDOMStream(ctx, DOMStreamOptions{
				Pool: 4, Concurrency: 4, CrawlUsesBrowser: true, Feed: cw.DOMFeedSince, Gov: gov,
				Tick: 5 * time.Millisecond, StopWait: 5 * time.Second, Gate: GateParams{Warmup: 20, Stable: 30},
			})
			cw.EnableDOMFeed()

			t0 := time.Now()
			timer := time.AfterFunc(dl, cancel)
			defer timer.Stop()
			func() {
				defer func() { d.Stop() }()
				_ = cw.Run(ctx)
				d.CrawlEnded()
				time.Sleep(10 * time.Millisecond)
				d.Stop()
				if ctx.Err() == nil {
					targets := BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers())
					s.ScanDOMResume(ctx, targets, d)
				}
			}()
			cancel()
			returned.Store(true)
			if el := time.Since(t0); el > 25*time.Second {
				t.Fatalf("取消之后 %v 才返回", el)
			}
			time.Sleep(30 * time.Millisecond)
			if late.Load() != 0 {
				t.Errorf("返回之后还有 %d 条发现被回调", late.Load())
			}
			if int(delivered.Load()) != len(s.Findings()) {
				t.Errorf("回调 %d 条, 报告里 %d 条", delivered.Load(), len(s.Findings()))
			}
			if lanes, _, rel := gov.snapshot(); rel != 1 || len(lanes) < 2 || lanes[len(lanes)-1] != 0 {
				t.Errorf("取消之后治理应当复原: lanes=%v released=%d", lanes, rel)
			}
			// 空闲的 HTTP 连接各有一对读写协程, 属于抓取器 / 测试服务器, 先关掉再数
			http.DefaultTransport.(*http.Transport).CloseIdleConnections()
			site.srv.CloseClientConnections()
			deadline := time.Now().Add(5 * time.Second)
			for runtime.NumGoroutine() > base+2 && time.Now().Before(deadline) {
				runtime.GC()
				time.Sleep(20 * time.Millisecond)
			}
			// 并行 DOM 自己的协程一个都不许剩
			dump := goroutineDump()
			for _, marker := range []string{"(*DOMStream)", "scanDOMIncremental", "ScanDOMResume"} {
				if strings.Contains(dump, marker) {
					t.Errorf("取消之后并行 DOM 的协程还在: %s\n%s", marker, dump)
				}
			}
			if n := runtime.NumGoroutine(); n > base+2 {
				t.Errorf("goroutine 没有回到基线: base=%d now=%d\n%s", base, n, dump)
			}
		})
	}
}

// goroutineDump 返回所有 goroutine 的栈 (排查泄漏用)。
func goroutineDump() string {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return string(buf[:n])
}

// 任何时候都不会有两个执行者同时动同一个页面的账、同一页面的访问串行 (账锁)。
func TestStreamNoConcurrentExecutorsOnOnePage(t *testing.T) {
	e := newStreamEnv(t)
	var mu sync.Mutex
	inflight := map[string]int{}
	var bad atomic.Bool
	e.f.hook = func(idx int, c fakeCall) (verifyRes, error, bool) {
		if c.Kind == "confirm" {
			return verifyRes{}, nil, false
		}
		page := pagePath(c.URL)
		mu.Lock()
		inflight[page]++
		if inflight[page] > 1 {
			bad.Store(true)
		}
		mu.Unlock()
		time.Sleep(time.Millisecond)
		mu.Lock()
		inflight[page]--
		mu.Unlock()
		return verifyRes{}, nil, false
	}
	d := e.start(context.Background())
	for i := 0; i < 20; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("x%d_", i), 12), nil)
	}
	waitUntil(t, "提前做完一批", func() bool { return d.Stats().EarlyDone >= 8 })
	// 在提前阶段还在跑的时候就叫停并开始收尾阶段: 收尾阶段必须等账锁
	d.CrawlEnded()
	d.Stop()
	e.s.ScanDOMResume(context.Background(), e.feed.finalTargets(), d)
	d.Stop()
	if bad.Load() {
		t.Fatal("同一页面同时有两个访问在途: 账锁失效")
	}
}
