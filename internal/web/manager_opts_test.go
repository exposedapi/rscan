package web

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/report"
)

// 每主机页数以前写死在 buildScanConfig 里 (200), 现在界面能传。
// 默认值必须一点没变: 不传、传 0、传负数都得是原来的 200 —— 老客户端和 API 调用方不该受影响。
func TestPagesPerHostDefaultUnchanged(t *testing.T) {
	for name, req := range map[string]ScanRequest{
		"缺省": {Target: "example.com"},
		"零":  {Target: "example.com", PagesPerHost: 0},
		"负数": {Target: "example.com", PagesPerHost: -5},
	} {
		_, opts, err := buildScanConfig(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if opts.PagesPerHost != 200 {
			t.Errorf("%s: 每主机页数应保持默认 200, 实际 %d", name, opts.PagesPerHost)
		}
		if opts.MaxHosts != 40 {
			t.Errorf("%s: 最多主机数应保持默认 40, 实际 %d", name, opts.MaxHosts)
		}
	}
}

func TestPagesPerHostOverride(t *testing.T) {
	_, opts, err := buildScanConfig(ScanRequest{Target: "*.example.com", PagesPerHost: 800})
	if err != nil {
		t.Fatal(err)
	}
	if opts.PagesPerHost != 800 {
		t.Errorf("传 800 应当生效, 实际 %d", opts.PagesPerHost)
	}
	if opts.MaxHosts != 40 {
		t.Errorf("最多主机数暂不开放, 应保持 40, 实际 %d", opts.MaxHosts)
	}
}

// 留档记的是引擎实际采用的值, 不是请求里的原样。
//
// 界面发来 0 或负数时引擎会悄悄改回默认值; 留档照抄请求的话,
// 历史里会写着"并发 -3"而实际跑的是 10, 事后没法还原这次扫描是怎么配的。
func TestEffectiveRequestRecordsWhatEngineUsed(t *testing.T) {
	req := ScanRequest{
		Target: "example.com", Depth: -1, MaxPages: 0, MaxRequests: -9,
		Rate: -2, Concurrency: 0, PagesPerHost: 0, Cookie: "a=b", Wildcard: true,
	}
	cfg, opts, err := buildScanConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	got := effectiveRequest(req, cfg, opts)

	def := config.Default()
	if got.Depth != def.MaxDepth || got.MaxPages != def.MaxPages ||
		got.MaxRequests != def.MaxRequests || got.Concurrency != def.Concurrency ||
		got.Rate != def.RateLimit || got.PagesPerHost != 200 {
		t.Errorf("非法输入应当记成引擎实际用的默认值, 实际 %+v", got)
	}
	// 不属于"数值参数"的字段原样保留。
	if got.Target != "example.com" || got.Cookie != "a=b" || !got.Wildcard {
		t.Errorf("目标、cookie、开关不该被改: %+v", got)
	}

	// 合法输入原样留档。
	ok := ScanRequest{Target: "example.com", Depth: 7, MaxPages: 20000, MaxRequests: 180000,
		Rate: 12.5, Concurrency: 6, PagesPerHost: 800}
	cfg2, opts2, _ := buildScanConfig(ok)
	if g := effectiveRequest(ok, cfg2, opts2); g != ok {
		t.Errorf("合法输入应当原样留档:\n想要 %+v\n实际 %+v", ok, g)
	}
}

// 老历史文件里没有 pagesPerHost / capHits, 读进来不能出错, 且是零值。
func TestOldHistoryStillLoads(t *testing.T) {
	old := `{"id":"x","target":"a.com","state":"done","started":"2026-09-22T19:04:00Z",
	  "findings":[],"opts":{"target":"a.com","depth":3,"maxPages":5000,"maxRequests":60000,
	  "rate":20,"concurrency":10,"cookie":"","noBrowser":false,"noPassive":false,
	  "noPath":false,"noCombo":false,"sequential":false,"wildcard":true},
	  "summary":{"requests":10,"pages":2,"endpoints":1,"injection_points":1,
	  "reflected_points":0,"protected_points":0,"payloads_sent":0,"browser_checks":0,
	  "blocked_requests":0,"by_severity":{},"by_kind":{},"by_confidence":{}}}`
	var s Scan
	if err := json.Unmarshal([]byte(old), &s); err != nil {
		t.Fatalf("老记录读不进来: %v", err)
	}
	if s.Opts.PagesPerHost != 0 || len(s.CapHits) != 0 || s.Summary == nil || s.Summary.Coverage != nil {
		t.Errorf("老记录里没有的字段应当是零值: opts=%+v capHits=%v summary=%+v", s.Opts, s.CapHits, s.Summary)
	}
}

// scanSink 要满足 engine.CapNotifier, 撞顶通知才收得到; 同一种只记一次。
func TestScanSinkCapHit(t *testing.T) {
	var sink any = &scanSink{s: &Scan{subs: map[chan Event]struct{}{}, maxKeep: 100}}
	n, ok := sink.(engine.CapNotifier)
	if !ok {
		t.Fatal("scanSink 没实现 engine.CapNotifier, 界面永远收不到撞顶通知")
	}
	k := sink.(*scanSink)

	n.CapHit(engine.CapPages)
	n.CapHit(engine.CapPages) // 重复
	n.CapHit(engine.CapBudget)

	snap := k.s.Snapshot()
	if len(snap.CapHits) != 2 || snap.CapHits[0] != "pages" || snap.CapHits[1] != "budget" {
		t.Errorf("撞顶记录应当去重并保持顺序, 实际 %v", snap.CapHits)
	}
	// 快照是副本: 改它不该影响原记录。
	snap.CapHits[0] = "x"
	if k.s.CapHits[0] != "pages" {
		t.Error("Snapshot 的 CapHits 应当是副本")
	}
	// 每一次新撞顶都推一条 cap 事件, 重复的不推。
	caps := 0
	for _, ev := range k.s.Events() {
		if ev.Kind == "cap" {
			caps++
		}
	}
	if caps != 2 {
		t.Errorf("应当推 2 条 cap 事件, 实际 %d", caps)
	}
}

// 引擎里的种类常量和界面 (app.js) 认的字符串必须一致, 改一处忘另一处界面就静默失效。
func TestCapKindsMatchUI(t *testing.T) {
	b, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, kind := range []string{engine.CapPages, engine.CapHost, engine.CapBudget} {
		if !strings.Contains(src, "caps.has('"+kind+"')") {
			t.Errorf("app.js 没有处理撞顶种类 %q", kind)
		}
	}
}

// 界面里用到的每一条文案两种语言都得有: 缺一条就会在那种语言下直接显示成键名。
func TestI18nKeysUsedByUIExistInBothLanguages(t *testing.T) {
	appB, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	dictB, err := os.ReadFile("ui/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	dict := string(dictB)
	zhAt := strings.Index(dict, "  zh: {")
	enAt := strings.Index(dict, "  en: {")
	if zhAt < 0 || enAt < 0 || enAt < zhAt {
		t.Fatal("i18n.js 里找不到 zh / en 两个词典")
	}
	zh, en := dict[zhAt:enAt], dict[enAt:]

	keys := map[string]bool{}
	// t('key') / t('key', ...) 直接调用; t('nav_' + x) 这种拼出来的不在此列
	for _, m := range regexp.MustCompile(`\bt\('([a-z][a-z0-9_]*)'\s*[,)]`).FindAllStringSubmatch(string(appB), -1) {
		keys[m[1]] = true
	}
	// ADV_LABEL / FLAG_LABEL 里登记的键, 是 t(ADV_LABEL[k]) 间接调用的
	for _, m := range regexp.MustCompile(`:\s*'((?:f|opt)_[a-z0-9_]+)'`).FindAllStringSubmatch(string(appB), -1) {
		keys[m[1]] = true
	}
	if len(keys) < 30 {
		t.Fatalf("只解析出 %d 个键, 解析规则多半失效了", len(keys))
	}
	for k := range keys {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(k) + `\s*:`)
		if !re.MatchString(zh) {
			t.Errorf("中文词典缺 %q", k)
		}
		if !re.MatchString(en) {
			t.Errorf("英文词典缺 %q", k)
		}
	}
}

// 目标写成 *.example.com 时不勾"通配符"也是通配符模式, 留档要记生效的模式。
func TestEffectiveRequestRecordsWildcardMode(t *testing.T) {
	req := ScanRequest{Target: "*.example.com"} // 没勾选项
	cfg, opts, err := buildScanConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	if got := effectiveRequest(req, cfg, opts); !got.Wildcard {
		t.Error("*. 开头的目标是通配符扫描, 留档却记成了 false")
	}
	plain := ScanRequest{Target: "example.com"}
	cfg2, opts2, _ := buildScanConfig(plain)
	if got := effectiveRequest(plain, cfg2, opts2); got.Wildcard {
		t.Error("普通目标不该被记成通配符")
	}
}

// 网页版留档靠"有没有 coverage 这一项"分辨"确实没被截断"和"老记录"。
// 引擎没被截断时不写它 (命令行 JSON 不变), 所以收尾时要补一个全零的。
func TestFinishMarksCoverageTracked(t *testing.T) {
	newScan := func() *Scan {
		return &Scan{subs: map[chan Event]struct{}{}, maxKeep: 100}
	}

	s := newScan()
	res := &engine.Result{Report: report.Build(nil, time.Now(), nil, report.Summary{Pages: 3})}
	s.finish(res, nil, false)
	if s.Summary == nil || s.Summary.Coverage == nil {
		t.Fatal("没被截断的扫描收尾后应当带一个全零的 coverage")
	}
	if s.Summary.Coverage.Any() {
		t.Errorf("补出来的应当是全零: %+v", s.Summary.Coverage)
	}

	s2 := newScan()
	res2 := &engine.Result{Report: report.Build(nil, time.Now(), nil,
		report.Summary{Coverage: &report.Coverage{PagesCapped: 9}})}
	s2.finish(res2, nil, false)
	if s2.Summary.Coverage.PagesCapped != 9 {
		t.Errorf("引擎给出的覆盖情况不该被覆盖: %+v", s2.Summary.Coverage)
	}
}

// 事件广播和订阅者取消 / 扫描收尾会同时发生。
//
// 原来 emit 先解锁再往订阅通道发送, 而取消和收尾是在锁里 close 那个通道的 ——
// 一旦撞上就是 "send on closed channel", 在协程里不可恢复, 整个服务进程
// (连同别的长扫描) 一起挂掉。这条测试在原来的写法下几秒内必 panic。
func TestEmitAndUnsubscribeDoNotRace(t *testing.T) {
	s := &Scan{subs: map[chan Event]struct{}{}, maxKeep: 50}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					s.emit("log", "x", nil)
					s.emitRaw("crawl", json.RawMessage(`{}`))
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_, ch, cancel := s.Subscribe()
				go func() {
					for range ch {
					}
				}()
				cancel()
			}
		}
	}()
	time.Sleep(600 * time.Millisecond)
	close(stop)
	wg.Wait()
}
