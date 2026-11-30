package scanner

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// 并行 DOM 的测试用假浏览器。
//
// 它不起任何进程: 页面的"漏洞"是一张表 (页面路径 -> 哪个输入源流进哪个 sink),
// 访问时按 URL / 来源里实际带了什么污点来产生 sink 事件。所以"这个名字有没有被探测过"
// 直接决定"能不能发现", 覆盖面的差别在发现里看得见。

type verifyRes = verify.VisitResult

// fakeVuln 是页面上的一条数据流。source 用报告里的写法:
// location.hash (读整段片段) / location.hash:?N / location.search:N / window.name / postMessage ...
type fakeVuln struct {
	source string
	sink   string
}

// fakeCall 是一次访问, 污点前缀已被归一成 "P" (每次检测的前缀是随机的)。
type fakeCall struct {
	Kind string // vws / visit / confirm
	URL  string
	Src  string
	BG   bool
}

func (c fakeCall) String() string { return c.Kind + " " + c.URL + " " + c.Src }

var taintPrefixRe = regexp.MustCompile(`xq[0-9A-Za-z]{8}`)

// 载荷确认用的令牌是随机的九位数字, 归一后才能比较两次运行的访问序列。
var tokenDigitsRe = regexp.MustCompile(`%28[0-9]+%29`)

func normURL(raw string) string {
	return tokenDigitsRe.ReplaceAllString(taintPrefixRe.ReplaceAllString(raw, "P"), "%28N%29")
}

type fakeDOM struct {
	mu    sync.Mutex
	calls []fakeCall

	vulns     map[string][]fakeVuln // 页面路径 -> 数据流
	framework map[string]string     // 页面路径 -> 前端框架
	polluted  map[string]bool       // 页面路径 -> 原型链污染成立
	latency   time.Duration

	// gate: 页面路径 -> cookie 名。页面的数据流只在访问者手里有这个 cookie 时才出现 (模拟依赖会话 / 同意 cookie 的脚本)。
	// jar 是默认上下文里的 cookie 名 (非后台访问看到的, 也是 fakeGov.DefaultCookieNames 的回答);
	// bgJar 是独立上下文里的 (后台访问看到的, 并通过 verify.NoteBGCookies 报给观察者)。bgJar 为 nil 表示不模拟独立上下文。
	gate  map[string]string
	jar   []string
	bgJar []string
	bgSim bool

	// hook 可以接管任意一次访问 (idx 是全局访问序号, 从 0 开始)。ok 为真时用它的返回值。
	hook func(idx int, c fakeCall) (res verify.VisitResult, err error, ok bool)
	// confirm 决定载荷确认的结果。
	confirm func(ctx context.Context, rawURL, token string) (bool, error)

	cur, peak, bgCur, bgPeak atomic.Int32
}

func newFakeDOM() *fakeDOM {
	return &fakeDOM{
		vulns:     map[string][]fakeVuln{},
		framework: map[string]string{},
		polluted:  map[string]bool{},
	}
}

func pagePath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		// 录下来的真实地址里有解析不了的 (比如带 $%7B 占位符): 手工去掉片段和查询串
		if i := strings.IndexAny(raw, "#?"); i >= 0 {
			raw = raw[:i]
		}
		return raw
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func srcSummary(src verify.SourceTaints) string {
	var parts []string
	if src.Name != "" {
		parts = append(parts, "name")
	}
	if src.Referrer != "" {
		parts = append(parts, "referrer")
	}
	if src.Message != "" {
		parts = append(parts, "message")
	}
	if src.Storage != "" {
		parts = append(parts, "storage")
	}
	if src.Cookie != "" {
		parts = append(parts, "cookie")
	}
	s := strings.Join(parts, ",")
	if n := len(src.MessageShapes); n > 0 {
		s += fmt.Sprintf("|shapes=%d", n)
	}
	return s
}

func (f *fakeDOM) do(ctx context.Context, kind, raw, taint string, src verify.SourceTaints) (verify.VisitResult, error) {
	bg := verify.IsBackground(ctx)
	c := f.cur.Add(1)
	for {
		p := f.peak.Load()
		if c <= p || f.peak.CompareAndSwap(p, c) {
			break
		}
	}
	if bg {
		b := f.bgCur.Add(1)
		for {
			p := f.bgPeak.Load()
			if b <= p || f.bgPeak.CompareAndSwap(p, b) {
				break
			}
		}
		defer f.bgCur.Add(-1)
	}
	defer f.cur.Add(-1)

	if f.latency > 0 {
		select {
		case <-time.After(f.latency):
		case <-ctx.Done():
			return verify.VisitResult{}, ctx.Err()
		}
	}
	var cookies []string
	f.mu.Lock()
	if bg && f.bgSim {
		cookies = append([]string(nil), f.bgJar...)
	} else {
		cookies = append([]string(nil), f.jar...)
	}
	f.mu.Unlock()
	if bg && f.bgSim {
		verify.NoteBGCookies(ctx, cookies)
	}
	call := fakeCall{Kind: kind, URL: normURL(raw), Src: srcSummary(src), BG: bg}
	f.mu.Lock()
	idx := len(f.calls)
	f.calls = append(f.calls, call)
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		if res, err, ok := hook(idx, call); ok {
			return res, err
		}
	}
	return f.modelC(raw, src, cookies), nil
}

// model 按页面的"漏洞表"和这次访问带的污点产生结果 (不带 cookie 状态)。
func (f *fakeDOM) model(raw string, src verify.SourceTaints) verify.VisitResult {
	return f.modelC(raw, src, nil)
}

func (f *fakeDOM) setJars(def, bg []string) {
	f.mu.Lock()
	f.jar, f.bgJar, f.bgSim = def, bg, true
	f.mu.Unlock()
}

func (f *fakeDOM) modelC(raw string, src verify.SourceTaints, cookies []string) verify.VisitResult {
	path := pagePath(raw)
	res := verify.VisitResult{URL: raw, Title: "ok", BodyLen: 1000, Framework: f.framework[path]}
	frag := ""
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		frag = raw[i+1:]
		raw = raw[:i]
	}
	pairs := map[string]string{}
	if strings.HasPrefix(frag, "?") {
		for _, kv := range strings.Split(strings.TrimPrefix(frag, "?"), "&") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				pairs[k] = v
			}
		}
	}
	var q url.Values
	if u, err := url.Parse(raw); err == nil {
		q = u.Query()
	}
	if f.polluted[path] && strings.Contains(frag, "__rscanPP__") {
		res.Polluted = true
	}
	vulns := f.vulns[path]
	if g := f.gate[path]; g != "" && !containsName(cookies, g) {
		vulns = nil
	}
	for _, v := range vulns {
		var val string
		switch {
		case v.source == "location.hash":
			val = frag
		case strings.HasPrefix(v.source, "location.hash:?"):
			val = pairs[strings.TrimPrefix(v.source, "location.hash:?")]
		case strings.HasPrefix(v.source, "location.search:"):
			val = q.Get(strings.TrimPrefix(v.source, "location.search:"))
		case v.source == "window.name":
			val = src.Name
		case v.source == "document.referrer":
			val = src.Referrer
		case v.source == "postMessage":
			val = src.Message
		case v.source == "localStorage":
			val = src.Storage
		case v.source == "document.cookie":
			val = src.Cookie
		}
		if val != "" {
			res.Hits = append(res.Hits, verify.Hit{Kind: "sink:" + v.sink, Value: val})
		}
	}
	return res
}

func (f *fakeDOM) ConfirmRequest(ctx context.Context, r *model.Request, token string) (bool, error) {
	return false, nil
}

func (f *fakeDOM) ConfirmURL(ctx context.Context, rawURL, token string) (bool, error) {
	f.record("confirm", rawURL, ctx)
	if f.confirm != nil {
		return f.confirm(ctx, rawURL, token)
	}
	return false, nil
}

func (f *fakeDOM) record(kind, raw string, ctx context.Context) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{Kind: kind, URL: normURL(raw), BG: verify.IsBackground(ctx)})
	f.mu.Unlock()
}

func (f *fakeDOM) Visit(ctx context.Context, rawURL, taint string) (verify.VisitResult, error) {
	return f.do(ctx, "visit", rawURL, taint, verify.SourceTaints{})
}

func (f *fakeDOM) VisitWithSources(ctx context.Context, rawURL, taint string, src verify.SourceTaints) (verify.VisitResult, error) {
	return f.do(ctx, "vws", rawURL, taint, src)
}

func (f *fakeDOM) callLog() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

func (f *fakeDOM) callStrings() []string {
	var out []string
	for _, c := range f.callLog() {
		out = append(out, c.String())
	}
	return out
}

// probed 把访问记录还原成 "页面 | 来源 | 名字" 的集合: 一个 (页面, 位置, 参数名) 被探测过。
// 载荷确认的访问 (kind=confirm 以及不带污点的访问) 不算。
func (f *fakeDOM) probed() map[string]bool {
	out := map[string]bool{}
	for _, c := range f.callLog() {
		if c.Kind == "confirm" {
			continue
		}
		page := pagePath(c.URL)
		if i := strings.IndexByte(c.URL, '#'); i >= 0 {
			frag := c.URL[i+1:]
			if strings.HasPrefix(frag, "?") {
				for _, kv := range strings.Split(strings.TrimPrefix(frag, "?"), "&") {
					k, v, _ := strings.Cut(kv, "=")
					if k == v {
						out[page+"|location.hash|"] = true // 整段片段那一对 (键和值都是污点)
						continue
					}
					out[page+"|location.hash|"+k] = true
				}
			}
		}
		if u, err := url.Parse(c.URL); err == nil {
			for k, vs := range u.Query() {
				for _, v := range vs {
					if strings.HasPrefix(v, "P") {
						out[page+"|location.search|"+k] = true
					}
				}
			}
		}
		for _, s := range strings.Split(strings.SplitN(c.Src, "|", 2)[0], ",") {
			if s != "" {
				out[page+"|"+s+"|"] = true
			}
		}
	}
	return out
}

func diffKeys(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if !b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// findingTuples 把发现整理成 (种类 | 页面 | 来源 | sink | 置信度) 的有序列表。
func findingTuples(fs []*model.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s", f.Kind, pagePath(f.TriggerURL), f.DOMSource, f.DOMSink, f.Confidence))
	}
	sort.Strings(out)
	return out
}

// newTestScanner 造一个接假浏览器的扫描器, 不发任何真实请求。
func newTestScanner(ver Verifier) *Scanner {
	cfg := config.Default()
	cfg.Targets = []string{"http://dom.test/"}
	cfg.BrowserPool = 4
	cfg.RateLimit = 0
	_ = cfg.Compile()
	return New(cfg, httpx.New(cfg), ver)
}

// fakeGov 记录 BrowserGovernor 的调用。cookies 非空时它同时是 CookieViewer。
type fakeGov struct {
	mu       sync.Mutex
	lanes    []int
	prio     []bool
	released int
}

// cookieGov 在 fakeGov 之上多一个 CookieViewer: 回答"默认上下文里现在有哪些 cookie 名"。
type cookieGov struct {
	*fakeGov
	names func(pageURL string) ([]string, error)
}

func (g *cookieGov) DefaultCookieNames(ctx context.Context, pageURL string) ([]string, error) {
	return g.names(pageURL)
}

func (g *fakeGov) SetBackgroundLanes(n int) {
	g.mu.Lock()
	g.lanes = append(g.lanes, n)
	g.mu.Unlock()
}

func (g *fakeGov) SetOverlapLowPriority(on bool) {
	g.mu.Lock()
	g.prio = append(g.prio, on)
	g.mu.Unlock()
}

func (g *fakeGov) ReleaseBackgroundContext() {
	g.mu.Lock()
	g.released++
	g.mu.Unlock()
}

func (g *fakeGov) snapshot() (lanes []int, prio []bool, released int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]int(nil), g.lanes...), append([]bool(nil), g.prio...), g.released
}
