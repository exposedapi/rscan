package engine

// 限速感知 (RL1L) 的"请求序列不变"测试: 只用基线树里就有的接口 (engine.Run、config、testapp),
// 所以同一份文件能原样放进 BASE 树里跑出黄金记录, 再在改后的树里比对。
//
// 做法: 靶场前面套一个限速夹具 (429 窗口 / 令牌桶 / 按路径 429 / 永久 429 / 503+Retry-After / 混合主机),
// 夹具在服务端把收到的每个请求规范化后记下来 (方法、路径、查询值里的随机串抹掉、请求头), 整份记录取散列。
// 顺序模式比有序记录, 并行模式比排序后的多重集合。黄金文件 testdata/ratelimit_golden.txt
// 是在 base_v10a 树里跑出来的; 改动后的树必须得到完全一样的散列。
// 不论目标限不限速: 方法、URL、请求头、次数、顺序都不得有任何变化, 发现也不得有任何变化。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/testapp"
)

type rlSink struct {
	mu   sync.Mutex
	logs []string
	// results 收集进度事件里每个注入点的结论文字 (「无回显」「无法判断 (被限速)」之类)。
	results []string
}

func (d *rlSink) Log(f string, a ...any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logs = append(d.logs, fmt.Sprintf(f, a...))
}
func (d *rlSink) Verbose(string, ...any)                 {}
func (d *rlSink) CrawlProgress(int, int, string, string) {}
func (d *rlSink) ScanProgress(ev scanner.Event) {
	d.mu.Lock()
	d.results = append(d.results, ev.Result)
	d.mu.Unlock()
}
func (d *rlSink) Finding(*model.Finding, int) {}

// rlRecorder 记下夹具收到的每个请求。
type rlRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *rlRecorder) add(s string) {
	r.mu.Lock()
	r.lines = append(r.lines, s)
	r.mu.Unlock()
}

var (
	rlBaseCand = regexp.MustCompile(`[a-z][a-z0-9]{5}a`)
	rlXPCand   = regexp.MustCompile(`xp[a-z0-9]{6}`)
	rlCanary   = regexp.MustCompile(`(^|[/?&=])[a-z][a-z0-9]{5}a($|[&/ ])`)
	rlNonce    = regexp.MustCompile(`[0-9a-f]{8,}|rscan[0-9a-z]{4,}|zq[0-9a-z]{4,}`)
)

// rlNormText 抹掉文本里的随机串: 探针 (基串 + a/b/c… 定界符)、组合定位用的单个标记、参数试探前缀、其余长十六进制串。
// 做法是找出"后面跟着 a、并且同一段文本里还出现过它后面跟 b"的六位基串, 统一换成 P。
func rlNormText(s string) string {
	for _, c := range rlBaseCand.FindAllString(s, -1) {
		base := c[:6]
		if strings.Contains(s, base+"b") {
			s = strings.ReplaceAll(s, base, "P")
		}
	}
	s = rlXPCand.ReplaceAllString(s, "XP")
	for i := 0; i < 2; i++ { // 单个标记 (只有 a 定界符) 出现在值的边界上; 相邻两个共用一个边界, 要跑两遍
		s = rlCanary.ReplaceAllString(s, "${1}P${2}")
	}
	return rlNonce.ReplaceAllString(s, "N")
}

// rlNormalize 把一个请求规范化成一行: 随机探针串抹掉, 请求头按名字排序带上。
func rlNormalize(tag string, r *http.Request) string {
	var b strings.Builder
	b.WriteString(tag + " " + r.Method + " " + r.URL.Path)
	vals, _ := url.ParseQuery(r.URL.RawQuery)
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		for _, v := range vals[k] {
			sep := "&"
			if i == 0 {
				sep = "?"
			}
			b.WriteString(sep + k + "=" + v)
		}
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		fk := make([]string, 0, len(r.PostForm))
		for k := range r.PostForm {
			fk = append(fk, k)
		}
		sort.Strings(fk)
		for _, k := range fk {
			for _, v := range r.PostForm[k] {
				b.WriteString(" f:" + k + "=" + v)
			}
		}
	}
	line := rlNormText(b.String())
	hk := make([]string, 0, len(r.Header))
	for k := range r.Header {
		hk = append(hk, k)
	}
	sort.Strings(hk)
	var hb strings.Builder
	for _, k := range hk {
		if k == "Content-Length" { // 请求体里的随机串长度不同, 长度本身不是比对对象
			continue
		}
		hb.WriteString(" |" + k + "=" + strings.Join(r.Header[k], ","))
	}
	return line + rlNonce.ReplaceAllString(hb.String(), "N")
}

// 限速夹具的 429 响应写法。
const (
	rlHTML  = "html"  // 带标题、体积超过拦截页上限: 不会被判成「被拦」(Blocked)
	rlShort = "short" // 又短又没标题: 同时被判成「被拦」
	rlJSON  = "json"  // JSON 体
	rlRA503 = "ra503" // 503 + Retry-After
	rlEcho  = "echo"  // 429, 带标题的大页面, 并且把请求的查询值和路径原样回显 (像一个有漏洞的错误页): 基线会对它继续补发请求
)

func rlWrite(w http.ResponseWriter, r *http.Request, kind string) {
	switch kind {
	case rlEcho:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		var b strings.Builder
		b.WriteString("<html><head><title>429 Too Many Requests</title></head><body><div>" + r.URL.Path + "</div>")
		for _, vs := range r.URL.Query() {
			for _, v := range vs {
				b.WriteString("<div>" + v + "</div>")
			}
		}
		b.WriteString(strings.Repeat("slow down. ", 160) + "</body></html>")
		_, _ = w.Write([]byte(b.String()))
	case rlShort:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		_, _ = w.Write([]byte("<html><body>Too Many Requests</body></html>"))
	case rlJSON:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"error":"too many requests"}`))
	case rlRA503:
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(503)
		_, _ = w.Write([]byte("<html><head><title>503 Service Unavailable</title></head><body>" + strings.Repeat("slow down. ", 160) + "</body></html>"))
	default:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		_, _ = w.Write([]byte("<html><head><title>429 Too Many Requests</title></head><body>" + strings.Repeat("slow down. ", 160) + "</body></html>"))
	}
}

// rlDecider 决定第 n 个请求 (从 1 数) 要不要被限速。
type rlDecider func(n int, r *http.Request) bool

func rlWindow(from, to int) rlDecider {
	return func(n int, _ *http.Request) bool { return n >= from && n < to }
}

// rlBucket: 前 free 个放行, 之后到第 until 个为止每 period 个里只放行一个 (令牌桶耗尽后的稀疏放行), 再往后恢复。
// 计数窗口都落在抓取阶段 (顺序固定): 侦察阶段各注入点的先后在基线里本来就不确定, 按序号限速会让基线自己也飘。
// 侦察阶段的限速由按路径的夹具覆盖 (与到达顺序无关)。
func rlBucket(free, until, period int) rlDecider {
	return func(n int, _ *http.Request) bool { return n > free && n <= until && n%period != 0 }
}

// rlPerPath: 路径散列落在某几类里的永远 429 (与到达顺序无关, 并行模式下结果可复现)。
func rlPerPath(mod int) rlDecider {
	return func(_ int, r *http.Request) bool {
		h := fnv.New32a()
		_, _ = h.Write([]byte(r.URL.Path))
		return int(h.Sum32())%mod == 0 && r.URL.Path != "/"
	}
}

// rlSmallSite 是第二个主机上的小站点: 内容和靶场完全不同, 免得两个主机上的相同路径互相干扰去重。
func rlSmallSite(tag string, rec *rlRecorder) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(rlNormalize(tag, r))
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><head><title>b</title></head><body><a href="/b/one?x=1">one</a> <a href="/b/two?y=2">two</a> <form action="/b/find"><input name="term"></form></body></html>`))
		case "/b/find":
			_, _ = w.Write([]byte("<html><head><title>find</title></head><body>" + r.URL.Query().Get("term") + "</body></html>"))
		default:
			_, _ = w.Write([]byte("<html><head><title>page</title></head><body>ok</body></html>"))
		}
	}))
}

func rlAlways() rlDecider { return func(int, *http.Request) bool { return true } }

// rlServer 在靶场前面套限速夹具。decide 为 nil 表示不限速。
func rlServer(tag string, decide rlDecider, kind string, rec *rlRecorder) *httptest.Server {
	app := testapp.New()
	var n atomic.Int64
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1))
		rec.add(rlNormalize(tag, r))
		if decide != nil && decide(i, r) {
			rlWrite(w, r, kind)
			return
		}
		app.ServeHTTP(w, r)
	}))
}

type rlRunResult struct {
	Log      []string
	Pages    []string
	Points   []string
	Findings []string
	Requests int64
	Results  []string
	Res      *Result
	Sink     *rlSink
}

// rlRun 对一组目标跑一次完整扫描 (无浏览器、无被动情报)。
func rlRun(t *testing.T, srvs []*httptest.Server, rec *rlRecorder, sequential bool, conc int, tune func(*config.Config)) rlRunResult {
	t.Helper()
	cfg := config.Default()
	for _, s := range srvs {
		cfg.Targets = append(cfg.Targets, s.URL+"/")
	}
	cfg.RateLimit = 0
	cfg.Concurrency = conc
	cfg.VerifyExec = false
	cfg.EnableDOM = false
	if tune != nil {
		tune(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sink := &rlSink{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res, err := Run(ctx, cfg, Options{NoPassive: true, Sequential: sequential, NoRender: true}, sink)
	if err != nil {
		t.Fatalf("扫描失败: %v", err)
	}
	norm := func(raw string) string {
		for _, s := range srvs {
			raw = strings.ReplaceAll(raw, s.URL, "BASE")
		}
		return rlNormText(raw)
	}
	out := rlRunResult{Res: res, Sink: sink, Requests: res.Report.Summary.Requests}
	for _, p := range res.Pages {
		out.Pages = append(out.Pages, norm(p))
	}
	for _, p := range res.Points {
		out.Points = append(out.Points, fmt.Sprintf("%s %s %s %s", p.Base.Method, norm(p.Base.URL), p.Location, p.Name))
	}
	for _, f := range res.Report.Findings {
		out.Findings = append(out.Findings, fmt.Sprintf("%s|%s|%s|%s", f.Kind, norm(f.URL), f.Param, f.Context))
	}
	sort.Strings(out.Pages)
	sort.Strings(out.Points)
	sort.Strings(out.Findings)
	rec.mu.Lock()
	out.Log = append([]string(nil), rec.lines...)
	rec.mu.Unlock()
	out.Results = append([]string(nil), sink.results...)
	return out
}

// rlNL 是换行 (排查用的转储写文件时拼接用)。
const rlNL = "\n"

func rlHash(lines []string) string {
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// rlIsProbe: 这一行是不是侦察阶段的探针请求 (带随机探针串或参数试探前缀)。
func rlIsProbe(line string) bool { return strings.Contains(line, "Pa") || strings.Contains(line, "XP") }

// rlSummaryLine 是黄金文件里的一行: 场景名、请求数 (服务端实收)、日志散列、页面 / 注入点 / 发现的散列与个数。
//
// log 是排序后的多重集合散列 (全部请求); crawl 是非探针请求 (抓取阶段) 按到达顺序的散列 ——
// 侦察阶段各注入点的先后顺序在基线里本来就不确定 (点的来源是 map), 所以探针请求只比集合。
// ordered 为假 (并行模式) 时抓取阶段的先后也不比。
//
// partial 为真 (两个主机的混合场景): 基线里两个主机的侦察先后相互影响, 请求集合本身就不确定 (同一棵树连跑两次也会差几个
// 探针), 所以只比第二个主机 (内容固定的小站点) 的请求集合、抓取阶段的顺序和页面集合。
func rlSummaryLine(name string, r rlRunResult, ordered, partial bool) string {
	logs := r.Log
	if partial {
		logs = nil
		for _, l := range r.Log {
			if strings.HasPrefix(l, "B ") {
				logs = append(logs, l)
			}
		}
	}
	sorted := append([]string(nil), logs...)
	sort.Strings(sorted)
	var crawl []string
	for _, l := range r.Log {
		if !rlIsProbe(l) {
			crawl = append(crawl, l)
		}
	}
	crawlHash := "-"
	if ordered {
		crawlHash = rlHash(crawl)
	}
	if partial {
		return fmt.Sprintf("%s requestsB=%d log=%s crawl=%s pages=%d:%s",
			name, len(logs), rlHash(sorted), crawlHash, len(r.Pages), rlHash(r.Pages))
	}
	return fmt.Sprintf("%s requests=%d log=%s crawl=%s pages=%d:%s points=%d:%s findings=%d:%s",
		name, len(r.Log), rlHash(sorted), crawlHash, len(r.Pages), rlHash(r.Pages), len(r.Points), rlHash(r.Points), len(r.Findings), rlHash(r.Findings))
}

type rlScenario struct {
	Name       string
	Sequential bool
	Conc       int
	Build      func(rec *rlRecorder) []*httptest.Server
}

func rlScenarios() []rlScenario {
	one := func(decide rlDecider, kind string) func(rec *rlRecorder) []*httptest.Server {
		return func(rec *rlRecorder) []*httptest.Server { return []*httptest.Server{rlServer("A", decide, kind, rec)} }
	}
	seq := func(name string, decide rlDecider, kind string) rlScenario {
		return rlScenario{Name: "seq-" + name, Sequential: true, Conc: 1, Build: one(decide, kind)}
	}
	par := func(name string, decide rlDecider, kind string) rlScenario {
		return rlScenario{Name: "par-" + name, Sequential: false, Conc: 8, Build: one(decide, kind)}
	}
	return []rlScenario{
		seq("none", nil, ""),
		seq("window-html", rlWindow(30, 60), rlHTML),
		seq("window-short", rlWindow(30, 60), rlShort),
		seq("window-json", rlWindow(30, 60), rlJSON),
		seq("window-ra503", rlWindow(30, 60), rlRA503),
		seq("bucket-html", rlBucket(20, 70, 4), rlHTML),
		seq("perpath-html", rlPerPath(4), rlHTML),
		seq("perpath-short", rlPerPath(4), rlShort),
		seq("perpath-echo", rlPerPath(4), rlEcho),
		seq("permanent-short", rlAlways(), rlShort),
		seq("permanent-html", rlAlways(), rlHTML),
		{Name: "seq-mixed", Sequential: true, Conc: 1, Build: func(rec *rlRecorder) []*httptest.Server {
			return []*httptest.Server{rlServer("A", rlPerPath(3), rlHTML, rec), rlSmallSite("B", rec)}
		}},
		par("none", nil, ""),
		par("perpath-html", rlPerPath(4), rlHTML),
		par("perpath-short", rlPerPath(4), rlShort),
		par("perpath-echo", rlPerPath(4), rlEcho),
		par("permanent-short", rlAlways(), rlShort),
		{Name: "par-mixed", Sequential: false, Conc: 8, Build: func(rec *rlRecorder) []*httptest.Server {
			return []*httptest.Server{rlServer("A", rlPerPath(3), rlHTML, rec), rlSmallSite("B", rec)}
		}},
	}
}

// rlRunAll 把所有场景各跑一遍, 返回 (场景名, 摘要行)。
func rlRunAll(t *testing.T) (names, lines []string) {
	t.Helper()
	for _, sc := range rlScenarios() {
		rec := &rlRecorder{}
		srvs := sc.Build(rec)
		r := rlRun(t, srvs, rec, sc.Sequential, sc.Conc, nil)
		for _, s := range srvs {
			s.Close()
		}
		names = append(names, sc.Name)
		lines = append(lines, rlSummaryLine(sc.Name, r, sc.Sequential, strings.HasSuffix(sc.Name, "mixed")))
		if dir := os.Getenv("RL_LOG_DIR"); dir != "" { // 排查用: 把规范化后的完整记录写出来
			_ = os.WriteFile(dir+"/"+sc.Name+".log", []byte(strings.Join(r.Log, rlNL)+rlNL), 0o644)
			_ = os.WriteFile(dir+"/"+sc.Name+".finds", []byte(strings.Join(r.Findings, rlNL)+rlNL), 0o644)
		}
	}
	return names, lines
}

// TestRateLimitRequestLogIdentity: 不论目标限不限速, 发出的请求序列 (方法、URL、请求头、次数) 与基线逐字相同,
// 找到的页面、注入点、发现也逐字相同。基线记录来自 base_v10a 树 (同一份测试文件在那里跑出来的)。
//
// 基线本身有少量不确定性 (侦察阶段各注入点的先后、个别序列确认探针是否出现, 同一棵树连跑也会不同),
// 所以黄金文件里每个场景存的是基线连跑多次见到的全部摘要行 (去重); 这次的结果必须是其中之一。
//
// RL_GOLDEN_WRITE=<文件> 时改为写出黄金记录 (只在基线树里用, 每个场景连跑 RL_GOLDEN_RUNS 次, 默认 12); 否则与
// testdata/ratelimit_golden.txt 比对 (最多试三次, 排除偶发)。
func TestRateLimitRequestLogIdentity(t *testing.T) {
	if path := os.Getenv("RL_GOLDEN_WRITE"); path != "" {
		runs := 12
		if v := os.Getenv("RL_GOLDEN_RUNS"); v != "" {
			fmt.Sscan(v, &runs)
		}
		seen := map[string]bool{}
		var out []string
		var order []string
		for i := 0; i < runs; i++ {
			names, lines := rlRunAll(t)
			if i == 0 {
				order = names
			}
			for _, l := range lines {
				if !seen[l] {
					seen[l] = true
					out = append(out, l)
				}
			}
		}
		// 按场景顺序、同一场景内按字典序写出, 文件稳定。
		var sorted []string
		for _, n := range order {
			var grp []string
			for _, l := range out {
				if strings.HasPrefix(l, n+" ") {
					grp = append(grp, l)
				}
			}
			sort.Strings(grp)
			sorted = append(sorted, grp...)
		}
		if err := os.WriteFile(path, []byte(strings.Join(sorted, rlNL)+rlNL), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile("testdata/ratelimit_golden.txt")
	if err != nil {
		t.Fatalf("读不到黄金记录: %v", err)
	}
	golden := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), rlNL) {
		golden[l] = true
	}
	pending := map[string]bool{}
	for _, sc := range rlScenarios() {
		pending[sc.Name] = true
	}
	var last map[string]string
	for attempt := 0; attempt < 3 && len(pending) > 0; attempt++ {
		names, lines := rlRunAll(t)
		last = map[string]string{}
		for i, n := range names {
			last[n] = lines[i]
			if pending[n] && golden[lines[i]] {
				delete(pending, n)
			}
		}
	}
	for n := range pending {
		t.Errorf("场景 %s 的请求记录与基线不同 (连试三次都不在基线见过的摘要里):%c 这次: %s", n, 10, last[n])
	}
}
