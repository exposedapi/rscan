package crawler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/report"
)

// 这组测试钉住抓取账目 (ledger.go): 它回答"发现的地址为什么没抓"。
// 账目只记数, 不发请求、不改变抓取结果 —— 所以每条断言之外, 还要有对照: 站点上真有的页面照抓,
// 危险地址照样一个请求都不发。

// ldRun 起一次抓取并返回爬虫。单并发, 让"抓到第几个"是确定的。
func ldRun(t *testing.T, target string, tune func(*config.Config, *Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if tune != nil {
		tune(cfg, c)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c
}

// ldSite 是账目测试用的站点: 首页和 /two 都带同一批链接 ——
// 40 个 /post?id=N (同一个端点形状)、7 个指向 127.0.0.2 的站外链接、2 个指向 127.0.0.3 的、
// 以及 /logout 和 /exit-poll 两个破坏性地址。每个页面重复出现同一批链接, 是为了验证账目按"不同地址"计数。
func ldSite(t *testing.T) (*httptest.Server, func(path string) int) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		if r.URL.Path == "/" || r.URL.Path == "/two" {
			for i := 1; i <= 40; i++ {
				fmt.Fprintf(&b, `<a href="/post?id=%d">p</a>`, i)
			}
			for i := 1; i <= 7; i++ {
				fmt.Fprintf(&b, `<a href="http://127.0.0.2:9/x%d">o</a>`, i)
			}
			for i := 1; i <= 2; i++ {
				fmt.Fprintf(&b, `<a href="http://127.0.0.3:9/y%d">o</a>`, i)
			}
			b.WriteString(`<a href="/logout">out</a><a href="/exit-poll">poll</a>`)
			if r.URL.Path == "/" {
				b.WriteString(`<a href="/two">two</a>`)
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[path]
	}
}

// 折叠、站外、危险跳过各有各的账, 而且按不同地址计数 (同一批链接在两个页面上重复出现不翻倍)。
func TestLedgerCountsFoldsOutOfScopeAndDangerous(t *testing.T) {
	srv, hits := ldSite(t)
	c := ldRun(t, srv.URL+"/", nil)

	d := c.Diagnostics(func(h string) bool { return h == "127.0.0.2" })
	if d == nil || d.Crawl == nil {
		t.Fatalf("没有账目: %+v", d)
	}
	cl := d.Crawl

	// 40 个 /post?id=N: 同一端点形状只抓 3 个, 其余 37 个折叠。
	if cl.SigFolded != 37 {
		t.Errorf("SigFolded = %d, 期望 37 (40 个实例抓了 %d 个)", cl.SigFolded, maxPagesPerEndpoint)
	}
	if len(cl.TopFolds) == 0 || cl.TopFolds[0].Count != 37 ||
		!strings.Contains(cl.TopFolds[0].Shape, "/post") || !strings.Contains(cl.TopFolds[0].Shape, "[id]") ||
		!strings.Contains(cl.TopFolds[0].Example, "/post?id=") {
		t.Errorf("折叠榜首应当是 /post [id] 共 37 个并带例子, 实际 %+v", cl.TopFolds)
	}
	// 站外: 7 + 2 = 9 个不同地址, 榜首 127.0.0.2 (7)。
	if cl.OutOfScope != 9 {
		t.Errorf("OutOfScope = %d, 期望 9", cl.OutOfScope)
	}
	if len(cl.TopHosts) != 2 || cl.TopHosts[0] != (report.HostCount{Host: "127.0.0.2", Count: 7}) ||
		cl.TopHosts[1] != (report.HostCount{Host: "127.0.0.3", Count: 2}) {
		t.Errorf("站外主机榜 = %+v", cl.TopHosts)
	}
	if len(cl.SiblingHosts) != 1 || cl.SiblingHosts[0].Host != "127.0.0.2" {
		t.Errorf("兄弟主机应当按调用方给的判断只留 127.0.0.2: %+v", cl.SiblingHosts)
	}
	// 危险: /logout 和 /exit-poll 两个, 带命中的关键字。
	if cl.Dangerous != 2 {
		t.Errorf("Dangerous = %d, 期望 2", cl.Dangerous)
	}
	kws := map[string]string{}
	for _, s := range cl.DangerSamples {
		kws[s.Keyword] = s.URL
	}
	if !strings.HasSuffix(kws["logout"], "/logout") || !strings.HasSuffix(kws["exit"], "/exit-poll") {
		t.Errorf("危险样本应当带上命中的关键字: %+v", cl.DangerSamples)
	}

	// 对照: 账目不改变抓取。危险地址一个请求都没发; 站点上的页面照抓。
	if hits("/logout")+hits("/exit-poll") != 0 {
		t.Error("危险地址被访问了")
	}
	if hits("/two") != 1 || hits("/post") != maxPagesPerEndpoint {
		t.Errorf("正常抓取被改变: /two=%d /post=%d", hits("/two"), hits("/post"))
	}
}

// 中断时还排在队列里的地址要记账: 已发现 = 已抓 + 中断时还排着的, 一个不丢。
func TestLedgerLeftoverAtStop(t *testing.T) {
	const links = 400
	var served atomic.Int64
	var cancel context.CancelFunc
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.HasPrefix(r.URL.Path, "/robots") || strings.Contains(r.URL.Path, "sitemap") {
			http.NotFound(w, r)
			return
		}
		if served.Add(1) == 60 {
			cancel() // 抓到第 60 个页面时中断
		}
		if r.URL.Path == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 0; i < links; i++ {
				// 三个字母的名字: 路径各不相同, 端点形状也各不相同, 不会被折叠
				fmt.Fprintf(&b, `<a href="/q%c%c%c">p</a>`, 'a'+i/676, 'a'+i/26%26, 'a'+i%26)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
			return
		}
		fmt.Fprint(w, "<html><body>leaf</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	var ctx context.Context
	ctx, cancel = context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err == nil {
		t.Fatal("上下文已取消, Run 应当返回错误")
	}

	d := c.Diagnostics(nil)
	if d == nil || d.Fetch == nil || d.Crawl == nil {
		t.Fatalf("没有账目: %+v", d)
	}
	// 首页 + 400 个链接 = 401 个地址; 抓取尝试数 + 中断时还排着的 = 401。
	if got := d.Fetch.Attempts + d.Crawl.LeftoverAtStop; got != links+1 {
		t.Errorf("尝试 %d + 中断时排队 %d = %d, 期望 %d (一个都不该丢)",
			d.Fetch.Attempts, d.Crawl.LeftoverAtStop, got, links+1)
	}
	if d.Crawl.LeftoverAtStop < links-80 || d.Crawl.LeftoverAtStop >= links {
		t.Errorf("中断在第 60 个页面, 排队中的应当在 340 上下, 实际 %d", d.Crawl.LeftoverAtStop)
	}
	// 对照: 没被中断的扫描不留这一项。
	srv2, _ := ldSite(t)
	d2 := ldRun(t, srv2.URL+"/", nil).Diagnostics(nil)
	if d2.Crawl.LeftoverAtStop != 0 || d2.Crawl.LeftoverSeeds != 0 {
		t.Errorf("没被中断却有排队余量: %+v", d2.Crawl)
	}
}

// 后到的种子在中断时还没来得及过闸门, 也要记账。
func TestLedgerLeftoverSeedsAtStop(t *testing.T) {
	srv, _ := ldSite(t)
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	c.AddSeeds([]string{srv.URL + "/s1", srv.URL + "/s2", srv.URL + "/s3"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 开跑前就已取消
	_ = c.Run(ctx)
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil || d.Crawl.LeftoverSeeds != 3 {
		t.Errorf("3 个没处理的种子应当记进账目: %+v", d)
	}
}

// 抓取健康度: 失败按原因分类、响应按状态分桶, 入口的落点单独记。
func TestLedgerFetchHealthAndEntryOutcome(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<a href="/a">a</a><a href="/missing">m</a><a href="/err">e</a><a href="/api">j</a><a href="/deny">d</a>`)
		case "/missing":
			http.NotFound(w, r)
		case "/err":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "/deny":
			// 带标题的正常登录要求页: 太短又没标题的 401/403, 或标题像防护设备的, 会被拦截识别当成拦截页 (进 blocked 桶)
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, "<html><head><title>Members area</title></head><body>"+strings.Repeat("Please sign in to view this page. ", 40)+"</body></html>")
		case "/api":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>ok</body></html>")
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	d := ldRun(t, srv.URL+"/", nil).Diagnostics(nil)
	if d.Fetch == nil || d.Fetch.Failures != 0 {
		t.Fatalf("没有传输失败: %+v", d.Fetch)
	}
	got := map[string]int{}
	for _, s := range d.Fetch.Status {
		got[s.Bucket] = s.Count
	}
	for bucket, want := range map[string]int{bucket2xxHTML: 2, bucket2xxNonHTML: 1, bucket404: 1, bucket5xx: 1, bucket401403: 1} {
		if got[bucket] < want {
			t.Errorf("状态桶 %s = %d, 至少应有 %d (全部 %v)", bucket, got[bucket], want, got)
		}
	}
	if len(d.Entry) != 1 || d.Entry[0].Status != 200 || d.Entry[0].Redirect != "" || d.Entry[0].URL != srv.URL+"/" {
		t.Errorf("入口落点 = %+v", d.Entry)
	}
}

// 入口 302 到站外: 记下 Location 的主机, 状态进 3xx_outscope 桶; 不把它当种子抓。
func TestLedgerEntryRedirectOffsite(t *testing.T) {
	var offHits atomic.Int64
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { offHits.Add(1) }))
	t.Cleanup(off.Close)
	// 站外地址用 127.0.0.2 这个本机别名: 与目标 (127.0.0.1) 是不同主机, 作用域不认。
	loc := strings.Replace(off.URL, "127.0.0.1", "127.0.0.2", 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loc+"/sso/login", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	c := ldRun(t, srv.URL+"/", nil)
	d := c.Diagnostics(nil)
	if len(d.Entry) != 1 || d.Entry[0].Status != 302 || d.Entry[0].Redirect != "127.0.0.2" {
		t.Fatalf("入口落点应当记下 302 -> 127.0.0.2: %+v", d.Entry)
	}
	got := map[string]int{}
	for _, s := range d.Fetch.Status {
		got[s.Bucket] = s.Count
	}
	if got[bucket3xxOut] != 1 {
		t.Errorf("3xx_outscope 桶 = %d, 期望 1 (%v)", got[bucket3xxOut], got)
	}
	if offHits.Load() != 0 {
		t.Error("站外 Location 不能被当作种子访问")
	}
}

type ldSpyRenderer struct {
	mu    sync.Mutex
	calls []string
	reqs  int
	links []string
}

func (r *ldSpyRenderer) Render(_ context.Context, u string) (RenderResult, error) {
	r.mu.Lock()
	r.calls = append(r.calls, u)
	r.mu.Unlock()
	res := RenderResult{Links: r.links}
	for i := 0; i < r.reqs; i++ {
		res.Requests = append(res.Requests, RenderRequest{Method: "GET", URL: fmt.Sprintf("http://127.0.0.9:9/pix%d.png", i), Type: "Image"})
	}
	return res, nil
}

func ldStubSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.2:9/sso/login", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// 默认行为不变: 跳转到站外的 3xx 存根照旧交给渲染器 (对照), 只是在渲染账里记一笔。
func TestOffsiteStubStillRenderedByDefault(t *testing.T) {
	srv := ldStubSite(t)
	spy := &ldSpyRenderer{}
	c := ldRun(t, srv.URL+"/", func(_ *config.Config, c *Crawler) { c.Renderer = spy })
	if len(spy.calls) != 1 {
		t.Fatalf("默认应当照旧渲染存根, 渲染了 %d 次", len(spy.calls))
	}
	r := c.Diagnostics(nil).Render
	if r == nil || r.Rendered != 1 || r.StubRenders != 1 || r.StubSkipped != 0 {
		t.Errorf("渲染账 = %+v", r)
	}
}

// 显式打开 SkipOffsiteStubRender 才跳过: 渲染器 0 次调用, 账目里记跳过了一个。
func TestOffsiteStubSkippedWhenOptedIn(t *testing.T) {
	srv := ldStubSite(t)
	spy := &ldSpyRenderer{}
	c := ldRun(t, srv.URL+"/", func(_ *config.Config, c *Crawler) {
		c.Renderer = spy
		c.SkipOffsiteStubRender = true
	})
	if len(spy.calls) != 0 {
		t.Fatalf("打开 SkipOffsiteStubRender 后不该渲染存根, 渲染了 %v", spy.calls)
	}
	r := c.Diagnostics(nil).Render
	if r == nil || r.StubSkipped != 1 || r.Rendered != 0 {
		t.Errorf("渲染账 = %+v", r)
	}
	// 存根自己 URL 上的参数照常登记 (这里没有参数, 但路径点照登记, 页面也计入)。
	if len(c.Pages()) != 1 {
		t.Errorf("存根页本身仍计入页面: %v", c.Pages())
	}
}

// 对照: 站内正常页面不受 SkipOffsiteStubRender 影响 —— 渲染照旧, 渲染后的链接照收。
func TestSkipOffsiteStubRenderDoesNotTouchNormalPages(t *testing.T) {
	srv, hits := hitServer(t, func(string) string { return "<html><body>x</body></html>" })
	spy := &ldSpyRenderer{links: []string{srv.URL + "/rendered-only"}, reqs: 7}
	c := ldRun(t, srv.URL+"/", func(_ *config.Config, c *Crawler) {
		c.Renderer = spy
		c.SkipOffsiteStubRender = true
	})
	if hits()["/rendered-only"] != 1 {
		t.Errorf("渲染后的链接应当照抓: %v", hits())
	}
	r := c.Diagnostics(nil).Render
	// 2 个页面各渲染一次, 每次浏览器捕获 7 个请求: 浏览器的请求另数、不计入 HTTP 客户端的请求数。
	if r == nil || r.Rendered != 2 || r.BrowserRequests != 14 || r.StubSkipped != 0 {
		t.Errorf("渲染账 = %+v", r)
	}
	if c.cli.Sent() == 0 {
		t.Error("HTTP 客户端的请求数不该是 0")
	}
}

// 账目只含有界的内存: 形状表、主机表、去重集合、危险样本都有上限, 超出的只计总数。
func TestLedgerMemoryIsBounded(t *testing.T) {
	var l Ledger
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	const folds = maxLedgerSigs + 1234
	for i := 0; i < folds; i++ {
		l.noteSigFold(fmt.Sprintf("GET t.example/p%d []", i), fmt.Sprintf("http://t.example/p%d", i))
	}
	const hosts = maxLedgerHosts + 77
	for i := 0; i < hosts; i++ {
		l.noteRejected(cfg, fmt.Sprintf("http://h%d.other.example/x", i))
	}
	for i := 0; i < maxDangerSamples*3; i++ {
		l.noteDangerous(fmt.Sprintf("http://t.example/logout%d", i), "logout")
	}
	for i := 0; i < maxLedgerSeen+500; i++ {
		l.noteRejected(cfg, fmt.Sprintf("http://same.other.example/p%d", i))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.folds) != maxLedgerSigs || l.foldOverflow != 1234 || l.sigFolded != folds {
		t.Errorf("形状表 %d 项, 溢出 %d, 总数 %d", len(l.folds), l.foldOverflow, l.sigFolded)
	}
	if len(l.hosts) > maxLedgerHosts || l.hostsOverflow < 77 {
		t.Errorf("主机表 %d 项, 溢出 %d", len(l.hosts), l.hostsOverflow)
	}
	if len(l.danger) != maxDangerSamples || l.dangerous != maxDangerSamples*3 {
		t.Errorf("危险样本 %d 个, 总数 %d", len(l.danger), l.dangerous)
	}
	if len(l.seen) > maxLedgerSeen {
		t.Errorf("去重集合 %d 项, 超过上限 %d", len(l.seen), maxLedgerSeen)
	}
}

// 榜单只列前 10, 排序确定。
func TestLedgerTopListsAreBoundedAndOrdered(t *testing.T) {
	var l Ledger
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/"}
	_ = cfg.Compile()
	for h := 0; h < 25; h++ {
		for n := 0; n <= h; n++ { // 主机 h 有 h+1 个不同链接
			l.noteRejected(cfg, fmt.Sprintf("http://h%02d.other.example/%d", h, n))
		}
	}
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d == nil || d.Crawl == nil || len(d.Crawl.TopHosts) != ledgerTopK {
		t.Fatalf("榜单应当正好 %d 项: %+v", ledgerTopK, d)
	}
	if d.Crawl.TopHosts[0].Host != "h24.other.example" || d.Crawl.TopHosts[0].Count != 25 {
		t.Errorf("榜首应当是链接最多的主机: %+v", d.Crawl.TopHosts[0])
	}
	for i := 1; i < len(d.Crawl.TopHosts); i++ {
		if d.Crawl.TopHosts[i].Count > d.Crawl.TopHosts[i-1].Count {
			t.Errorf("榜单没有按次数降序: %+v", d.Crawl.TopHosts)
		}
	}
}

// 被 --exclude 挡下的链接不算站外 (主机在范围内): 不污染"该加哪个 --scope"的提示。
func TestLedgerExcludedIsNotOutOfScope(t *testing.T) {
	var l Ledger
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/"}
	cfg.ExcludeRe = []string{`/private`}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"http://t.example/private/a", "http://t.example/private/b", "mailto:x@y.z", "http://evil.example/z"} {
		if cfg.InScope(u) {
			t.Fatalf("前提不成立: %s 应当不在范围内", u)
		}
		l.noteRejected(cfg, u)
	}
	d := l.snapshot(report.CrawlLedger{}, nil)
	if d.Crawl.Excluded != 2 || d.Crawl.NonHTTP != 1 || d.Crawl.OutOfScope != 1 ||
		len(d.Crawl.TopHosts) != 1 || d.Crawl.TopHosts[0].Host != "evil.example" {
		t.Errorf("账目 = %+v", d.Crawl)
	}
}

// 抓取错误按原因分类: 用真实的系统错误, 而不是手写的字符串。
func TestClassifyFetchErr(t *testing.T) {
	hc := &http.Client{Timeout: 3 * time.Second}

	// 拒绝连接: 绑一个端口再关掉。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	_, refused := hc.Get("http://" + closed + "/")
	if got := classifyFetchErr(refused); got != report.ErrClassRefused {
		t.Errorf("拒绝连接 -> %q (%v)", got, refused)
	}

	// 超时: 服务端不回。
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(600 * time.Millisecond) }))
	defer slow.Close()
	_, timeout := (&http.Client{Timeout: 100 * time.Millisecond}).Get(slow.URL)
	if got := classifyFetchErr(timeout); got != report.ErrClassTimeout {
		t.Errorf("超时 -> %q (%v)", got, timeout)
	}

	// 重置: 服务端拿到连接就直接断开。
	rst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}))
	defer rst.Close()
	_, reset := hc.Get(rst.URL)
	if got := classifyFetchErr(reset); got != report.ErrClassReset {
		t.Errorf("连接被断开 -> %q (%v)", got, reset)
	}

	// TLS: 对着明文服务器说 https。
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	_, tlsErr := hc.Get(strings.Replace(plain.URL, "http://", "https://", 1))
	if got := classifyFetchErr(tlsErr); got != report.ErrClassTLS {
		t.Errorf("TLS -> %q (%v)", got, tlsErr)
	}

	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"预算":       {fmt.Errorf("x: %w", httpx.ErrBudgetExhausted), report.ErrClassBudget},
		"死域名":      {fmt.Errorf("x: %w", httpx.ErrHostUnresolvable), report.ErrClassDNS},
		"DNS":      {&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x.invalid", IsNotFound: true}}, report.ErrClassDNS},
		"WSA 拒绝":   {&net.OpError{Op: "dial", Err: syscall.Errno(10061)}, report.ErrClassRefused},
		"WSA 重置":   {&net.OpError{Op: "read", Err: syscall.Errno(10054)}, report.ErrClassReset},
		"截止时间":     {fmt.Errorf("x: %w", context.DeadlineExceeded), report.ErrClassTimeout},
		"其他":       {errors.New("something odd"), report.ErrClassOther},
		"io.EOF":   {fmt.Errorf("Get: %w", io.EOF), report.ErrClassReset},
		"字符串 EOF":  {errors.New("EOF"), report.ErrClassOther}, // 只有真正的 io.EOF 才算重置
		"预算(包装两层)": {fmt.Errorf("a: %w", fmt.Errorf("b: %w", httpx.ErrBudgetExhausted)), report.ErrClassBudget},
	} {
		if got := classifyFetchErr(tc.err); got != tc.want {
			t.Errorf("%s: %q -> %q, 期望 %q", name, tc.err, got, tc.want)
		}
	}
}

// 用户按了停止: 中断的抓取不算目标的故障, 不进失败分类。
func TestCanceledFetchIsNotCountedAsFailure(t *testing.T) {
	srv, _ := ldSite(t)
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = c.fetchPage(ctx, srv.URL+"/")
	d := c.Diagnostics(nil)
	if d == nil || d.Fetch == nil || d.Fetch.Failures != 0 || len(d.Fetch.Errors) != 0 {
		t.Errorf("停止时的中断不该算失败: %+v", d)
	}
}

// 入口自己被作用域 / 危险关键字挡在门外: 0 页的真正原因, 要记下来。
func TestLedgerEntrySkipped(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://t.example/logout"} // 入口路径带危险关键字
	cfg.SeedURLs = []string{"http://other.example/x"} // 喂入地址不在范围内
	cfg.RateLimit = 0
	c := New(cfg, nil)
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = c.Run(ctx)
	d := c.Diagnostics(nil)
	if d == nil || len(d.Entry) != 2 ||
		d.Entry[0].Class != report.ErrClassSkippedDangerous || d.Entry[1].Class != report.ErrClassSkippedScope {
		t.Errorf("被挡在门外的入口应当带原因: %+v", d)
	}
}

// 没有任何可报的内容时快照是 nil (引擎据此什么都不写)。
func TestEmptyLedgerSnapshotIsNil(t *testing.T) {
	var l Ledger
	if d := l.snapshot(report.CrawlLedger{}, nil); d != nil {
		t.Errorf("空账目应当是 nil: %+v", d)
	}
	l.NoteExtract(0, false, false)
	if d := l.snapshot(report.CrawlLedger{}, nil); d != nil {
		t.Errorf("NoteExtract 全零不该产生账目: %+v", d)
	}
}

// WP-runtime / 提取阶段通过账目留的口子: 记数、名字榜有界。
func TestLedgerRuntimeAndExtractHooks(t *testing.T) {
	var l Ledger
	l.NoteRender(RenderStat{Timeout: true, Failed: true, DialogStall: true, RequestCapHit: true, LinkCapHit: true, BrowserRequests: 5})
	l.NoteRender(RenderStat{BrowserRequests: 3})
	for i := 0; i < 5; i++ {
		l.NoteRuntimeLead("/api/save")
	}
	l.NoteRuntimeLead("/api/other")
	for i := 0; i < maxRuntimeLeadNames+50; i++ {
		l.NoteRuntimeLead(fmt.Sprintf("/api/n%d", i))
	}
	l.NoteExtract(2, true, true)
	l.NoteExtract(1, false, false)
	r := l.snapshot(report.CrawlLedger{}, nil).Render
	if r == nil || r.Rendered != 2 || r.Timeouts != 1 || r.Failed != 1 || r.DialogStalls != 1 ||
		r.RequestCapHits != 1 || r.LinkCapHits != 1 || r.BrowserRequests != 8 {
		t.Fatalf("渲染账 = %+v", r)
	}
	if r.DroppedForms != 3 || r.FallbackParses != 1 || r.FallbackTruncated != 1 {
		t.Errorf("提取账 = %+v", r)
	}
	if r.RuntimeLeadsNonGet != 6+maxRuntimeLeadNames+50 || len(r.RuntimeLeadNames) != ledgerTopK ||
		r.RuntimeLeadNames[0] != (report.NameCount{Name: "/api/save", Count: 5}) {
		t.Errorf("运行期线索 = %d %+v", r.RuntimeLeadsNonGet, r.RuntimeLeadNames)
	}
	l.mu.Lock()
	n := len(l.leadNames)
	l.mu.Unlock()
	if n > maxRuntimeLeadNames {
		t.Errorf("线索名字表 %d 项, 超过上限 %d", n, maxRuntimeLeadNames)
	}
}
