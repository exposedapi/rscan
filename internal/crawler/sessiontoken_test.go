package crawler

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// c2Hits 记录测试服务端见到的每一个请求 (路径 + 查询串)。
type c2Hits struct {
	mu   sync.Mutex
	uris []string
}

func (h *c2Hits) add(s string) {
	h.mu.Lock()
	h.uris = append(h.uris, s)
	h.mu.Unlock()
}

func (h *c2Hits) list() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.uris...)
}

// c2Crawl 用真实的客户端对给定目标跑一遍完整抓取。
func c2Crawl(t *testing.T, targets []string, tune func(*config.Config)) *Crawler {
	t.Helper()
	return c2CrawlHook(t, targets, tune, nil)
}

// c2CrawlHook 同 c2Crawl, 但允许在开跑前对爬虫本身做设置 (比如接日志)。
func c2CrawlHook(t *testing.T, targets []string, tune func(*config.Config), hook func(*Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = targets
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if tune != nil {
		tune(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	if hook != nil {
		hook(c)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c
}

// c2PointKeys 把注入点规整成"方法 位置:名字 地址"的集合, 便于两次抓取互相比对。
func c2PointKeys(c *Crawler) map[string]bool {
	out := map[string]bool{}
	for _, p := range c.Points() {
		out[p.Base.Method+" "+string(p.Location)+":"+p.Name+" "+p.Base.URL] = true
	}
	return out
}

var (
	c2SidRe = regexp.MustCompile(`;jsessionid=[^/?#;]*`)
	c2AspRe = regexp.MustCompile(`/\(S\([^)]*\)\)`)
)

// c2SessionSite 模拟"会话 ID 写进 URL"的站点: n 个真实页面, 每个页面都链向全部页面,
// 而每条链接上都带一个此前没出现过的全新令牌 (爬虫没有 Cookie 罐, 容器就每次重发)。
//
// mode 取值:
//
//	jsessionid  /p3;jsessionid=<新令牌>
//	aspnet      /(S(<新令牌>))/p3.aspx
//	plain-js    /p3        (jsessionid 站点的对照: 同一批页面, 链接不带令牌)
//	plain-asp   /p3.aspx   (aspnet 站点的对照)
func c2SessionSite(t *testing.T, mode string, n int) (*httptest.Server, *c2Hits) {
	t.Helper()
	hits := &c2Hits{}
	var ctr atomic.Int64
	link := func(i int) string {
		id := ctr.Add(1)
		switch mode {
		case "jsessionid":
			return fmt.Sprintf("/p%d;jsessionid=%032X", i, id*7919)
		case "aspnet":
			return fmt.Sprintf("/(S(%024x))/p%d.aspx", id*7919, i)
		case "plain-asp":
			return fmt.Sprintf("/p%d.aspx", i)
		}
		return fmt.Sprintf("/p%d", i)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.RequestURI())
		p := c2SidRe.ReplaceAllString(r.URL.Path, "")
		p = c2AspRe.ReplaceAllString(p, "")
		p = strings.TrimSuffix(p, ".aspx")
		if p != "/" {
			var i int
			if _, err := fmt.Sscanf(p, "/p%d", &i); err != nil || i < 1 || i > n {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, `<a href="%s">p%d</a>`, link(i), i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

func c2NewCrawler(t *testing.T, target string) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg, httpx.New(cfg))
}

// TestStripSessionTokens 逐条给出会被去掉的写法, 和绝不能动的写法。
func TestStripSessionTokens(t *testing.T) {
	strip := map[string]string{
		"https://a.com/list;jsessionid=8F3A9C":               "https://a.com/list",
		"https://a.com/list;JSESSIONID=8F3A9C?q=1":           "https://a.com/list?q=1",
		"https://a.com/a;jsessionid=X/b/c":                   "https://a.com/a/b/c",
		"https://a.com/a;foo=bar;jsessionid=X":               "https://a.com/a;foo=bar",
		"https://a.com/a;jsessionid=X;foo=bar/b":             "https://a.com/a;foo=bar/b",
		"https://a.com/a;jsessionid=X#frag":                  "https://a.com/a#frag",
		"https://a.com/;jsessionid=X":                        "https://a.com/",
		"https://a.com/x;phpsessid=abc":                      "https://a.com/x",
		"https://a.com/x;sessionid=abc":                      "https://a.com/x",
		"https://a.com/x;sessid=abc":                         "https://a.com/x",
		"https://a.com/x;CFID=1;CFTOKEN=2":                   "https://a.com/x",
		"https://a.com/(S(lit3py55t21z5v55vlm25s55))/a.aspx": "https://a.com/a.aspx",
		"https://a.com/app/(A(AbCd_1-2))/a.aspx?x=1":         "https://a.com/app/a.aspx?x=1",
		"https://a.com/(F(zz))/a.aspx":                       "https://a.com/a.aspx",
		"https://a.com/(X(1)S(abc))/a.aspx":                  "https://a.com/a.aspx",
		"https://a.com/(S(abc))/":                            "https://a.com/",
		"//a.com/x;jsessionid=X":                             "//a.com/x",
		"/x;jsessionid=X":                                    "/x",
	}
	for in, want := range strip {
		if got := stripSessionTokens(in); got != want {
			t.Errorf("stripSessionTokens(%q) = %q, 期望 %q", in, got, want)
		}
	}

	// 下面这些一个字节都不能变。
	keep := []string{
		"https://a.com/",
		"https://a.com/list?q=1&page=2",
		"https://a.com/a;b=c",                        // 通用的矩阵参数, 是业务自己的语义
		"https://a.com/a;v=1;lang=en/b",              // 同上
		"https://a.com/a;matrix=jsessionid",          // 名字里出现 jsessionid 不算令牌
		"https://a.com/sessionid=1",                  // 没有分号前缀, 不是路径参数
		"https://a.com/x?a=1;jsessionid=zzz&b=2",     // 查询串里的不是路径参数, 也不能连带吃掉后面的 &b=2
		"https://a.com/x?redirect=/y;jsessionid=zzz", // 同上
		"https://a.com/x#a;jsessionid=zzz",           // 片段
		"https://a.com/wiki/Foo_(bar)",               // 普通括号
		"https://a.com/a/(b)/c",                      // 括号里不是 (S|A|F|X)(...) 结构
		"https://a.com/(S)/x",                        // 同上
		"https://a.com/(s(abc))/x",                   // ASP.NET 只发大写, 小写的不是它
		"https://a.com/(Y(abc))/x",                   // 不认识的标记
		"https://a.com/math/(S(1+2)3)",               // 括号没有闭合成 (S(..)) 后再跟 ), 不是令牌
		"https://a.com/a;jsess=1",                    // 相近但不是已知会话名
		"https://a.com/a;xjsessionid=1",              // 名字前多了字符, 是另一个参数
		"https://a.com/%3Bjsessionid%3DAAA",          // 已编码的分号是普通字符
		"https://a.com/dir;p=1/file;jsessionidx=2",   // 名字后多了字符
		"not a url",
		"",
	}
	for _, in := range keep {
		if got := stripSessionTokens(in); got != in {
			t.Errorf("stripSessionTokens(%q) = %q, 必须原样返回", in, got)
		}
	}
}

// 归档里同一个页面带着各种会话 ID 存了很多份, 归并之后应当只剩一个端点。
func TestAbsorbPassiveCollapsesSessionVariants(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	var raw []string
	for i := 0; i < 200; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/shop/list;jsessionid=%032X?cat=1", i*7919))
		raw = append(raw, fmt.Sprintf("https://example.com/(S(%024x))/cart.aspx", i*104729))
	}
	seeds, st := c.AbsorbPassive(raw)
	if st.Distinct != 2 {
		t.Errorf("两个页面各存了 200 份不同令牌的变体, 应当归并成 2 个端点, 实际 %d", st.Distinct)
	}
	for _, s := range seeds {
		if strings.Contains(s, "jsessionid") || strings.Contains(s, "/(S(") {
			t.Errorf("种子里不该有会话令牌: %s", s)
		}
	}
}

// 对照: normalizeURL 的输出与"会话令牌改动之前"的实现逐字节相同 —— 不管地址带不带令牌。
// 令牌只参与去重键 (sessionKey), 不能改写任何要抓取、要登记的地址; 剥令牌只留给归档地址。
func TestNormalizeURLUnchangedForEveryInput(t *testing.T) {
	// old 是改动前 normalizeURL 的原样拷贝。
	old := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		u.Fragment = ""
		if u.Path == "" {
			u.Path = "/"
		}
		if (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
			u.Host = u.Hostname()
		}
		return u.String()
	}
	corpus := append(c2TokenlessCorpus(), c2TokenisedCorpus()...)
	for _, in := range corpus {
		if got, want := normalizeURL(in), old(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, 改动前是 %q", in, got, want)
		}
	}
	for _, in := range c2TokenlessCorpus() {
		if got := stripSessionTokens(in); got != in {
			t.Errorf("stripSessionTokens 改动了无令牌地址 %q -> %q", in, got)
		}
		if got := sessionKey(in); got != in {
			t.Errorf("sessionKey 改动了无令牌地址 %q -> %q", in, got)
		}
	}
	t.Logf("对照 %d 条地址", len(corpus))
}

// c2TokenisedCorpus 造一批带会话令牌的地址 (路径参数、ASP.NET 无 Cookie 段、
// 令牌出现在查询串和片段里的迷惑写法)。
func c2TokenisedCorpus() []string {
	hosts := []string{"a.com", "a.com:80", "www.a.com:8443"}
	paths := []string{
		"/list;jsessionid=8F3A9C", "/a;JSESSIONID=X/b/c", "/;jsessionid=X", "/x;phpsessid=abc",
		"/x;CFID=1;CFTOKEN=2", "/a;foo=bar;jsessionid=X", "/(S(lit3py55t21z5v55vlm25s55))/a.aspx",
		"/app/(A(AbCd_1-2))/a.aspx", "/(X(1)S(abc))/a.aspx", "/(S(abc))/",
	}
	queries := []string{"", "?q=1", "?a=1;jsessionid=zz&b=2"}
	frags := []string{"", "#top"}
	var out []string
	for _, h := range hosts {
		for _, p := range paths {
			for _, q := range queries {
				for _, f := range frags {
					out = append(out, "https://"+h+p+q+f)
				}
			}
		}
	}
	return out
}

// 热路径: collect 对每条链接、takeParam 对每个参数都要算一次键。
// 几乎所有 URL 都没有令牌, 这时必须直接返回原串 —— 不进正则, 不分配。
func TestSessionKeyDoesNotAllocateForTokenlessURLs(t *testing.T) {
	for _, u := range []string{
		"https://a.com/news/12345.html?id=7&page=2",
		"https://a.com/wiki/Foo_(bar)",
		"https://a.com/x?redirect=/y;jsessionid=zzz", // 令牌在查询串里, 不归它管
		"/a/b/c",
	} {
		if n := testing.AllocsPerRun(50, func() { _ = sessionKey(u) }); n != 0 {
			t.Errorf("sessionKey(%q) 分配了 %v 次, 期望 0", u, n)
		}
	}
}

// TestSessionKey 逐条给出"取值被抹掉"的写法, 和必须原样返回的写法。
//
// 键的两个性质是整套去重的地基:
//  1. 令牌取值不同、其余相同的两个地址, 键相同 (同一个页面的令牌变体只算一个);
//  2. 带令牌的写法和不带令牌的写法, 键不同 (不带令牌的请求没有会话, 顶替不了带令牌的)。
func TestSessionKey(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.com/list;jsessionid=8F3A9C":               "https://a.com/list;jsessionid=",
		"https://a.com/list;JSESSIONID=8F3A9C?q=1":           "https://a.com/list;JSESSIONID=?q=1",
		"https://a.com/a;jsessionid=X/b/c":                   "https://a.com/a;jsessionid=/b/c",
		"https://a.com/a;foo=bar;jsessionid=X":               "https://a.com/a;foo=bar;jsessionid=",
		"https://a.com/x;CFID=1;CFTOKEN=2":                   "https://a.com/x;CFID=;CFTOKEN=",
		"https://a.com/a;jsessionid=X#frag":                  "https://a.com/a;jsessionid=#frag",
		"https://a.com/(S(lit3py55t21z5v55vlm25s55))/a.aspx": "https://a.com/(S())/a.aspx",
		"https://a.com/app/(A(AbCd_1-2))/a.aspx?x=1":         "https://a.com/app/(S())/a.aspx?x=1",
		"https://a.com/(X(1)S(abc))/a.aspx":                  "https://a.com/(S())/a.aspx",
		"/x;jsessionid=X":                                    "/x;jsessionid=",
	} {
		if got := sessionKey(in); got != want {
			t.Errorf("sessionKey(%q) = %q, 期望 %q", in, got, want)
		}
	}

	// 性质 1: 换令牌, 键不变
	for _, pair := range [][2]string{
		{"https://a.com/list;jsessionid=AAA?q=1", "https://a.com/list;jsessionid=BBBBBB?q=1"},
		{"https://a.com/(S(aaa))/x.aspx", "https://a.com/(S(bbb))/x.aspx"},
		{"https://a.com/(S(aaa))/x.aspx", "https://a.com/(A(bbb))/x.aspx"},
	} {
		if sessionKey(pair[0]) != sessionKey(pair[1]) {
			t.Errorf("令牌不同的变体键应当相同: %q vs %q", pair[0], pair[1])
		}
	}
	// 性质 2: 有令牌与没有令牌, 键不同; 令牌之外不同的页面, 键也不同
	for _, pair := range [][2]string{
		{"https://a.com/list;jsessionid=AAA", "https://a.com/list"},
		{"https://a.com/(S(aaa))/x.aspx", "https://a.com/x.aspx"},
		{"https://a.com/list;jsessionid=AAA", "https://a.com/other;jsessionid=AAA"},
		{"https://a.com/list;jsessionid=AAA?p=1", "https://a.com/list;jsessionid=AAA?p=2"},
	} {
		if sessionKey(pair[0]) == sessionKey(pair[1]) {
			t.Errorf("不该被归成一个键: %q vs %q", pair[0], pair[1])
		}
	}

	// 下面这些一个字节都不能变 (和 stripSessionTokens 的 keep 清单同一批)。
	for _, in := range []string{
		"https://a.com/", "https://a.com/list?q=1&page=2", "https://a.com/a;b=c", "https://a.com/a;v=1;lang=en/b",
		"https://a.com/a;matrix=jsessionid", "https://a.com/sessionid=1",
		"https://a.com/x?a=1;jsessionid=zzz&b=2", "https://a.com/x?redirect=/y;jsessionid=zzz",
		"https://a.com/x#a;jsessionid=zzz", "https://a.com/wiki/Foo_(bar)", "https://a.com/a/(b)/c",
		"https://a.com/(s(abc))/x", "https://a.com/(Y(abc))/x", "https://a.com/a;jsess=1",
		"https://a.com/a;xjsessionid=1", "https://a.com/%3Bjsessionid%3DAAA", "not a url", "",
		"https://a.com/list;jsessionid=", // 取值本来就是空的: 已经是键的写法
	} {
		if got := sessionKey(in); got != in {
			t.Errorf("sessionKey(%q) = %q, 必须原样返回", in, got)
		}
	}
}

// c2TokenlessCorpus 造一批形态各异、但都不含会话令牌的地址。
func c2TokenlessCorpus() []string {
	hosts := []string{"a.com", "www.a.com:8080", "a.com:80", "a.com:443", "[::1]:9000", "u:p@a.com", "x.a.com."}
	paths := []string{
		"", "/", "/index.html", "/a/b/c", "/a;b=c", "/a;v=1;lang=en/b", "/wiki/Foo_(bar)", "/a/(b)/c",
		"/x/(s(abc))/y", "/news/2026-09-05", "/p/12345.html", "/c/AbCd1234EfGh", "/%E4%B8%AD%E6%96%87/x",
		"/a%3Bb", "/a/./b/../c", "//double//slash", "/a;", "/;", "/(", "/()", "/(S)", "/(S()", "/sessionid/1",
		"/jsessionid", "/a/jsessionid=1", "/dir;name=jsessionid",
	}
	queries := []string{"", "?", "?a=1", "?a=1&b=2", "?a=1;b=2", "?next=/x;jsessionid=zz&y=1", "?q=(S(1))"}
	frags := []string{"", "#top", "#/route;jsessionid=zz"}
	var out []string
	for _, h := range hosts {
		for _, p := range paths {
			for _, q := range queries {
				for _, f := range frags {
					out = append(out, "https://"+h+p+q+f)
				}
			}
		}
	}
	return out
}

// c2EachRealArchive 对真实站点归档导出的每份 URL 列表调用一次 fn。
//
// 语料是从真实站点归档里导出的几万条 URL, 不随仓库分发:
// 用 RSCAN_REAL_URLS 指到存放 *.txt 的目录 (每行一条), 没给就跳过。
// 目录里不是 URL 的行 (日志之类) 会被忽略。
func c2EachRealArchive(t *testing.T, fn func(name string, urls []string)) {
	t.Helper()
	dir := os.Getenv("RSCAN_REAL_URLS")
	if dir == "" {
		t.Skip("没给 RSCAN_REAL_URLS, 跳过")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	if len(files) == 0 {
		t.Skipf("%s 下没有 *.txt", dir)
	}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		var urls []string
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "//") {
				urls = append(urls, line)
			}
		}
		fh.Close()
		if len(urls) > 0 {
			fn(filepath.Base(f), urls)
		}
	}
}

// 真实归档里 0 条地址会被 stripSessionTokens 改动, 去重键 sessionKey 也和地址本身一模一样 ——
// 也就是说对没有令牌的站点, "按键去重"和"按地址去重"逐条等价。
func TestSessionTokenNoChangeOnRealArchives(t *testing.T) {
	total, changed, keyDiff := 0, 0, 0
	c2EachRealArchive(t, func(name string, urls []string) {
		for _, line := range urls {
			total++
			if got := stripSessionTokens(line); got != line {
				changed++
				if changed <= 10 {
					t.Logf("被改动: %s -> %s", line, got)
				}
			}
			if got := sessionKey(line); got != line {
				keyDiff++
				if keyDiff <= 10 {
					t.Logf("键和地址不同: %s -> %s", line, got)
				}
			}
		}
	})
	t.Logf("真实归档 %d 条地址, 被改动 %d 条, 键不同 %d 条", total, changed, keyDiff)
	if changed != 0 || keyDiff != 0 {
		t.Errorf("%d 条真实地址被 stripSessionTokens 改动, %d 条的键和地址不同, 期望都是 0", changed, keyDiff)
	}
}
