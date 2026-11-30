package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 三条新通路的端到端验证。
//
// 单元测试只能证明正则认得出那些形态, 证明不了这些形态真的会被爬虫用上 ——
// 这个项目在这上面栽过: 按主机查归档的能力写好了、测过了, 却接错了数据源,
// 通配符扫描时从来没跑过。所以这里要的是"链路通不通", 不是"正则对不对"。
//
// 靶站上这五个地址没有任何一个链接指得到, 只能从下面这些地方读出来:
//
//	/hidden/csp-report   CSP 的 report-uri
//	/hidden/link-next    Link 响应头
//	/hidden/from-json    JSON 接口的响应体
//	/hidden/next-data    页面里 JSON 转义过的初始状态
//	/hidden/abs-form     内联脚本里写成完整地址的接口
func reconTestApp(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var origin string

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; report-uri /hidden/csp-report?src=policy")
		w.Header().Set("Link", "</hidden/link-next?page=2>; rel=next")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// 反斜杠用字符码拼, 不依赖任何一层的转义
		bs := string(rune(92))
		fmt.Fprintf(w, `<!doctype html><html><body>
<a href="/api/feed">接口</a>
<script type="application/json" id="__NEXT_DATA__">
{"props":{"pageProps":{"more":"`+bs+`/hidden`+bs+`/next-data?tab=1"}}}
</script>
<script>
  var api = "%s/hidden/abs-form?ref=inline";
</script>
</body></html>`, origin)
	})

	mux.HandleFunc("/api/feed", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		bs := string(rune(92))
		fmt.Fprint(w, `{"next":"`+bs+`/hidden`+bs+`/from-json?cursor=2`+bs+`u0026size=20"}`)
	})

	// 这五个地址存在, 但没有任何链接指向它们
	for _, p := range []string{
		"/hidden/csp-report", "/hidden/link-next", "/hidden/from-json",
		"/hidden/next-data", "/hidden/abs-form",
	} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>到了</body></html>")
		})
	}

	srv := httptest.NewServer(mux)
	origin = srv.URL
	t.Cleanup(srv.Close)
	return srv
}

func runReconCrawler(t *testing.T, srv *httptest.Server) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c
}

func TestReconReachesLinklessEndpoints(t *testing.T) {
	srv := reconTestApp(t)
	c := runReconCrawler(t, srv)

	seen := strings.Join(c.Pages(), "\n")
	for _, tc := range []struct{ path, from string }{
		{"/hidden/csp-report", "CSP 的 report-uri"},
		{"/hidden/link-next", "Link 响应头"},
		{"/hidden/from-json", "JSON 接口的响应体"},
		{"/hidden/next-data", "页面里 JSON 转义过的初始状态"},
		{"/hidden/abs-form", "内联脚本里的完整地址"},
	} {
		if !strings.Contains(seen, tc.path) {
			t.Errorf("没走到 %s —— %s 这条通路断了", tc.path, tc.from)
		}
	}
}

// 这些地址上的参数也要变成注入点, 光走到页面是不够的。
func TestReconRegistersParamsFromNewSources(t *testing.T) {
	srv := reconTestApp(t)
	c := runReconCrawler(t, srv)

	got := map[string]bool{}
	for _, p := range c.Points() {
		got[p.Name] = true
	}
	// size 来自 & 转义的第二个参数 —— 不还原的话它根本不存在
	for _, name := range []string{"src", "page", "cursor", "size", "tab", "ref"} {
		if !got[name] {
			t.Errorf("参数 %s 没登记成注入点, 实际 %v", name, keysOfMap(got))
		}
	}
}

func keysOfMap(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// 错误页和跳转这两条通路的端到端验证。
//
//	/hidden/from-404  只写在一个 404 页面里
//	/login?returnUrl  只在 302 之后的地址上才长出来
func errorPageApp(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>
<a href="/gone">没了的页面</a>
<a href="/go-away">会跳转的页面</a>
</body></html>`)
	})

	// 传统站点的 404 页上常挂着站内搜索, 而搜索框正是反射型最容易出的地方
	mux.HandleFunc("/gone", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `<html><body><h1>404</h1>
<a href="/hidden/from-404?e=1">试试这个</a>
<form action="/search" method="get"><input name="kw"></form>
</body></html>`)
	})

	// 服务端把未登录的访问打到登录页, 并在地址上带回跳转目标
	mux.HandleFunc("/go-away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login?returnUrl=%2Fgo-away&sso=1", http.StatusFound)
	})

	for _, p := range []string{"/login", "/hidden/from-404", "/search"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>到了</body></html>")
		})
	}

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestErrorPagesAreStillParsed(t *testing.T) {
	c := runReconCrawler(t, errorPageApp(t))
	seen := strings.Join(c.Pages(), "\n")
	if !strings.Contains(seen, "/hidden/from-404") {
		t.Errorf("404 页里的链接没跟 —— 单页应用的 404 外壳和传统站的 404 搜索框都会整块漏掉")
	}
	if !strings.Contains(seen, "/search") {
		t.Errorf("404 页上的搜索表单没跟")
	}
}

func TestRedirectTargetParamsAreRegistered(t *testing.T) {
	c := runReconCrawler(t, errorPageApp(t))
	got := map[string]bool{}
	for _, p := range c.Points() {
		got[p.Name] = true
	}
	for _, name := range []string{"returnUrl", "sso"} {
		if !got[name] {
			t.Errorf("跳转之后新长出来的参数 %s 没登记, 实际 %v", name, keysOfMap(got))
		}
	}
	// 404 页上表单和链接带的参数同样要登记
	for _, name := range []string{"e", "kw"} {
		if !got[name] {
			t.Errorf("404 页上的参数 %s 没登记, 实际 %v", name, keysOfMap(got))
		}
	}
}

// robots.txt 的通配条目也要跟。
//
// 站点写 Disallow: /admin/* 等于亲口说出这个目录存在。
// 星号前面那一段是实打实的路径, 跟进它跟猜路径是两码事。
func TestRobotsWildcardEntries(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"/admin/*", "/admin/"},
		{"/export/*.csv", "/export/"},
		{"/private$", "/private"},
		{"/search?q=*", "/search?q="},
		{"  /spaced/  ", "/spaced/"},
		{"/*", ""},
		{"/", ""},
		{"*", ""},
		{"", ""},
		{"$", ""},
	} {
		if got := robotsPath(c.in); got != c.want {
			t.Errorf("robotsPath(%q) = %q, 期望 %q", c.in, got, c.want)
		}
	}
}
