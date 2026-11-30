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

// 注册调用的各种写法都要认。
func TestFindsServiceWorkerRegistration(t *testing.T) {
	for _, c := range []struct{ js, want string }{
		{`navigator.serviceWorker.register('/sw.js')`, "/sw.js"},
		{`navigator.serviceWorker.register("/service-worker.js")`, "/service-worker.js"},
		{`navigator . serviceWorker . register ( "/pwa/sw.js" )`, "/pwa/sw.js"},
		{`window.navigator.serviceWorker.register('/sw.js', {scope: '/'})`, "/sw.js"},
		{`n.serviceWorker.register("/_next/static/sw.js")`, "/_next/static/sw.js"},
	} {
		got := MineServiceWorkers(c.js)
		if !hasStr(got, c.want) {
			t.Errorf("没认出 %s, 实际 %v\n  输入: %s", c.want, got, c.js)
		}
	}
}

// 不是注册调用的不认。
func TestNonRegistrationIsIgnored(t *testing.T) {
	for _, js := range []string{
		`navigator.serviceWorker.ready.then(f)`,
		`if (!navigator.serviceWorker) return;`,
		`serviceWorker.unregister()`,
		`register("/not-a-sw.js")`,
	} {
		if got := MineServiceWorkers(js); len(got) != 0 {
			t.Errorf("不该认: %s -> %v", js, got)
		}
	}
}

// 端到端: 预缓存清单里的路由必须真的被爬到。
//
// 这条通路原先被三道门一起封死了 —— sw.js 不在 <script src> 里、
// .js 后缀会被当静态资源滤掉、注册调用写在内联脚本而内联不走深挖。
// 三道门各自都合理, 叠在一起就是一整片看不见。
func TestServiceWorkerPrecacheIsCrawled(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script>
			if ('serviceWorker' in navigator) {
				navigator.serviceWorker.register('/sw.js');
			}
		</script></body></html>`)
	})
	// 打包工具生成的预缓存清单就长这样
	mux.HandleFunc("/sw.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `self.__precacheManifest = [
			{"url":"/app/dashboard","revision":"a1"},
			{"url":"/app/settings?tab=profile","revision":"b2"},
			{"url":"/app/report/export","revision":"c3"}
		];`)
	})
	for _, p := range []string{"/app/dashboard", "/app/settings", "/app/report/export"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>到了</body></html>")
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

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

	seen := strings.Join(c.Pages(), "\n")
	for _, p := range []string{"/app/dashboard", "/app/settings", "/app/report/export"} {
		if !strings.Contains(seen, p) {
			t.Errorf("预缓存清单里的 %s 没爬到", p)
		}
	}
	got := map[string]bool{}
	for _, p := range c.Points() {
		got[p.Name] = true
	}
	if !got["tab"] {
		t.Errorf("预缓存清单里带的参数没登记, 实际 %v", keysOfMap(got))
	}
}

// 预算要有上限, 而且不能跟深挖共用 —— 共用的话分包会把额度吃光。
func TestServiceWorkerBudgetIsSeparate(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://a.example.net/"}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	// 先把深挖额度耗光: 全局上限按主机份额分摊到若干个主机上取满, 再多要 5 个。
	total := deepBudgetFor(cfg.MaxRequests)
	for i := 0; i < total+5; i++ {
		c.takeDeep(fmt.Sprintf("https://h%d.example.net/chunk%d.js", i/deepHostShare, i))
	}
	if c.takeDeep("https://a.example.net/one-more.js") {
		t.Fatal("测试前提不成立: 深挖额度应当已经耗光")
	}
	if !c.takeSW("https://a.example.net/sw.js") {
		t.Error("深挖额度耗光之后 service worker 也拿不到名额了 —— 两份预算串了")
	}
	// 同一个地址只放行一次
	if c.takeSW("https://a.example.net/sw.js") {
		t.Error("同一个地址放行了两次")
	}
	for i := 0; i < maxServiceWorkers+3; i++ {
		c.takeSW(fmt.Sprintf("https://a.example.net/sw%d.js", i))
	}
	if c.takeSW("https://a.example.net/sw-last.js") {
		t.Error("超过上限还在放行")
	}
}
