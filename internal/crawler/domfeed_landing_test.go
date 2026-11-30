package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 并行 DOM 的完成页面登记必须和 c.pages / jsParams 用同一个键 (折过小写的 landing),
// 不能用 resp.URL。
//
// 为什么要专门守这一条: 跳转落点的主机名带大写在企业环境里很常见 (IIS / NetBIOS,
// 302 到 http://INTRANET01/…)。发出去的地址都过了 normalizeURL (主机名已小写),
// 但**重定向落点**是 HTTP 客户端给的最终地址, 不归一 —— 这是大写唯一的来源。
// 键不统一的后果完全是静默的:
//   - jsParams 按 landing (小写) 存, 而 DonePage.URL 带大写 ⇒ 提前阶段按大写键查不到
//     这一页挖出的参数名, 真名字全丢, 只剩全站兜底名字;
//   - 抓取结束后的 BuildDOMTargets 按 c.pages (小写) 建目标 ⇒ 同一页会被当成两个目标,
//     收尾阶段把它当成"没有账"的新页面重测一遍 (白跑一轮浏览器)。
//
// 访问序列、发现数、拦截计数三样都看不出差别, 所以只能靠这条测试。
// 把 noteDonePage 的键改回 resp.URL, 这个测试必须变红。
func TestDOMFeedKeysUseLoweredLanding(t *testing.T) {
	mux := http.NewServeMux()
	var port string
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var x = getParameterByName('land_name'); document.title = x;`)
	})
	// 落点页: 带脚本, 所以会写 jsParams —— 键比对才有东西可比。
	mux.HandleFunc("/landing", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/app.js"></script><a href="/landing?q=1">x</a></body></html>`)
	})
	// 跳转页: Location 的主机名刻意带大写, 模拟 IIS/NetBIOS 环境里的 302。
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://LOCALHOST:"+port+"/landing", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/go">go</a></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port = u.Port()

	// httptest 只监听 127.0.0.1; 这台机器上 localhost 不一定解析到它。
	// 够不着就跳过, 而不是让测试在"根本没抓到落点页"的情况下假绿。
	probe, perr := http.Get("http://localhost:" + port + "/landing")
	if perr != nil {
		t.Skipf("localhost 够不着 httptest 监听地址, 跳过: %v", perr)
	}
	probe.Body.Close()

	cfg := config.Default()
	cfg.Targets = []string{"http://localhost:" + port + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	c.EnableDOMFeed()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}

	_, pages, _, _ := c.DOMFeedSince(0, 0)
	if len(pages) == 0 {
		t.Fatal("一个完成页面都没登记, 测试没有意义")
	}
	crawled := map[string]bool{}
	for _, p := range c.Pages() {
		crawled[stripFragmentURL(p)] = true
	}
	scriptParams := c.ScriptParams()

	// 先确认这一轮真的抓到了那个跳转落点 (否则下面的断言在任何实现下都会过)。
	var sawLanding bool
	for _, dp := range pages {
		if strings.HasSuffix(strings.ToLower(dp.URL), "/landing") {
			sawLanding = true
			break
		}
	}
	if !sawLanding {
		t.Fatalf("没有抓到跳转落点 /landing, 这次没覆盖到大写主机那条路径; 已登记: %v", doneURLs(pages))
	}

	for _, dp := range pages {
		pu, perr := url.Parse(dp.URL)
		if perr != nil {
			t.Errorf("登记的地址解析不了: %s", dp.URL)
			continue
		}
		if strings.ToLower(pu.Host) != pu.Host {
			t.Errorf("DonePage.URL 的主机名带大写 (应当用折过小写的 landing): %s", dp.URL)
		}
		// 登记的键必须就是抓取清单里的那个键, 否则 BuildDOMTargets 会把同一页拆成两个目标。
		if !crawled[dp.URL] {
			t.Errorf("DonePage.URL 不在 Pages() 里, 键不统一: %s (Pages: %v)", dp.URL, c.Pages())
		}
		// 这一页挖出过参数名的话, 必须能用同一个键查到 (提前阶段就是这么查的)。
		if len(dp.Mined) > 0 {
			if _, ok := scriptParams[dp.URL]; !ok {
				t.Errorf("用 DonePage.URL 查不到 ScriptParams, 键不统一: %s", dp.URL)
			}
		}
	}
}

func doneURLs(pages []DonePage) []string {
	out := make([]string, 0, len(pages))
	for _, p := range pages {
		out = append(out, p.URL)
	}
	return out
}
