package scanner

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 302 跳到带大写主机的落点 (IIS / NetBIOS 企业环境常见: http://INTRANET01/…), 页面里的链接都是小写主机。
//
// 落点页只在抓取入口折一次小写 (fetchPage 里的 landing), 页面清单和脚本线索的键 (jsParams 等) 用同一个写法;
// 不统一的话 BuildDOMTargets 会把落点页拆成两个目标 —— DOM 阶段多一次浏览器访问 (BASE 6 个目标, 修复前 7 个)。
func TestUpperCaseRedirectLandingIsOneDOMTarget(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/page?x=1", port), 302)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/page?x=1">self</a><a href="/other?q=1">o</a><a href="/home">h</a><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var p=new URLSearchParams(location.search); var a=p.get("minedname");`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/page?x=1">self</a></body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	cfg := config.Default()
	cfg.Targets = []string{"http://localhost:" + port + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := crawler.New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range c.Pages() {
		if strings.Contains(p, "LOCALHOST") {
			t.Errorf("页面清单里不该留着大写主机的写法: %s", p)
		}
	}
	targets := BuildDOMTargets(c.Pages(), c.Points(), c.ScriptParams(), nil)
	landing := 0
	for _, tg := range targets {
		t.Logf("DOM 目标 %s params=%v", tg.URL, tg.Params)
		if strings.Contains(tg.URL, "LOCALHOST") {
			t.Errorf("DOM 目标里不该有大写主机: %s", tg.URL)
		}
		if strings.HasSuffix(tg.URL, "/page?x=1") {
			landing++
		}
	}
	if landing != 1 {
		t.Errorf("落点页应当只有一个 DOM 目标, 实际 %d", landing)
	}
	if len(targets) != 6 {
		t.Errorf("DOM 目标数应为 6 (与 BASE 一致), 实际 %d", len(targets))
	}
	// 脚本线索的键同样是小写写法: 落点页挖出的参数 minedname 要落在那一个目标上
	found := false
	for _, tg := range targets {
		if strings.HasSuffix(tg.URL, "/page?x=1") {
			for _, p := range tg.Params {
				if p == "minedname" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Errorf("脚本线索 minedname 应当挂在落点页的目标上")
	}
}
