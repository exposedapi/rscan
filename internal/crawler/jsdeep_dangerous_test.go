package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 从脚本正文里派生出去的下载 (source map 引用、惰性分包地址) 也必须过破坏性端点闸门。
//
// 脚本本体的下载一直有 IsDangerous, 但 deepMine 取 sourceMappingURL 和分包时只过了
// InScope + takeDeep —— 一个指向 /logout 之类地址的 sourceMappingURL 就能让扫描器真的 GET 过去,
// 而带登录态扫描时那一下就把会话踢掉了。2026-10-09 审计发现, 当时已部署的代码里缺这一道。
func TestDeepMineSkipsDangerousDerivedURLs(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	note := func(p string) { mu.Lock(); hits[p]++; mu.Unlock() }

	mux := http.NewServeMux()
	// 入口脚本: sourceMappingURL 指向 /logout, 分包地址里也塞一个破坏性地址。
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		note("/app.js")
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var q = new URLSearchParams(location.search).get('deep_name');`+"\n"+
			`var chunks = {1:"/logout.chunk.js", 2:"/safe.chunk.js"};`+"\n"+
			`//# sourceMappingURL=/logout`+"\n")
	})
	for _, p := range []string{"/logout", "/logout.chunk.js", "/safe.chunk.js"} {
		p := p
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			note(p)
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var z = new URLSearchParams(location.search).get('from_`+p[1:4]+`');`)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		note("/")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/app.js"></script></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 1
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	// 前置确认: 闸门确实认得出这两个地址, 否则这条测试什么都没测。
	if !cfg.IsDangerous(srv.URL + "/logout") {
		t.Fatal("夹具前提不成立: /logout 没有被 IsDangerous 认出来")
	}
	if cfg.IsDangerous(srv.URL + "/safe.chunk.js") {
		t.Fatal("夹具前提不成立: /safe.chunk.js 不该被认成危险")
	}

	c := New(cfg, httpx.New(cfg))
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range []string{"/logout", "/logout.chunk.js"} {
		if hits[p] != 0 {
			t.Errorf("破坏性地址 %s 被取了 %d 次 —— 从脚本正文派生出去的下载也必须过 IsDangerous", p, hits[p])
		}
	}
	// 同时确认闸门没有收得过头: 良性分包照取, 收益不丢。
	if hits["/app.js"] == 0 {
		t.Error("入口脚本都没取到, 这条测试没有意义")
	}
}
