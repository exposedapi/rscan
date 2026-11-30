package dirbrute

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 一个受控的"软 404 站点": 除了登记过的路径, 其余一律返回同一个应用外壳。
//
// 页面的内容类型按登记时给的写法走 —— 这一点很要紧: 全设成 text/html 的话
// 分类逻辑就只在一条分支上跑, JSON 接口与文本文件那两条分支等于没测。
type softSite struct {
	mu    sync.Mutex
	hit   []string
	pages map[string]softPage
}

type softPage struct {
	body string
	ct   string
}

func htmlPage(body string) softPage {
	return softPage{body: body, ct: "text/html; charset=utf-8"}
}

func (s *softSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.hit = append(s.hit, r.URL.Path)
	s.mu.Unlock()
	if p, ok := s.pages[r.URL.Path]; ok {
		if p.ct != "" {
			w.Header().Set("Content-Type", p.ct)
		}
		_, _ = w.Write([]byte(p.body))
		return
	}
	// catch-all: 200 + 同一个外壳
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>示例站点</title></head><body><div id="app">加载中...</div></body></html>`))
}

func (s *softSite) probed(p string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hit {
		if h == p {
			return true
		}
	}
	return false
}

func (s *softSite) probedPaths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hit...)
}

func newTestClient(t *testing.T, raw string) (*config.Config, *httpx.Client) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{raw}
	cfg.MaxRequests = 100000
	cfg.RateLimit = 0
	cfg.Concurrency = 8
	cfg.EnableStored = false
	cfg.VerifyExec = false
	cfg.EnableDOM = false
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	return cfg, httpx.New(cfg)
}

func TestRunFindsHiddenPathsAndFiltersSoft404(t *testing.T) {
	site := &softSite{pages: map[string]softPage{
		"/r1-admin.html": htmlPage("<html><head><title>后台管理</title></head><body>" +
			strings.Repeat("后台入口页面内容 ", 30) + "</body></html>"),
		"/r1-api.json": {
			body: `{"page":1,"role":"admin","items":[{"id":1,"name":"a"}]}` + strings.Repeat(" ", 200),
			ct:   "application/json; charset=utf-8",
		},
		"/secrets.txt": {
			body: "DB_PASSWORD=xxxx\n" + strings.Repeat("config line content ", 30),
			ct:   "text/plain; charset=utf-8",
		},
	}}
	srv := httptest.NewServer(site)
	defer srv.Close()

	cfg, cli := newTestClient(t, srv.URL+"/")
	words := []string{"r1-admin.html", "r1-api.json", "secrets.txt", "definitely-not-there", "also-missing"}
	res := Run(context.Background(), cfg, cli, Options{
		Seeds:       []string{srv.URL + "/"},
		Words:       words,
		Budget:      200,
		Concurrency: 4,
		Depth:       1,
	}, nil)

	if res.Calibrated == 0 {
		t.Fatal("软 404 标定没有成功")
	}
	got := map[string]string{}
	for _, h := range res.Hits {
		got[strings.TrimPrefix(h.URL, srv.URL)] = h.Kind
	}
	for path, wantKind := range map[string]string{
		"/r1-admin.html": "page",
		"/r1-api.json":   "json",
		"/secrets.txt":   "text",
	} {
		if got[path] != wantKind {
			t.Errorf("没有发现 %s (期望 %s), 实际命中: %v", path, wantKind, got)
		}
	}
	for _, path := range []string{"/definitely-not-there", "/also-missing"} {
		if _, ok := got[path]; ok {
			t.Errorf("软 404 地址 %s 不该被算成发现", path)
		}
	}
	if res.Soft404 == 0 {
		t.Error("应当有响应被软 404 规则滤掉")
	}
	if res.Probed == 0 {
		t.Error("一个请求都没发出去")
	}
}

func TestRunRecursesIntoConfirmedDirectories(t *testing.T) {
	site := &softSite{pages: map[string]softPage{
		"/app/": htmlPage("<html><head><title>应用</title></head><body>" +
			strings.Repeat("应用首页内容 ", 40) + "</body></html>"),
		"/app/hidden.html": htmlPage("<html><head><title>隐藏页</title></head><body>" +
			strings.Repeat("隐藏页面内容 ", 40) + "</body></html>"),
	}}
	srv := httptest.NewServer(site)
	defer srv.Close()

	cfg, cli := newTestClient(t, srv.URL+"/")
	// 词表里只放 app/ 与一个真正在第二层的词 —— 其余全靠递归展开。
	res := Run(context.Background(), cfg, cli, Options{
		Seeds:       []string{srv.URL + "/"},
		Words:       []string{"app/", "hidden.html"},
		Budget:      500,
		Concurrency: 4,
		Depth:       2,
	}, nil)

	found := map[string]bool{}
	for _, h := range res.Hits {
		found[h.URL] = true
	}
	if !found[srv.URL+"/app/"] {
		t.Errorf("第一层没发现 /app/, 命中: %v", found)
	}
	if !found[srv.URL+"/app/hidden.html"] {
		t.Errorf("没有递归展开到 /app/hidden.html, 命中: %v", found)
	}
}

func TestRunRespectsBudget(t *testing.T) {
	site := &softSite{pages: map[string]softPage{}}
	srv := httptest.NewServer(site)
	defer srv.Close()

	cfg, cli := newTestClient(t, srv.URL+"/")
	words := make([]string, 200)
	for i := range words {
		words[i] = "path-" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	res := Run(context.Background(), cfg, cli, Options{
		Seeds:       []string{srv.URL + "/"},
		Words:       words,
		Budget:      40,
		Concurrency: 4,
		Depth:       1,
	}, nil)
	if !res.BudgetHit {
		t.Error("预算用尽时应当标记 BudgetHit")
	}
	if res.Probed > 60 {
		t.Errorf("发出的请求数 (%d) 明显超出预算 (40+标定)", res.Probed)
	}
}

func TestRunExtProbeOnlyInFirstLayer(t *testing.T) {
	site := &softSite{pages: map[string]softPage{
		"/config.php.bak": {
			body: "<?php $db='x'; echo 1; ?>\n" + strings.Repeat("source code line\n", 20),
			ct:   "text/plain; charset=utf-8",
		},
	}}
	srv := httptest.NewServer(site)
	defer srv.Close()

	cfg, cli := newTestClient(t, srv.URL+"/")
	res := Run(context.Background(), cfg, cli, Options{
		Seeds:       []string{srv.URL + "/"},
		Words:       []string{"config.php"},
		Budget:      200,
		Concurrency: 2,
		Depth:       1,
		Exts:        []string{".bak"},
	}, nil)
	found := false
	for _, h := range res.Hits {
		if strings.HasSuffix(h.URL, "/config.php.bak") {
			found = true
		}
	}
	if !found {
		t.Errorf("扩展名补测没有命中备份文件, 试过的路径: %v, 命中: %+v",
			site.probedPaths(), res.Hits)
	}
}

func TestRunStopsAtOutOfScopeSeeds(t *testing.T) {
	site := &softSite{pages: map[string]softPage{
		"/a.html": htmlPage("<html><head><title>x</title></head><body>" + strings.Repeat("y", 300) + "</body></html>"),
	}}
	srv := httptest.NewServer(site)
	defer srv.Close()

	cfg, cli := newTestClient(t, "http://example.com/")
	// 种子在作用域外: 即便给了也不该发请求。
	res := Run(context.Background(), cfg, cli, Options{
		Seeds: []string{srv.URL + "/"},
		Words: []string{"a.html"},
	}, nil)
	if res.Probed != 0 {
		t.Errorf("作用域外的种子不该发出请求, 实际发了 %d 个", res.Probed)
	}
}

func TestRunCalibrationCatchesUniformCatchAll(t *testing.T) {
	// 一个对任意路径都返回"同一个 200 空壳"的站点: 一个词都不该被采纳。
	site := &softSite{pages: map[string]softPage{}}
	srv := httptest.NewServer(site)
	defer srv.Close()

	cfg, cli := newTestClient(t, srv.URL+"/")
	words := []string{"admin", "api", "backup.zip", ".env", "debug.php"}
	res := Run(context.Background(), cfg, cli, Options{
		Seeds:       []string{srv.URL + "/"},
		Words:       words,
		Budget:      200,
		Concurrency: 3,
		Depth:       1,
	}, nil)
	if len(res.Hits) != 0 {
		t.Errorf("catch-all 站点上不该报出任何发现, 实际: %+v", res.Hits)
	}
	if res.Soft404 == 0 {
		t.Error("catch-all 的响应应当被软 404 规则记数")
	}
}

func TestRunFindsGatedEntry(t *testing.T) {
	// 403 说明"这里有东西", 是给人接着测的入口线索。
	site := &softSite{pages: map[string]softPage{}}
	srv := httptest.NewServer(site)
	defer srv.Close()

	cfg, cli := newTestClient(t, srv.URL+"/")
	// 用一个自定义 handler 包一层, 让 /admin 返回 403。
	srv403 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(403)
			_, _ = w.Write([]byte("<html><head><title>Forbidden</title></head><body><h1>403</h1></body></html>"))
			return
		}
		site.ServeHTTP(w, r)
	}))
	defer srv403.Close()

	cfg2, cli2 := newTestClient(t, srv403.URL+"/")
	_ = cfg
	_ = cli
	res := Run(context.Background(), cfg2, cli2, Options{
		Seeds:       []string{srv403.URL + "/"},
		Words:       []string{"admin"},
		Budget:      100,
		Concurrency: 2,
		Depth:       1,
	}, nil)
	found := false
	for _, h := range res.Hits {
		if strings.HasSuffix(h.URL, "/admin") && h.Kind == "gated" {
			found = true
		}
	}
	if !found {
		t.Errorf("403 的路径应当被记成 gated 线索, 命中: %+v", res.Hits)
	}
}
