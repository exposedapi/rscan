package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// fragRenderer 对任何页面都返回固定的一组渲染后链接。
type fragRenderer struct{ links []string }

func (r fragRenderer) Render(_ context.Context, _ string) (RenderResult, error) {
	return RenderResult{Links: r.links}, nil
}

// hitServer 记录每个路径被服务器收到的次数。
func hitServer(t *testing.T, body func(path string) string) (*httptest.Server, func() map[string]int) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, body(r.URL.Path))
	}))
	t.Cleanup(srv.Close)
	return srv, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		m := map[string]int{}
		for k, v := range hits {
			m[k] = v
		}
		return m
	}
}

func runWith(t *testing.T, srv *httptest.Server, r Renderer) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	c.Renderer = r
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

// 渲染器返回的 /p、/p#content、/p# 对服务器是同一个 GET, 只该抓一次;
// 前端路由风格的 #/route/a、#/route/b 仍保持原样 (服务器看到的路径虽相同,
// 它们在抓取队列里仍是互不相同的地址, 与改动前一致)。
func TestRenderedAnchorFragmentsFetchedOnce(t *testing.T) {
	srv, hits := hitServer(t, func(string) string { return "<html><body>x</body></html>" })
	b := srv.URL
	runWith(t, srv, fragRenderer{links: []string{b + "/p", b + "/p#content", b + "/p#"}})
	if n := hits()["/p"]; n != 1 {
		t.Errorf("/p 被抓了 %d 次, 锚点写法应折成同一页只抓 1 次", n)
	}
}

func TestDropPlainFragment(t *testing.T) {
	for in, want := range map[string]string{
		"http://h/p":          "http://h/p",
		"http://h/p#":         "http://h/p",
		"http://h/p#content":  "http://h/p",
		"http://h/p?a=1#x":    "http://h/p?a=1",
		"http://h/p#/route/a": "http://h/p#/route/a",
		"http://h/p#!/x":      "http://h/p#!/x",
		"http://h/p#?q=1":     "http://h/p#?q=1",
		"http://h/p?a=1#/r/b": "http://h/p?a=1#/r/b",
	} {
		if got := dropPlainFragment(in); got != want {
			t.Errorf("dropPlainFragment(%q) = %q, 想要 %q", in, got, want)
		}
	}
}

// 控制: 路由风格片段保留, 渲染链接里不同的普通路径照常抓取。
func TestRenderedRouteFragmentsKeptAndOtherLinksFetched(t *testing.T) {
	srv, hits := hitServer(t, func(string) string { return "<html><body>x</body></html>" })
	b := srv.URL
	runWith(t, srv, fragRenderer{links: []string{b + "/q#/route/a", b + "/q#/route/b", b + "/other#top"}})
	h := hits()
	if h["/other"] != 1 {
		t.Errorf("/other 应抓 1 次, 实际 %d", h["/other"])
	}
	if h["/q"] < 1 {
		t.Errorf("/q 应至少抓 1 次, 实际 %d", h["/q"])
	}
}

// .NET 风格无扩展名处理器: 六个驼峰名各是独立端点, 都该被抓到 (原来第 4 个起被折成 {tok})。
func TestCamelCaseHandlersAllFetched(t *testing.T) {
	names := []string{"ForgotPasswordConfirmation", "ResetPasswordConfirmation", "ConfirmEmailAddress",
		"ManageAccountSettings", "RegisterNewCustomer", "ChangePasswordSuccess"}
	srv, hits := hitServer(t, func(p string) string {
		if p == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for _, n := range names {
				fmt.Fprintf(&b, `<a href="/app/%s">x</a>`, n)
			}
			return b.String() + "</body></html>"
		}
		return "<html><body>leaf</body></html>"
	})
	runWith(t, srv, nil)
	h := hits()
	for _, n := range names {
		if h["/app/"+n] != 1 {
			t.Errorf("/app/%s 应抓 1 次, 实际 %d", n, h["/app/"+n])
		}
	}
}

func TestIsCamelWords(t *testing.T) {
	for s, want := range map[string]bool{
		"ForgotPasswordConfirmation": true, "ResetPassword": true, "AbcDef": true,
		"Abc": false, "abcDef": false, "ForgotPassword2": false, "Ab1Cde": false,
		"AbDef": false, "ABCdef": false, "": false, "Forgot_Password": false,
	} {
		if got := isCamelWords(s); got != want {
			t.Errorf("isCamelWords(%q) = %v, 想要 %v", s, got, want)
		}
	}
	// 含数字的驼峰名仍按随机令牌折叠。
	if !looksRandom("ForgotPassword2Confirmation") {
		t.Error("含数字的驼峰名应仍被折叠")
	}
}

// 守门: 一批随机样式的 ID (base62、混合数字、十六进制、大小写混排) 全部仍折成 {tok}/{hash}。
func TestRandomIDsStillFolded(t *testing.T) {
	ids := []string{}
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	seed := uint32(12345)
	next := func() uint32 { seed = seed*1664525 + 1013904223; return seed >> 8 }
	for i := 0; i < 100; i++ {
		n := 10 + int(next()%20)
		b := make([]byte, n)
		for k := range b {
			b[k] = alpha[int(next())%len(alpha)]
		}
		b[0] = 'A' + byte(next()%26) // 保证含大写
		b[1] = 'a' + byte(next()%26)
		b[2] = '0' + byte(next()%10) // 保证含数字
		ids = append(ids, string(b))
	}
	for _, s := range ids {
		got := digitsToPlaceholder("/c/" + s)
		if got != "/c/{tok}" && got != "/c/{hash}" {
			t.Errorf("随机样式 ID %q 被放行成 %q", s, got)
		}
	}
}
