package verify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// 真浏览器测试 (短模式跳过, 只在加锁的单独运行里跑): 后台访问开在独立上下文里, 但抓取渲染 (默认上下文)
// 积攒的 cookie 会被单向增量复制进来, 反方向不会; 观察者拿到的是后台上下文里这个地址可见的 cookie 名。

type cookieSite struct {
	srv *httptest.Server
	mu  sync.Mutex
	hdr []string
}

func newCookieSite(t *testing.T) *cookieSite {
	t.Helper()
	s := &cookieSite{}
	mux := http.NewServeMux()
	set := func(name, cookie string) {
		mux.HandleFunc(name, func(w http.ResponseWriter, r *http.Request) {
			for _, c := range strings.Split(cookie, "|") {
				w.Header().Add("Set-Cookie", c)
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>set</body></html>")
		})
	}
	set("/set", "sid=1; Path=/|hid=h1; Path=/; HttpOnly")
	set("/setlate", "late=1; Path=/")
	set("/setbg", "bgonly=1; Path=/")
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hdr = append(s.hdr, r.Header.Get("Cookie"))
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>t</title></head><body><script>document.title = "ck=" + document.cookie;</script></body></html>`)
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *cookieSite) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hdr) == 0 {
		return ""
	}
	return s.hdr[len(s.hdr)-1]
}

func TestBackgroundVisitGetsCrawlCookiesOneWay(t *testing.T) {
	if testing.Short() {
		t.Skip("需要启动 Chrome, 跳过短模式")
	}
	b, _, _ := newBrowser(t)
	site := newCookieSite(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bg := WithBackground(ctx)
	page := site.srv.URL + "/page"

	// 抓取渲染 (默认上下文) 种下 cookie
	if _, err := b.Visit(ctx, site.srv.URL+"/set", ""); err != nil {
		t.Fatal(err)
	}

	// 后台访问: 带着 sid 和 HttpOnly 的 hid; 观察者报告了它们
	obs := NewBGObserver()
	res, err := b.Visit(WithBGObserver(bg, obs), page, "")
	if err != nil {
		t.Fatalf("后台访问失败: %v", err)
	}
	if !strings.Contains(res.Title, "sid=1") || strings.Contains(res.Title, "hid") {
		t.Errorf("页面脚本应当看到 sid、看不到 HttpOnly 的 hid: %q", res.Title)
	}
	if h := site.last(); !strings.Contains(h, "sid=1") || !strings.Contains(h, "hid=h1") {
		t.Errorf("服务端应当在后台访问的请求里看到两个 cookie: %q", h)
	}
	names, ok := obs.Cookies()
	if !ok || !containsStr(names, "sid") || !containsStr(names, "hid") {
		t.Errorf("观察者应当拿到 sid / hid: %v %v", names, ok)
	}

	// 之后默认上下文又多了 late: 过了节流间隔的下一次后台访问带上它
	if _, err := b.Visit(ctx, site.srv.URL+"/setlate", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(cookieSyncEvery + 300*time.Millisecond)
	obs2 := NewBGObserver()
	if _, err := b.Visit(WithBGObserver(bg, obs2), page, ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := obs2.Cookies(); !containsStr(n, "late") {
		t.Errorf("新增的 cookie 应当被同步进来: %v", n)
	}
	if !strings.Contains(site.last(), "late=1") {
		t.Errorf("服务端应当看到 late: %q", site.last())
	}

	// 反方向不复制: 后台访问自己拿到的 cookie 不会出现在默认上下文
	if _, err := b.Visit(bg, site.srv.URL+"/setbg", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Visit(ctx, page, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(site.last(), "bgonly") {
		t.Errorf("默认上下文不该看到后台访问种的 cookie: %q", site.last())
	}
	def, err := b.DefaultCookieNames(ctx, page)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sid", "hid", "late"} {
		if !containsStr(def, want) {
			t.Errorf("默认上下文的 cookie 名里应当有 %s: %v", want, def)
		}
	}
	if containsStr(def, "bgonly") {
		t.Errorf("默认上下文不该有 bgonly: %v", def)
	}
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
