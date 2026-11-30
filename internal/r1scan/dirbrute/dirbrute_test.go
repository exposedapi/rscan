package dirbrute

import (
	"testing"

	"github.com/r1s1226/rscan/internal/httpx"
)

func TestNormalizeBase(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"https://a.com", "https://a.com/", true},
		{"https://a.com/", "https://a.com/", true},
		{"https://a.com/app/", "https://a.com/app/", true},
		{"https://a.com/app", "https://a.com/app/", true},
		{"https://a.com/app/index.html", "https://a.com/app/", true},
		{"https://a.com/app/main.js", "https://a.com/app/", true},
		{"http://a.com:8080/x/y/z.php", "http://a.com:8080/x/y/", true},
		{"ftp://a.com/x", "", false},
		{"not a url", "", false},
	}
	for _, c := range cases {
		got, ok := normalizeBase(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("normalizeBase(%q) = (%q, %v), 期望 (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestJoinPathKeepsRawPath(t *testing.T) {
	// 原样拼接, 不做 url.JoinPath 那种归一化: 目标站点上真实存在的
	// 大小写、点段对服务端可能有意义, 归一化会把要试的地址改掉。
	got := joinPath("https://a.com/app/", "/Admin/Login")
	want := "https://a.com/app/Admin/Login"
	if got != want {
		t.Errorf("joinPath = %q, 期望 %q", got, want)
	}
}

func TestSoft404Match(t *testing.T) {
	s := newSoft404()
	// 手填一个标定结果, 不真发请求。
	cal := &httpx.Response{
		Status:      200,
		ContentType: "text/html",
		Body:        []byte("<html><title>Not Found</title><body>page not found</body></html>"),
	}
	s.probes = append(s.probes, fingerprintOf(cal))

	same := &httpx.Response{
		Status:      200,
		ContentType: "text/html",
		Body:        []byte("<html><title>Not Found</title><body>page not found</body></html>"),
	}
	if !s.match(same) {
		t.Error("同样的 catch-all 响应应当被判成软 404")
	}

	real := &httpx.Response{
		Status:      200,
		ContentType: "text/html",
		Body:        []byte("<html><title>后台管理</title><body>" + "很长很长的真实页面内容" + "</body></html>"),
	}
	if s.match(real) {
		t.Error("真实的页面不该被判成软 404")
	}
}

func TestSoft404IgnoresVolatileContent(t *testing.T) {
	// 归一化要吃掉时间戳和十六进制 ID, 否则同一个软 404 页面的两次响应
	// 哈希永远不同, 标定会失效。
	a := fingerprintOf(&httpx.Response{
		Status: 200, ContentType: "text/json",
		Body: []byte(`{"error":"not found","trace":"a1b2c3d4e5f6","ts":"2026-01-02T03:04:05"}`),
	})
	b := fingerprintOf(&httpx.Response{
		Status: 200, ContentType: "text/json",
		Body: []byte(`{"error":"not found","trace":"ffffffffffff","ts":"2026-09-09T09:09:09"}`),
	})
	if a.sum != b.sum {
		t.Errorf("抖动内容没有被归一化: %s vs %s", a.sum, b.sum)
	}
}

func TestClassifySoftRules(t *testing.T) {
	// 跳到首页的 catch-all 不算发现。
	if h := classify("https://a.com/admin", 1, &httpx.Response{
		Status: 302, Header: map[string][]string{"Location": {"/"}},
	}); h != nil {
		t.Errorf("回首页的跳转不该算发现, 得到 %+v", h)
	}
	// 跳到登录页算发现 —— 那是真实入口的强信号。
	if h := classify("https://a.com/admin", 1, &httpx.Response{
		Status: 302, Header: map[string][]string{"Location": {"/login?next=/admin"}},
	}); h == nil || h.Kind != "redirect" {
		t.Errorf("跳到登录页应当算发现, 得到 %+v", h)
	}
	// 403 说明这里有东西。
	if h := classify("https://a.com/admin", 1, &httpx.Response{Status: 403}); h == nil || h.Kind != "gated" {
		t.Errorf("403 应当算线索, 得到 %+v", h)
	}
	// 空 200 不算。
	if h := classify("https://a.com/x", 1, &httpx.Response{Status: 200, ContentType: "text/html", Body: []byte("hi")}); h != nil {
		t.Errorf("太短的 200 不该算发现, 得到 %+v", h)
	}
}

func TestMineFindsEndpoints(t *testing.T) {
	body := `<html><body>
	<a href="/a/b.html">x</a>
	<a href="https://other.com/evil">y</a>
	<script>var api="/api/v1/users?page=1&size=10";</script>
	<div data-url="/inner/page"></div>
	</body></html>`
	links, params := mine(&httpx.Response{URL: "https://a.com/dir/", Body: []byte(body)}, "https://a.com/dir/")
	found := map[string]bool{}
	for _, l := range links {
		found[l] = true
	}
	if !found["https://a.com/a/b.html"] {
		t.Errorf("相对链接没有解析对: %v", links)
	}
	if found["https://other.com/evil"] {
		t.Error("跨源地址不该被收进来")
	}
	if !found["https://a.com/inner/page"] {
		t.Error("data-url 里的地址没有被挖出来")
	}
	hasPage := false
	for _, p := range params {
		if p == "page" || p == "size" {
			hasPage = true
		}
	}
	if !hasPage {
		t.Errorf("查询参数没有被挖出来: %v", params)
	}
}

func TestSortHitsPrefersActionable(t *testing.T) {
	hits := []Hit{
		{URL: "https://a.com/x", Kind: "redirect"},
		{URL: "https://a.com/api/long/path", Kind: "json"},
		{URL: "https://a.com/admin", Kind: "page"},
		{URL: "https://a.com/", Kind: "directory"},
	}
	sortHits(hits)
	want := []string{"directory", "page", "json", "redirect"}
	for i, w := range want {
		if hits[i].Kind != w {
			t.Errorf("第 %d 个应当是 %s, 得到 %s", i, w, hits[i].Kind)
		}
	}
}
