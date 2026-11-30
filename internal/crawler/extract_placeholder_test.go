package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// 没渲染的模板占位符: href="/item/{{id}}?q={{term}}"、href="${link}"、href="undefined"、href="[object Object]"。
// 解析出来是 /undefined 或 /item/%7B%7Bid%7D%7D, 请求出去只会拿到 404, 还会在垃圾路径上登记一堆路径注入点
// (实测 8 个: path:append / seg0..seg2 / query:q)。这些都不是地址。

func TestPlaceholderHrefsAreNotCrawled(t *testing.T) {
	body := `<html><body>
<a href="/item/{{id}}?q={{term}}">a</a>
<a href="${link}">b</a>
<a href="undefined">c</a>
<a href="[object Object]">d</a>
<a href="null">e</a>
<a href=" NaN ">f</a>
<a href="<%= url %>">g</a>
<a href="/x/%7B%7Bid%7D%7D">h</a>
<a href="/list?a=1&b={{b}}">i</a>
<a href="Undefined">j</a>
<div data-url="/data/{{id}}"></div>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/", body) {
		t.Errorf("占位符不是地址, 不该收: %s", l)
	}
}

// 对照: 长得像但是真地址的不受影响 (含有这些单词的路径、查询值、普通花括号)。
func TestPlaceholderFilterKeepsRealLinks(t *testing.T) {
	body := `<html><body>
<a href="/undefined-page">a</a>
<a href="/null/ok">b</a>
<a href="/a?x=undefined">c</a>
<a href="/nan.html">d</a>
<a href="/dollar$sign?x=1">e</a>
<a href="/brace?x={">f</a>
<a href="/obj?x=[object">g</a>
<a href="/lt?x=1%3C2">h</a>
</body></html>`
	links := linksOf(t, "https://ex.com/", body)
	want := []string{
		"https://ex.com/undefined-page", "https://ex.com/null/ok", "https://ex.com/a?x=undefined", "https://ex.com/nan.html",
		"https://ex.com/dollar$sign?x=1", "https://ex.com/brace?x={", "https://ex.com/obj?x=[object", "https://ex.com/lt?x=1%3C2",
	}
	for _, w := range want {
		if !hasLink(links, w) {
			t.Errorf("真地址被误伤: 缺少 %s, Links=%v", w, links)
		}
	}
}

// 过滤只在 Extract 的链接口径 (accept) 里, 不进共用的 resolve: 表单 action / 脚本 src 的行为不变。
func TestPlaceholderFilterDoesNotTouchResolve(t *testing.T) {
	base := mustURLC2(t, "https://ex.com/")
	if got := resolve(base, "undefined"); got != "https://ex.com/undefined" {
		t.Errorf("resolve 不该被占位符过滤改动: %q", got)
	}
	info := Extract(base, []byte(`<html><body><form action="/f/{{id}}" method=post><input name=q></form></body></html>`))
	if len(info.Forms) != 1 || !strings.Contains(info.Forms[0].Action, "/f/") {
		t.Errorf("表单 action 的口径不变: %+v", info.Forms)
	}
}

// 抓取层: 这些垃圾 href 一个请求都不该发。
func TestPlaceholderHrefsSendNoRequests(t *testing.T) {
	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body><a href="/tpl/{{id}}?q={{term}}">a</a><a href="undefined">b</a><a href="${x}">c</a><a href="[object Object]">d</a><a href="/real?x=1">e</a></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c := c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	for _, u := range uris {
		if strings.Contains(u, "tpl") || strings.Contains(u, "undefined") || strings.Contains(u, "%7B") || strings.Contains(u, "{") || strings.Contains(u, "object") {
			t.Errorf("占位符 href 不该发出请求: %s", u)
		}
	}
	for _, p := range c.Points() {
		if strings.Contains(p.Base.URL, "tpl") || strings.Contains(p.Base.URL, "undefined") {
			t.Errorf("垃圾路径上不该登记注入点: %s %s:%s", p.Base.URL, p.Location, p.Name)
		}
	}
	if !strings.Contains(strings.Join(uris, " "), "/real?x=1") {
		t.Errorf("真链接 /real?x=1 应当照常请求: %v", uris)
	}
}
