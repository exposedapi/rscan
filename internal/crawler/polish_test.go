package crawler

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// 自定义地址属性 (ajaxurl、loadurl、_src ……) 这一档是新收的来源。取值里带动作词的地址不收,
// 即使 IsDangerous 的 13 个英文关键词认不出 (clear2、close2、disable3 ……)。
func TestCustomURLAttrValuesWithVerbsAreNotCollected(t *testing.T) {
	body := `<html><body>
<div ajaxurl="/cart/clear2?x=1"></div>
<div loadurl="/account/close2?id=1"></div>
<iframe _src="/panel/disable3?id=1"></iframe>
<div _url="/panel/disable4?id=1"></div>
<div geturl="/ops/rm-all"></div>
<div ajaxurl="/api/search?q=1"></div>
<div loadurl="/items/list-more"></div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, bad := range []string{"/cart/clear2", "/account/close2", "/panel/disable3", "/panel/disable4", "/ops/rm-all"} {
		for _, l := range links {
			if strings.Contains(l, bad) {
				t.Errorf("取值里带动作词的自定义属性地址不该被收: %s", l)
			}
		}
	}
	// 对照: 无害的接口地址照常收。
	for _, want := range []string{"https://a.com/api/search?q=1", "https://a.com/items/list-more"} {
		if !hasLink(links, want) {
			t.Errorf("无害的自定义属性地址应当照常收: %s, 实际 %v", want, links)
		}
	}
}

func TestCustomValueHasVerbTable(t *testing.T) {
	for v, want := range map[string]bool{
		"/cart/clear2?x=1": true, "/account/close2": true, "/panel/disable3": true, "/a/b/delete": true,
		"/user/follow/9": true, "/ops/rm-all": true, "/clearCart": true, "/api/v1/del.do": true,
		"/api/search": false, "/items/list-more": false, "/page2": false, "/api/closematches": false,
		"/news/closed-captions": false, "/products?q=clear": false,
	} {
		if got := customValueHasVerb(v); got != want {
			t.Errorf("customValueHasVerb(%q) = %v, 想要 %v", v, got, want)
		}
	}
}

// 敌意页面: 深嵌套没闭合,后面跟几十万对互不相同的标签名。leaves 这张表以前不删键,
// 会随标签名种类线性变大 (和 open 表同样的问题)。
func TestFallbackLeavesMapIsCleanedUp(t *testing.T) {
	const distinct = 290000
	build := func(unique bool) []byte {
		var b strings.Builder
		b.WriteString("<html><body>")
		b.WriteString(strings.Repeat("<div>", 520)) // 超过 512 层: 走后备树;不闭合
		for i := 0; i < distinct; i++ {
			if unique {
				fmt.Fprintf(&b, "<t%06d>x</t%06d>", i, i)
			} else {
				b.WriteString("<tt>x</tt>")
			}
		}
		return []byte(b.String())
	}
	alloc := func(body []byte) uint64 {
		runtime.GC()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		doc, _ := parseBounded(body)
		_ = doc
		runtime.ReadMemStats(&m1)
		return m1.TotalAlloc - m0.TotalAlloc
	}
	same, uniq := alloc(build(false)), alloc(build(true))
	if uniq > same+6<<20 {
		t.Errorf("互不相同的标签名多分配了 %.1f MB (同名页面 %.1f MB, 不同名页面 %.1f MB), leaves 表的键没清",
			float64(uniq-same)/(1<<20), float64(same)/(1<<20), float64(uniq)/(1<<20))
	}
}

// 落地地址只把主机名转小写, 路径、查询、片段的大小写必须原样保留 —— 区分大小写的服务器
// (Linux 上的 /Page.aspx?ID=Abc) 靠这个才找得到页面。
func TestRedirectLandingFoldsOnlyTheHostCase(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/Page?Id=Abc", port), 302)
		case "/Page":
			fmt.Fprint(w, `<html><body><a href="/Other?X=Y">o</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	want := "http://localhost:" + port + "/Page?Id=Abc"
	found := false
	for _, p := range c.Pages() {
		if p == want {
			found = true
		}
		if strings.Contains(p, "LOCALHOST") || strings.Contains(p, "/page?id=abc") {
			t.Errorf("页面地址里的主机应当小写、路径和查询保持原样, 实际 %s", p)
		}
	}
	if !found {
		t.Errorf("落地页应当登记为 %s, 实际 %v", want, c.Pages())
	}
}
