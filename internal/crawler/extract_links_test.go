package crawler

import (
	"net/url"
	"strings"
	"testing"
)

func linksOf(t *testing.T, base, body string) []string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	return Extract(u, []byte(body)).Links
}

func hasLink(links []string, want string) bool {
	for _, l := range links {
		if l == want {
			return true
		}
	}
	return false
}

// hreflang 指向的往往是一整套独立应用, 不能漏。
//
// 实测 某零售站 首页挂着 85 条 hreflang, 指向四十多个区域子域
// (ae/ar/au/eu/tn/ma/il...), 每个都是完整的站点。
// 区域站的版本常常不一致, 落后一个补丁就是机会。
// 而扫描器原来完全不看 <link>, 这些一条都进不来。
func TestHreflangLinksAreExtracted(t *testing.T) {
	body := `<html><head>
<link rel="alternate" hreflang="en-AE" href="https://ae.example.com/" />
<link rel="alternate" hreflang="es-AR" href="https://ar.example.com/" />
<link rel="canonical" href="/canonical-page" />
<link rel="next" href="/page/2" />
</head><body>没有任何 a 标签</body></html>`
	links := linksOf(t, "https://www.example.com/", body)
	for _, want := range []string{
		"https://ae.example.com/", "https://ar.example.com/",
		"https://www.example.com/canonical-page", "https://www.example.com/page/2",
	} {
		if !hasLink(links, want) {
			t.Errorf("没抓到 %s, 实际 %v", want, links)
		}
	}
}

// base 标签会改变整页相对链接的解析基准。
//
// 漏掉它不是少几条链接, 而是整页的相对链接全部算错位置 ——
// 算出来的地址看着像模像样, 实际指向不存在的页面, 比不抓还糟。
func TestBaseHrefChangesResolution(t *testing.T) {
	body := `<html><head><base href="https://cdn.example.com/app/"></head>
<body><a href="page.html">x</a></body></html>`
	links := linksOf(t, "https://www.example.com/deep/path/", body)
	if !hasLink(links, "https://cdn.example.com/app/page.html") {
		t.Errorf("相对链接应当按 base 解析, 实际 %v", links)
	}
	if hasLink(links, "https://www.example.com/deep/path/page.html") {
		t.Error("按页面地址解析是错的 —— base 标签就是用来改这个的")
	}
}

// meta refresh 的跳转目标要跟。
//
// 前端做的跳转在服务端日志里看不到, 爬虫不跟就整条路断掉。
func TestMetaRefreshTargetIsFollowed(t *testing.T) {
	for _, c := range []string{
		`<meta http-equiv="refresh" content="0;url=/landing">`,
		`<meta http-equiv="REFRESH" content="3; URL='/landing'">`,
		`<meta http-equiv="refresh" content="0;URL=/landing">`,
	} {
		links := linksOf(t, "https://a.com/", "<html><head>"+c+"</head></html>")
		if !hasLink(links, "https://a.com/landing") {
			t.Errorf("没跟上跳转目标: %s -> %v", c, links)
		}
	}
}

// data-* 里的地址要收, 但只收明确装地址的那几个名字。
//
// 页面上 data-id、data-index 这类到处都是, 全收会把抓取队列灌满垃圾,
// 真正的链接反而挤不进去。
func TestDataAttributeLinks(t *testing.T) {
	body := `<html><body>
<div data-href="/from-href">a</div>
<div data-url="/from-url">b</div>
<div data-route="/from-route">c</div>
<div data-id="12345">不该收</div>
<div data-index="7">不该收</div>
<div data-url="{{tplVar}}">模板占位符不该收</div>
<div data-url='[{"a":1}]'>JSON 不该收</div>
<div data-url="just some text">纯文本不该收</div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{"https://a.com/from-href", "https://a.com/from-url", "https://a.com/from-route"} {
		if !hasLink(links, want) {
			t.Errorf("没抓到 %s, 实际 %v", want, links)
		}
	}
	for _, bad := range []string{"12345", "tplVar", "just some text"} {
		for _, l := range links {
			if strings.Contains(l, bad) {
				t.Errorf("不该收 %q, 却抓到了 %s", bad, l)
			}
		}
	}
}

// object 和 embed 的地址也要收。
func TestObjectAndEmbedLinks(t *testing.T) {
	body := `<html><body><object data="/o.htm"></object><embed src="/e.htm"></body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{"https://a.com/o.htm", "https://a.com/e.htm"} {
		if !hasLink(links, want) {
			t.Errorf("没抓到 %s, 实际 %v", want, links)
		}
	}
}

// 原有的四种来源不能因为这次扩充而退化。
func TestExistingSourcesStillWork(t *testing.T) {
	body := `<html><body>
<a href="/from-a">a</a>
<area href="/from-area">
<iframe src="/from-iframe"></iframe>
<form action="/from-form"><input name=q></form>
</body></html>`
	info := Extract(mustURL(t, "https://a.com/"), []byte(body))
	for _, want := range []string{"https://a.com/from-a", "https://a.com/from-area", "https://a.com/from-iframe"} {
		if !hasLink(info.Links, want) {
			t.Errorf("没抓到 %s, 实际 %v", want, info.Links)
		}
	}
	if len(info.Forms) != 1 {
		t.Errorf("表单应当仍被解析, 实际 %d 个", len(info.Forms))
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
