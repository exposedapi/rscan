package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// data-* 里装地址的属性不止 dataURLAttr 那九个精确名字。
//
// 实测 24 个真实页面: gov.uk 的 data-source-url=/api/search/autocomplete.json、
// data-ga4-search-url=/search/all, 某零售站的 data-cmp-config-cart-url,
// 门户 一页十来种 data-*-url。这些是应用自己的接口, 页面上没有别处提到过。
// 这里按名字后缀补收, 但要防住埋点噪声: 门户 首页 data-nlog-target-url 有 116 个、
// data-ie-url 有 40 个, 几乎全是 <a href> 的埋点副本。

// 名字以 -url/-uri/-endpoint/-api/-href 收尾的 data-* 地址要收, 而且带参数的要保留参数。
func TestDataAttrNameSuffixLinks(t *testing.T) {
	names := []string{
		"data-search-url", "data-source-url", "data-autocomplete-url", "data-cmp-config-cart-url",
		"data-ga4-search-url", "data-ajax-url", "data-api-url", "data-load-url", "data-remote-endpoint",
		"data-uri", "data-api", "data-nav-href", "data-Search-Suggest-URL",
	}
	// 一个名字一个页面: 每页的名额只有 dataURLExtraCap 个, 放在一起会互相挤。
	for i, n := range names {
		body := fmt.Sprintf(`<html><body><div %s="/e/%s?p=1"></div></body></html>`, n, daName(i))
		want := "https://a.com/e/" + daName(i) + "?p=1"
		if links := linksOf(t, "https://a.com/", body); len(links) != 1 || links[0] != want {
			t.Errorf("%s 应当只收到 %s, 实际 %v", n, want, links)
		}
	}
}

// 不该收的: 框架属性、没有地址类后缀的名字、拼在一起的名字、模板占位符、JSON、纯文本、
// 静态资源、媒体标签。名字对了但值不像路径的也不收。
func TestDataAttrNameSuffixRejects(t *testing.T) {
	body := `<html><body>
<div data-controller="c" data-c-url-value="/r/stimulus?x=1"></div>
<div data-source="/r/plain-source?x=1"></div>
<div data-config='{"url":"/r/json-config?x=1"}'></div>
<div data-userinfourl="/r/userinfo?x=1" data-lightboxsrc="/r/lightbox?x=1"></div>
<div data-url-template="/r/url-template?x=1" data-urlish="/r/urlish?x=1"></div>
<button hx-get="/r/hx-get?x=1" hx-post="/r/hx-post">x</button>
<a ng-href="/r/ng-href?x=1" routerLink="/r/router">x</a>
<turbo-frame id="f" src="/r/turbo?x=1"></turbo-frame>
<div data-search-url="{q}" data-source-url="{{tpl}}" data-load-url="${id}"></div>
<div data-api-url="[{&quot;a&quot;:1}]" data-ajax-url="just some text" data-x-url="javascript:void(0)"></div>
<div data-logo-url="/r/logo.png" data-theme-url="/r/theme.css?v=3" data-pdf-url="/r/guide.pdf"></div>
<div data-id="12345" data-index="7" data-count-url="12345"></div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, l := range links {
		t.Errorf("不该收却收了: %s", l)
	}
}

// 精确名字的老白名单原样保留: 就地入账、不占额外名额、不受名额上限约束。
func TestDataAttrExactWhitelistStillWorks(t *testing.T) {
	names := []string{"href", "url", "src", "link", "target-url", "action", "endpoint", "path", "route"}
	var b strings.Builder
	b.WriteString("<html><body>")
	for i, n := range names {
		fmt.Fprintf(&b, `<div data-%s="/w/%d?q=1"></div>`, n, i)
	}
	// 比额外名额上限多得多的精确名字地址, 一条都不能少
	for i := 0; i < dataURLExtraCap*3; i++ {
		fmt.Fprintf(&b, `<div data-url="/w/many/%s"></div>`, daName(i))
	}
	b.WriteString("</body></html>")
	links := linksOf(t, "https://a.com/", b.String())
	for i, n := range names {
		want := fmt.Sprintf("https://a.com/w/%d?q=1", i)
		if !hasLink(links, want) {
			t.Errorf("data-%s 没收到 %s, 实际 %v", n, want, links)
		}
	}
	if len(links) != len(names)+dataURLExtraCap*3 {
		t.Errorf("精确名字的地址数量变了: 期望 %d, 实际 %d", len(names)+dataURLExtraCap*3, len(links))
	}
}

// 名额: 名字后缀认出来的地址每页最多新增 dataURLExtraCap 条, 按文档顺序先到先得,
// 而且一律排在其他来源的链接后面, 原有链接的相对顺序不受影响。
func TestDataAttrExtraCapAndOrder(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html><body><a href="/first">1</a>`)
	for i := 0; i < dataURLExtraCap*4; i++ {
		fmt.Fprintf(&b, `<div data-item-url="/x/n%s"></div>`, daName(i))
	}
	b.WriteString(`<a href="/last">2</a></body></html>`)
	links := linksOf(t, "https://a.com/", b.String())

	if len(links) != 2+dataURLExtraCap {
		t.Fatalf("应当是 2 条 a 链接加 %d 条额外地址, 实际 %d 条: %v", dataURLExtraCap, len(links), links)
	}
	if links[0] != "https://a.com/first" || links[1] != "https://a.com/last" {
		t.Errorf("原有链接的顺序被动到了: %v", links[:2])
	}
	for i := 0; i < dataURLExtraCap; i++ {
		want := "https://a.com/x/n" + daName(i)
		if links[2+i] != want {
			t.Errorf("第 %d 条额外地址应当是 %s, 实际 %s", i, want, links[2+i])
		}
	}
}

// 门户 式页面: 上百个埋点属性全是 <a href> 的副本, 属性可以在 a 之前也可以在之后,
// 一条新地址都不该多出来 —— 输出和去掉这些属性之后逐字一致。
func TestDataAttrTelemetryDuplicatesAddNothing(t *testing.T) {
	var with, without strings.Builder
	head, tail := "<html><body>", "</body></html>"
	with.WriteString(head)
	without.WriteString(head)
	for i := 0; i < 116; i++ {
		// 属性在前、a 在后的写法: 埋点属性先于 href 出现
		fmt.Fprintf(&with, `<div data-nlog-target-url="/post/%s?from=nlog"></div>`, daName(i))
	}
	for i := 0; i < 116; i++ {
		fmt.Fprintf(&with, `<a href="/post/%s?from=nlog" data-nlog-target-url="/post/%s?from=nlog">t</a>`, daName(i), daName(i))
		fmt.Fprintf(&without, `<a href="/post/%s?from=nlog">t</a>`, daName(i))
	}
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&with, `<span data-ie-url="/post/%s?from=nlog"></span>`, daName(i))
	}
	with.WriteString(tail)
	without.WriteString(tail)

	got := linksOf(t, "https://a.com/", with.String())
	want := linksOf(t, "https://a.com/", without.String())
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("埋点副本不该带来任何新地址: 多出 %d 条 (%d vs %d)", len(got)-len(want), len(got), len(want))
	}
}

// 埋点属性排在 <a> 前面也不该占名额: 名额只数"入账时页面上还没有的地址",
// 所以候选要等全页走完再统一处理。否则前面 dataURLExtraCap 个副本会把名额吃光,
// 排在后面的真端点就进不来。
func TestDataAttrDuplicatesOfLaterLinksDoNotUseCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < dataURLExtraCap*3; i++ {
		fmt.Fprintf(&b, `<div data-feed-url="/post/%s?from=nlog"></div>`, daName(i))
	}
	for i := 0; i < dataURLExtraCap*3; i++ {
		fmt.Fprintf(&b, `<a href="/post/%s?from=nlog">t</a>`, daName(i))
	}
	b.WriteString(`<div data-feed-endpoint="/api/only-here.json"></div></body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	if !hasLink(links, "https://a.com/api/only-here.json") {
		t.Errorf("排在埋点副本后面的真端点被挤掉了, 实际 %d 条: %v", len(links), links)
	}
	if len(links) != dataURLExtraCap*3+1 {
		t.Errorf("应当是 %d 条 a 链接加 1 个真端点, 实际 %d 条", dataURLExtraCap*3, len(links))
	}
}

// 去重按端点签名: 同一个端点的一堆取值只占一个名额, 页面上别处已经有的端点不占名额。
func TestDataAttrExtraDedupesByEndpoint(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html><body><a href="/search?q=hello">s</a>`)
	for i := 0; i < 10; i++ {
		// 和上面那条 a 是同一个端点, 只是参数值不同
		fmt.Fprintf(&b, `<div data-suggest-url="/search?q=v%d"></div>`, i)
	}
	for i := 0; i < 10; i++ {
		// 这一批彼此是同一个端点, 但页面上没有别的地方提过
		fmt.Fprintf(&b, `<div data-items-url="/share/pin?sm=s%d&where=w"></div>`, i)
	}
	b.WriteString(`<div data-feed-endpoint="/api/real.json"></div></body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	want := []string{
		"https://a.com/search?q=hello",
		"https://a.com/share/pin?sm=s0&where=w",
		"https://a.com/api/real.json",
	}
	if strings.Join(links, "\n") != strings.Join(want, "\n") {
		t.Errorf("按端点去重的结果不对\n实际: %q\n期望: %q", links, want)
	}
}

// daName 生成不含数字的三字母编号: 数字会被端点签名折成占位符, 测试要的是"不同端点"。
func daName(i int) string {
	return string([]rune{'a' + rune(i/676%26), 'a' + rune(i/26%26), 'a' + rune(i%26)})
}

// 候选再多也只入账 dataURLExtraCap 条, 几千个同类属性的页面不会撑大结果。
func TestDataAttrExtraStaysWithinCapOnHugePages(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < dataURLExtraScanCap*8; i++ {
		fmt.Fprintf(&b, `<div data-items-url="/big%s/x"></div>`, daName(i))
	}
	b.WriteString("</body></html>")
	links := linksOf(t, "https://a.com/", b.String())
	if len(links) != dataURLExtraCap {
		t.Errorf("候选再多也只入账 %d 条, 实际 %d 条", dataURLExtraCap, len(links))
	}
}

// 攒候选本身也有上限 (只为保护内存): 前 dataURLExtraScanCap 个候选之后的属性不再考虑。
// 这里让前面的候选全是别处已有的副本, 于是第 Cap 个位置上的真端点还能进来,
// 再往后一位就被丢掉 —— 上限是有意为之的, 改它要连这条测试一起改。
func TestDataAttrExtraScanCapBoundary(t *testing.T) {
	page := func(dups int) string {
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < dups; i++ {
			fmt.Fprintf(&b, `<a href="/dup%s">d</a>`, daName(i))
		}
		for i := 0; i < dups; i++ {
			fmt.Fprintf(&b, `<div data-list-url="/dup%s"></div>`, daName(i))
		}
		b.WriteString(`<div data-detail-url="/the-real-endpoint"></div></body></html>`)
		return b.String()
	}
	const real = "https://a.com/the-real-endpoint"
	if !hasLink(linksOf(t, "https://a.com/", page(dataURLExtraScanCap-1)), real) {
		t.Errorf("第 %d 个候选应当还能进来", dataURLExtraScanCap)
	}
	if hasLink(linksOf(t, "https://a.com/", page(dataURLExtraScanCap)), real) {
		t.Errorf("第 %d 个候选已经越过攒候选的上限, 不该进来", dataURLExtraScanCap+1)
	}
}

// 相对写法、协议相对写法、跨主机写法都要按页面地址正确解析。
func TestDataAttrExtraResolvesRelativeAndAbsolute(t *testing.T) {
	body := `<html><body>
<div data-list-url="./rel?x=1" data-items-url="../up?x=1" data-feed-url="//cdn.a.com/proto?x=1" data-api-url="https://other.example/abs?x=1"></div>
</body></html>`
	links := linksOf(t, "https://a.com/dir/page", body)
	for _, want := range []string{
		"https://a.com/dir/rel?x=1", "https://a.com/up?x=1",
		"https://cdn.a.com/proto?x=1", "https://other.example/abs?x=1",
	} {
		if !hasLink(links, want) {
			t.Errorf("没解析出 %s, 实际 %v", want, links)
		}
	}
}

// ---------- 端到端 ----------

// 爬虫真跑一遍: data-search-url 这类属性里的端点要被抓到, 参数要登记成注入点。
func TestCrawlerFollowsDataURLNameSuffix(t *testing.T) {
	var (
		mu   sync.Mutex
		hits []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>
<input data-search-url="/s/da-search?q_ds=1" name="q">
<div data-source-url="/api/da-source.json?term_ds=1"></div>
<div data-autocomplete-url="/s/da-auto?ac_ds=1"></div>
<div data-cmp-config-cart-url="/s/da-cart?cart_ds=1"></div>
<div data-c-url-value="/s/da-stimulus?st_ds=1"></div>
<div data-theme-url="/s/da-theme.css?v=3"></div>
<img data-image-url="/s/da-img?img_ds=1">
</body></html>`)
			return
		}
		fmt.Fprint(w, "<html><body>ok</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := crawlStaticFarm(t, srv)

	hit := func(p string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, h := range hits {
			if h == p || strings.HasPrefix(h, p+"?") {
				return true
			}
		}
		return false
	}
	for _, p := range []string{"/s/da-search", "/api/da-source.json", "/s/da-auto", "/s/da-cart"} {
		if !hit(p) {
			t.Errorf("data-*-url 里的端点 %s 没被抓到, 命中: %v", p, hits)
		}
	}
	for _, p := range []string{"/s/da-stimulus", "/s/da-theme.css", "/s/da-img"} {
		if hit(p) {
			t.Errorf("不该抓的 %s 被抓了", p)
		}
	}
	got := map[string]bool{}
	for _, pt := range c.Points() {
		if pt.Location == "query" {
			got[pt.Name] = true
		}
	}
	for _, name := range []string{"q_ds", "term_ds", "ac_ds", "cart_ds"} {
		if !got[name] {
			t.Errorf("参数 %s 没有登记成注入点", name)
		}
	}
	for _, name := range []string{"st_ds", "v", "img_ds"} {
		if got[name] {
			t.Errorf("不该登记的参数 %s 出现在注入点里", name)
		}
	}
}
