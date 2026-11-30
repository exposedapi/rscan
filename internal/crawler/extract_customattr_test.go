package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// 不带 data- 前缀的自定义地址属性。
//
// 实测某门户首页: div@requesturl 挂在 49 个广告位上 (一个端点签名 ads.example.com/q?app=…), iframe/script@_src 是
// g.example.com/r?…、/jr?…, body@aria-url 是无障碍版页面 (另有 58 个 @_url 是 .js 静态数据源, 一个 logourl 指向 .jpg)。
// 前缀规则 data-*-url 只管 data- 开头的名字, 这批一个都没读到。
// 这一档是改动之前没有的一类请求, 所以闸比 data-* 那一档只严不松:
// 名字过允许名单 + 动作 / 资源词黑名单, 取值不是静态文件, 媒体标签排除, 和 data-* 共用 dataURLExtraCap 名额。
//
// 复审之后的收紧: 该门户的 requesturl 不再读 —— request 这个词在别的站点上常常是动作端点 (/cart/clear、/user/follow/9),
// 名字闸里不能有它; 光秃秃的 url= / uri= 也不收。下面用 ajaxurl / lazy-src / aria-url 这些只读词代表"合法写法",
// TestCustomURLAttributeRequestStemAndBareURLRejected 单独守住被拿掉的两样。

func TestCustomURLAttributeWithoutDataPrefix(t *testing.T) {
	body := `<html><body aria-url="/a11y/index_a11y.html">
<div ajaxurl="/ads/q?app=1&c=2"></div>
<iframe _src="/lazy/f?x=1"></iframe>
<script _src="/ads/jr?site=1"></script>
<div ajaxUrl="/ads/mixedcase?k=1"></div>
</body></html>`
	links := linksOf(t, "https://ex.com/", body)
	for _, want := range []string{
		"https://ex.com/a11y/index_a11y.html", "https://ex.com/ads/q?app=1&c=2", "https://ex.com/lazy/f?x=1",
		"https://ex.com/ads/jr?site=1", "https://ex.com/ads/mixedcase?k=1",
	} {
		if !hasLink(links, want) {
			t.Errorf("缺少 %s, Links=%v", want, links)
		}
	}
}

// 不该收的: 名字自己说了是动作 / 资源, 或者不认识的名字; 框架属性; 标准属性; 取值是静态文件 / 模板 / 不像路径; 媒体标签。
func TestCustomURLAttributeRejects(t *testing.T) {
	body := `<html><body>
<div deleteurl="/r/delete-it?x=1"></div>
<div logouturl="/r/logout-it?x=1"></div>
<div logourl="/r/logo-q?x=1"></div>
<div _logourl="/r/logo2-q?x=1"></div>
<div removeurl="/r/remove-it?x=1"></div>
<div refundurl="/r/refund-it?x=1"></div>
<div buyurl="/r/buy-it?x=1"></div>
<div poweroffurl="/r/poweroff-it?x=1"></div>
<div order-url="/r/order-it?x=1"></div>
<div pay_url="/r/pay-it?x=1"></div>
<div _url="/feed/news.js"></div>
<div requesturl="/r/static.png"></div>
<img logourl="/r/img-q?b=1">
<img requesturl="/r/img-request?b=1" _src="/r/img-lazy?b=1">
<div :src="/r/vue-bind?x=1" @url="/r/at?x=1" v-bind.url="/r/vbind?x=1" [src]="/r/ng?x=1" (url)="/r/ev?x=1" *url="/r/star?x=1"></div>
<div requesturl="{{tpl}}" _src="${id}" aria-url="javascript:void(0)" lazy-src="just text"></div>
<div data-requesturl="/r/dataprefixed?x=1" urlx="/r/urlx?x=1" src2="/r/src2?x=1"></div>
<div onclickurl="/r/onclickurl?x=1" manifesturl_="/r/trailing-underscore?x=1"></div>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/", body) {
		t.Errorf("不该收却收了: %s", l)
	}
}

// 与允许名单同口径: 去掉后缀之后的名字里每个词都得认得, 一个陌生词整条跳过。
// 对照: 认得的词 (lazy / ajax / search …) 和空名字 (_src) 照收。
func TestCustomURLAttributeNameGate(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"ajaxurl", true}, {"ajaxUrl", true}, {"_src", true}, {"_url", true}, {"-src", true}, {"aria-url", true},
		{"lazy-src", true}, {"lazy_src", true}, {"ajax-url", true}, {"search_url", true}, {"ga4-search-url", true},
		{"feedurl", true}, {"newsfeedurl", false}, // 去掉后缀剩下的是一个整词, 且在允许名单里才收: newsfeed 不是名单里的词
		{"deleteurl", false}, {"logouturl", false}, {"logourl", false}, {"refundurl", false}, {"buyurl", false},
		{"poweroffurl", false}, {"order-url", false}, {"pay_url", false}, {"unknown-url", false}, {"img_src", false},
		{"data-search-url", false}, {"data-src", false}, {"src", false}, {"href", false}, {"action", false}, {"poster", false},
		{"onload", false}, {"id", false}, {"class", false}, {"style", false}, {"", false},
		// 复审收紧: request 词干和光秃秃的 url / uri 不收
		{"requesturl", false}, {"requestUrl", false}, {"request-url", false}, {"request_url", false}, {"url", false}, {"uri", false},
		{"URL", false}, {"Uri", false},
	}
	for _, c := range cases {
		if got := customURLAttr(c.name); got != c.want {
			t.Errorf("customURLAttr(%q) = %v, 期望 %v", c.name, got, c.want)
		}
	}
}

// 名额: 自定义属性和 data-* 共用 dataURLExtraCap 个新端点, 没有新的每页上限。
func TestCustomURLAttributeSharesTheExtraCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, `<div ajaxurl="/ad/e%s?p=1"></div>`, daName(i))
	}
	b.WriteString("</body></html>")
	if n := len(linksOf(t, "https://ex.com/", b.String())); n != dataURLExtraCap {
		t.Errorf("20 个不同端点的自定义属性应当只收 %d 条 (共用名额), 实际 %d", dataURLExtraCap, n)
	}

	// 同一个端点的 20 个实例 (广告位): 只算 1 个新端点
	b.Reset()
	b.WriteString("<html><body>")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, `<div ajaxurl="/ad/q?slot=%d"></div>`, i)
	}
	b.WriteString("</body></html>")
	if links := linksOf(t, "https://ex.com/", b.String()); len(links) != 1 {
		t.Errorf("同一端点的 20 个实例应当只收 1 条, 实际 %d: %v", len(links), links)
	}
}

// data-* 先用名额: 自定义属性排在文档前面也不能把原来能入账的 data-* 地址挤出去 (不能负优化);
// 自定义属性只补剩下的名额。
func TestCustomURLAttributeNeverDisplacesDataAttrs(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 20; i++ { // 文档里排在前面
		fmt.Fprintf(&b, `<div ajaxurl="/ad/c%s?p=1"></div>`, daName(i))
	}
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, `<div data-search-url="/dat/d%s?p=1"></div>`, daName(i))
	}
	b.WriteString("</body></html>")
	links := linksOf(t, "https://ex.com/", b.String())
	for i := 0; i < 5; i++ {
		if want := "https://ex.com/dat/d" + daName(i) + "?p=1"; !hasLink(links, want) {
			t.Errorf("data-* 地址 %s 被自定义属性挤掉了", want)
		}
	}
	if len(links) != dataURLExtraCap {
		t.Errorf("总数应当恰好用满名额 %d, 实际 %d", dataURLExtraCap, len(links))
	}

	// 8 个 data-* 把名额用满: 自定义属性一条也进不来, 结果和没有自定义属性时完全一样
	b.Reset()
	b.WriteString("<html><body>")
	for i := 0; i < dataURLExtraCap; i++ {
		fmt.Fprintf(&b, `<div data-search-url="/dat/e%s?p=1"></div>`, daName(i))
	}
	with := b.String() + `<div ajaxurl="/ad/never?p=1"></div></body></html>`
	without := b.String() + `</body></html>`
	if a, c := linksOf(t, "https://ex.com/", with), linksOf(t, "https://ex.com/", without); strings.Join(a, " ") != strings.Join(c, " ") {
		t.Errorf("名额已被 data-* 用满时自定义属性不该改变结果:\n有: %v\n无: %v", a, c)
	}
}

// 自定义属性的取值也要过 collect 同一套闸 (作用域、IsDangerous): 这里只验证提取层不绕过 inertAssetPath 之类的现有过滤,
// 页面上别处已经有的地址不重复登记。
func TestCustomURLAttributeDedupesAgainstPageLinks(t *testing.T) {
	body := `<html><body><a href="/ads/q?app=1">x</a><div ajaxurl="/ads/q?app=2"></div><div ajaxurl="/ads/other?app=1"></div></body></html>`
	links := linksOf(t, "https://ex.com/", body)
	if len(links) != 2 || !hasLink(links, "https://ex.com/ads/q?app=1") || !hasLink(links, "https://ex.com/ads/other?app=1") {
		t.Errorf("同端点 (参数值不同) 不占名额也不重复登记, 期望 /ads/q?app=1 与 /ads/other?app=1, 实际 %v", links)
	}
}

// 次闸自己拦得住: 假设主闸 (允许名单) 什么都放行, 动作 / 资源类的名字也要被 skippedDataName 挡掉。
// 主闸本来就挡得住这些 (名单里没有这些词), 所以这条只证明两道闸互相独立。
func TestCustomURLAttributeSecondGateStandsAlone(t *testing.T) {
	permissive := func(string) bool { return true }
	for _, n := range []string{"deleteurl", "logouturl", "logourl", "remove_url", "log-out-url", "sign_out_url", "cancel-url", "imageurl", "cdn_url"} {
		if customURLAttrWith(n, permissive) {
			t.Errorf("次闸应当挡住 %s", n)
		}
	}
	for _, n := range []string{"requesturl", "_src", "aria-url", "foo-url", "unknown_src"} {
		if !customURLAttrWith(n, permissive) {
			t.Errorf("主闸放行时 %s 应当通过次闸", n)
		}
	}
}

// 抓取层: 自定义属性里的端点真的被请求 (一条 GET), 名字或取值说是动作 / 危险的一个请求也不发。
// 取值走的是 collect 同一套闸 (config.IsDangerous 不放松)。
func TestCustomURLAttributeIsFetchedButGuardsHold(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>
<div ajaxurl="/ads/q?app=1&c=2"></div>
<iframe _src="/lazy/f?x=1"></iframe>
<div ajaxurl="/admin/delete-account?id=1"></div>
<div deleteurl="/safe/looking/path?id=1"></div>
<div refundurl="/safe/refund/path?id=1"></div>
<div _url="/feed/news.js"></div>
</body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(paths, " ")
	for _, want := range []string{"/ads/q", "/lazy/f"} {
		if !strings.Contains(got, want) {
			t.Errorf("应当请求 %s, 实际 %s", want, got)
		}
	}
	for _, bad := range []string{"delete", "/safe/", "news.js"} {
		if strings.Contains(got, bad) {
			t.Errorf("不该请求含 %q 的地址: %s", bad, got)
		}
	}
}

// 额外允许词 (customStemAllow) 本身不能是动作 / 资源类的词, 也不能和主允许名单的词重复登记 (否则等于悄悄放开了 data-*-url 那一档)。
func TestCustomStemAllowIsClean(t *testing.T) {
	for w := range customStemAllow {
		if skippedDataName("data-" + w) {
			t.Errorf("额外允许词 %q 被动作 / 资源类词表挡着, 不该放进来", w)
		}
		if dataURLNameAllow[w] {
			t.Errorf("额外允许词 %q 已经在 dataURLNameAllow 里了, 不必重复", w)
		}
		// 不能因为多放了词就放开 data-*-url 那一档: data-request-url / data-aria-url 仍然不收
		if dataURLExtraAttr("data-" + w + "-url") {
			t.Errorf("data-%s-url 不该被 data-* 那一档收下", w)
		}
	}
}

// 复审证明过的两处过宽: request 词干 (requesturl / request-url 在别的站点上是动作端点) 和光秃秃的 url= / uri= (没有名字可挑)。
// 提取层一个都不收; 对照: 带只读词的写法 (ajaxurl / lazy-src / aria-url) 和带下划线的空词干 (_src / _url) 照收。
func TestCustomURLAttributeRequestStemAndBareURLRejected(t *testing.T) {
	body := `<html><body>
<div requesturl="/cart/clear?x=1"></div>
<div request-url="/user/follow/9"></div>
<div request_url="/user/like/9"></div>
<div url="/rpc/restartServer?x=1"></div>
<div uri="/rpc/restartServer2?x=1"></div>
<div URL="/rpc/restartServer3?x=1"></div>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/", body) {
		t.Errorf("不该收却收了: %s", l)
	}
	ok := linksOf(t, "https://ex.com/", `<html><body><div ajaxurl="/ok/a?x=1"></div><div lazy-src="/ok/b?x=1"></div><div _src="/ok/c?x=1"></div></body></html>`)
	for _, want := range []string{"https://ex.com/ok/a?x=1", "https://ex.com/ok/b?x=1", "https://ex.com/ok/c?x=1"} {
		if !hasLink(ok, want) {
			t.Errorf("对照: 合法写法 %s 应当照收, Links=%v", want, ok)
		}
	}
}

// 抓取层: 三种被拿掉的写法一个请求都不发 (GET /cart/clear 之类)。
func TestCustomURLAttributeRequestStemSendsNoRequest(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>
<div requesturl="/cart/clear?x=1"></div>
<div request-url="/user/follow/9"></div>
<div url="/rpc/restartServer?x=1"></div>
<div ajaxurl="/ok/ajax?x=1"></div>
</body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(paths, " ")
	for _, bad := range []string{"/cart/clear", "/user/follow", "/rpc/restartServer"} {
		if strings.Contains(got, bad) {
			t.Errorf("不该请求 %s: %s", bad, got)
		}
	}
	if !strings.Contains(got, "/ok/ajax") {
		t.Errorf("对照: ajaxurl 应当照常请求, 实际 %s", got)
	}
}
