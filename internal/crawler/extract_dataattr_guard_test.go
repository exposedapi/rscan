package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// 名字后缀规则 (data-*-url) 放开了任意前缀, 带来三个跟进问题:
//
//  1. 名字自己说"退出/删除", 取值里却没有破坏性关键字 (data-logoff-url=/Account/LogOff、
//     data-remove-url=/cart/lines/7)。config.IsDangerous 只看取值, 挡不住,
//     爬虫就会去 GET 页面自己标了破坏性的端点。要在名字上再挡一道, 而且要在计入名额之前。
//  2. 名字说"图片/头像/缩略图/logo/cdn"的属性在非媒体标签上照样进来, 按文档顺序吃掉名额,
//     排在后面的 data-search-url 反而挤不进去。
//  3. 页面上一旦出现真正新的候选, 去重要给页面上每一条链接都算一遍端点签名,
//     十几万条链接的页面上瞬时分配翻倍。

// 名字里带破坏性词的 data-*-url: 一条都不该收 (各词一页, 名额不会互相遮挡)。
func TestDataAttrDestructiveNamesAreNotAdmitted(t *testing.T) {
	names := []string{
		// 复核给出的六个真实写法
		"data-logoff-url", "data-logout-url", "data-unsubscribe-url",
		"data-remove-url", "data-delete-url", "data-revoke-url",
		// 其余词
		"data-signout-url", "data-destroy-url", "data-drop-url", "data-purge-url",
		"data-deactivate-url", "data-cancel-url", "data-reset-url", "data-clear-url",
		"data-exit-url", "data-disable-url", "data-ban-url", "data-terminate-url",
		"data-uninstall-url", "data-unlink-url", "data-erase-url", "data-wipe-url", "data-kill-url",
		// 被分隔符拆开的写法, 和拼在一起的写法一个待遇
		"data-log-out-url", "data-sign-out-url", "data-sign_out-url", "data-log-off-url",
		// 词在名字中间、下划线分隔、别的地址类后缀、常见变形
		"data-user-delete-url", "data-delete_item-url", "data-x-remove-endpoint", "data-x-cancel-api",
		"data-x-revoke-href", "data-x-logout-uri", "data-item-deleted-url", "data-removal-url",
		"data-cancellation-url", "data-Log-Out-URL",
	}
	for _, n := range names {
		body := fmt.Sprintf(`<html><body><div %s="/e/x-target?p=1"></div></body></html>`, n)
		if links := linksOf(t, "https://a.com/", body); len(links) != 0 {
			t.Errorf("%s 的名字自己说了是破坏性操作, 不该收, 实际收到 %v", n, links)
		}
	}
}

// 对照: 正常的只读名字一个都不能少 (改动要挡的只是名字里带破坏性词的那一类)。
//
// 第四轮改动: 名字闸的主闸从黑名单换成允许名单 (dataURLNameAllow, 见 extract_dataname_allow_test.go),
// 这条测试里原来那批"含有 ban/drop/kill/reset/clear/exit 这些字母但不是这个词"的名字
// (data-banner-url、data-dropdown-url、data-login-url ……) 词本身不在允许名单里, 主闸不再放行它们 ——
// 认不出的名字一律不去 GET 是有意的。它们原来要证明的事 ("次闸 skippedDataName 不误伤好词")
// 改由 TestDataAttrBlacklistBeltDoesNotMisfire 直接对次闸验证。
func TestDataAttrLegitNamesStillAdmitted(t *testing.T) {
	names := []string{
		"data-search-url", "data-source-url", "data-autocomplete-url", "data-cmp-config-cart-url",
		"data-ga4-search-url", "data-ajax-url", "data-api-url", "data-load-url", "data-remote-endpoint",
		"data-uri", "data-api", "data-nav-href", "data-remote-url",
	}
	for i, n := range names {
		body := fmt.Sprintf(`<html><body><div %s="/e/%s?p=1"></div></body></html>`, n, daName(i))
		want := "https://a.com/e/" + daName(i) + "?p=1"
		if links := linksOf(t, "https://a.com/", body); len(links) != 1 || links[0] != want {
			t.Errorf("%s 应当照旧收到 %s, 实际 %v", n, want, links)
		}
	}
}

// 次闸 (黑名单 skippedDataName) 自身的精确度: 名字里只是"含有"ban/drop/kill/reset/clear/exit/log/sign/remo
// 这些字母、但不是这个词的, 次闸不误挡 (整词匹配, 短词不做子串)。
// 这些名字在主闸 (允许名单) 那里因为词不认识不会被收, 但次闸不该把它们当破坏性 ——
// 将来把 banner、dropdown 之类加进允许名单时, 次闸不能成为绊脚石。
func TestDataAttrBlacklistBeltDoesNotMisfire(t *testing.T) {
	for _, n := range []string{
		"data-banner-url", "data-urban-url", "data-dropdown-url", "data-skill-url",
		"data-presets-url", "data-nuclear-url", "data-address-url", "data-classic-url",
		"data-login-url", "data-signin-url", "data-remote-url", "data-delegate-url", "data-sign-in-url",
		"data-emptystate-help-url", "data-news-url", "data-search-url",
	} {
		if skippedDataName(n) {
			t.Errorf("次闸把正常名字 %s 当成了破坏性/资源类", n)
		}
	}
}

// 次闸是真的第二道闸: 即便主闸 (允许名单) 出了错、把一个动作词放了进来, 次闸仍然拦得住。
// 这里给 dataURLExtraAttrWith 一个"什么都放行"的假主闸, 破坏性词/动作词/资源类词的名字照样不能收。
func TestDataAttrBlacklistBeltStillBlocksWhenAllowlistIsWrong(t *testing.T) {
	openGate := func(string) bool { return true }
	bad := []string{"logout", "logoff", "delete", "remove", "cancel", "reset", "clear", "reboot", "restart",
		"shutdown", "install", "publish", "approve", "checkout", "follow", "like", "vote", "subscribe",
		"image", "avatar", "cdn", "thumbnail", "logo"}
	for _, w := range bad {
		if dataURLExtraAttrWith("data-"+w+"-url", openGate) {
			t.Errorf("主闸误放了 %s 时, 次闸应当还能拦住 data-%s-url", w, w)
		}
	}
	// 对照: 次闸认得的好名字, 假主闸放行时照收 (证明上面不是因为假主闸本身有问题)
	for _, n := range []string{"data-search-url", "data-source-url", "data-frobnicate-url"} {
		if !dataURLExtraAttrWith(n, openGate) {
			t.Errorf("次闸不该拦 %s", n)
		}
	}
}

// 名字闸在计入名额之前: 前面再多破坏性命名的属性 (哪怕多过攒候选的上限),
// 排在后面的真端点照样进得来。
func TestDataAttrDestructiveNamesDoNotUseCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 300; i++ { // 比攒候选的上限 256 还多
		fmt.Fprintf(&b, `<div data-logoff-url="/Account/Off%s"></div>`, daName(i))
	}
	b.WriteString(`<div data-feed-endpoint="/api/only-here.json"></div></body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	if len(links) != 1 || links[0] != "https://a.com/api/only-here.json" {
		t.Errorf("破坏性命名的属性不该占名额或攒候选的位置, 期望只剩真端点, 实际 %d 条: %v", len(links), links)
	}
}

// 名额被资源类名字吃光: 八个媒体味的名字排在 data-search-url 前面,
// 真端点不能被挤掉, 媒体地址也一个不收。
func TestDataAttrAssetishNamesDoNotCrowdOutEndpoints(t *testing.T) {
	body := `<html><body>
<div data-image-url="/media/1" data-avatar-url="/a/2x" data-thumbnail-url="/t/3x" data-poster-url="/p/4x"
 data-bg-url="/b/5x" data-logo-url="/l/6x" data-video-url="/v/7x" data-cdn-url="/c/8x"></div>
<form><input data-search-url="/api/search?q=1" name="q"></form>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	if len(links) != 1 || links[0] != "https://a.com/api/search?q=1" {
		t.Errorf("八个资源类名字不该收也不该挤掉 data-search-url, 实际 %v", links)
	}
}

// 资源类的词 (含复数和常见写法): 单独出现也不收。
func TestDataAttrAssetishNamesAreNotAdmitted(t *testing.T) {
	names := []string{
		"data-image-url", "data-images-url", "data-img-url", "data-thumb-url", "data-thumbnail-url",
		"data-avatar-url", "data-poster-url", "data-logo-url", "data-icon-url", "data-icons-url",
		"data-photo-url", "data-picture-url", "data-pic-url", "data-video-url", "data-audio-url",
		"data-font-url", "data-css-url", "data-style-url", "data-background-url", "data-back-ground-url",
		"data-bg-url", "data-cdn-url", "data-user-avatar-url", "data-hero_image-url", "data-x-image-endpoint",
	}
	for _, n := range names {
		body := fmt.Sprintf(`<html><body><div %s="/e/x-target?p=1"></div></body></html>`, n)
		if links := linksOf(t, "https://a.com/", body); len(links) != 0 {
			t.Errorf("%s 是资源类名字, 不该收, 实际收到 %v", n, links)
		}
	}
}

// 精确白名单里的名字 (data-url、data-href ...) 是中性名字, 名字闸不该碰:
// 原有行为逐条不变, 照旧就地入账、不受名额约束。
func TestDataAttrExactWhitelistNotTouchedByNameGuard(t *testing.T) {
	body := `<html><body>
<div data-url="/w/a?q=1" data-href="/w/b?q=1" data-src="/w/c?q=1" data-link="/w/d?q=1"
 data-target-url="/w/e?q=1" data-action="/w/f?q=1" data-endpoint="/w/g?q=1" data-path="/w/h?q=1" data-route="/w/i?q=1"></div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	if len(links) != 9 {
		t.Errorf("精确白名单的九个名字应当原样收下, 实际 %d 条: %v", len(links), links)
	}
}

// <picture> 自己带 data-*: 老名字 (data-src、data-url) 照旧收, 名字后缀来源 (data-search-url) 不收。
// (把 picture 从 mediaTag 里去掉, 这条会失败。)
func TestPictureElementDataAttrsAreSkipped(t *testing.T) {
	body := `<html><body>
<picture data-src="/p/pic-src?id=1" data-url="/p/pic-url?id=1" data-search-url="/p/pic-x?id=1"><img src="/p/fallback.png"></picture>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, l := range links {
		if strings.Contains(l, "pic-x") {
			t.Errorf("picture 上的名字后缀来源不该收: %s", l)
		}
	}
	for _, want := range []string{"https://a.com/p/pic-src?id=1", "https://a.com/p/pic-url?id=1"} {
		if !hasLink(links, want) {
			t.Errorf("picture 上的老名字 %s 改动之前会收, 不能丢: %v", want, links)
		}
	}
}

// 两个上限的数值要钉死: 改常量就得连这条一起改, 想清楚再改。
// (原来的边界测试按常量缩放, 常量改成多少都能过。)
func TestDataURLExtraCapsArePinned(t *testing.T) {
	if dataURLExtraCap != 8 {
		t.Errorf("dataURLExtraCap 是 %d, 期望 8 — 改它意味着每页多发/少发几个请求, 要连同注释里的实测依据一起改", dataURLExtraCap)
	}
	if dataURLExtraScanCap != 256 {
		t.Errorf("dataURLExtraScanCap 是 %d, 期望 256 — 改它意味着攒候选的内存上限变了", dataURLExtraScanCap)
	}
}

// 攒候选的上限按字面数字验一遍 (不随常量缩放): 前 255 个候选都是别处已有的副本时,
// 第 256 个位置上的真端点进得来; 再多一个副本, 它就越过上限被丢掉。
func TestDataAttrExtraScanCapLiteralBoundary(t *testing.T) {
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
	if !hasLink(linksOf(t, "https://a.com/", page(255)), real) {
		t.Errorf("第 256 个候选应当还能进来")
	}
	if hasLink(linksOf(t, "https://a.com/", page(256)), real) {
		t.Errorf("第 257 个候选已经越过攒候选的上限 256, 不该进来")
	}
}

// 一页里既有破坏性命名、资源类命名, 也有真端点: 端到端跑一遍真实爬虫,
// 破坏性端点一个请求都不能发, 正常端点照抓, 参数照登记。
func TestCrawlerNeverRequestsSelfDeclaredDestructiveEndpoints(t *testing.T) {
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
<div data-logoff-url="/Account/LogOff" data-logout-url="/account/end" data-unsubscribe-url="/n/xyz"
 data-remove-url="/cart/lines/7" data-delete-url="/items/5" data-revoke-url="/tokens/1"></div>
<div data-image-url="/media/1" data-avatar-url="/a/2x" data-thumbnail-url="/t/3x" data-poster-url="/p/4x"
 data-bg-url="/b/5x" data-logo-url="/l/6x" data-video-url="/v/7x" data-cdn-url="/c/8x"></div>
<input data-search-url="/s/gd-search?q_gd=1" name="q">
<div data-source-url="/api/gd-source.json?term_gd=1"></div>
<div data-autocomplete-url="/s/gd-auto?ac_gd=1"></div>
<div data-cmp-config-cart-url="/s/gd-cart?cart_gd=1"></div>
<div data-ga4-search-url="/s/gd-ga4?ga_gd=1"></div>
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
	for _, p := range []string{
		"/Account/LogOff", "/account/end", "/n/xyz", "/cart/lines/7", "/items/5", "/tokens/1",
		"/media/1", "/a/2x", "/t/3x", "/p/4x", "/b/5x", "/l/6x", "/v/7x", "/c/8x",
	} {
		if hit(p) {
			t.Errorf("名字自己标了破坏性/资源的端点 %s 不该被请求, 命中: %v", p, hits)
		}
	}
	for _, p := range []string{"/s/gd-search", "/api/gd-source.json", "/s/gd-auto", "/s/gd-cart", "/s/gd-ga4"} {
		if !hit(p) {
			t.Errorf("正常名字的端点 %s 丢了, 命中: %v", p, hits)
		}
	}
	got := map[string]bool{}
	for _, pt := range c.Points() {
		if pt.Location == "query" {
			got[pt.Name] = true
		}
	}
	for _, name := range []string{"q_gd", "term_gd", "ac_gd", "cart_gd", "ga_gd"} {
		if !got[name] {
			t.Errorf("参数 %s 没有登记成注入点", name)
		}
	}
}

// ---------- 去重的开销上限 ----------

// bigLinkPage 造一个有 n 条 <a> 的页面, 可选地带一个真正新的 data-*-url 候选。
func bigLinkPage(n int, withNovel bool) []byte {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `<a href="/p/%d/x?q=%d&r=1">t</a>`, i, i)
	}
	if withNovel {
		b.WriteString(`<div data-api-url="/api/novel?z=1"></div>`)
	}
	b.WriteString("</body></html>")
	return []byte(b.String())
}

// extractAlloc 返回解析一页时的累计分配字节数, 取几次里最小的, 压掉后台噪声。
func extractAlloc(t *testing.T, body []byte) uint64 {
	t.Helper()
	base, err := url.Parse("https://a.com/")
	if err != nil {
		t.Fatal(err)
	}
	best := ^uint64(0)
	for i := 0; i < 3; i++ {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		info := Extract(base, body)
		runtime.ReadMemStats(&m1)
		runtime.KeepAlive(info)
		if d := m1.TotalAlloc - m0.TotalAlloc; d < best {
			best = d
		}
	}
	return best
}

// 十几万条链接的页面上, 出现一个真正新的 data-*-url 候选不该让 Extract 的瞬时分配翻倍:
// 去重拿来比的链接数要有上限。
// 实测 (12 万条 <a>, 4.6 MB): 没有候选 134 MB, 有一个新候选 248 MB —— 多出来的
// 全是给每条链接算端点签名 (两遍 URL 解析加参数名排序) 的开销。
func TestDataAttrExtraDedupeCostIsBounded(t *testing.T) {
	const links = 40000
	plain := extractAlloc(t, bigLinkPage(links, false))
	novel := extractAlloc(t, bigLinkPage(links, true))
	var extra uint64
	if novel > plain {
		extra = novel - plain
	}
	// 不设上限时 4 万条链接要多出 ~37 MB; 有上限时只为窗口内的链接算签名, 十几 MB 以内。
	const budget = 12 << 20
	if extra > budget {
		t.Errorf("新候选让 %d 条链接的页面多分配了 %.1f MB (无候选 %.1f MB, 有候选 %.1f MB), 超过 %d MB 的预算 — 端点签名去重没有上限",
			links, float64(extra)/1e6, float64(plain)/1e6, float64(novel)/1e6, budget>>20)
	}
}

// 对照: 门户 式页面 (116 个 data-nlog-target-url 埋点、40 个 data-ie-url, 其中 100 个埋点挂在 <a> 自己身上,
// 绝大多数是 <a href> 的副本, 只有几条指向真正新的内容页; 候选总数 162, 在攒候选的上限之内)。
// 名字闸和窗口加上之后, 新增的还是且仅是那几条真新地址 (实测 门户 首页新增 6 条), 副本一条都不多收。
func TestDataAttrNaverLikePageAddsOnlyGenuinelyNew(t *testing.T) {
	// withAttrs=false 时把埋点属性换成不会被识别的名字, 得到"没有这些属性"的基线
	build := func(withAttrs bool) string {
		attr := "data-nlog-target-url"
		ieAttr := "data-ie-url"
		if !withAttrs {
			attr, ieAttr = "data-nlog-x", "data-ie-x"
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < 300; i++ {
			if i < 100 { // 前 100 条 <a> 自带埋点属性
				fmt.Fprintf(&b, `<a href="/post/%s?from=nlog" %s="/post/%s?from=nlog">t</a>`, daName(i), attr, daName(i))
			} else {
				fmt.Fprintf(&b, `<a href="/post/%s?from=nlog">t</a>`, daName(i))
			}
		}
		for i := 0; i < 16; i++ { // 其余 16 个埋点单独挂在 div 上
			fmt.Fprintf(&b, `<div %s="/post/%s?from=nlog"></div>`, attr, daName(100+i))
		}
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, `<span %s="/post/%s?from=nlog"></span>`, ieAttr, daName(i))
		}
		for _, f := range portalFresh {
			fmt.Fprintf(&b, `<div %s="%s?from=nlog"></div>`, attr, f)
		}
		b.WriteString("</body></html>")
		return b.String()
	}
	base := linksOf(t, "https://a.com/", build(false))
	got := linksOf(t, "https://a.com/", build(true))
	if added := len(got) - len(base); added != len(portalFresh) || added > 6 {
		t.Errorf("只该多出 %d 条真正新的地址, 实际多出 %d 条", len(portalFresh), added)
	}
	for _, f := range portalFresh {
		if !hasLink(got, "https://a.com"+f+"?from=nlog") {
			t.Errorf("真正新的内容页 %s 丢了", f)
		}
	}
}

// portalFresh 是 门户 式页面上页面别处没提过的几个端点 (5 条内容页加 1 条 band)。
var portalFresh = []string{"/chzzk/live", "/tv/clip", "/m/blog", "/cafe/feed", "/news/rank", "/band/home"}

// 名字闸的漏网之鱼 (复审时探出来的): 拼在词里的 logout、以及 quit/trash/empty/unfollow/discard/abort。
// 而 dropdown、banner、skill 这类好词绝不能被误伤 —— 短词不做子串匹配。
func TestDataAttrNameGuardCatchesGluedAndSynonymNames(t *testing.T) {
	for _, name := range []string{
		"data-userlogout-url", "data-forcesignout-url", "data-dologoff-url",
		"data-quit-url", "data-trash-url", "data-empty-url", "data-unfollow-url",
		"data-discard-url", "data-abort-url",
	} {
		if dataURLExtraAttr(name) {
			t.Errorf("%s 说的是破坏性操作, 不该被当成可抓的地址", name)
		}
	}
	// 次闸对好词不误伤 (dropdown/banner/skill 是好词, 短词不做子串匹配); 主闸 (允许名单) 认得的 search/autocomplete 照收。
	// (第四轮: dropdown/banner/skill/emptystate 不在允许名单里, 主闸不收它们, 所以这里直接验次闸。)
	for _, name := range []string{"data-dropdown-url", "data-banner-url", "data-skill-url", "data-emptystate-help-url"} {
		if skippedDataName(name) {
			t.Errorf("%s 是正常的名字, 次闸不该误伤", name)
		}
	}
	for _, name := range []string{"data-search-url", "data-autocomplete-url"} {
		if !dataURLExtraAttr(name) {
			t.Errorf("%s 是正常的名字, 不该被误伤", name)
		}
	}
}

// 名字闸放在后缀判断之后: 不是地址后缀的 data-* 属性 (data-id、data-testid ...) 不该为它付分配。
func TestDataAttrPlainNamesCostNoAllocations(t *testing.T) {
	names := []string{"data-id", "data-index", "data-testid", "data-toggle", "data-target", "data-value"}
	allocs := testing.AllocsPerRun(200, func() {
		for _, n := range names {
			if dataURLExtraAttr(n) {
				t.Fatalf("%s 不该被当成地址", n)
			}
		}
	})
	if allocs > float64(len(names)) { // 小写转换可能各分配一次, 但名字闸的切片分配不该出现
		t.Errorf("普通 data-* 属性每次判断分配 %.1f 次, 名字闸不该跑在它们身上", allocs)
	}
}

// data-*-url 的名字闸要跟取值路由用同一张动词表: 复审时构造的 data-reboot-url、data-shutdown-url、
// data-restore-url、data-restart-url、data-stop-url、data-install-url 改动之前一个都不会被抓,
// 而 config.IsDangerous 只有十几个关键词, 值里没有它们就放行了。
func TestDataAttrNameGuardSharesTheRouteVerbTable(t *testing.T) {
	for _, name := range []string{
		"data-reboot-url", "data-shutdown-url", "data-restore-url", "data-restart-url",
		"data-stop-url", "data-install-url", "data-upgrade-url", "data-publish-url",
		"data-approve-url", "data-reject-url", "data-checkout-url", "data-pay-url", "data-buy-url",
		"data-order-url", "data-confirm-url", "data-submit-url", "data-send-url", "data-save-url",
		"data-follow-url", "data-like-url", "data-vote-url", "data-subscribe-url", "data-toggle-url",
		"data-do_backup-url", "data-cancelOrder-url",
	} {
		if dataURLExtraAttr(name) {
			t.Errorf("%s 名字里说的是一个动作, 不该被当成可抓的地址", name)
		}
	}
	// 对照: 正常的数据端点名字不受影响
	for _, name := range []string{
		"data-search-url", "data-source-url", "data-autocomplete-url", "data-suggest-url",
		"data-cmp-config-cart-url", "data-ga4-search-url", "data-results-url", "data-list-url",
	} {
		if !dataURLExtraAttr(name) {
			t.Errorf("%s 是正常的数据端点名字, 不该被误伤", name)
		}
	}
}
