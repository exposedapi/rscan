package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 名字后缀来源 (data-*-url / -uri / -endpoint / -api / -href) 的名字闸改成"允许名单"。
//
// 原来是黑名单: 名字里有 delete/logout/routeVerbTokens 里的词才挡。黑名单永远列不完 ——
// 复审 (第三轮) 用 data-poweroff-url、data-halt-url、data-refund-url、data-rollback-url、
// data-migrate-url、data-drain-url、data-format-url、data-rebuild-url 八个名字证明:
// 改动之前 (BEFORE) 这些一个 GET 都不会发, 改动之后 (BASE) 八个全发了; 152 个"像动作"的名字里
// 有 88 个照样放行 (deploy、trigger、reindex、transfer、withdraw、charge、evict、suspend、unlock、revert ……)。
// 扫描器只读不写, 名字是页面自己写的"这是什么", 认不出来的一律不去 GET。
//
// 规则: 名字去掉 data- 前缀和地址类后缀之后, 按 - 和 _ 拆成词, **每个词**都在 dataURLNameAllow
// 里才收; 有一个不认识的词就整条跳过。旧的破坏性/动作/资源类判定 (skippedDataName) 留作第二道闸。
// 只作用于名字后缀这条新来源 —— 那九个精确名字 (data-url、data-href ……) 是改动之前就收的, 不受影响。

// s5dNames 是复审 S5d 夹具里的八个名字。
var s5dNames = []string{"poweroff", "halt", "refund", "rollback", "migrate", "drain", "format", "rebuild"}

// probe152 是复审探测用的 152 个"像动作"的名字 (原样照抄 zzb_names_test.go)。
var probe152 = strings.Fields(`reboot shutdown restart stop start restore backup install upgrade publish approve reject checkout pay buy order confirm submit send save follow like vote subscribe toggle
	ban cancel clear deactivate delete disable kill logout purge remove reset revoke signout unfollow
	poweroff halt suspend resume pause rollback revert deploy trigger rebuild reindex migrate flush archive lock unlock rename move clone duplicate refund charge redeem claim apply enroll register signup signin login verify
	accept decline invite resend retry mark-read markasread empty-trash restart-server shutdown-now factory-reset wipe-data uninstall-app format sync-now refresh open view details detail search source autocomplete suggest results list items fetch load more next prev page filter sort export import download
	upload run execute exec update create add edit new insert modify change assign unassign attach detach grant deny allow block unblock mute report flag hide show expand collapse copy paste transfer withdraw topup drain evict restart-worker reload rotate regenerate renew extend terminate stop-instance start-instance`)

// probeReadOnly 是 152 个名字里"名字本身就是只读/导航含义"、允许名单有意放行的那些。
// 其余 (状态改变动词, 以及 open/show/expand/collapse/refresh/reload/sort/export/download 这类
// 含义不确定的) 一个都不该放行。
var probeReadOnly = map[string]bool{
	"autocomplete": true, "detail": true, "details": true, "fetch": true, "filter": true,
	"items": true, "list": true, "load": true, "more": true, "next": true, "page": true,
	"prev": true, "results": true, "search": true, "source": true, "suggest": true, "view": true,
}

var addrSuffixes = []string{"url", "uri", "endpoint", "api", "href"}

func TestDataNameProbeHas152Words(t *testing.T) {
	seen := map[string]bool{}
	for _, w := range probe152 {
		seen[w] = true
	}
	if len(probe152) != 152 || len(seen) != 152 {
		t.Fatalf("复审探测集应当是 152 个互不相同的名字, 实际 %d 个 (去重后 %d)", len(probe152), len(seen))
	}
	for w := range probeReadOnly {
		if !seen[w] {
			t.Errorf("probeReadOnly 里的 %q 不在 152 个名字里", w)
		}
	}
}

// S5d: 八个状态改变名字, 五种地址后缀, 一个都不该收 —— Extract 一条链接也不出。
func TestDataAttrAllowlistBlocksS5dNames(t *testing.T) {
	for _, w := range s5dNames {
		for _, sfx := range addrSuffixes {
			name := "data-" + w + "-" + sfx
			if dataURLExtraAttr(name) {
				t.Errorf("%s 名字里说的是一个动作, 不在允许名单里, 不该收", name)
			}
			body := fmt.Sprintf(`<html><body><button %s="/host/%s?x=1"></button></body></html>`, name, w)
			if links := linksOf(t, "https://a.com/", body); len(links) != 0 {
				t.Errorf("%s: 不该收到任何链接, 实际 %v", name, links)
			}
		}
	}
}

// 152 个探测名字: 只有 probeReadOnly 里那 17 个 (只读/导航含义) 放行, 其余 135 个一个都不放。
// 而且动作词挂在合法前缀后面 (data-search-<动作>-url) 或前面 (data-<动作>-search-url) 也照样挡:
// 允许名单是"每个词都得认识", 一个不认识的动作词就足以让整条跳过。
func TestDataAttrAllowlistOn152ActionNames(t *testing.T) {
	var leaked, wronglyBlocked []string
	for _, w := range probe152 {
		name := "data-" + w + "-url"
		got := dataURLExtraAttr(name)
		if got && !probeReadOnly[w] {
			leaked = append(leaked, w)
		}
		if !got && probeReadOnly[w] {
			wronglyBlocked = append(wronglyBlocked, w)
		}
		if !probeReadOnly[w] {
			for _, n := range []string{"data-search-" + w + "-url", "data-" + w + "-search-url", "data-" + w + "-api", "data-" + w + "-endpoint"} {
				if dataURLExtraAttr(n) {
					leaked = append(leaked, n)
				}
			}
		}
	}
	sort.Strings(leaked)
	if len(leaked) != 0 {
		t.Errorf("状态改变/含义不明的名字被放行了 (%d 个): %s", len(leaked), strings.Join(leaked, " "))
	}
	if len(wronglyBlocked) != 0 {
		t.Errorf("只读/导航含义的名字被误挡 (对照): %s", strings.Join(wronglyBlocked, " "))
	}
}

// 对照: 改动本来要收的名字一个都不能少 —— 现有测试里的、真实页面上见过的 (gov.uk、某零售站、门户)。
func TestDataAttrAllowlistKeepsRealAndDocumentedNames(t *testing.T) {
	names := []string{
		// gov.uk / 某零售站 真实页面
		"data-source-url", "data-ga4-search-url", "data-cmp-config-cart-url", "data-cmp-config-mini-cart-url",
		// 门户 真实页面 (埋点副本之外还有真新地址, 见 portalFresh)
		"data-nlog-target-url", "data-ie-url", "data-band-url", "data-blog-url", "data-cafe-url", "data-calendar-url",
		"data-memo-url", "data-facebook-url", "data-twitter-url", "data-sdk-url",
		// 既有测试里的名字
		"data-search-url", "data-autocomplete-url", "data-ajax-url", "data-api-url", "data-load-url",
		"data-uri", "data-api", "data-nav-href", "data-suggest-url", "data-results-url", "data-list-url",
		"data-remote-url", "data-item-url", "data-Search-Suggest-URL",
		// 常见的只读接口写法
		"data-search-suggestions-url", "data-detail-url", "data-more-url", "data-next-url", "data-prev-url",
		"data-filter-url", "data-feed-url", "data-json-url", "data-config-url", "data-content-url",
		"data-related-url", "data-recommended-url", "data-comments-url", "data-reviews-url", "data-product-url",
		"data-category-url", "data-article-url", "data-news-url", "data-api-v2-url", "data-fetch-endpoint",
		"data-search_suggest-url", "data-page-href",
	}
	for _, n := range names {
		if !dataURLExtraAttr(n) {
			t.Errorf("%s 是只读/导航名字, 允许名单不该挡", n)
		}
	}
}

// 安全默认: 认不出的词一律跳过 (哪怕其余词都认识); 光一个陌生词、拼写变形都不放行。
func TestDataAttrUnknownTokenIsSkipped(t *testing.T) {
	for _, n := range []string{
		"data-frobnicate-url", "data-search-frobnicate-url", "data-frobnicate-search-url",
		"data-x-url", "data-a-url", "data-real-url", "data-t-url",
		"data-searchx-url", "data-usersearch-url", // 拼在一起的写法不认
		"data-poweroff_search-url", "data-search_poweroff-url", // 下划线拆词同样逐词判
		"data-search--poweroff-url",
	} {
		if dataURLExtraAttr(n) {
			t.Errorf("%s 里有不认识的词, 应当跳过 (安全默认)", n)
		}
	}
}

// 允许名单自身的一致性: 里面的词不得同时是任何一张"动作/破坏性/资源类"表里的词,
// 也不得让 config.IsDangerous 命中 —— 名单只放只读名词和修饰词, 这是机械检查, 不靠人眼。
func TestDataNameAllowlistIsClean(t *testing.T) {
	cfg := config.Default()
	if len(dataURLNameAllow) < 40 {
		t.Fatalf("允许名单只有 %d 个词, 太少了, 是不是被误删", len(dataURLNameAllow))
	}
	var toks []string
	for tok := range dataURLNameAllow {
		toks = append(toks, tok)
	}
	sort.Strings(toks)
	for _, tok := range toks {
		if tok != strings.ToLower(tok) || strings.ContainsAny(tok, "-_ ") || tok == "" {
			t.Errorf("允许名单里的词必须是小写单词: %q", tok)
		}
		if skippedNameWord(tok) {
			t.Errorf("允许名单里的 %q 同时在动作/破坏性/资源类表里", tok)
		}
		if cfg.IsDangerous("/x/"+tok) || cfg.IsDangerous("/"+tok+"/1") {
			t.Errorf("允许名单里的 %q 会被 config.IsDangerous 命中", tok)
		}
		for _, bad := range []string{"delet", "remov", "logout", "logoff", "signout", "destroy", "purg"} {
			if strings.Contains(tok, bad) {
				t.Errorf("允许名单里的 %q 含破坏性词干 %s", tok, bad)
			}
		}
	}
	// 该在的: 复审建议的只读词, 以及真实页面 (gov.uk/某零售站/门户) 上见过的名字里的词。
	for _, want := range []string{
		"search", "source", "src", "autocomplete", "suggest", "suggestion", "suggestions", "list", "results", "result",
		"detail", "details", "view", "load", "fetch", "more", "items", "item", "filter", "page", "content", "data",
		"json", "config", "ajax", "remote", "api", "endpoint", "feed", "stream", "next", "prev", "related",
		"recommend", "recommended", "category", "product", "article", "news", "comments", "reviews",
		"cmp", "ga4", "cart", "mini", "nlog", "ie", "sdk", "target", "blog", "cafe", "band", "calendar", "memo",
		"facebook", "twitter", "url", "uri", "href",
	} {
		if !dataURLNameAllow[want] {
			t.Errorf("允许名单里少了只读词 %q", want)
		}
	}
	// 不该在的: 名词形态但常常就是动作端点的词 (下单/结算/发帖/排序保存/登录/分享 ……)。
	// 这些只在名字里出现一次就足以让整条跳过。
	for _, bad := range []string{
		"order", "checkout", "payment", "pay", "post", "comment", "review", "sort", "store", "reload", "refresh",
		"share", "login", "signin", "signup", "register", "session", "token", "log", "track", "beacon",
		"account", "message", "mail", "email", "settings", "upload", "download", "export", "import",
		"open", "show", "hide", "toggle", "open", "close", "complete", "new", "action", "do",
	} {
		if dataURLNameAllow[bad] {
			t.Errorf("允许名单里不该有 %q (名词/动词形态但常常就是有副作用的端点)", bad)
		}
	}
}

// 版本号词 (v1/v2/v10) 是常见的接口路径修饰, 认; 其余带数字的写法不认。
func TestDataAttrVersionTokens(t *testing.T) {
	for _, n := range []string{"data-api-v1-url", "data-v2-search-url", "data-search-v10-endpoint"} {
		if !dataURLExtraAttr(n) {
			t.Errorf("%s 只有版本号词和只读词, 应当收", n)
		}
	}
	for _, n := range []string{"data-api-v-url", "data-api-v1234-url", "data-api-2-url", "data-api-va1-url"} {
		if dataURLExtraAttr(n) {
			t.Errorf("%s 的版本号写法不规范, 不该收", n)
		}
	}
}

// 词的分隔和大小写: 下划线也拆词, 大小写不敏感; 光秃秃的 data-uri / data-api (没有名字部分) 照旧收。
func TestDataAttrTokenSplittingAndBareNames(t *testing.T) {
	for _, n := range []string{"data-SEARCH-Suggest-URL", "data-search_suggest-url", "data-uri", "data-api", "data-URI"} {
		if !dataURLExtraAttr(n) {
			t.Errorf("%s 应当收", n)
		}
	}
	// 精确的九个老名字不归这条规则管 (dataURLExtraAttr 对它们本来就返回 false, 走老路径)
	for _, n := range []string{"data-url", "data-href", "data-src", "data-link", "data-target-url", "data-action", "data-endpoint", "data-path", "data-route"} {
		if dataURLExtraAttr(n) {
			t.Errorf("%s 是老的精确名字, 不该走名字后缀来源", n)
		}
	}
}

// 老的九个精确名字里有动作味的 (data-action、data-route ……) 改动之前就收, 值也不看名字:
// 允许名单不能碰它们 —— 否则是覆盖面变小。
func TestLegacyExactNamesUntouchedByAllowlist(t *testing.T) {
	body := `<html><body>
<div data-action="/l/act-poweroff" data-route="/l/route-halt" data-target-url="/l/target-refund"
 data-path="/l/path-migrate" data-link="/l/link-drain" data-endpoint="/l/endpoint-format"></div>
<img data-src="/l/img-src-rebuild?id=1" data-url="/l/img-url-rollback?id=1">
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://a.com/l/act-poweroff", "https://a.com/l/route-halt", "https://a.com/l/target-refund",
		"https://a.com/l/path-migrate", "https://a.com/l/link-drain", "https://a.com/l/endpoint-format",
		"https://a.com/l/img-src-rebuild?id=1", "https://a.com/l/img-url-rollback?id=1",
	} {
		if !hasLink(links, want) {
			t.Errorf("老的精确名字 %s 改动之前就收, 不能丢: %v", want, links)
		}
	}
}

// 媒体标签排除照旧: 名字对了也不收 (那里 data-*-url 基本是资源)。
func TestAllowlistedNameOnMediaTagStillExcluded(t *testing.T) {
	body := `<html><body>
<img data-search-url="/m/img-search?q=1" data-source-url="/m/img-source?q=1">
<video data-load-url="/m/video-load?q=1"></video>
<div data-search-url="/m/div-search?q=1"></div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	if len(links) != 1 || links[0] != "https://a.com/m/div-search?q=1" {
		t.Errorf("媒体标签上的名字后缀来源不该收, 只该剩 div 上的, 实际 %v", links)
	}
}

// 每页新增上限和去重照旧 (数值另有 TestDataURLExtraCapsArePinned 钉着): 名字全是允许名单里的词,
// 前面再多重复也不挤掉真端点, 超过上限的只收前 dataURLExtraCap 条。
func TestAllowlistKeepsCapAndDedupe(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html><body><a href="/dup-one">d</a>`)
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&b, `<div data-feed-url="/dup-one"></div>`)
	}
	for i := 0; i < dataURLExtraCap*3; i++ {
		fmt.Fprintf(&b, `<div data-items-url="/cap/n%s"></div>`, daName(i))
	}
	b.WriteString(`</body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	if len(links) != 1+dataURLExtraCap {
		t.Fatalf("1 条 a 链接加 %d 条额外地址, 实际 %d 条: %v", dataURLExtraCap, len(links), links)
	}
	if links[0] != "https://a.com/dup-one" {
		t.Errorf("原有链接的顺序变了: %v", links[:2])
	}
}

// ---------- 端到端 ----------

// 爬虫真跑一遍 (S5d): 页面上挂着八个状态改变名字的端点和几个只读名字的端点,
// 前者一个请求都不能发, 后者照抓、参数照登记成注入点。
func TestCrawlerNeverRequestsActionNamedDataEndpoints(t *testing.T) {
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
<button data-poweroff-url="/host/poweroff"></button>
<button data-halt-url="/host/halt"></button>
<button data-refund-url="/pay/refund/9"></button>
<button data-rollback-url="/deploy/rollback"></button>
<button data-migrate-url="/db/migrate"></button>
<button data-drain-url="/node/drain"></button>
<button data-format-url="/disk/format"></button>
<button data-rebuild-url="/idx/rebuild"></button>
<button data-deploy-url="/ci/deploy" data-trigger-url="/ci/trigger" data-reindex-url="/idx/reindex"
 data-transfer-url="/pay/transfer" data-withdraw-url="/pay/withdraw" data-charge-url="/pay/charge"
 data-evict-url="/node/evict" data-suspend-url="/vm/suspend" data-unlock-url="/acct/unlock" data-revert-url="/doc/revert"></button>
<input data-search-url="/s/an-search?q_an=1" name="q">
<div data-source-url="/api/an-source.json?term_an=1"></div>
<div data-autocomplete-url="/s/an-auto?ac_an=1"></div>
<div data-cmp-config-cart-url="/s/an-cart?cart_an=1"></div>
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
		"/host/poweroff", "/host/halt", "/pay/refund/9", "/deploy/rollback", "/db/migrate", "/node/drain",
		"/disk/format", "/idx/rebuild", "/ci/deploy", "/ci/trigger", "/idx/reindex", "/pay/transfer",
		"/pay/withdraw", "/pay/charge", "/node/evict", "/vm/suspend", "/acct/unlock", "/doc/revert",
	} {
		if hit(p) {
			t.Errorf("名字说是动作的端点 %s 不该被请求, 命中: %v", p, hits)
		}
	}
	for _, p := range []string{"/s/an-search", "/api/an-source.json", "/s/an-auto", "/s/an-cart"} {
		if !hit(p) {
			t.Errorf("只读名字的端点 %s 丢了, 命中: %v", p, hits)
		}
	}
	got := map[string]bool{}
	for _, pt := range c.Points() {
		if pt.Location == "query" {
			got[pt.Name] = true
		}
	}
	for _, name := range []string{"q_an", "term_an", "ac_an", "cart_an"} {
		if !got[name] {
			t.Errorf("参数 %s 没有登记成注入点", name)
		}
	}
}
