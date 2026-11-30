package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 取值路由 (crawlgate.go 的第二道闸门) 对"取值"本身的两条过滤, 以及状态上限的严格性。
//
// 取值路由把 ?page=X 里的 X 展开进端点签名, 让处理器名各抓一页。它只该放行"处理器名"一类的取值:
//   - 翻页写成 字母前缀 + 数字 (p2、page-2、tab2、pg3) 是数据不是处理器, 原样折叠;
//   - 带有状态改变含义的动词 (cancel、disable、ban ……) 的取值不放出来。
//     config.IsDangerous 只认一张关键词表, 表里没有的动词不会被它挡住, 而扫描器只读不写,
//     不能系统性地把这类取值一个个展开去访问。

// rcCountFetched 数站点收到的、请求串里含 sub 的请求个数。
func rcCountFetched(hl *rcHits, sub string) int {
	n := 0
	for _, h := range hl.all() {
		if strings.Contains(h, sub) {
			n++
		}
	}
	return n
}

// 字母前缀 + 数字的翻页 (p2、page-2、tab2 ……) 与"下一页"一类的词, 都是翻页, 不是处理器。
//
// 未修复时: ?page=p2 ... p40 不是数字/十六进制/UUID/随机串, 被当成路由展开, 每个 (路径, 参数名)
// 从原来的 3 页涨到 8 + 3 = 11 页, 白白吃掉抓取与请求预算 (基线是 3)。
func TestWordPaginationStaysFolded(t *testing.T) {
	gens := map[string]func(i int) string{
		"p<N>":      func(i int) string { return fmt.Sprintf("p%d", i) },
		"page-<N>":  func(i int) string { return fmt.Sprintf("page-%d", i) },
		"page_<N>":  func(i int) string { return fmt.Sprintf("page_%d", i) },
		"tab<N>":    func(i int) string { return fmt.Sprintf("tab%d", i) },
		"pg<N>":     func(i int) string { return fmt.Sprintf("pg%d", i) },
		"P<N>":      func(i int) string { return fmt.Sprintf("P%d", i) },
		"PAGE-<N>":  func(i int) string { return fmt.Sprintf("PAGE-%d", i) },
		"Page<N>":   func(i int) string { return fmt.Sprintf("Page%d", i) },
		"sixltr<N>": func(i int) string { return fmt.Sprintf("abcdef%d", i) }, // 六个字母是前缀长度上限
	}
	for name, gen := range gens {
		t.Run(name, func(t *testing.T) {
			var vals []string
			for i := 2; i <= 40; i++ {
				vals = append(vals, gen(i))
			}
			hl := &rcHits{}
			srv := rcRoutedSite(t, "page", vals, hl)
			c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
			if got := rcCountFetched(hl, "page="); got > maxPagesPerEndpoint {
				t.Errorf("翻页 %s 应当仍折叠成 %d 个页面 (基线), 实际抓了 %d 个", name, maxPagesPerEndpoint, got)
			}
			if got := c.RouteCollapsed(); got != 0 {
				t.Errorf("翻页不参与取值路由, 不该记折叠, 实际 %d", got)
			}
		})
	}

	t.Run("words", func(t *testing.T) {
		vals := []string{"next", "prev", "previous", "last", "first", "more", "older", "newer", "Next", "NEWER", "Previous"}
		hl := &rcHits{}
		srv := rcRoutedSite(t, "page", vals, hl)
		c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
		if got := rcCountFetched(hl, "page="); got > maxPagesPerEndpoint {
			t.Errorf("'下一页'一类的词应当折叠成 %d 个页面, 实际抓了 %d 个", maxPagesPerEndpoint, got)
		}
		if got := c.RouteCollapsed(); got != 0 {
			t.Errorf("这类词不参与取值路由, 不该记折叠, 实际 %d", got)
		}
	})
}

// 对照: 翻页值混在处理器名里, 处理器照样一个个放出来 (取值路由本来要交付的东西没有丢)。
func TestRoutesStillExpandAlongsidePagination(t *testing.T) {
	handlers := []string{"home", "about", "contact", "products", "news", "faq", "team", "jobs"}
	vals := append([]string{}, "p2", "p3", "page-4", "next", "tab5")
	vals = append(vals, handlers...)
	hl := &rcHits{}
	srv := rcRoutedSite(t, "page", vals, hl)
	c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
	for _, h := range handlers {
		if !hl.has("/index.php?page=" + h) {
			t.Errorf("处理器 ?page=%s 应当被抓到 (翻页值不占路由名额), 实际请求 %v", h, hl.all())
		}
	}
	if got := rcFormPoints(c); got < len(handlers) {
		t.Errorf("八个处理器的表单都该找到, 实际 %d", got)
	}
}

// 带状态改变动词的取值不参与取值路由: 按 [-_./] 与驼峰切成词, 任何一个词是动词就不放行。
// 整词匹配, 不是子串 —— newsletter、payment、orders、runtime 这类不受影响。
func TestRouteValueOKDeniesVerbTokens(t *testing.T) {
	verbs := []string{
		"ban", "disable", "enable", "cancel", "revoke", "clear", "empty", "terminate", "uninstall", "install",
		"restart", "reboot", "shutdown", "stop", "start", "kill", "reset", "flush", "purge", "drop", "delete",
		"remove", "logout", "logoff", "signout", "unsubscribe", "approve", "reject", "publish", "unpublish",
		"activate", "deactivate", "backup", "restore", "import", "export", "sync", "run", "execute", "exec",
		"send", "pay", "buy", "order", "checkout", "confirm", "submit", "upgrade", "update", "save", "create",
		"add", "edit", "new",
	}
	var bad []string // 汇总成一条报错, 不刷屏
	for _, v := range verbs {
		for _, val := range []string{v, strings.ToUpper(v), v + "_user", "user-" + v, "admin/" + v, "x." + v + ".y", v + "_all_now"} {
			if routeValueOK(val) {
				bad = append(bad, val)
			}
		}
	}
	for _, val := range []string{"cancel_order", "clear_cache", "disable_user", "ban_user", "revoke_token", "empty_cart", "cancelOrder", "clearCache", "DisableUser"} {
		if routeValueOK(val) {
			bad = append(bad, val)
		}
	}
	if len(bad) > 0 {
		t.Errorf("这些取值含状态改变动词词, 不该算路由取值: %v", bad)
	}
	// 对照: 词里含有动词的子串、但整词不是动词的, 照旧是处理器名
	for _, val := range []string{
		"home", "about", "contact", "products", "news", "newsletter", "payment", "orders", "runtime", "address",
		"sender", "editor", "created", "starter", "bandwidth", "index", "Index", "User", "Article", "Cart", "Member",
		"Login", "com_content", "site/index", "admin.php", "about-us", "user/list/all", "NewsList", "AddressBook",
	} {
		if !routeValueOK(val) {
			t.Errorf("%q 不含动词词, 应当仍算路由取值", val)
		}
	}
}

// 字母前缀 + 数字、以及"下一页"一类的词是翻页, 不算路由取值; 长前缀或者纯字母的词不受影响。
func TestRouteValueOKDeniesWordPagination(t *testing.T) {
	no := []string{
		"p2", "P2", "p40", "pg3", "tab2", "page-2", "page_4", "page10", "PAGE-2", "Page_12", "a1", "abcdef7",
		"next", "prev", "previous", "last", "first", "more", "older", "newer", "NEXT", "Previous", "Older",
	}
	for _, v := range no {
		if routeValueOK(v) {
			t.Errorf("%q 是翻页, 不该算路由取值", v)
		}
	}
	yes := []string{"page", "pages", "tab", "nextpage", "lastly", "moreinfo", "com_content", "h", "about", "abcdefg7", "index2x"}
	for _, v := range yes {
		if !routeValueOK(v) {
			t.Errorf("%q 不是翻页, 应当仍算路由取值", v)
		}
	}
}

// rcVerbDangerous 是 config.IsDangerous 关键词表能挡住的取值 (对照, 未修复时也一个都不抓)。
var rcVerbDangerous = []string{"logout", "Delete", "site/logout", "remove_all", "exit", "drop_table", "purge", "reset-password", "deactivate", "unsubscribe", "signout", "destroy"}

// rcVerbLike 是关键词表里没有、但带状态改变动词的取值。
var rcVerbLike = []string{"cancel_order", "clear_cache", "disable_user", "ban_user", "revoke_token", "empty_cart", "terminate", "uninstall"}

// 带状态改变动词而 IsDangerous 没列的取值: 抓到的个数不能比基线多。
//
// 基线里同一个 (路径, 参数名) 的所有取值共用三个名额, 取值路由把处理器名各自拿出来单独计数之后,
// 这三个名额不能再白白留给动词类取值 —— 未修复时这八个取值每个都有自己的签名 (8 个), 基线在这个
// 站点上是 2 个 (首页那个 home 占了一个名额)。
// 版式: 动词在前 / 在后 / 夹在中间, 每一种都不多于基线。
func TestVerbLikeRouteValuesFetchedNoMoreThanBase(t *testing.T) {
	layouts := []struct {
		name string
		vals []string
		// 基线在这个版式上抓到几个动词类取值: 三个名额被前面的取值占去几个, 剩下的才轮到动词类。
		baseVerb int
	}{
		{"home在前", append(append([]string{"home"}, rcVerbDangerous...), rcVerbLike...), 2},
		{"动词在前", append(append([]string{}, rcVerbLike...), "home", "about", "contact"), 3},
		{"三个处理器占满", append(append([]string{"home", "about", "contact", "products"}, rcVerbDangerous...), rcVerbLike...), 0},
	}
	for _, param := range []string{"mod", "page", "r", "c", "view"} {
		for _, lay := range layouts {
			t.Run(param+"/"+lay.name, func(t *testing.T) {
				hl := &rcHits{}
				srv := rcRoutedSite(t, param, lay.vals, hl)
				_ = rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
				nVerb := 0
				for _, h := range hl.all() {
					low := strings.ToLower(h)
					for _, d := range rcVerbDangerous {
						if strings.Contains(low, strings.ToLower(d)) {
							t.Errorf("破坏性取值被抓了: %s", h)
						}
					}
					for _, v := range rcVerbLike {
						if strings.Contains(h, v) {
							nVerb++
						}
					}
				}
				if nVerb > lay.baseVerb {
					t.Errorf("动词类取值抓了 %d 个, 基线是 %d: 不能比基线多", nVerb, lay.baseVerb)
				}
			})
		}
	}
}

// 对照: 不含动词词的取值照旧一个个放出来 (子串像动词、整词不是, 不误伤); 动词类取值混在里面也不影响它们。
func TestRoutesWithoutVerbsStillExpandNextToVerbs(t *testing.T) {
	handlers := []string{"home", "newsletter", "payment", "orders", "sender", "runtime", "address", "contact_us"}
	vals := append(append([]string{}, rcVerbLike...), handlers...)
	hl := &rcHits{}
	srv := rcRoutedSite(t, "mod", vals, hl)
	c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
	for _, h := range handlers {
		if !hl.has("/index.php?mod=" + h) {
			t.Errorf("处理器 ?mod=%s 应当被抓到, 实际请求 %v", h, hl.all())
		}
	}
	if got := rcFormPoints(c); got < len(handlers) {
		t.Errorf("八个处理器的表单都该找到, 实际 %d", got)
	}
}

// 路由取值键的上限是严格的: 一个地址带好几个路由参数名时, 不能因为"检查时都还没满"
// 而一口气越过上限。
//
// 未修复时: 每个路径三个路由参数名, 键数到 19999 时这一个地址的三个键都通过了检查,
// 提交后 len(routeVals) = 20001, 比 routeMaxKeys 多出 (每个地址的路由参数名个数 - 1)。
func TestRouteValsCapIsStrict(t *testing.T) {
	c := rcBare(t)
	c.cfg.MaxPages = 1 << 30
	// 每个路径三个路由参数名 (page/view/mod): 每个地址新建 3 个键, 6667 个地址就该到顶
	n := routeMaxKeys/3 + 200
	var found []string
	for i := 0; i < n; i++ {
		found = append(found, fmt.Sprintf("http://a.example.com/p%d/x?page=home&view=grid&mod=forum", i))
	}
	c.collect(found)
	if got := len(c.routeVals); got > routeMaxKeys {
		t.Errorf("路由取值键 %d 个, 超出上限 %d (上限必须严格)", got, routeMaxKeys)
	}
	if got := len(c.routeVals); got != routeMaxKeys {
		t.Errorf("上限应当刚好用满 (这批地址远多于 %d 个键), 实际 %d", routeMaxKeys, got)
	}
	if got := len(c.routeCombos); got > routeMaxKeys {
		t.Errorf("路由组合键 %d 个, 超出上限 %d", got, routeMaxKeys)
	}
}

// 对照: 上限满了之后, 已有的键照样展开 (只是不再新建键)。
func TestRouteValsAtCapStillExpandKnownKeys(t *testing.T) {
	c := rcBare(t)
	c.cfg.MaxPages = 1 << 30
	var found []string
	for i := 0; i < routeMaxKeys+10; i++ {
		found = append(found, fmt.Sprintf("http://a.example.com/q%d?page=home", i))
	}
	c.collect(found)
	if got := len(c.routeVals); got != routeMaxKeys {
		t.Fatalf("前置: 上限应当刚好用满, 实际 %d", got)
	}
	// q0 已有 page 这个键: 第二个取值照样各成签名
	next := c.collect([]string{"http://a.example.com/q0?page=about", "http://a.example.com/q0?page=news"})
	if len(next) != 2 {
		t.Errorf("已有的键在上限满了之后仍应展开取值, 放行 %d/2: %v", len(next), next)
	}
	if got := len(c.routeVals); got != routeMaxKeys {
		t.Errorf("已有键上追加取值不该新建键, 实际 %d", got)
	}
}

// 一条地址上一个路由参数取值正常、另一个带动词: 整条按原签名折叠, 不能因为正常的那个参数
// 各取值各成签名, 就把带动词的取值也带着展开了 (mod 五个取值 × view 两个动词取值 = 十个地址)。
// 基线里它们共用同一个签名的三个名额, 抓三个。
func TestVerbLikeValueBesideRoutedParamStaysFolded(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		if r.URL.Path == "/index.php" {
			for _, m := range []string{"home", "about", "contact", "products", "news"} {
				for _, v := range []string{"cancel_x", "ban_y"} {
					fmt.Fprintf(&b, `<a href="/index.php?mod=%s&view=%s">x</a>`, m, v)
				}
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	_ = rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
	if got := rcCountFetched(hl, "view="); got > maxPagesPerEndpoint {
		t.Errorf("带动词取值的地址应当按原签名折叠, 最多抓 %d 个 (基线), 实际 %d 个", maxPagesPerEndpoint, got)
	}
}

// 注释里说词匹配不产生分配 (词存在栈上的定长缓冲里): 每个地址的每个路由参数都要过一遍, 不能为它多出垃圾。
func TestHasVerbTokenDoesNotAllocate(t *testing.T) {
	for _, v := range []string{"home", "com_content", "site/index", "CancelOrder", "user-disable", "a_very_long_token_that_overflows_the_buffer_x"} {
		if n := testing.AllocsPerRun(50, func() { hasVerbToken(v) }); n != 0 {
			t.Errorf("hasVerbToken(%q) 每次分配 %v 次, 应当是 0", v, n)
		}
	}
}
