package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// 分面导航与取值路由的站点级测试: 起真实站点、跑真实抓取, 看实际抓到了哪些页面。
// 内部函数的单元测试在 crawlgate_test.go。

// ---------------------------------------------------------------- 分面导航

var rcFacetNames = []string{"color", "size", "brand", "material", "price", "sort", "rating", "shipping"}

// rcFacetSite 起一个分面导航站点: /shop 上有 k 个筛选条件, 每个三个取值,
// 每个页面都给出"再加一个筛选条件"的链接 —— 参数名的每个子集都是一个新的端点签名。
func rcFacetSite(t *testing.T, k int, hl *rcHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := r.URL.Query()
		var b strings.Builder
		b.WriteString("<html><body>")
		for _, f := range rcFacetNames[:k] {
			if q.Get(f) != "" {
				continue
			}
			for _, v := range []string{"a", "b", "c"} {
				nq := url.Values{}
				for kk, vv := range q {
					nq[kk] = vv
				}
				nq.Set(f, v)
				fmt.Fprintf(&b, `<a href="/shop?%s">%s=%s</a>`, nq.Encode(), f, v)
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 筛选条件一多, 抓取页数不能跟着 2^k 走; 而注入点一个都不能少。
//
// 改动前 (每个筛选条件三个取值): k=4 抓 43 页, k=6 抓 124 页, k=8 抓 277 页,
// 而它们全是同一份模板, 注入点只有 k+2 个。
func TestFacetExplosionIsBoundedAndPointsUnchanged(t *testing.T) {
	enableFacetGate(t)
	for _, k := range []int{4, 6, 8} {
		t.Run(fmt.Sprintf("k=%d", k), func(t *testing.T) {
			hl := &rcHits{}
			srv := rcFacetSite(t, k, hl)
			c := rcCrawl(t, []string{srv.URL + "/shop"}, nil)

			if got := len(c.Pages()); got > 40 {
				t.Errorf("k=%d 抓了 %d 页, 上限 40 (改动前 k=8 是 277)", k, got)
			}
			// 注入点: 每个筛选条件一个查询参数点, 加上路径段上的两个 —— 与是否抓那些组合页无关
			want := []string{"GET /shop path:append", "GET /shop path:seg0"}
			for _, n := range rcFacetNames[:k] {
				want = append(want, "GET /shop query:"+n)
			}
			sort.Strings(want)
			if got := rcPointKeys(c, srv.URL); !rcSameStrings(got, want) {
				t.Errorf("注入点必须与不设闸门时完全一致:\n  want %v\n  got  %v", want, got)
			}
			// 一个筛选条件单独出现的页面 (k 个条件 × 三个取值) 一个都不能少抓:
			// 它们各自只有一个参数名, 归"同签名最多三个"管, 不受分面闸门影响
			for _, f := range rcFacetNames[:k] {
				for _, v := range []string{"a", "b", "c"} {
					if !hl.has("/shop?" + f + "=" + v) {
						t.Errorf("单个筛选条件的页面 /shop?%s=%s 没抓到", f, v)
					}
				}
			}
			if k == 8 && c.FacetSkipped() == 0 {
				t.Error("k=8 时闸门必须挡下过组合页, 并且记数")
			}
		})
	}
}

// 对照: 只有某个参数组合才链向某个处理器的站点, 处理器仍然抓得到 (走共享的额外名额)。
//
// 首页给出四个单参数入口和六个两参数组合, 每个组合页各链一个独有的处理器。
// 组合页都是"已知参数名的新组合", 全靠额外名额进队列 —— 六个组合正好用完六个名额。
// 第七个组合 (三个参数) 排在后面, 名额没有了: 挡下并记数, 它上面的参数照旧登记成注入点。
func TestFacetCombinationStillReachable(t *testing.T) {
	enableFacetGate(t)
	names := []string{"a", "b", "c", "d"}
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/":
			var b strings.Builder
			b.WriteString("<html><body>")
			for _, n := range names {
				fmt.Fprintf(&b, `<a href="/list?%s=1">%s</a>`, n, n)
			}
			for i := 0; i < len(names); i++ {
				for j := i + 1; j < len(names); j++ {
					fmt.Fprintf(&b, `<a href="/list?%s=1&%s=1">%s%s</a>`, names[i], names[j], names[i], names[j])
				}
			}
			b.WriteString(`<a href="/list?a=1&b=1&c=1">abc</a></body></html>`)
			fmt.Fprint(w, b.String())
		case r.URL.Path == "/list" && len(q) >= 2:
			// 组合页: 链到以参数名命名的独有处理器
			var keys []string
			for k := range q {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Fprintf(w, `<html><body><a href="/handler/%s">h</a></body></html>`, strings.Join(keys, ""))
		default:
			fmt.Fprint(w, `<html><body>leaf</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)
	c := rcCrawl(t, []string{srv.URL + "/"}, nil)

	for _, h := range []string{"ab", "ac", "ad", "bc", "bd", "cd"} {
		if !hl.has("/handler/" + h) {
			t.Errorf("处理器 /handler/%s 只能从组合页到达, 却没抓到 (额外名额应当够用)", h)
		}
	}
	if hl.has("/handler/abc") {
		t.Error("第七个组合本该被闸门挡下 (额外名额 6 个已用完)")
	}
	if got := c.FacetSkipped(); got != 1 {
		t.Errorf("应当只挡下 1 个组合页, 实际 %d", got)
	}
	// 被挡下的地址也照样登记过: 首页给出的每个查询参数名都有注入点
	keys := strings.Join(rcPointKeys(c, srv.URL), "\n")
	for _, n := range names {
		if !strings.Contains(keys, "GET /list query:"+n) {
			t.Errorf("参数 %s 没登记成注入点", n)
		}
	}
}

// ---------------------------------------------------------------- 取值路由

// rcRoutedSite 起一个取值路由站点: index.php?<param>=<值> 里, 值决定走哪个处理器。
// 每个处理器页面带一个独有的 POST 表单 (action /submit_<值>, 字段 f_<值>),
// 只有真的抓到 ?<param>=<值> 才看得到 —— 拿它数"放出了几个处理器"。
func rcRoutedSite(t *testing.T, param string, values []string, hl *rcHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		if r.URL.Path == "/index.php" {
			cur := r.URL.Query().Get(param)
			for _, v := range values {
				fmt.Fprintf(&b, `<a href="/index.php?%s=%s">%s</a>`, param, v, v)
			}
			if cur != "" {
				fmt.Fprintf(&b, `<form method="post" action="/submit_%s"><input name="f_%s" value="x"></form>`, cur, cur)
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv
}

var rcRouteValues = []string{"home", "about", "contact", "products", "news", "faq", "team", "jobs", "blog", "press", "legal", "search"}

func rcFormPoints(c *Crawler) int {
	n := 0
	for _, k := range rcPointKeys(c, "") {
		if strings.Contains(k, "/submit_") {
			n++
		}
	}
	return n
}

// 视图选择类参数: 取值决定处理器的站点, 不能再被折叠成三个页面。
//
// 改动前 12 个处理器只抓到 3 个 (端点签名只看参数名, ?page=home 和 ?page=about 是同一个签名),
// 其余 9 个处理器里的表单一个都看不到。现在每个取值各自成为签名的一部分,
// 每个 (路径, 参数名) 上最多八个取值; 超出的取值回落到原签名、共用原来那三个名额 ——
// 所以最多抓 8 + 3 = 11 个, 丢下的一个记进 RouteCollapsed。
func TestValueRoutedHandlersAreCrawled(t *testing.T) {
	for _, param := range []string{"page", "mod", "r", "view", "tab", "module", "route", "section", "controller", "option", "c", "m"} {
		t.Run(param, func(t *testing.T) {
			hl := &rcHits{}
			srv := rcRoutedSite(t, param, rcRouteValues, hl)
			c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)

			fetched := 0
			for _, h := range hl.all() {
				if strings.Contains(h, param+"=") {
					fetched++
				}
			}
			want := routeValueCap + maxPagesPerEndpoint
			if fetched != want {
				t.Errorf("?%s= 的 12 个处理器应当抓到 %d 个 (八个取值 + 回落三个), 实际 %d", param, want, fetched)
			}
			if got := rcFormPoints(c); got != want {
				t.Errorf("处理器页面里的表单应当找到 %d 个, 实际 %d (改动前是 3)", want, got)
			}
			if got := c.RouteCollapsed(); got != len(rcRouteValues)-want {
				t.Errorf("被折叠丢下的取值页应当记 %d 个, 实际 %d", len(rcRouteValues)-want, got)
			}
		})
	}
}

// 对照: 动作类参数 (action、act、do、op、cmd、task、method、func、fn、step) 保持折叠。
//
// 扫描器只读不写。这类参数的不同取值常常对应删除、提交、下一步之类有副作用的处理器,
// 把它们展开成一个个独立页面去抓, 等于系统性地去点它们。这条在改动前后都必须成立。
func TestActionVerbParamsStayFolded(t *testing.T) {
	for _, param := range []string{"action", "act", "do", "op", "cmd", "task", "method", "func", "fn", "step"} {
		t.Run(param, func(t *testing.T) {
			hl := &rcHits{}
			srv := rcRoutedSite(t, param, rcRouteValues, hl)
			c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)

			fetched := 0
			for _, h := range hl.all() {
				if strings.Contains(h, param+"=") {
					fetched++
				}
			}
			if fetched != maxPagesPerEndpoint {
				t.Errorf("?%s= 应当仍然折叠成 %d 个页面, 实际抓了 %d 个", param, maxPagesPerEndpoint, fetched)
			}
			if got := rcFormPoints(c); got != maxPagesPerEndpoint {
				t.Errorf("表单点应当只有 %d 个, 实际 %d", maxPagesPerEndpoint, got)
			}
			if got := c.RouteCollapsed(); got != 0 {
				t.Errorf("动作类参数不参与取值路由, 不该记折叠, 实际 %d", got)
			}
		})
	}
}

// 对照: 翻页 (?page=2 ... ?page=40) 原样折叠, 一个页面都不多抓。
func TestPaginationStaysFolded(t *testing.T) {
	var values []string
	for i := 2; i <= 40; i++ {
		values = append(values, fmt.Sprint(i))
	}
	// 十六进制串、UUID、随机令牌同样是数据, 不是路由
	values = append(values, "deadbeef01", "123e4567-e89b-12d3-a456-426614174000", "aB3dE5gH7jK9mN")
	hl := &rcHits{}
	srv := rcRoutedSite(t, "page", values, hl)
	c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)

	fetched := 0
	for _, h := range hl.all() {
		if strings.Contains(h, "page=") {
			fetched++
		}
	}
	if fetched != maxPagesPerEndpoint {
		t.Errorf("翻页应当仍然折叠成 %d 个页面, 实际抓了 %d 个", maxPagesPerEndpoint, fetched)
	}
	if got := c.RouteCollapsed(); got != 0 {
		t.Errorf("数字/十六进制/UUID/随机串不参与取值路由, 不该记折叠, 实际 %d", got)
	}
}

// ThinkPHP 风格 ?m=Home&c=<控制器>&a=index: 三个参数名永远一样, 控制器取值决定处理器。
// 改动前 12 个控制器只抓到 3 个; 现在 c 的取值各自成为签名的一部分。
// (a 是动作类名字, 不参与; 分面闸门也不会把这种"全是路由参数"的地址当成筛选组合去限量。)
func TestThinkPHPStyleRoutesAreCrawled(t *testing.T) {
	// 控制器名里不放 Order、Pay 这类带状态改变动词的词: 它们按 routeVerbTokens 不展开 (routevalue_test.go 测)。
	ctrls := []string{"Index", "User", "Article", "Product", "Goods", "Cart", "Wallet", "Member", "News", "Search", "Login", "Admin"}
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := r.URL.Query()
		var b strings.Builder
		b.WriteString("<html><body>")
		for _, ct := range ctrls {
			fmt.Fprintf(&b, `<a href="/index.php?m=Home&c=%s&a=index">%s</a>`, ct, ct)
		}
		if cur := q.Get("c"); cur != "" {
			fmt.Fprintf(&b, `<form method="post" action="/submit_%s"><input name="f_%s"></form>`, cur, cur)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	c := rcCrawl(t, []string{srv.URL + "/index.php?m=Home&c=Index&a=index"}, nil)

	want := routeValueCap + maxPagesPerEndpoint
	if got := rcFormPoints(c); got < want {
		t.Errorf("12 个控制器应当至少找到 %d 个处理器的表单 (改动前 4 个), 实际 %d", want, got)
	}
	if got := c.FacetSkipped(); got != 0 {
		t.Errorf("全是路由参数的地址不该被分面闸门挡, 实际挡了 %d 个", got)
	}
}
