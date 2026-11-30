package crawler

import (
	"fmt"
	"strings"
	"testing"
)

// crawlgate.go 里两道签名闸门的单元测试: 直接喂 collect, 精确地数放行了几个、挡下了几个。
// 站点级的测试 (真实抓取) 在 facetroute_test.go。

// enableFacetGate 在一条测试里打开分面闸门 (默认是关的, 见 facetGateEnabled)。
func enableFacetGate(t *testing.T) {
	t.Helper()
	old := facetGateEnabled
	facetGateEnabled = true
	t.Cleanup(func() { facetGateEnabled = old })
}

// 分面闸门默认关着: 它在构造的站点上会丢页面, 而收益只是效率, 没有真实站点上的证据。
// 关着的时候, 任何参数名组合都照旧排进抓取队列 (只受"同签名最多三个"这条老规矩管)。
func TestFacetGateIsOffByDefault(t *testing.T) {
	if facetGateEnabled {
		t.Fatal("分面闸门默认应当关着: 复审证明它会丢页面, 收益没有真实站点上的证据")
	}
	c := gateCrawler(t)
	c.facet = map[string]*facetState{}
	for i := 0; i < 50; i++ {
		g := newQueryGate(fmt.Sprintf("https://a.example.com/list?a=%d&b=1&c=2", i))
		if g == nil {
			t.Fatal("测试前提不成立: 应能拆出查询闸门")
		}
		if !c.facetAdmit(g) {
			t.Fatalf("闸门关着, 第 %d 个组合不该被挡", i)
		}
	}
	if len(c.facet) != 0 {
		t.Errorf("闸门关着不该记任何状态, 实际记了 %d 条路径", len(c.facet))
	}
}

func TestRouteValueOK(t *testing.T) {
	yes := []string{"home", "about", "com_content", "site/index", "Index", "admin.php", "about-us", "user/list/all"}
	no := []string{
		"", "2", "40", "007",
		"deadbeef01", "ABCDEF0123456789", // 十六进制
		"123e4567-e89b-12d3-a456-426614174000", // UUID
		"aB3dE5gH7jK9mN", "Xk29Pq83LmZ4",       // 随机令牌
		"user/123",                              // 含数字段: 数据
		strings.Repeat("a", routeValueMaxLen+1), // 太长: 不是处理器名
		// 形状不对: 跳转地址、路径穿越、编码串、带空格、分隔符位置不对、不以字母开头
		"http://fcba.fue.edu.eg", "http:", "../../etc/passwd", "..", "a..b", "/leading", "trailing/", "trailing.",
		"a b", "%2e%2e", "a%2fb", "-x", "_x", "2fa", "中文", "a?b=c", "a;b",
		"a1", "p2", "page-2", "next", "cancel_order", // 翻页与带动词的取值另有测试 (routevalue_test.go)
	}
	for _, v := range yes {
		if !routeValueOK(v) {
			t.Errorf("%q 应当算路由取值", v)
		}
	}
	for _, v := range no {
		if routeValueOK(v) {
			t.Errorf("%q 不该算路由取值", v)
		}
	}
}

// 只有视图选择类的名字参与; 动作类的 (会触发有副作用的处理器) 永远不参与。
func TestQueryGateRoutesOnlyViewNames(t *testing.T) {
	g := newQueryGate("http://a.example.com/index.php?page=home&Mod=forum&q=x&r=2&tab=&view=grid")
	if g == nil {
		t.Fatal("有查询串的地址应当拆出结果")
	}
	var routes []string
	for _, r := range g.routes {
		routes = append(routes, r.name+"="+r.value)
	}
	// 名字不分大小写; r=2 是数字 (翻页/ID), tab= 是空值, 都不算; q 不是视图选择类
	if got, want := strings.Join(routes, ","), "mod=forum,page=home,view=grid"; got != want {
		t.Errorf("路由取值 = %q, 期望 %q", got, want)
	}
	if got, want := strings.Join(g.names, ","), "q,r,tab"; got != want {
		t.Errorf("参与分面判断的名字 = %q, 期望 %q", got, want)
	}

	for _, verb := range []string{"action", "act", "do", "op", "cmd", "task", "method", "func", "fn", "step", "a", "ACTION"} {
		g := newQueryGate("http://a.example.com/x.php?" + verb + "=submit")
		if g == nil || len(g.routes) != 0 {
			t.Errorf("动作类参数 %s 不该参与取值路由: %+v", verb, g)
		}
	}
	for _, raw := range []string{"http://a.example.com/x", "http://a.example.com/x?", "%zz://bad"} {
		if newQueryGate(raw) != nil {
			t.Errorf("没有可用查询串的 %q 应当返回 nil (一步都不多走)", raw)
		}
	}
}

// 每个 (路径, 参数名) 上最多八个不同取值各自成为签名的一部分;
// 超出的取值回落到原签名、共用那三个名额, 名额也没了才丢掉并记数。
func TestCollectRouteValueCapPerPathAndName(t *testing.T) {
	c := rcBare(t)
	var found []string
	for i := 0; i < 20; i++ {
		found = append(found, "http://a.example.com/index.php?page="+rcAlpha(i))
	}
	next := c.collect(found)
	if want := routeValueCap + maxPagesPerEndpoint; len(next) != want {
		t.Errorf("20 个取值应当放行 %d 个 (八个取值 + 回落三个), 实际 %d", want, len(next))
	}
	if want := 20 - (routeValueCap + maxPagesPerEndpoint); c.RouteCollapsed() != want {
		t.Errorf("丢掉的应当记 %d 个, 实际 %d", want, c.RouteCollapsed())
	}
	// 前八个取值 (按出现顺序) 是各自独立放行的
	for i := 0; i < routeValueCap; i++ {
		if next[i] != "http://a.example.com/index.php?page="+rcAlpha(i) {
			t.Errorf("第 %d 个放行的应当是 %s, 实际 %s", i, rcAlpha(i), next[i])
		}
	}

	// 另一个路径、另一个参数名各有各的八个名额, 互不占用
	more := c.collect([]string{
		"http://a.example.com/other.php?page=" + rcAlpha(0),
		"http://a.example.com/index.php?view=" + rcAlpha(0),
		"http://a.example.com/index.php?tab=" + rcAlpha(0),
	})
	if len(more) != 3 {
		t.Errorf("换路径或换参数名应当各有独立名额, 放行 %d/3: %v", len(more), more)
	}
}

// 多个路由参数的取值组合也有上限: 单个参数八个取值管不住笛卡尔积。
//
// 三个路由参数各五个取值 (都在单个参数的上限以内) 是 125 种组合 —— 那和分面导航是同一种爆炸。
// 只放行 routeComboCap 种组合各自成签名, 其余回落到原签名、共用那三个名额。
func TestCollectRouteComboCap(t *testing.T) {
	c := rcBare(t)
	vals := []string{"a", "b", "c", "d", "e"}
	var found []string
	for _, p := range vals {
		for _, v := range vals {
			for _, tb := range vals {
				found = append(found, fmt.Sprintf("http://a.example.com/x.php?page=p%s&view=v%s&tab=t%s", p, v, tb))
			}
		}
	}
	next := c.collect(found)
	want := routeComboCap + maxPagesPerEndpoint
	if len(next) != want {
		t.Errorf("125 种组合应当放行 %d 个 (%d 种组合各一个 + 回落三个), 实际 %d", want, routeComboCap, len(next))
	}
	if got := c.RouteCollapsed(); got != len(found)-want {
		t.Errorf("丢掉的应当记 %d 个, 实际 %d", len(found)-want, got)
	}
	// 单个参数一个取值、多个参数取值互相配对的常见情形 (模块 × 控制器, 十二种) 在上限以内, 全部放行
	c2 := rcBare(t)
	var pair []string
	for _, m := range []string{"Home", "Admin"} {
		for _, ct := range []string{"Index", "User", "Product", "Cart", "Member", "News"} {
			pair = append(pair, fmt.Sprintf("http://a.example.com/index.php?m=%s&c=%s&a=index", m, ct))
		}
	}
	if next := c2.collect(pair); len(next) != len(pair) {
		t.Errorf("模块 × 控制器 = %d 种组合在上限以内, 应当全放行, 实际 %d", len(pair), len(next))
	}
	if c2.RouteCollapsed() != 0 {
		t.Errorf("不该记折叠: %d", c2.RouteCollapsed())
	}
}

// 对照: 没有路由参数的地址, 行为与原来完全一样 —— 同一个签名最多三个。
func TestCollectPlainSignatureCapUnchanged(t *testing.T) {
	c := rcBare(t)
	var found []string
	for i := 0; i < 10; i++ {
		found = append(found, fmt.Sprintf("http://a.example.com/item.php?id=%d", i))
	}
	found = append(found, "http://a.example.com/plain")
	next := c.collect(found)
	if want := maxPagesPerEndpoint + 1; len(next) != want {
		t.Errorf("同一签名最多 %d 个 + 一个无参数地址, 实际放行 %d", maxPagesPerEndpoint, len(next))
	}
	if c.RouteCollapsed() != 0 || c.FacetSkipped() != 0 {
		t.Errorf("没有路由/分面场景, 不该记数: route=%d facet=%d", c.RouteCollapsed(), c.FacetSkipped())
	}
}

// 分面闸门: 五个单参数入口 + 十个两参数组合 —— 单参数的全部放行, 组合只有额外名额个。
func TestCollectFacetExtraAllowance(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	names := []string{"a", "b", "c", "d", "e"}
	var found []string
	for _, n := range names {
		found = append(found, "http://a.example.com/s?"+n+"=1")
	}
	pairs := 0
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			found = append(found, fmt.Sprintf("http://a.example.com/s?%s=1&%s=1", names[i], names[j]))
			pairs++
		}
	}
	next := c.collect(found)
	if want := len(names) + facetExtraAllowance; len(next) != want {
		t.Errorf("应当放行 %d 个 (五个单参数 + %d 个额外名额), 实际 %d", want, facetExtraAllowance, len(next))
	}
	if want := pairs - facetExtraAllowance; c.FacetSkipped() != want {
		t.Errorf("应当挡下 %d 个组合, 实际 %d", want, c.FacetSkipped())
	}
}

// 引入了没见过的参数名就放行, 不占额外名额。
func TestCollectFacetNovelNameIsAdmitted(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	// 先用完额外名额
	var found []string
	for _, n := range []string{"a", "b", "c", "d"} {
		found = append(found, "http://a.example.com/s?"+n+"=1")
	}
	for i := 0; i < 4; i++ {
		for j := i + 1; j < 4; j++ {
			n := []string{"a", "b", "c", "d"}
			found = append(found, fmt.Sprintf("http://a.example.com/s?%s=1&%s=1", n[i], n[j])) // 6 个组合, 正好用完
		}
	}
	c.collect(found)
	if c.FacetSkipped() != 0 {
		t.Fatalf("六个组合正好用完名额, 不该挡: %d", c.FacetSkipped())
	}
	// 名额没了: 又一个已知名字的组合被挡; 带新名字 z 的照样放行
	next := c.collect([]string{
		"http://a.example.com/s?a=2&b=2&c=2",
		"http://a.example.com/s?a=3&z=3",
	})
	if len(next) != 1 || !strings.Contains(next[0], "z=3") {
		t.Errorf("只应放行带新名字 z 的那个, 实际 %v", next)
	}
	if c.FacetSkipped() != 1 {
		t.Errorf("应当挡下 1 个, 实际 %d", c.FacetSkipped())
	}
}

// 计数只数"原来会抓、现在不抓"的地址: 名额用完之后, 同一个签名的后续地址
// 由"同签名最多三个"照旧丢掉, 不再一个个算成被分面闸门挡下。
func TestCollectFacetCountsOnlyWhatWouldHaveBeenCrawled(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	var found []string
	for _, n := range []string{"a", "b", "c", "d"} {
		found = append(found, "http://a.example.com/s?"+n+"=1")
	}
	for i := 0; i < 4; i++ {
		for j := i + 1; j < 4; j++ {
			n := []string{"a", "b", "c", "d"}
			found = append(found, fmt.Sprintf("http://a.example.com/s?%s=1&%s=1", n[i], n[j]))
		}
	}
	c.collect(found) // 用完六个额外名额
	// 同一个组合 (a,b) 的十个不同取值: 原来最多抓三个, 现在一个都不抓 —— 应当记 3 个, 不是 10 个
	var more []string
	for i := 2; i < 12; i++ {
		more = append(more, fmt.Sprintf("http://a.example.com/s?a=%d&b=%d", i, i))
	}
	if next := c.collect(more); len(next) != 0 {
		t.Fatalf("名额已经用完, 同名字组合不该放行: %v", next)
	}
	if got, want := c.FacetSkipped(), maxPagesPerEndpoint-1; got != want {
		// (a,b) 这个签名在放行的六个组合里已经占过 1 个名额, 只剩 maxPagesPerEndpoint-1 个原本会抓的
		t.Errorf("FacetSkipped = %d, 期望 %d (只数原来会抓的)", got, want)
	}
}

// 额外名额按 (主机, 路径形状) 各算各的; 全是路由参数、或只有一个普通参数名的地址不受限。
func TestCollectFacetIsPerPathAndExemptsSimpleShapes(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	build := func(path string) []string {
		var f []string
		for _, n := range []string{"a", "b", "c", "d", "e"} {
			f = append(f, "http://a.example.com"+path+"?"+n+"=1")
		}
		for i, x := range []string{"a", "b", "c", "d", "e"} {
			for _, y := range []string{"a", "b", "c", "d", "e"}[i+1:] {
				f = append(f, fmt.Sprintf("http://a.example.com%s?%s=1&%s=1", path, x, y))
			}
		}
		return f
	}
	c.collect(build("/p1"))
	skippedAfterP1 := c.FacetSkipped()
	if skippedAfterP1 == 0 {
		t.Fatal("夹具有问题: /p1 应当用完了额外名额")
	}
	c.collect(build("/p2"))
	if got := c.FacetSkipped(); got != 2*skippedAfterP1 {
		t.Errorf("/p2 应当有自己的额外名额, 与 /p1 挡下一样多 (%d), 累计实际 %d", skippedAfterP1, got)
	}

	before := c.FacetSkipped()
	next := c.collect([]string{
		"http://a.example.com/p3?page=home&view=grid", // 全是路由参数
		"http://a.example.com/p3?page=about&view=list",
		"http://a.example.com/p3?page=news&view=grid",
		"http://a.example.com/p3?sort=asc&page=home", // 只有一个普通参数名 (sort)
		"http://a.example.com/p3?sort=desc&page=about",
	})
	if len(next) != 5 {
		t.Errorf("路由参数不算分面, 一个普通参数名也不受限, 应当全放行, 实际 %d/5: %v", len(next), next)
	}
	if c.FacetSkipped() != before {
		t.Errorf("这些地址不该被分面闸门挡, 实际多挡了 %d", c.FacetSkipped()-before)
	}
}

// 状态不能随地址数量无界增长: 路径数和路由键数各有上限, 超出后回落到原来的行为 (只损失优化)。
func TestCrawlGateStateIsBounded(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	c.cfg.MaxPages = 1 << 30
	var found []string
	n := facetMaxPaths + routeMaxKeys/2
	for i := 0; i < n; i++ {
		// 每个路径各带一个路由参数和一个普通参数, 于是同时撑 facet 和 routeVals
		found = append(found, fmt.Sprintf("http://a.example.com/p%d?page=home&q=1", i))
	}
	c.collect(found)
	if len(c.facet) > facetMaxPaths {
		t.Errorf("分面状态 %d 条, 超出上限 %d", len(c.facet), facetMaxPaths)
	}
	if len(c.routeVals) > routeMaxKeys {
		t.Errorf("路由取值键 %d 个, 超出上限 %d", len(c.routeVals), routeMaxKeys)
	}
	if len(c.routeCombos) > routeMaxKeys {
		t.Errorf("路由组合键 %d 个, 超出上限 %d", len(c.routeCombos), routeMaxKeys)
	}
	// 单个路径上的参数名数量也有上限
	c2 := rcBare(t)
	for i := 0; i < facetMaxNamesPerPath+20; i++ {
		c2.collect([]string{fmt.Sprintf("http://a.example.com/wide?name%d=1", i)})
	}
	if got := len(c2.facet["a.example.com/wide"].names); got > facetMaxNamesPerPath {
		t.Errorf("单路径参数名 %d 个, 超出上限 %d", got, facetMaxNamesPerPath)
	}
}

// 对照: 破坏性判定一步没松 —— 路由取值里的 logout/delete 之类照样整条跳过,
// 而且不会占用路由名额或分面名额。
func TestGatesDoNotLoosenDangerousBan(t *testing.T) {
	c := rcBare(t)
	next := c.collect([]string{
		"http://a.example.com/x.php?page=logout",
		"http://a.example.com/x.php?tab=delete-account",
		"http://a.example.com/x.php?view=exit&sort=a",
		"http://a.example.com/x.php?mod=remove&c=purge",
		"http://a.example.com/x.php?page=home", // 正常的照放
	})
	if len(next) != 1 || !strings.HasSuffix(next[0], "page=home") {
		t.Errorf("只有 page=home 该放行, 实际 %v", next)
	}
	if got := len(c.routeVals["a.example.com/x.php|page"]); got != 1 {
		t.Errorf("被跳过的破坏性取值不该占路由名额, page 上应当只有 home 一个, 实际 %d", got)
	}
}

// 对照: 路径里的数字/十六进制/UUID 折叠原样不动 (闸门只是调用它, 不改它)。
func TestNumericFoldingUntouched(t *testing.T) {
	for in, want := range map[string]string{
		"/order/10086/detail":                     "/order/{n}/detail",
		"/img/0123456789abcdef":                   "/img/{hash}",
		"/u/123e4567-e89b-12d3-a456-426614174000": "/u/{uuid}",
		"/plain/path":                             "/plain/path",
	} {
		if got := digitsToPlaceholder(in); got != want {
			t.Errorf("digitsToPlaceholder(%q) = %q, 期望 %q", in, got, want)
		}
	}
}
