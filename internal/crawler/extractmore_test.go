package crawler

import (
	"net/url"
	"strings"
	"testing"
)

func extractOf(t *testing.T, body string) *PageInfo {
	t.Helper()
	base, err := url.Parse("https://ex.com/page/")
	if err != nil {
		t.Fatalf("基准地址解析失败: %v", err)
	}
	return Extract(base, []byte(body))
}

func formActions(info *PageInfo) []string {
	var out []string
	for _, f := range info.Forms {
		out = append(out, f.Method+" "+f.Action)
	}
	return out
}

func hasForm(info *PageInfo, want string) bool {
	for _, a := range formActions(info) {
		if a == want {
			return true
		}
	}
	return false
}

// ---------- formaction ----------

// 提交按钮上的 formaction 是一整个独立端点, 而且自带表单的全套字段。
// 漏掉它等于漏掉一个带参数的 POST 接口, 这是四个缺口里最值钱的一个。
// (第三个按钮的文字不能是"清空 / 删除"这类删除类词: 标签是删除类的 formaction 按钮不产生变体,
// 见 TestDestructiveLabelFormactionVariantSkipped。这里要验证的是"formaction 会成为端点"本身。)
func TestFormActionOverrideBecomesItsOwnEndpoint(t *testing.T) {
	info := extractOf(t, `<form method="post" action="/save">
		<input name="doc" value="1">
		<button formaction="/admin/export">导出</button>
		<input type="submit" formaction="/admin/purge" value="批量处理">
	</form>`)

	for _, want := range []string{
		"POST https://ex.com/save",
		"POST https://ex.com/admin/export",
		"POST https://ex.com/admin/purge",
	} {
		if !hasForm(info, want) {
			t.Errorf("缺少端点 %s, 实际拿到 %v", want, formActions(info))
		}
	}
}

// 变体必须带着原表单的字段。只有 action 没有字段的话, 注入点就是空的,
// 等于知道有这么个接口却一个参数都打不进去。
func TestFormActionOverrideCarriesFields(t *testing.T) {
	info := extractOf(t, `<form method="post" action="/save">
		<input name="title" value="hi">
		<input name="body" value="text">
		<button formaction="/admin/export">导出</button>
	</form>`)

	var variant *Form
	for _, f := range info.Forms {
		if strings.HasSuffix(f.Action, "/admin/export") {
			variant = f
		}
	}
	if variant == nil {
		t.Fatalf("没派生出变体, 实际 %v", formActions(info))
	}
	if variant.Fields["title"] != "hi" || variant.Fields["body"] != "text" {
		t.Errorf("变体没带上字段: %v", variant.Fields)
	}
	if len(variant.Order) != 2 {
		t.Errorf("字段顺序没带过来: %v", variant.Order)
	}
}

// 字段 map 必须是深拷贝。共享一个 map 的话, 给变体填探针值会同时改掉原表单,
// 两个端点的扫描互相污染, 而且这种错误在结果里看起来像是"目标行为诡异"。
func TestFormActionOverrideDeepCopiesFields(t *testing.T) {
	info := extractOf(t, `<form method="post" action="/save">
		<input name="q" value="orig">
		<button formaction="/other">x</button>
	</form>`)
	if len(info.Forms) < 2 {
		t.Fatalf("应有原表单加变体, 实际 %v", formActions(info))
	}
	info.Forms[1].Fields["q"] = "probe"
	if info.Forms[0].Fields["q"] != "orig" {
		t.Errorf("改变体污染了原表单: 原表单 q = %q", info.Forms[0].Fields["q"])
	}
}

// type=button / type=reset 上的 formaction 浏览器根本不理会。
// 跟着它去请求就是凭空造了一个不存在的端点 —— 这是负优化, 不是覆盖面。
func TestNonSubmitFormActionIsIgnored(t *testing.T) {
	info := extractOf(t, `<form action="/save">
		<button type="button" formaction="/not/an/endpoint">按钮</button>
		<button type="reset" formaction="/also/not">重置</button>
		<input type="text" formaction="/text/field">
	</form>`)

	for _, bad := range []string{"/not/an/endpoint", "/also/not", "/text/field"} {
		for _, a := range formActions(info) {
			if strings.Contains(a, bad) {
				t.Errorf("不提交的元素上的 formaction 被当成了端点: %s", a)
			}
		}
	}
	if len(info.Forms) != 1 {
		t.Errorf("只该有原表单一个, 实际 %v", formActions(info))
	}
}

// 没写 type 的 button 默认就是提交按钮。
func TestBareButtonCountsAsSubmit(t *testing.T) {
	info := extractOf(t, `<form action="/save"><button formaction="/real">走</button></form>`)
	if !hasForm(info, "GET https://ex.com/real") {
		t.Errorf("默认提交的 button 没被采纳, 实际 %v", formActions(info))
	}
}

// formmethod 会顶掉表单的 method。方法搞错了请求多半被打回, 等于没扫。
func TestFormMethodOverrideApplies(t *testing.T) {
	info := extractOf(t, `<form method="get" action="/search">
		<input name="q" value="x">
		<button formaction="/search" formmethod="post">提交</button>
	</form>`)
	if !hasForm(info, "POST https://ex.com/search") {
		t.Errorf("formmethod 没生效, 实际 %v", formActions(info))
	}
}

// 同一个 action 出现多次只算一个端点。
func TestDuplicateFormActionsFoldTogether(t *testing.T) {
	info := extractOf(t, `<form action="/save">
		<button formaction="/x">1</button>
		<button formaction="/x">2</button>
		<button formaction="/x">3</button>
	</form>`)
	if len(info.Forms) != 2 {
		t.Errorf("重复的 action 应归并成一个, 实际 %v", formActions(info))
	}
}

// 工具条式的表单不该把抓取队列撑开。
func TestFormOverridesAreCapped(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<form action="/save">`)
	for i := 0; i < 40; i++ {
		b.WriteString(`<button formaction="/op` + string(rune('a'+i%26)) + string(rune('0'+i/26)) + `">x</button>`)
	}
	b.WriteString(`</form>`)

	info := extractOf(t, b.String())
	if len(info.Forms) > formOverrideCap+1 {
		t.Errorf("变体数 %d 超过上限 %d(+原表单)", len(info.Forms)-1, formOverrideCap)
	}
}

// ---------- 内联事件处理器 ----------

func TestEventHandlerNavigationIsExtracted(t *testing.T) {
	info := extractOf(t, `<div onclick="location.href='/go/here'">a</div>
		<span onmouseover="window.open('/hover/there')">b</span>
		<li ONCLICK="loadTab('/api/tab?id=1')">c</li>`)

	for _, want := range []string{
		"https://ex.com/go/here",
		"https://ex.com/hover/there",
		"https://ex.com/api/tab?id=1",
	} {
		if !hasLink(info.Links, want) {
			t.Errorf("缺少 %s, 实际 %v", want, info.Links)
		}
	}
}

func TestEventHandlerAttrRecognition(t *testing.T) {
	for _, k := range []string{"onclick", "onmouseover", "ONCLICK", "onpointerrawupdate"} {
		if !eventHandlerAttr(k) {
			t.Errorf("%q 应认作事件处理器", k)
		}
	}
	// on 开头但不是处理器的属性不能误伤。
	// once/one/only 靠的是长度下限挡掉 —— 最短的真处理器是 onblur(6),
	// 卡在 5 既留了余量又把这几个常见词排除在外。
	for _, k := range []string{"once", "on", "ondata-x", "on-click", "only", "one", "on_x", "onClick2"} {
		if eventHandlerAttr(k) {
			t.Errorf("%q 不该认作事件处理器", k)
		}
	}
}

// 处理器体里没有路径就什么都不该产出, 别把普通 JS 当地址。
func TestEventHandlerWithoutPathYieldsNothing(t *testing.T) {
	info := extractOf(t, `<div onclick="doThing(1); return false">a</div>
		<div onclick="fmt('2024/01/02')">b</div>`)
	if len(info.Links) != 0 {
		t.Errorf("不该提出任何链接, 实际 %v", info.Links)
	}
}

// ---------- noscript ----------

// noscript 里通常放着整套无脚本回退页面 —— 一个平行的、往往更老的入口面。
// x/net/html 把它当纯文本收着, 不重新解析就整块看不见。
func TestNoscriptContentIsParsed(t *testing.T) {
	info := extractOf(t, `<noscript>
		<a href="/nojs/home">首页</a>
		<form action="/nojs/search"><input name="q"></form>
	</noscript>`)

	if !hasLink(info.Links, "https://ex.com/nojs/home") {
		t.Errorf("noscript 里的链接没抓到: %v", info.Links)
	}
	if !hasForm(info, "GET https://ex.com/nojs/search") {
		t.Errorf("noscript 里的表单没抓到: %v", formActions(info))
	}
	// 只能有一个。x/net/html 眼下把 noscript 内容当纯文本收着, 所以重新解析
	// 是唯一一次看见它的机会; 但哪天它改成按元素解析, 就会被走两遍,
	// 同一个表单登记两次 —— 注入点跟着翻倍, 报告里全是重复项。
	if len(info.Forms) != 1 {
		t.Errorf("noscript 里的表单被重复登记了: %v", formActions(info))
	}
}

// 嵌套要有底, 否则构造一页自嵌套的 noscript 就能让提取器转不出来。
func TestNoscriptNestingIsBounded(t *testing.T) {
	body := `<noscript>&lt;noscript&gt;&lt;noscript&gt;&lt;a href="/deep"&gt;x&lt;/a&gt;&lt;/noscript&gt;&lt;/noscript&gt;</noscript>`
	done := make(chan struct{})
	go func() {
		defer close(done)
		extractOf(t, body)
	}()
	<-done // 跑不出来就是死循环, 测试会超时失败
}

// ---------- 不能负优化 ----------

// 原来就能抓到的东西, 一条都不能少。
func TestExistingExtractionUnaffected(t *testing.T) {
	info := extractOf(t, `<base href="https://ex.com/app/">
		<a href="one">1</a>
		<iframe src="/two"></iframe>
		<link href="/three">
		<object data="/four"></object>
		<embed src="/five">
		<meta http-equiv="refresh" content="0;url=/six">
		<form action="/seven"><input name="q"></form>
		<div data-url="/eight">x</div>
		<script>var u = "/nine";</script>`)

	for _, want := range []string{
		"https://ex.com/app/one",
		"https://ex.com/two",
		"https://ex.com/three",
		"https://ex.com/four",
		"https://ex.com/five",
		"https://ex.com/six",
		"https://ex.com/eight",
		"https://ex.com/nine",
	} {
		if !hasLink(info.Links, want) {
			t.Errorf("原有能力回退了, 少了 %s: %v", want, info.Links)
		}
	}
	if !hasForm(info, "GET https://ex.com/seven") {
		t.Errorf("表单回退了: %v", formActions(info))
	}
}

// 没有这些构造的普通页面, 结果必须跟以前一字不差。
func TestPlainPageGainsNothingExtra(t *testing.T) {
	info := extractOf(t, `<html><body><a href="/a">a</a><a href="/b">b</a></body></html>`)
	if len(info.Links) != 2 {
		t.Errorf("普通页面多出了链接: %v", info.Links)
	}
	if len(info.Forms) != 0 {
		t.Errorf("普通页面多出了表单: %v", formActions(info))
	}
}

// 被注释掉的标记里也有入口。
//
// 上线前临时关掉的后台链接、旧版导航、条件注释里给老 IE 的脚本 ——
// 指向的地址往往还活着, 而页面上再没有第二处提到过。
// HTML 解析器把注释整段当文本, 不重新解析一个字都看不见。
func TestCommentedOutMarkupIsExtracted(t *testing.T) {
	base := mustURL(t, "https://a.example.net/")
	body := []byte(`<html><body>
<a href="/live">在用的</a>
<!-- <a href="/admin/legacy-panel?debug=1">旧后台</a> -->
<!--[if lt IE 9]><script src="/js/ie-shim.js"></script><![endif]-->
<!-- <form action="/old/search"><input name="kw"></form> -->
</body></html>`)
	info := Extract(base, body)

	links := strings.Join(info.Links, " ")
	if !strings.Contains(links, "/admin/legacy-panel?debug=1") {
		t.Errorf("注释里的链接没挖出来: %v", info.Links)
	}
	if !strings.Contains(strings.Join(info.Scripts.External, " "), "/js/ie-shim.js") {
		t.Errorf("条件注释里的脚本没挖出来: %v", info.Scripts.External)
	}
	found := false
	for _, f := range info.Forms {
		if strings.Contains(f.Action, "/old/search") {
			found = true
		}
	}
	if !found {
		t.Errorf("注释里的表单没挖出来: %d 个表单", len(info.Forms))
	}
	// 原有的当然不能丢
	if !strings.Contains(links, "/live") {
		t.Errorf("正常链接丢了: %v", info.Links)
	}
}

// 版权头这类注释不值得走解析器。
//
// 门槛必须便宜: 绝大多数注释里一个标签都没有, 每段都重新解析
// 比整页解析还慢。
func TestBoringCommentsAreSkipped(t *testing.T) {
	for _, raw := range []string{
		" Copyright 2026 Example Inc. All rights reserved. ",
		" build: 3f2a91c ",
		" /section ",
		"",
		" <  ",
	} {
		if d, _, _ := commentDoc(raw); d != nil {
			t.Errorf("这段注释不该走解析器: %q", raw)
		}
	}
}

// 超长注释不解析 —— 整段压缩模板塞进注释是常见做法。
func TestHugeCommentIsSkipped(t *testing.T) {
	raw := ` <a href="/x"> ` + strings.Repeat("x", maxCommentBytes)
	if d, _, _ := commentDoc(raw); d != nil {
		t.Error("超过长度上限的注释不该解析")
	}
}

// 注释重解析要有预算, 不能让一页几百段注释拖垮解析。
func TestCommentBudgetIsEnforced(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < commentBudget*3; i++ {
		b.WriteString(`<!-- <a href="/c` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `">x</a> -->`)
	}
	b.WriteString("</body></html>")
	info := Extract(mustURL(t, "https://a.example.net/"), []byte(b.String()))
	if len(info.Links) > commentBudget {
		t.Errorf("注释预算没生效: 挖出 %d 条, 上限 %d", len(info.Links), commentBudget)
	}
	if len(info.Links) == 0 {
		t.Error("一条都没挖到, 预算卡得太死")
	}
}
