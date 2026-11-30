package crawler

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// 嵌套太深的页面: x/net/html 的 Parse 在"同时打开的元素超过 512 层"时直接报错放弃整页,
// Extract 原来对这个错误的处理是返回空结果 —— 整页的链接 / 表单 / 脚本静默归零, 报告里看不出异常。
// 论坛的帖子列表、老 CMS 的循环模板里漏掉一个 </div> / </font> / </center> 就能触发。
// 这一组测试守两件事: 触发时照样读得出来 (parsefallback.go), 以及没触发时一个字节都不变。

const deepBase = "https://ex.com/dir/page.html"

// deepTail 是放在深层嵌套末尾的一组"有用内容": 一条链接、一个带字段的表单、一个外部脚本。
const deepTail = `<a href="/deep">x</a><form action="/f" method="post"><input name="q"></form><script src="/s.js"></script>`

func deepPage(open string, n int, tail string) []byte {
	return []byte("<html><body>" + strings.Repeat(open, n) + tail)
}

func extractDeep(t *testing.T, body []byte) *PageInfo {
	t.Helper()
	u, err := url.Parse(deepBase)
	if err != nil {
		t.Fatal(err)
	}
	return Extract(u, body)
}

func assertDeepTail(t *testing.T, info *PageInfo, what string) {
	t.Helper()
	if !hasLink(info.Links, "https://ex.com/deep") {
		t.Errorf("%s: 链接 /deep 丢了, Links=%v", what, info.Links)
	}
	var f *Form
	for _, x := range info.Forms {
		if x.Action == "https://ex.com/f" {
			f = x
		}
	}
	if f == nil {
		t.Errorf("%s: 表单 /f 丢了, Forms=%d", what, len(info.Forms))
	} else if _, ok := f.Fields["q"]; !ok || f.Method != "POST" {
		t.Errorf("%s: 表单 /f 的字段 / 方法不对: %s %v", what, f.Method, f.Fields)
	}
	found := false
	for _, s := range info.Scripts.External {
		if s == "https://ex.com/s.js" {
			found = true
		}
	}
	if !found {
		t.Errorf("%s: 外部脚本 /s.js 丢了, Scripts=%v", what, info.Scripts.External)
	}
}

// 600 层没闭合的 div: 链接 / 表单 / 脚本都要读得出来 (改动之前三样全空)。
func TestExtractSurvivesDeepNesting(t *testing.T) {
	for _, open := range []string{"<div>", "<div class=bd>", "<font>", "<span>", "<center>", "<li><ul>"} {
		t.Run(strings.Trim(open, "<>"), func(t *testing.T) {
			info := extractDeep(t, deepPage(open, 700, deepTail))
			assertDeepTail(t, info, "700 层 "+open)
			if !info.ParsedFallback {
				t.Errorf("700 层 %s 应当走了后备解析并留下旗标", open)
			}
		})
	}
}

// 边界: 标准解析器能吃下的深度和刚好吃不下的深度, 读出来的东西必须一样。
// (旗标只在后备时才亮: 能正常解析的页面行为一个字节都不变。)
func TestDeepNestingBoundaryIsSeamless(t *testing.T) {
	ok := extractDeep(t, deepPage("<div>", 508, deepTail))
	over := extractDeep(t, deepPage("<div>", 510, deepTail))
	assertDeepTail(t, ok, "508 层")
	assertDeepTail(t, over, "510 层")
	if ok.ParsedFallback {
		t.Error("508 层标准解析器吃得下, 不该走后备")
	}
	if !over.ParsedFallback {
		t.Error("510 层标准解析器吃不下 (x/net/html 的 512 栈上限), 应当走后备")
	}
	if extractDeep(t, []byte("<html><body><a href=/x>x</a></body></html>")).ParsedFallback {
		t.Error("普通页面不该走后备")
	}
}

// 后备树里表单的内容不能因为"深"而被拍扁: 下拉框的选中项、文本域的默认文字、内联脚本的正文都要在。
// 这几样的内容挂在自己的节点下面, 拍成叶子就读不到 (select 变成 rscan, 内联脚本变空)。
func TestDeepFallbackKeepsFormAndScriptContent(t *testing.T) {
	tail := `<form action="/g" method="post">` +
		`<select name="s"><option value="">pick</option><option value="b" selected>B</option><option value="c">C</option></select>` +
		`<textarea name="t">hello</textarea><input type="radio" name="r" value="1"><input type="radio" name="r" value="2" checked>` +
		`<button name="go" value="1">go</button></form>` +
		`<script>var u = "/api/inline/x?a=1";</script><noscript><a href="/ns/link">n</a></noscript><!-- <a href="/commented/link">c</a> -->`
	info := extractDeep(t, deepPage("<div>", 600, tail))
	var f *Form
	for _, x := range info.Forms {
		if x.Action == "https://ex.com/g" {
			f = x
		}
	}
	if f == nil {
		t.Fatalf("表单 /g 丢了")
	}
	if f.Fields["s"] != "b" || f.Fields["t"] != "hello" || f.Fields["r"] != "2" {
		t.Errorf("深层表单的默认值不对: %v (期望 s=b t=hello r=2)", f.Fields)
	}
	if len(info.Scripts.Inline) != 1 || !strings.Contains(info.Scripts.Inline[0], "/api/inline/x") {
		t.Errorf("内联脚本正文丢了: %v", info.Scripts.Inline)
	}
	for _, want := range []string{"https://ex.com/api/inline/x?a=1", "https://ex.com/ns/link", "https://ex.com/commented/link"} {
		if !hasLink(info.Links, want) {
			t.Errorf("缺少 %s (内联脚本 / noscript / 注释在后备树里也要照样读), Links=%v", want, info.Links)
		}
	}
}

// 对照: 同一页内容放在浅层 (标准解析器) 和放在深层 (后备) 读出来的链接、表单、脚本必须一致。
// 这是"后备不是另一套规则"的证明: 只是树的形状不同。
func TestFallbackAgreesWithStandardParser(t *testing.T) {
	page := `<head><base href="/basedir/"><link rel="canonical" href="canon"><meta http-equiv="refresh" content="5;url=/meta/go"></head>
<a href="rel/a?x=1">a</a><area href="/area/b"><iframe src="/frame/c" srcdoc="&lt;a href='/sd/d'&gt;"></iframe>
<div data-url="/data/e?y=2" data-search-url="/data/search?q=1" onclick="location.href='/click/f'">x</div>
<form action="act" method="post" enctype="multipart/form-data"><input name="n" value="v"><select name="sel"><option>o1<option>o2</select>
<input type="checkbox" name="cb" value="1"><button formaction="/fa/g" name="b">go</button></form>
<form><input name="e"></form>
<script src="/js/h.js"></script><script>fetch("/api/i/j?k=1")</script><noscript><a href="/ns/k">k</a></noscript>
<!-- <a href="/c/l">l</a> --><noframes><a href="/nf/m">m</a></noframes>`
	norm := extractDeep(t, []byte("<html>"+page+"</html>"))
	deep := extractDeep(t, deepPage("<div>", 600, page))
	if norm.ParsedFallback || !deep.ParsedFallback {
		t.Fatalf("夹具没按预期分到两条路径: 浅层 fallback=%v 深层 fallback=%v", norm.ParsedFallback, deep.ParsedFallback)
	}
	sorted := func(x []string) string {
		y := append([]string(nil), x...)
		sort.Strings(y)
		return strings.Join(y, "\n")
	}
	if a, b := sorted(norm.Links), sorted(deep.Links); a != b {
		t.Errorf("链接不一致\n浅层:\n%s\n深层:\n%s", a, b)
	}
	if a, b := sorted(norm.Scripts.External), sorted(deep.Scripts.External); a != b {
		t.Errorf("外部脚本不一致\n浅层:\n%s\n深层:\n%s", a, b)
	}
	form := func(info *PageInfo) string {
		var out []string
		for _, f := range info.Forms {
			var kv []string
			for _, k := range f.Order {
				kv = append(kv, k+"="+f.Fields[k])
			}
			out = append(out, fmt.Sprintf("%s %s %s [%s]", f.Method, f.Action, f.Enctype, strings.Join(kv, ",")))
		}
		return strings.Join(out, "\n")
	}
	if a, b := form(norm), form(deep); a != b {
		t.Errorf("表单不一致\n浅层:\n%s\n深层:\n%s", a, b)
	}
	if len(norm.Scripts.Inline) != len(deep.Scripts.Inline) {
		t.Errorf("内联脚本个数不一致: %d vs %d", len(norm.Scripts.Inline), len(deep.Scripts.Inline))
	}
}

// 后备树的节点数有上限: 超出的字节直接不读, 旗标亮起, 内存有界。
// (8 MB 的页面里最坏有上百万个标签, 不封顶要 130 MB 级别的瞬时内存。)
func TestFallbackNodeBudgetBoundsTheTree(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>" + strings.Repeat("<div>", 600))
	for i := 0; i < maxFallbackNodes+20000; i++ {
		fmt.Fprintf(&b, `<a href="/n/%d">x</a>`, i)
	}
	info := extractDeep(t, []byte(b.String()))
	if !info.ParsedFallback || !info.FallbackTruncated {
		t.Errorf("超过节点上限应当留下 ParsedFallback 和 FallbackTruncated 两个旗标: %v %v", info.ParsedFallback, info.FallbackTruncated)
	}
	if n := len(info.Links); n == 0 || n > maxFallbackNodes {
		t.Errorf("读出的链接数 %d 应当在 (0, %d] 之内", n, maxFallbackNodes)
	}
	if !hasLink(info.Links, "https://ex.com/n/0") {
		t.Error("上限之内的链接必须照常读出")
	}
}

// 没闭合的 option 不能一层层嵌下去 (嵌深了会把下拉框之后的字段挤出表单)。
func TestFallbackUnclosedOptionsDoNotNest(t *testing.T) {
	tail := `<form action="/a"><select name="s">` + strings.Repeat(`<option value="v">t`, 300) +
		`</select><input name="after"></form>`
	info := extractDeep(t, deepPage("<div>", 600, tail))
	if len(info.Forms) != 1 {
		t.Fatalf("应当读到 1 个表单, 实际 %d", len(info.Forms))
	}
	f := info.Forms[0]
	if f.Fields["s"] != "v" {
		t.Errorf("300 个没闭合的 option 之后下拉框的值不对: %q", f.Fields["s"])
	}
	if _, ok := f.Fields["after"]; !ok {
		t.Errorf("下拉框之后的字段 after 丢了: %v", f.Fields)
	}
}

// 嵌套的 <form> 开始标签按规范忽略 (和标准解析器一致): 内层的字段并进外层表单, 只读到 1 个表单。
func TestFallbackNestedFormStartTagIsIgnored(t *testing.T) {
	tail := `<form action="/a"><form action="/b"><input name="x"></form>`
	info := extractDeep(t, deepPage("<div>", 600, tail))
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/a" {
		t.Fatalf("嵌套的 <form> 应当被忽略, 只剩外层 /a, 实际 %d 个", len(info.Forms))
	}
	if _, ok := info.Forms[0].Fields["x"]; !ok {
		t.Errorf("内层表单的字段 x 应当并进外层表单: %v", info.Forms[0].Fields)
	}
	std := extractDeep(t, []byte("<html><body>"+tail))
	if len(std.Forms) != len(info.Forms) || std.Forms[0].Action != info.Forms[0].Action {
		t.Errorf("后备和标准解析器对嵌套 form 的结论应当一致: 标准 %d 个 vs 后备 %d 个", len(std.Forms), len(info.Forms))
	}
}

// 超过深度上限被拍成叶子的元素, 它们的结束标签要成对吃掉 —— 不然一个多余的 </div> 会把栈里真正的某一层
// (甚至包着表单的那层) 提前弹掉, 表单后面的字段就掉到表单外面去了。
// 夹具: 表单在第 394 层, 表单里再开 20 个 div (6 个入栈, 14 个超过上限当叶子), 20 个 </div> 之后还有一个字段。
func TestFallbackStrayEndTagsDoNotCloseTheForm(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>" + strings.Repeat("<div>", 390))
	b.WriteString(`<form action="/h" method="post">` + strings.Repeat("<div>", 20))
	b.WriteString(`<input name="deep1">` + strings.Repeat("</div>", 20) + `<input name="late"></form><a href="/after-form">x</a>`)
	b.WriteString(strings.Repeat("<span>", 600)) // 表单之后再堆到超过解析器的 512 层上限, 触发后备
	// 页面超过 maxOwnPassBytes 时 formown.go 的"解析器 form 指针"补全不再运行 (见 pointerControls),
	// 这里要测的是后备树自己的结构, 不能让那条补全把字段救回来。
	b.WriteString("<p>" + strings.Repeat("x", maxOwnPassBytes) + "</p>")
	info := extractDeep(t, []byte(b.String()))
	if !info.ParsedFallback {
		t.Fatal("夹具应当触发后备")
	}
	var f *Form
	for _, x := range info.Forms {
		if x.Action == "https://ex.com/h" {
			f = x
		}
	}
	if f == nil {
		t.Fatalf("表单 /h 丢了, 实际 %d 个表单", len(info.Forms))
	}
	for _, name := range []string{"deep1", "late"} {
		if _, ok := f.Fields[name]; !ok {
			t.Errorf("字段 %s 丢了: %v", name, f.Fields)
		}
	}
	if !hasLink(info.Links, "https://ex.com/after-form") {
		t.Errorf("表单之后的链接丢了: %v", info.Links)
	}
}
