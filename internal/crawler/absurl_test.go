package crawler

import (
	"strings"
	"testing"
)

func pathsOf(es []MinedEndpoint) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Path)
	}
	return out
}

func findEndpoint(es []MinedEndpoint, path string) *MinedEndpoint {
	for i := range es {
		if es[i].Path == path {
			return &es[i]
		}
	}
	return nil
}

func hasStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// 门户 的那条, 原样搬过来。
//
// 这是绝对地址挖掘要解决的问题本身: jsPathRe 要求 / 开头, 所以
// 完整写法的跨主机接口一条都看不见。通配符扫描下 m.stock.example.com
// 在授权范围内, 而 returnUrl 正是最值得探的那种参数。
const portalAbsSnippet = `
	var LCS = "https://isale.land.example.com/LCS/?SYAppType=pc&SYPageType=" + t
		+ "&lat=" + lat + "&lan=" + lan + "&zoom=" + z;
	location.href = "https://m.stock.example.com/financeMember/agreement?returnUrl=" + encodeURIComponent(u);`

func TestFindsCrossHostEndpoints(t *testing.T) {
	es := MineAbsEndpoints(portalAbsSnippet)
	lcs := findEndpoint(es, "https://isale.land.example.com/LCS/")
	if lcs == nil {
		t.Fatalf("没挖到 LCS 端点, 实际 %v", pathsOf(es))
	}
	for _, want := range []string{"SYAppType", "SYPageType", "lat", "lan", "zoom"} {
		if !hasStr(lcs.Params, want) {
			t.Errorf("LCS 端点少了参数 %s, 实际 %v", want, lcs.Params)
		}
	}
	ag := findEndpoint(es, "https://m.stock.example.com/financeMember/agreement")
	if ag == nil || !hasStr(ag.Params, "returnUrl") {
		t.Errorf("没挖到 returnUrl 这条, 实际 %v", pathsOf(es))
	}
}

// 协议相对写法也要认。老站点里这种比完整写法还常见 ——
// 实测 foot.js 13 条协议相对对 6 条完整, title.js 8 条对 1 条。
func TestProtocolRelativeIsMined(t *testing.T) {
	js := `var u = "//ac.o2.example.com/php/show.php?loc_id=119&func_type=1&v=1&ran=" + Math.random();`
	e := findEndpoint(MineAbsEndpoints(js), "//ac.o2.example.com/php/show.php")
	if e == nil {
		t.Fatalf("协议相对地址没认出来")
	}
	for _, want := range []string{"loc_id", "func_type", "v", "ran"} {
		if !hasStr(e.Params, want) {
			t.Errorf("少了参数 %s, 实际 %v", want, e.Params)
		}
	}
}

// XML 命名空间和许可证地址不是端点。
//
// 这些在压缩产物里遍地都是 —— 每个用了 SVG 的脚本都带一条 w3.org。
// 不排掉的话, 名额先被它们占掉, 真端点反而进不来。
func TestSpecHostsAreSkipped(t *testing.T) {
	js := `
		el.setAttribute("xmlns", "http://www.w3.org/2000/svg");
		var s = "http://schema.org/Product";
		var l = "https://opensource.org/licenses/MIT";`
	if got := MineAbsURLs(js); len(got) != 0 {
		t.Errorf("规范地址不该留, 实际 %v", got)
	}
}

// 静态资源不是入口。
func TestStaticAssetsAreSkipped(t *testing.T) {
	js := `
		var a = "https://cdn.example.net/app/main.js";
		var b = "//img.example.net/logo.png";
		var c = "https://cdn.example.net/style/app.css";`
	if got := MineAbsURLs(js); len(got) != 0 {
		t.Errorf("静态资源不该留, 实际 %v", got)
	}
}

// 图片变换接口不是应用入口。
//
// 实测 bing.html: 40 个端点名额里有 25 个被 cdn-dynmedia-1.microsoft.com
// 的缩放地址占掉, 每一条参数都是 resMode,op_usm,wid,hei,qlt,fmt,fit。
// 这类地址没有扩展名, 只能从参数形态上认。
func TestImageTransformEndpointsAreSkipped(t *testing.T) {
	js := `var i = "https://cdn.example.net/is/image/corp/hero?resMode=sharp2&op_usm=1.5&wid=1920&hei=1080&qlt=100&fit=constrain";`
	if got := MineAbsEndpoints(js); len(got) != 0 {
		t.Errorf("图片变换地址不该报成端点, 实际 %v", pathsOf(got))
	}
}

// 只要有一个参数不是缩放旋钮, 就得留下。
//
// 宁可多留: 漏掉一个真端点的代价, 比多探一个图片地址大得多。
func TestMixedParamsSurviveAssetFilter(t *testing.T) {
	js := `var i = "https://cdn.example.net/render?wid=100&hei=100&callback=draw";`
	if got := MineAbsEndpoints(js); len(got) != 1 {
		t.Errorf("带 callback 的应该留下, 实际 %v", pathsOf(got))
	}
}

// 同一个端点在页面上出现几十次是常态, 归并必须发生在截断之前。
//
// 实测 bing.html: go.microsoft.com/fwlink 一处就占 4 个名额,
// 先截断的话后半页的端点一个都进不来。
func TestDedupeHappensBeforeCap(t *testing.T) {
	var b strings.Builder
	// 先放 60 条重复的, 再放一条独一无二的。归并在前, 后面那条才进得来。
	for i := 0; i < 60; i++ {
		b.WriteString(`x("https://a.example.net/fwlink?linkid=1");` + "\n")
	}
	b.WriteString(`y("https://b.example.net/uniq?zzqOnly=1");` + "\n")
	es := MineAbsEndpoints(b.String())
	if findEndpoint(es, "https://b.example.net/uniq") == nil {
		t.Errorf("重复项吃光了名额, 唯一的那条没进来: %v", pathsOf(es))
	}
	if n := len(es); n > maxAbsEndpointsPerScript {
		t.Errorf("超过上限: %d", n)
	}
}

// 名额必须和相对路径分开算, 否则就是拿新能力换旧能力。
func TestAbsBudgetIsSeparateFromPaths(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		b.WriteString(`load("https://cdn` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `.example.net/p/x");` + "\n")
	}
	b.WriteString(`go("/internal/admin/panel");` + "\n")
	if !hasStr(MinePaths(b.String()), "/internal/admin/panel") {
		t.Error("相对路径被绝对地址挤掉了 —— 这就是负优化")
	}
}

// HTML 属性里的 &amp; 会让参数名全都多顶一个 amp; 前缀。
func TestAmpEntityIsStrippedFromParamNames(t *testing.T) {
	js := `<a href="https://x.example.net/go?a=1&amp;target=2&amp;next=3">`
	e := findEndpoint(MineAbsEndpoints(js), "https://x.example.net/go")
	if e == nil {
		t.Fatalf("没挖到端点")
	}
	for _, p := range e.Params {
		if strings.HasPrefix(p, "amp;") {
			t.Errorf("参数名带着 amp; 前缀: %v", e.Params)
		}
	}
	if !hasStr(e.Params, "target") || !hasStr(e.Params, "next") {
		t.Errorf("参数名不对: %v", e.Params)
	}
}

// 没有参数的地址不算端点, 但仍然是值得跟的链接。
func TestBareURLIsLinkNotEndpoint(t *testing.T) {
	js := `var u = "https://m.land.example.com/api/userAgreeStatus";`
	if got := MineAbsEndpoints(js); len(got) != 0 {
		t.Errorf("没有参数不该算端点, 实际 %v", pathsOf(got))
	}
	if got := MineAbsURLs(js); !hasStr(got, "https://m.land.example.com/api/userAgreeStatus") {
		t.Errorf("应该作为链接留下, 实际 %v", got)
	}
}

// 拼出来的地址不是真地址。
func TestTemplatedHostsAreSkipped(t *testing.T) {
	js := "var u = \"https://${env}.example.net/api\"; var v = \"//%s.example.net/api\";"
	if got := MineAbsURLs(js); len(got) != 0 {
		t.Errorf("带占位符的主机不该留, 实际 %v", got)
	}
}

func TestAbsEmptyInput(t *testing.T) {
	if got := MineAbsURLs(""); len(got) != 0 {
		t.Errorf("空输入应返回空")
	}
	if got := MineAbsEndpoints(""); len(got) != 0 {
		t.Errorf("空输入应返回空")
	}
}

// 搜索参数绝不能被当成图片旋钮。
//
// 这条守卫是拿一次自己写出来的漏报换的: 初稿的 assetParams 里放了
// q、w、h、size、format, 于是 "?q=" 的搜索接口 —— 最值钱的那种端点 ——
// 被当成图片变换地址直接丢掉。降噪规则写宽一格, 代价就是整类漏报。
func TestSearchParamsAreNeverAssetParams(t *testing.T) {
	for _, p := range []string{"q", "w", "h", "s", "size", "format", "query",
		"keyword", "search", "callback", "url", "redirect", "next", "lang"} {
		if assetParams[p] {
			t.Errorf("%s 不该在图片旋钮表里 —— 它是常见的应用参数", p)
		}
	}
	js := `var u = "https://s.example.net/search?q=hello";`
	if e := findEndpoint(MineAbsEndpoints(js), "https://s.example.net/search"); e == nil {
		t.Error("单参数的搜索端点被滤掉了")
	}
}

// 参数太少不触发图片规则。图片地址上的旋钮从来都是成串出现的。
func TestFewParamsNeverTriggerAssetRule(t *testing.T) {
	js := `var u = "https://a.example.net/x?wid=100&hei=100";`
	if e := findEndpoint(MineAbsEndpoints(js), "https://a.example.net/x"); e == nil {
		t.Error("只有两个参数就不该按图片地址处理")
	}
}

// 脚本里写死的 IP 地址要认。
//
// 这不是为了测试方便。一条 http://10.0.3.14:8080/api 写在前端脚本里,
// 说明存在一个外面看不到的内部服务 —— 那是最值钱的侦察线索之一。
// 初稿的"顶级域必须是字母"把这一整类切掉了, 连带把按 IP 扫描的场景
// 也弄坏了: CSP 和 Link 头两条通路在 127.0.0.1 上整个断掉。
func TestIPHostsAreMined(t *testing.T) {
	js := `
		var internal = "http://10.0.3.14:8080/api/status?verbose=1";
		var local = "//192.168.1.9/admin/config?section=net";`
	got := MineAbsURLs(js)
	if !hasStr(got, "http://10.0.3.14:8080/api/status?verbose=1") {
		t.Errorf("内网地址没认出来, 实际 %v", got)
	}
	if e := findEndpoint(MineAbsEndpoints(js), "//192.168.1.9/admin/config"); e == nil {
		t.Error("IP 主机的端点没认出来")
	}
}

// 版本号不是主机名。
func TestVersionStringsAreNotHosts(t *testing.T) {
	if hostLooksReal("jquery.3.6") {
		t.Error("jquery.3.6 不该算主机")
	}
	if hostLooksReal("noDotAtAll") {
		t.Error("没有点的不该算主机")
	}
	if !hostLooksReal("api.example.net") || !hostLooksReal("10.0.0.1") {
		t.Error("正常主机和 IP 都该算")
	}
}
