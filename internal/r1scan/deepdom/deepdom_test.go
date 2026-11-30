package deepdom

import (
	"strings"
	"testing"
)

func TestAnalyzeDirectFlowToInnerHTML(t *testing.T) {
	js := `var h = location.hash.substring(1); document.getElementById("x").innerHTML = h;`
	got := Analyze("https://a.com/p", "", js)
	if len(got) == 0 {
		t.Fatal("location.hash -> innerHTML 这条数据流没有被发现")
	}
	f := got[0]
	if f.Source != "location.hash" {
		t.Errorf("源认错了: %s", f.Source)
	}
	if f.Sink != "innerHTML" {
		t.Errorf("接收点认错了: %s", f.Sink)
	}
	if f.Kind != "html" {
		t.Errorf("类别应当是 html, 得到 %s", f.Kind)
	}
	if f.Severity() != "high" {
		t.Errorf("HTML 注入类应当是 high, 得到 %s", f.Severity())
	}
}

func TestAnalyzeIndirectFlow(t *testing.T) {
	js := `var raw = decodeURIComponent(location.search.split("q=")[1]);
	       var clean = raw.replace(/x/g, "");
	       document.body.insertAdjacentHTML("beforeend", clean);`
	got := Analyze("https://a.com/p", "", js)
	if len(got) == 0 {
		t.Fatal("经过两级变量中转的数据流没有被发现")
	}
	if got[0].Sink != "insertAdjacentHTML" {
		t.Errorf("接收点认错了: %s", got[0].Sink)
	}
}

func TestAnalyzeExecSinks(t *testing.T) {
	js := `window.name && eval(window.name);`
	got := Analyze("https://a.com/p", "", js)
	found := false
	for _, f := range got {
		if f.Sink == "eval" && f.Kind == "js" {
			found = true
		}
	}
	if !found {
		t.Fatalf("window.name -> eval 没有被发现: %+v", got)
	}
}

func TestAnalyzeURLSinks(t *testing.T) {
	js := `var t = new URLSearchParams(location.search).get("next");
	       location.href = t;`
	got := Analyze("https://a.com/p", "", js)
	found := false
	for _, f := range got {
		if f.Sink == "location.href" && f.Kind == "url" {
			found = true
		}
	}
	if !found {
		t.Fatalf("URLSearchParams -> location.href 没有被发现: %+v", got)
	}
}

func TestAnalyzeExtendedSinks(t *testing.T) {
	// rscan 自带钩子没挂的这几类接收点必须能认出来, 这是这一层存在的理由。
	cases := []struct {
		name string
		js   string
		sink string
	}{
		{"on* 属性赋值", `el.setAttribute("onerror", location.hash);`, "setAttribute"},
		{"script.text", `s.text = location.hash;`, "script.text"},
		{"cssText", `el.style.cssText = location.hash;`, "cssText"},
		{"jQuery.load", `$("#x").load(location.hash);`, "jQuery.load"},
		{"srcdoc", `f.srcdoc = location.hash;`, "srcdoc"},
		{"outerHTML", `el.outerHTML = location.hash;`, "outerHTML"},
	}
	for _, c := range cases {
		got := Analyze("https://a.com/p", "", c.js)
		hit := false
		for _, f := range got {
			if strings.Contains(f.Sink, c.sink) || f.Sink == c.sink {
				hit = true
			}
		}
		if !hit {
			t.Errorf("%s: 没有认出接收点 %s, 得到 %+v", c.name, c.sink, got)
		}
	}
}

func TestAnalyzeRejectsFarApart(t *testing.T) {
	// 源和接收点相隔几十万字符不该凑成一条发现 —— 压缩产物是一整行,
	// 窗口不设限的话每个站点都会报出一堆假数据流。
	js := `var h = location.hash;` + strings.Repeat("var filler = 1; // padding padding padding\n", 2000) +
		`document.body.innerHTML = h;`
	got := Analyze("https://a.com/p", "", js)
	if len(got) != 0 {
		t.Errorf("相隔过远的数据流不该被报出来, 得到 %+v", got)
	}
}

func TestContainsIdent(t *testing.T) {
	if !containsIdent("a = b + c", "b") {
		t.Error("独立的标识符应当匹配")
	}
	if containsIdent("max = 1", "x") {
		t.Error("x 不应当匹配到 max 里")
	}
	if containsIdent("prefix = 1", "fix") {
		t.Error("fix 不应当匹配到 prefix 里")
	}
	if !containsIdent("a|b", "b") {
		t.Error("被符号分隔的标识符应当匹配")
	}
}

func TestCandidatesCoverSources(t *testing.T) {
	cands := candidatesFor("https://a.com/page?x=1", nil)
	got := map[string]bool{}
	for _, c := range cands {
		got[c.source] = true
	}
	for _, want := range []string{"location.hash", "location.search", "window.name",
		"localStorage/sessionStorage", "history.state", "postMessage"} {
		if !got[want] {
			t.Errorf("候选里缺少输入源 %s", want)
		}
	}
	// 片段类候选必须把污点真的放进 URL。
	fragFound := false
	for _, c := range cands {
		if c.source == "location.hash" && strings.Contains(c.url, "#") && strings.Contains(c.url, taintRaw) {
			fragFound = true
		}
	}
	if !fragFound {
		t.Error("片段候选里没有把污点放进 URL 片段")
	}
	// 非 URL 源必须带上对应的布置值。
	for _, c := range cands {
		switch c.source {
		case "window.name":
			if c.sources.Name != taintRaw {
				t.Error("window.name 候选没有布置取值")
			}
		case "history.state":
			if c.sources.State != taintRaw {
				t.Error("history.state 候选没有布置取值")
			}
		}
	}
}

func TestCandidatesPreferStaticHint(t *testing.T) {
	leads := []Finding{{Source: "URLSearchParams", Sink: "innerHTML", Kind: "html"}}
	cands := candidatesFor("https://a.com/p", leads)
	if len(cands) == 0 {
		t.Fatal("没有生成候选")
	}
	if cands[0].source != "location.search" {
		t.Errorf("静态线索指向 URLSearchParams 时, 查询串候选应当排在最前, 得到 %s", cands[0].source)
	}
}

func TestNormalizeSinkMergesVariants(t *testing.T) {
	if normalizeSink("setAttribute:onerror") != "setAttribute" {
		t.Error("setAttribute 的变体应当归并")
	}
	if normalizeSink("innerHTML") != "innerHTML" {
		t.Error("没有后缀的 sink 名应当原样返回")
	}
}

func TestDomLocationMapping(t *testing.T) {
	if domLocation("location.hash") != "fragment" {
		t.Error("片段源应当映射到 fragment 位置")
	}
	if domLocation("window.name") != "browser" {
		t.Error("window.name 应当映射到 browser 位置")
	}
	if domLocation("URLSearchParams") != "query" {
		t.Error("URLSearchParams 应当映射到 query 位置")
	}
}

func TestHookJSPlaceholders(t *testing.T) {
	// 钩子脚本必须同时含两个占位符, 否则 buildHook 会静默填不进去。
	if !strings.Contains(hookJS, taintPlaceholder) {
		t.Error("钩子脚本缺少污点占位符")
	}
	if !strings.Contains(hookJS, sourcesPlaceholder) {
		t.Error("钩子脚本缺少输入源占位符")
	}
	h := buildHook("TOKEN123", Sources{Name: "TOKEN123"})
	if strings.Contains(h, taintPlaceholder) || strings.Contains(h, sourcesPlaceholder) {
		t.Error("占位符没有被替换掉")
	}
	if !strings.Contains(h, "TOKEN123") {
		t.Error("污点前缀没有进到钩子脚本里")
	}
}

func TestHookCoversExtendedSinks(t *testing.T) {
	// 钩子脚本里必须真的出现这些接收点 —— 这是这一层相对 rscan 的增量。
	for _, needle := range []string{
		"HTMLEmbedElement", "HTMLTrackElement", "HTMLMediaElement", "HTMLSourceElement",
		"HTMLAreaElement", "HTMLButtonElement", "SVGElement", "cssText",
		"script.text", "XMLHttpRequest", "fetch.url", "WebSocket", "EventSource",
		"postMessage.forward", "jQuery.load", "jQuery.ajax", "history.state",
		"setAttribute", "__r1Hits",
	} {
		if !strings.Contains(hookJS, needle) {
			t.Errorf("钩子脚本里没有覆盖 %s", needle)
		}
	}
}

func TestLooksBlocked(t *testing.T) {
	if !looksBlocked("403 Forbidden", 500) {
		t.Error("短小的 403 页应当被判成拦截")
	}
	if looksBlocked("403 Forbidden", 60000) {
		t.Error("长页面上出现 403 字样不该被判成拦截页")
	}
	if looksBlocked("首页", 500) {
		t.Error("正常的小页面不该被判成拦截")
	}
}

func TestEncodeFragmentKeepsQueryChars(t *testing.T) {
	got := encodeFragment("?a=b&c=d")
	if !strings.Contains(got, "&") || !strings.Contains(got, "=") {
		t.Errorf("片段里的 & 和 = 应当保留, 页面要靠它们解析参数: %s", got)
	}
	danger := encodeFragment("<script>")
	if strings.Contains(danger, "<") || strings.Contains(danger, ">") {
		t.Errorf("尖括号必须被转义, 否则会截断拼接: %s", danger)
	}
}
