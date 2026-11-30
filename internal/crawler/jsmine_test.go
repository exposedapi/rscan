package crawler

import (
	"strings"
	"testing"
)

func has(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// TestMinesRealWorldPattern 覆盖真实案例里的写法。
//
// 这段代码来自一个真实站点: 它从完整的 location.href 里解析参数,
// 所以写在片段中的值也会被当成查询数据, 然后直接塞进 jQuery 的 html()。
// 参数名只出现在打包后的脚本里, 页面上没有任何链接带着它。
func TestMinesRealWorldPattern(t *testing.T) {
	js := `
	var getVars = getUrlVars(window.location.href);
	if (typeof getVars['search_api_fulltext'] != 'undefined') {
	  $('#search-criteria').html(decodeURIComponent(getVars['search_api_fulltext']).replace(/\+/gi, ' '));
	}`
	names := MineParamNames(js)
	if !has(names, "search_api_fulltext") {
		t.Fatalf("应当挖出 search_api_fulltext, 实际 %v", names)
	}
}

func TestMinesCommonAccessors(t *testing.T) {
	cases := []struct {
		name string
		js   string
		want string
	}{
		{"URLSearchParams", `var p = new URLSearchParams(location.search); var v = p.get('redirect_to');`, "redirect_to"},
		{"getParameterByName", `var x = getParameterByName('return_url');`, "return_url"},
		{"括号取键", `var q = parseQuery(location.hash)['user_input'];`, "user_input"},
		{"hash 路由", `var h = location.hash; var cfg = qs.parse(h); render(cfg['tab_name']);`, "tab_name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			names := MineParamNames(c.js)
			if !has(names, c.want) {
				t.Errorf("应当挖出 %s, 实际 %v", c.want, names)
			}
		})
	}
}

// TestIgnoresScriptsWithoutURLReads 是精度用例。
//
// 不加这道门槛的话, 任意一段 JS 里的对象键访问都会变成候选参数,
// 一个打包后的大文件能刷出几百个名字, 真正有用的那几个会被淹没,
// 浏览器探测额度也会被浪费光。
func TestIgnoresScriptsWithoutURLReads(t *testing.T) {
	js := `
	var config = {};
	config['apiTimeout'] = 3000;
	var el = data['someKey'];
	store.dispatch({type: 'INIT'});
	items['first'] = items['second'];`
	if names := MineParamNames(js); len(names) != 0 {
		t.Errorf("脚本没有读取 URL, 不应挖出任何参数, 实际 %v", names)
	}
}

func TestFiltersNoiseKeys(t *testing.T) {
	js := `
	var v = location.search;
	var a = obj['length'], b = obj['innerHTML'], c = obj['className'];
	var d = obj['style'], e = obj['value'], f = obj['q'];`
	names := MineParamNames(js)
	for _, bad := range []string{"length", "innerHTML", "className", "style", "value"} {
		if has(names, bad) {
			t.Errorf("%q 明显不是 URL 参数, 不应挖出来: %v", bad, names)
		}
	}
	if !has(names, "q") {
		t.Errorf("正常的参数名应当保留, 实际 %v", names)
	}
}

func TestMinedCountIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("var h = location.hash;")
	for i := 0; i < 500; i++ {
		b.WriteString("var x = vars['param_")
		b.WriteString(strings.Repeat("a", i%20+1))
		b.WriteString("_")
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString("'];")
	}
	if n := len(MineParamNames(b.String())); n > maxMinedPerScript {
		t.Errorf("单个脚本挖出的参数数量应当有上限 %d, 实际 %d", maxMinedPerScript, n)
	}
}

func TestMinedNamesAreUnique(t *testing.T) {
	js := `var h = location.hash; var a = v['dup']; var b = v['dup']; var c = v['other'];`
	names := MineParamNames(js)
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("出现重复参数名 %q: %v", n, names)
		}
		seen[n] = true
	}
}

// TestExtractCollectsScripts 验证内联与外部脚本都被收集下来。
func TestExtractCollectsScripts(t *testing.T) {
	html := `<html><body>
	<script>var a = location.hash; var q = vars['inline_param'];</script>
	<script src="/static/app.js"></script>
	<script src="https://cdn.example.com/lib.js"></script>
	</body></html>`
	base := mustParse(t, "https://a.example.com/page")
	info := Extract(base, []byte(html))

	if len(info.Scripts.Inline) != 1 {
		t.Errorf("应收集到 1 个内联脚本, 实际 %d", len(info.Scripts.Inline))
	}
	if len(info.Scripts.External) != 2 {
		t.Errorf("应收集到 2 个外部脚本, 实际 %v", info.Scripts.External)
	}
	if !has(MineParamNames(info.Scripts.Inline[0]), "inline_param") {
		t.Error("内联脚本里的参数名应当能挖出来")
	}
}
