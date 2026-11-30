package crawler

import (
	"net/url"
	"strings"
	"testing"
)

func TestSourceMapURL(t *testing.T) {
	cases := []struct {
		name string
		js   string
		want string
	}{
		{"现行写法", "var a=1;\n//# sourceMappingURL=app.js.map", "app.js.map"},
		{"旧版写法", "var a=1;\n//@ sourceMappingURL=app.js.map", "app.js.map"},
		{"块注释写法", "var a=1;\n/*# sourceMappingURL=/static/a.map */", "/static/a.map"},
		{"内联的不必再请求", "var a=1;\n//# sourceMappingURL=data:application/json;base64,eyJ2IjozfQ==", ""},
		{"没有声明", "var a=1;", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := SourceMapURL(c.js); got != c.want {
				t.Errorf("得到 %q, 期望 %q", got, c.want)
			}
		})
	}
}

// 声明按规范写在文件末尾。只扫尾部既是为了快, 也是为了不撞上
// 代码里恰好含有这个字样的字符串常量。
func TestSourceMapURLOnlyLooksAtTail(t *testing.T) {
	js := `var s="//# sourceMappingURL=fake.map";` + strings.Repeat("x", 9000)
	if got := SourceMapURL(js); got != "" {
		t.Errorf("正文里的假声明不该被采纳, 得到 %q", got)
	}
	if got := SourceMapURL(js + "\n//# sourceMappingURL=real.map"); got != "real.map" {
		t.Errorf("尾部的真声明应当被采纳, 得到 %q", got)
	}
}

func TestMineSourceMapReturnsOriginalSource(t *testing.T) {
	raw := []byte(`{"version":3,
		"sources":["webpack:///src/views/A.vue","webpack:///src/views/B.vue"],
		"sourcesContent":["const q = new URLSearchParams(location.search); const keyword = q.get('kw')","","const tab = q.get('tab')"]}`)
	sources, content := MineSourceMap(raw)
	if len(sources) != 2 {
		t.Fatalf("源文件路径取到 %d 条", len(sources))
	}
	if !strings.Contains(content, "'kw'") || !strings.Contains(content, "'tab'") {
		t.Errorf("原始源码不完整: %q", content)
	}
	// 各文件之间要隔开, 否则前一个的末尾和后一个的开头会粘成假串
	if strings.Contains(content, "get('kw')const") {
		t.Error("相邻文件之间没有分隔")
	}
	// 拿去跑现有的挖掘逻辑应当能读出参数名 —— 这才是还原 source map 的意义。
	// 注意原文里必须有"读 URL"的痕迹, MineParamNames 的门槛才放行;
	// 这也正是压缩产物上挖不干净、还原原文才管用的原因。
	names := MineParamNames(content)
	found := map[string]bool{}
	for _, n := range names {
		found[n] = true
	}
	if !found["kw"] {
		t.Errorf("原始源码里的参数名 kw 没被挖出来, 实际挖到 %v", names)
	}
}

func TestMineSourceMapRejectsGarbage(t *testing.T) {
	for _, raw := range []string{"", "not json", "{", "[1,2,3]"} {
		if _, content := MineSourceMap([]byte(raw)); content != "" {
			t.Errorf("%q 不是 source map, 不该返回内容", raw)
		}
	}
}

func TestMineRoutesCoversThreeRouters(t *testing.T) {
	js := `var r=[{path:"/vue/list",component:A},{path:'/vue/item/:id'}];` +
		`const ng=[{path:"/ng/users/:uid",component:U}];` +
		`<Route path="/react/admin" element={<A/>} />`
	got := MineRoutes(js)
	set := map[string]bool{}
	for _, p := range got {
		set[p] = true
	}
	for _, want := range []string{"/vue/list", "/vue/item/1", "/ng/users/1", "/react/admin"} {
		if !set[want] {
			t.Errorf("缺少路由 %s, 实际挖到 %v", want, got)
		}
	}
}

// 占位段要填成具体值才能请求; 通配和静态资源没有对应的真实页面。
func TestNormalizeRoute(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/user/:id", "/user/1"},
		{"/user/:id/post/:pid", "/user/1/post/1"},
		{"/blog/:slug?", "/blog/1"},
		{"/", ""},
		{"", ""},
		{"relative/path", ""},  // 不是绝对路径, 解析不出目标
		{"/files/app.js", ""},  // 静态资源不是页面
		{"/a/(b|c)", ""},       // 正则式路由没有确定的目标
		{"/a/[id]", ""},        // 文件式路由的占位语法
		{"/shop/*", "/shop/1"}, // 通配尾段填成具体值
	}
	for _, c := range cases {
		if got := normalizeRoute(c.in); got != c.want {
			t.Errorf("%q -> %q, 期望 %q", c.in, got, c.want)
		}
	}
}

// 分包的相对路径要按脚本自己所在的目录解析, 不是按页面地址。
//
// 打包产物里写的 "js/chunk-abc.js" 指的是脚本旁边那个目录,
// 按页面地址解析会算到站点根下, 全部取不到。
func TestMineChunkURLsResolvesAgainstScriptDir(t *testing.T) {
	script, _ := url.Parse("https://x.com/static/js/app.1a2b.js")
	js := `import("chunk-lazy.js");t.src="js/vendor.js";u="/abs/other.js"`
	got := MineChunkURLs(js, script)
	set := map[string]bool{}
	for _, u := range got {
		set[u] = true
	}
	for _, want := range []string{
		"https://x.com/static/js/chunk-lazy.js",
		"https://x.com/static/js/js/vendor.js",
		"https://x.com/abs/other.js",
	} {
		if !set[want] {
			t.Errorf("缺少分包 %s, 实际挖到 %v", want, got)
		}
	}
}

func TestMineChunkURLsSkipsSelf(t *testing.T) {
	script, _ := url.Parse("https://x.com/static/app.js")
	got := MineChunkURLs(`var self="app.js";import("other.js")`, script)
	for _, u := range got {
		if u == script.String() {
			t.Error("自引用不该被当成分包")
		}
	}
	if len(got) != 1 || got[0] != "https://x.com/static/other.js" {
		t.Errorf("应当只挖出 other.js, 实际 %v", got)
	}
}

func TestMineChunkURLsNeedsScriptURL(t *testing.T) {
	if got := MineChunkURLs(`import("a.js")`, nil); got != nil {
		t.Errorf("没有脚本地址时无法解析相对路径, 应当返回空, 得到 %v", got)
	}
}
