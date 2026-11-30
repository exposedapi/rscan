package crawler

import (
	"net/url"
	"strings"
	"testing"
)

// publicPath 的采信条件: ".p=" 这处赋值挨着 webpack 运行时的标识才算数。
//
// 一度只要文件里出现 "webpack" 这个词, 任何一个 x.p="/" 都被当成分包的根。
// publicPath 是 "auto" 的构建里没有这个字面量, 分包名相对脚本所在目录; 这时文件里
// 一个不相干的 lib.p="/" 会把 "js/chunk-7.js" 从 /assets/js/chunk-7.js 错解成 /js/chunk-7.js
// —— 原来 (没有采信 publicPath) 是解对的, 而错的地址必然 404, 还白占一个深挖名额。

func chunkResolved(t *testing.T, js, script string) map[string]bool {
	t.Helper()
	return mineChunkSet(t, js, script)
}

func wantOnly(t *testing.T, label string, got map[string]bool, want string) {
	t.Helper()
	if !got[want] || len(got) != 1 {
		t.Errorf("%s: 期望只有 %s, 实际 %v", label, want, got)
	}
}

// 复现: 文件里只是提到了 webpack, .p="/" 是不相干的赋值 -> 仍按脚本所在目录解析。
func TestChunkURLsUnrelatedPublicPathAssignmentIgnoredEvenIfWebpackMentioned(t *testing.T) {
	const script = "https://ex.com/assets/app.js"
	const want = "https://ex.com/assets/js/chunk-7.js"

	for name, js := range map[string]string{
		"注释里提到 webpack":             `/*webpack*/var lib={};lib.p="/";load("js/chunk-7.js")`,
		"字符串里提到 webpack":            `var help="see the webpack docs";lib.p="/";load("js/chunk-7.js")`,
		"webpack 公共路径的另一种拼法":        `var a="__webpack_public_path__";lib.p="/";load("js/chunk-7.js")`,
		"标识出现在 .p= 之外很远的地方 (100KB)": `lib.p="/";load("js/chunk-7.js");` + strings.Repeat(" ", 100000) + `self.webpackChunkfoo=[]`,
		"标识出现在 .p= 之前很远的地方 (100KB)": `self.webpackJsonp=[];` + strings.Repeat(" ", 100000) + `lib.p="/";load("js/chunk-7.js")`,
	} {
		wantOnly(t, name, chunkResolved(t, js, script), want)
	}
}

// 控制用例: 真实运行时的几种写法, publicPath 照样采信 (Next.js 的真实运行时见
// TestChunkURLsNextRuntimeResolvesAgainstPublicPath, 整份 Vite 主包见另一条)。
func TestChunkURLsPublicPathNearRealRuntimeMarkersStillTrusted(t *testing.T) {
	const script = "https://ex.com/assets/app.js"
	for name, c := range map[string]struct{ js, want string }{
		// 未压缩: __webpack_require__.p 自己就带标识
		"未压缩 webpack": {
			`__webpack_require__.p = "/dist/";__webpack_require__.u = function(e){return "js/chunk-7.js"}`,
			"https://ex.com/dist/js/chunk-7.js",
		},
		// webpack 4 压缩: o.p="/static/" 后面几百字节就是 window.webpackJsonp
		"webpack 4 压缩": {
			`!function(e){function r(){}var n={};r.m=e,r.c=n,r.d=function(){},r.p="/static/",r.oe=function(e){throw e};` +
				`var i=window.webpackJsonp=window.webpackJsonp||[];load("js/chunk-7.js")`,
			"https://ex.com/static/js/chunk-7.js",
		},
		// webpack 5 压缩: f.p="/_next/" 在前, self.webpackChunk_N_E 在后 (真实运行时里相隔约 0.7KB)
		"webpack 5 压缩": {
			`f.p="/_next/",(()=>{var e={}})(),c=self.webpackChunk_N_E=self.webpackChunk_N_E||[];load("static/chunks/x-1.js")`,
			"https://ex.com/_next/static/chunks/x-1.js",
		},
		// 自定义了全局名的 webpack 5 构建: 没有 webpackChunk, 但脚本加载器里有 data-webpack
		"自定义全局名": {
			`r.getAttribute("data-webpack")==a+d;f.p="/cdn/";f.g=self.myAppJsonp=[];load("js/chunk-7.js")`,
			"https://ex.com/cdn/js/chunk-7.js",
		},
		// 标识在 .p= 前面 (运行时的起头就是 webpackJsonp 的声明)
		"标识在前": {
			`var t=window.webpackJsonp=[];n.p="/static/";load("js/chunk-7.js")`,
			"https://ex.com/static/js/chunk-7.js",
		},
	} {
		wantOnly(t, name, chunkResolved(t, c.js, script), c.want)
	}
}

// 距离的边界: 标识恰好落在窗口里 (差一个字节就在外面) 的两侧行为不同。
func TestChunkURLsPublicPathMarkerWindowBoundary(t *testing.T) {
	const script = "https://ex.com/assets/app.js"
	const marker = "webpackChunk" // 正是 webpackRuntimeMarkers 里搜的那个串
	head := `f.p="/root/";`       // ".p=" 在第 1 个字节
	build := func(gap int) string {
		return head + strings.Repeat(" ", gap) + marker + `x;load("js/chunk-7.js")`
	}
	// 窗口是 ".p=" 前后各 webpackMarkerWindow 字节; 标识要整个落在 pos+window 之内
	inside := webpackMarkerWindow - len(head) - len(marker) + 1
	wantOnly(t, "标识刚好在窗口里", chunkResolved(t, build(inside), script), "https://ex.com/root/js/chunk-7.js")
	wantOnly(t, "标识刚好在窗口外", chunkResolved(t, build(inside+1), script), "https://ex.com/assets/js/chunk-7.js")
}

// 第一个 .p= 是不相干的、第二个才紧挨着运行时: 只采信后者。
func TestWebpackPublicPathSkipsAssignmentsAwayFromRuntime(t *testing.T) {
	js := `lib.p="/unrelated/";` + strings.Repeat(" ", 100000) +
		`f.p="/real/";var i=window.webpackJsonp=[]`
	u, _ := url.Parse("https://ex.com/assets/app.js")
	got := webpackPublicPath(js, u)
	if got == nil || got.String() != "https://ex.com/real/" {
		t.Errorf("应取紧挨运行时标识的 /real/, 实际 %v", got)
	}
}

// 窗口的大小用字面量钉住 (不跟着 webpackMarkerWindow 走, 否则把常量改成 1<<30 照样全绿):
// 真实运行时里 .p= 到标识只隔零点几 KB, 放宽到 6KB 也要认 (压缩后的 css 加载器等模块会夹在中间);
// 隔了 100KB 的不是同一段运行时。
func TestChunkURLsPublicPathMarkerDistanceLiterals(t *testing.T) {
	const script = "https://ex.com/assets/app.js"
	build := func(gap int) string {
		return `f.p="/root/";` + strings.Repeat(" ", gap) + `self.webpackChunkx=[];load("js/chunk-7.js")`
	}
	wantOnly(t, "隔 700 字节 (真实 Next.js 运行时的量级)", chunkResolved(t, build(700), script), "https://ex.com/root/js/chunk-7.js")
	wantOnly(t, "隔 6000 字节", chunkResolved(t, build(6000), script), "https://ex.com/root/js/chunk-7.js")
	wantOnly(t, "隔 100000 字节", chunkResolved(t, build(100000), script), "https://ex.com/assets/js/chunk-7.js")
}
