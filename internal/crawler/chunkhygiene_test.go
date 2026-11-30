package crawler

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 分包挖掘的卫生用例: 深挖预算按"发出的请求数"扣, 一个必然 404 的假地址
// 和一个真分包花的是同一个名额。这里锁住的是"别把名额花在假地址上",
// 同时保证真分包一个都没少。

func readCrawlerTestdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("读不到样本 %s: %v", name, err)
	}
	return string(b)
}

func mineChunkSet(t *testing.T, js, script string) map[string]bool {
	t.Helper()
	u, err := url.Parse(script)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, c := range MineChunkURLs(js, u) {
		set[c] = true
	}
	return set
}

// 真实的 Next.js 运行时 (testdata/next_runtime.js, 取自线上站点)。
//
// 它把 "static/chunks/2974-xxxx.js" 这类字面量写在 f.u 里, 相对的是 f.p="/_next/"
// (publicPath), 而不是运行时脚本自己所在的目录。原来按脚本目录解析, 结果是
// /_next/static/chunks/static/chunks/2974-xxxx.js —— 目录叠了一层, 四个分包全 404,
// 白白占掉四个深挖名额。
func TestChunkURLsNextRuntimeResolvesAgainstPublicPath(t *testing.T) {
	js := readCrawlerTestdata(t, "next_runtime.js")
	got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/webpack-ce617353cdbb9374.js")

	for _, want := range []string{
		"https://ex.com/_next/static/chunks/2974-099a812561290590.js",
		"https://ex.com/_next/static/chunks/8891-0f496facdda0386c.js",
		"https://ex.com/_next/static/chunks/2768-2574fa2a516d7f08.js",
		"https://ex.com/_next/static/chunks/5846-2fef0fa7aeca77cb.js",
	} {
		if !got[want] {
			t.Errorf("真分包 %s 没挖出来, 实际 %v", want, got)
		}
	}
	for u := range got {
		if strings.Contains(u, "/static/chunks/static/chunks/") {
			t.Errorf("出现目录叠层的假地址 %s", u)
		}
	}
	if len(got) != 4 {
		t.Errorf("这份运行时里只有 4 个完整写出的分包名, 实际 %d 个: %v", len(got), got)
	}
}

// publicPath 只在"确实是 webpack 运行时"时才采信: 普通脚本里恰好有个 x.p="/" 的赋值,
// 不能把它当成分包的根。没有 webpack 痕迹就还是按脚本所在目录解析 (原有行为)。
func TestChunkURLsIgnoresPublicPathOutsideWebpack(t *testing.T) {
	js := `var s={};s.p="/other/";load("static/chunks/a-1.js")`
	got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/x.js")
	want := "https://ex.com/_next/static/chunks/static/chunks/a-1.js"
	if !got[want] || len(got) != 1 {
		t.Errorf("没有 webpack 痕迹时应保持按脚本目录解析, 期望 %s, 实际 %v", want, got)
	}
}

// publicPath 必须是绝对形态且以 / 结尾。webpack 是把它和文件名直接拼起来的,
// 缺了结尾斜杠拼出来的是另一个名字; 相对形态则是相对页面而不是相对脚本,
// 这里没法确定, 宁可退回原有行为。
func TestChunkURLsRejectsUnusablePublicPath(t *testing.T) {
	for _, pp := range []string{`"/_next"`, `"_next/"`, `""`, `"static/"`} {
		js := `/*webpackChunk*/ f.p=` + pp + `;f.u=e=>"static/chunks/"+e+".js";load("static/chunks/a-1.js")`
		got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/x.js")
		want := "https://ex.com/_next/static/chunks/static/chunks/a-1.js"
		if !got[want] {
			t.Errorf("publicPath=%s 不可用, 应退回按脚本目录解析, 实际 %v", pp, got)
		}
	}
}

// publicPath 写成绝对地址时 (CDN 部署), 分包在那个地址下; 是否在授权范围内
// 由调用方的 InScope 再判断, 这里只负责算对。
func TestChunkURLsAbsolutePublicPath(t *testing.T) {
	js := `/*webpackChunk*/ f.p="https://cdn.ex.com/app/";f.u=e=>"static/chunks/x-1.js"`
	got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/w.js")
	if !got["https://cdn.ex.com/app/static/chunks/x-1.js"] || len(got) != 1 {
		t.Errorf("绝对 publicPath 没生效, 实际 %v", got)
	}
}

// 以 ./ ../ / 开头的写法本来就不相对 publicPath: ./ 和 ../ 相对的是引用它的脚本
// (Vite / rollup 的写法), / 是站点根。有 publicPath 也不能改变它们。
func TestChunkURLsPublicPathDoesNotTouchExplicitRelative(t *testing.T) {
	js := `/*webpackChunk*/ f.p="/_next/";import("./a-1.js");import("../b-2.js");load("/abs/c-3.js")`
	got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/w.js")
	for _, want := range []string{
		"https://ex.com/_next/static/chunks/a-1.js",
		"https://ex.com/_next/static/b-2.js",
		"https://ex.com/abs/c-3.js",
	} {
		if !got[want] {
			t.Errorf("缺 %s, 实际 %v", want, got)
		}
	}
}

// CRA (webpack 4) 的运行时把文件名拼成 "static/js/" + id + "." + hash + ".chunk.js",
// 其中 ".chunk.js" 单独是个字面量。它不是文件名, 原来会被解析成 /static/js/.chunk.js。
func TestChunkURLsRejectsDotFileNames(t *testing.T) {
	cra := `function s(e){return c.p+"static/js/"+({}[e]||e)+"."+{3:"1a2b3c4d",4:"deadbeef"}[e]+".chunk.js"}`
	got := mineChunkSet(t, cra, "https://a.com/static/js/main.8f3a1c2d.js")
	if len(got) != 0 {
		t.Errorf("CRA 运行时里没有完整的分包名, 却挖出了 %v", got)
	}

	for _, js := range []string{
		`x=".chunk.js"`, `x="a/.js"`, `x="./.js"`, `x="../.hidden.js"`, `x="static/js/.min.js"`,
	} {
		if got := mineChunkSet(t, js, "https://a.com/static/js/m.js"); len(got) != 0 {
			t.Errorf("%s: 文件名以点开头, 不该当分包, 得到 %v", js, got)
		}
	}
	// 目录名以点开头是正常的 (.well-known), 只有文件名才算数
	if got := mineChunkSet(t, `x=".well-known/app.js"`, "https://a.com/m.js"); !got["https://a.com/.well-known/app.js"] {
		t.Errorf("目录以点开头不该被误杀, 实际 %v", got)
	}
}

// 控制用例: Vite / rollup 的字面量写法不受影响。
func TestChunkURLsViteLiteralsUnchanged(t *testing.T) {
	got := mineChunkSet(t, `import("./Users-4f5a6b7c.js");import("./Orders-8d9e0a1b.js")`,
		"https://a.com/assets/index-abc123.js")
	for _, want := range []string{
		"https://a.com/assets/Users-4f5a6b7c.js",
		"https://a.com/assets/Orders-8d9e0a1b.js",
	} {
		if !got[want] || len(got) != 2 {
			t.Errorf("缺 %s, 实际 %v", want, got)
		}
	}

	// 真实 Vite 入口开头的 __vite__mapDeps 表 (取自线上站点): 15 个 .js 分包 (另有 7 个 .css) 一个不能少。
	deps := mineChunkSet(t, readCrawlerTestdata(t, "vite_mapdeps.js"), "https://ex.com/assets/index-Bx1.js")
	if len(deps) != 15 {
		t.Errorf("mapDeps 表里有 15 个 .js 分包, 实际 %d 个: %v", len(deps), deps)
	}
	for _, name := range []string{"D9KLKe-a.js", "BwfGgbMa.js", "Cxk9vRgq.js", "_fA6U3tx.js", "Bt-_Z4XB.js"} {
		if !deps["https://ex.com/assets/"+name] {
			t.Errorf("mapDeps 里的 %s 丢了: %v", name, deps)
		}
	}
}

// 整份真实的 Vite 主包 (872KB, 跑不到文件就跳过): 原来能挖出 18 个候选, 必须原样保留。
// 其中 gtm.js / matomo.js 是代码里的字符串常量, 属于既有的宽松行为, 这里不改它。
func TestChunkURLsRealViteBundleKeepsAllCandidates(t *testing.T) {
	dir := os.Getenv("RSCAN_REAL_DATA")
	if dir == "" {
		t.Skip("没给 RSCAN_REAL_DATA (真实样本目录), 跳过")
	}
	b, err := os.ReadFile(filepath.Join(dir, "bundle.js"))
	if err != nil {
		t.Skip(err)
	}
	got := mineChunkSet(t, string(b), "https://ex.com/assets/index-abc.js")
	if len(got) != 18 {
		t.Errorf("真实主包应挖出 18 个候选, 实际 %d 个: %v", len(got), got)
	}
	for _, name := range []string{"D9KLKe-a.js", "CgEnuWJb.js", "gtm.js", "matomo.js"} {
		if !got["https://ex.com/assets/"+name] {
			t.Errorf("候选 %s 丢了", name)
		}
	}
}

// publicPath 赋值的几种写法都要认 (压缩与未压缩的间距、单双引号),
// 不是属性赋值的不认, 而且按出现先后。
func TestPublicPathLiteralsForms(t *testing.T) {
	js := `a.p="/one/";__webpack_require__.p = "/two/";b.p='/three/';c.p = '/four/';` +
		`"x".p="/not-ident/";` + `d.p=/regex/;` + `e.p="has space/";` + `f.p="";` + `g.p=x+"/y/";`
	got := publicPathLiterals(js)
	want := []string{"/one/", "/two/", "/three/", "/four/"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("期望 %v, 实际 %v", want, got)
	}
	if got := publicPathLiterals(`.p="/leading/"`); len(got) != 0 {
		t.Errorf("行首的 .p= 前面没有标识符, 不该认: %v", got)
	}
	long := strings.Repeat("a", maxPublicPathLen+1)
	if got := publicPathLiterals(`x.p="/` + long + `/"`); len(got) != 0 {
		t.Errorf("超长的不是路径: %v", got)
	}
}

// 候选个数有上界: 一个包里塞满 .p= 赋值也不会无限扫。
func TestPublicPathLiteralsBounded(t *testing.T) {
	js := strings.Repeat(`x.p="/a/";`, 100)
	if got := publicPathLiterals(js); len(got) != maxPublicPathCandidates {
		t.Errorf("候选应有上界 %d, 实际 %d", maxPublicPathCandidates, len(got))
	}
}

// 第一个可用的 publicPath 生效; 不可用的 (相对形态、缺结尾斜杠) 跳过去看下一个。
// (标识用 webpackChunk 而不是光一个 webpack 字样: 采信要求 .p= 挨着运行时标识, 见 publicpath_marker_test.go)
func TestWebpackPublicPathSkipsUnusableCandidates(t *testing.T) {
	u, _ := url.Parse("https://ex.com/_next/static/chunks/w.js")
	got := webpackPublicPath(`/*webpackChunk*/ a.p="_next/";b.p="/x";c.p="/good/";d.p="/later/"`, u)
	if got == nil || got.String() != "https://ex.com/good/" {
		t.Errorf("应取第一个可用的 /good/, 实际 %v", got)
	}
	if webpackPublicPath(`a.p="/good/"`, u) != nil {
		t.Error("没有 webpack 痕迹不该采信")
	}
}
