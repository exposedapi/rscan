package crawler

import (
	"strings"
	"testing"
)

// JSON 接口响应里的地址。
//
// 这是原先整块扔掉的东西: 爬虫把接口排进队列、发请求、拿回响应,
// 然后因为 Content-Type 不是 HTML 直接丢掉。
func TestJSONBodyYieldsURLs(t *testing.T) {
	body := `{"items":[{"id":7,"detail":"/article/view?id=7&from=list"}],
		"next":"/api/v2/articles?page=2&size=20",
		"profile":"https://user.example.net/u/profile?uid=7"}`
	paths, endpoints := MineNonHTMLText(body)
	if !hasStr(paths, "/api/v2/articles?page=2&size=20") {
		t.Errorf("下一页地址没读出来: %v", paths)
	}
	if !hasStr(paths, "https://user.example.net/u/profile?uid=7") {
		t.Errorf("跨主机地址没读出来: %v", paths)
	}
	if e := findEndpoint(endpoints, "/article/view"); e == nil || !hasStr(e.Params, "id") {
		t.Errorf("端点和参数没读出来: %v", pathsOf(endpoints))
	}
}

// JSON 序列化器会把斜杠转义。不还原的话地址正则一条都对不上 ——
// 不是挖得少, 是整块看不见。
func TestJSONEscapedSlashesAreRestored(t *testing.T) {
	// 用字符码拼反斜杠, 不依赖任何一层的转义
	bs := string(rune(92))
	body := `{"url":"https:` + bs + `/` + bs + `/api.example.net` + bs + `/v1` + bs + `/search?q=a"}`
	paths, endpoints := MineNonHTMLText(body)
	if !hasStr(paths, "https://api.example.net/v1/search?q=a") {
		t.Errorf("转义斜杠没还原: %v", paths)
	}
	if e := findEndpoint(endpoints, "https://api.example.net/v1/search"); e == nil {
		t.Errorf("端点没读出来: %v", pathsOf(endpoints))
	}
}

// Go 的 encoding/json 默认把 & 转成 \u0026。
// 不还原的话, 一个地址上除第一个以外的参数全都看不见。
func TestJSONUnicodeAmpIsRestored(t *testing.T) {
	bs := string(rune(92))
	body := `{"link":"/search?q=x` + bs + `u0026lang=zh` + bs + `u0026page=3"}`
	_, endpoints := MineNonHTMLText(body)
	e := findEndpoint(endpoints, "/search")
	if e == nil {
		t.Fatalf("端点没读出来: %v", pathsOf(endpoints))
	}
	for _, want := range []string{"q", "lang", "page"} {
		if !hasStr(e.Params, want) {
			t.Errorf("参数 %s 没读出来, 实际 %v", want, e.Params)
		}
	}
}

// 只挖文本类响应。图片和字体按文本扫只是白烧 CPU。
func TestOnlyTextLikeBodiesAreMined(t *testing.T) {
	for _, ct := range []string{
		"application/json", "application/json; charset=utf-8",
		"text/javascript", "application/javascript", "text/plain",
	} {
		if !minableBody(ct) {
			t.Errorf("%s 应该挖", ct)
		}
	}
	for _, ct := range []string{
		"image/png", "font/woff2", "application/zip",
		"application/octet-stream", "video/mp4",
	} {
		if minableBody(ct) {
			t.Errorf("%s 不该挖", ct)
		}
	}
}

// 超大响应只看前面一段。有用的地址基本都在前面,
// 列表后半截是同一个模板的重复。
func TestHugeBodyIsTruncated(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"head":"/api/first?a=1",`)
	b.WriteString(`"pad":"`)
	b.WriteString(strings.Repeat("x", maxNonHTMLMineBytes+1000))
	b.WriteString(`","tail":"/api/last?z=9"}`)
	paths, _ := MineNonHTMLText(b.String())
	if !hasStr(paths, "/api/first?a=1") {
		t.Errorf("前面的地址应该读到: %v", paths)
	}
	if hasStr(paths, "/api/last?z=9") {
		t.Errorf("超出上限的部分不该扫到")
	}
}

func TestNonHTMLEmptyIsSafe(t *testing.T) {
	if p, e := MineNonHTMLText(""); len(p) != 0 || len(e) != 0 {
		t.Errorf("空输入应返回空")
	}
}

// 页面里塞的初始状态是 JSON 转义过的。
//
// Next.js 的 __NEXT_DATA__、Nuxt 的 __NUXT__ 里是一整套接口地址,
// 不还原转义就一条都对不上 —— 不是挖得少, 是整块看不见。
func TestNextDataBlobIsUnescaped(t *testing.T) {
	bs := string(rune(92))
	blob := `{"props":{"api":"` + bs + `/api` + bs + `/v3` + bs + `/feed?cursor=0"}}`
	got := unescapeIfJSON(blob)
	if !strings.Contains(got, "/api/v3/feed?cursor=0") {
		t.Errorf("JSON 转义没还原: %s", got)
	}
	if !hasStr(MinePaths(got), "/api/v3/feed?cursor=0") {
		t.Errorf("还原后仍然挖不到地址")
	}
}

// 真正的 JS 不能被动。
//
// 正则字面量 /https:\/\// 在压缩产物里遍地都是, 一律替换会把代码改坏 ——
// 那是拿一个新能力换掉一整片已有能力。只认 { 或 [ 开头的内容。
func TestRealJSIsNotRewritten(t *testing.T) {
	bs := string(rune(92))
	js := `var re = /^https:` + bs + `/` + bs + `//; go("/real/path?x=1");`
	if got := unescapeIfJSON(js); got != js {
		t.Errorf("普通 JS 被改写了:\n原文 %s\n改后 %s", js, got)
	}
}
