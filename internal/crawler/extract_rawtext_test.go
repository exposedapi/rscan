package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// 原始文本容器: noframes / noembed / iframe 回退内容 / iframe srcdoc。
//
// x/net/html 把前三者的内容当纯文本收着 (和 noscript 一样), 里面的 a / form 一个都不会变成节点;
// srcdoc 是属性里装着的一整份内嵌 HTML。老式 frameset 站点的整套无框架导航就藏在 noframes 里。
// 复用 noscript 的重新解析 (noscriptDoc, 同一个嵌套深度上限), 每页最多 maxRawTextDocs 段、每段 64 KB。

func TestRawTextContainersAreParsed(t *testing.T) {
	// frameset 页面没有 body (frameset 出现在 body 内容之后会被解析器丢掉), 单独成一份文档
	frames := `<html><frameset><frame src="/nav.html"><noframes><a href="/noframes/link">x</a></noframes></frameset></html>`
	info0 := Extract(mustURLC2(t, "https://ex.com/"), []byte(frames))
	for _, want := range []string{"https://ex.com/nav.html", "https://ex.com/noframes/link"} {
		if !hasLink(info0.Links, want) {
			t.Errorf("frameset 页面缺少 %s, Links=%v", want, info0.Links)
		}
	}
	body := `<html><body>
<noembed><a href="/noembed/link">x</a></noembed>
<iframe src="/fr"><a href="/iframe/fallback">x</a></iframe>
<iframe srcdoc="&lt;a href='/sd/link?x=1'&gt;x&lt;/a&gt;&lt;form action='/sd/form'&gt;&lt;input name=sdf&gt;&lt;/form&gt;"></iframe>
</body></html>`
	info := Extract(mustURLC2(t, "https://ex.com/"), []byte(body))
	for _, want := range []string{
		"https://ex.com/noembed/link", "https://ex.com/fr",
		"https://ex.com/iframe/fallback", "https://ex.com/sd/link?x=1",
	} {
		if !hasLink(info.Links, want) {
			t.Errorf("缺少 %s, Links=%v", want, info.Links)
		}
	}
	found := false
	for _, f := range info.Forms {
		if f.Action == "https://ex.com/sd/form" {
			if _, ok := f.Fields["sdf"]; ok {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("srcdoc 里的表单 /sd/form(sdf) 丢了: %d 个表单", len(info.Forms))
	}
}

// 对照: 回退内容是一句纯文字 (绝大多数页面), 什么也不多产出; 普通 noscript 照旧; 没有 '<' 的 srcdoc 不解析。
func TestRawTextContainersPlainFallbackAddsNothing(t *testing.T) {
	body := `<html><body>
<iframe src="/fr">您的浏览器不支持 iframe</iframe>
<iframe srcdoc="just some text, not markup"></iframe>
<noembed>请安装插件 href=/not/a/link</noembed>
<noscript><a href="/ns/link">n</a></noscript>
</body></html>`
	links := linksOf(t, "https://ex.com/", body)
	want := []string{"https://ex.com/fr", "https://ex.com/ns/link"}
	if strings.Join(links, " ") != strings.Join(want, " ") {
		t.Errorf("Links=%v, 期望 %v", links, want)
	}
}

// 上限: 每页最多 maxRawTextDocs 段; 每段最多 64 KB; 嵌套 (srcdoc 里再套 srcdoc) 受 noscriptDepthCap 限制。
func TestRawTextContainersAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 24; i++ { // 字面量 24 = 3 倍的每页上限 8, 不引用常量: 常量被改大时这条要失败
		fmt.Fprintf(&b, `<noframes><a href="/nf/%s">x</a></noframes>`, daName(i))
	}
	b.WriteString("</body></html>")
	links := linksOf(t, "https://ex.com/", b.String())
	if len(links) != 8 {
		t.Errorf("每页最多重新解析 8 段, 实际读出 %d 条链接", len(links))
	}

	big := `<a href="/big/link">x</a>` + strings.Repeat(" ", maxRawTextDocBytes)
	links = linksOf(t, "https://ex.com/", "<html><body><noframes>"+big+"</noframes></body></html>")
	if len(links) != 0 {
		t.Errorf("超过 %d 字节的一段不该解析: %v", maxRawTextDocBytes, links)
	}
	ok := `<a href="/small/link">x</a>` + strings.Repeat(" ", 1000)
	links = linksOf(t, "https://ex.com/", "<html><body><noframes>"+ok+"</noframes></body></html>")
	if len(links) != 1 {
		t.Errorf("小于上限的一段应当照常解析: %v", links)
	}

	// 嵌套: srcdoc 套 srcdoc 套 srcdoc …… 到 noscriptDepthCap 为止, 不会无限递归
	inner := `<a href="/deep/leaf">x</a>`
	for i := 0; i < 6; i++ {
		inner = fmt.Sprintf(`<a href="/deep/l%d">x</a><iframe srcdoc="%s"></iframe>`, i, strings.NewReplacer("&", "&amp;", `"`, "&quot;", "<", "&lt;", ">", "&gt;").Replace(inner))
	}
	links = linksOf(t, "https://ex.com/", "<html><body>"+inner+"</body></html>")
	if len(links) == 0 || len(links) > noscriptDepthCap+1 {
		t.Errorf("srcdoc 嵌套应当在深度上限处停下 (最多 %d 层): 实际 %d 条 %v", noscriptDepthCap+1, len(links), links)
	}
}

// 抓取层: noframes 里的链接真的被请求 (老 frameset 站点的无框架导航)。
func TestNoframesLinksAreCrawled(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><frameset cols="20%,80%"><frame src="/menu"><noframes><body><a href="/noframes/page?id=1">x</a></body></noframes></frameset></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(paths, " "), "/noframes/page") {
		t.Errorf("noframes 里的链接应当被请求, 实际 %v", paths)
	}
}
