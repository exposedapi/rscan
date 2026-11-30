package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// 内容类型撒谎: JSON 接口被老后端当 text/html 发出来。
//
// 以前 resp.IsHTML() 只看 Content-Type, 这类响应只走 HTML 解析 —— 整个 JSON 是一个文本节点,
// 里面的下一页地址、详情地址、参数名一条都看不见, 而专门读 JSON 的 mineNonHTML 又因为
// "它是 HTML" 永远不会被调用。同一份内容换个 Content-Type 就有、没有两种结果, 是最典型的漏检。

// rcJSONBody 是测试用的 JSON 接口输出: 一条详情地址 (带参数)、一条下一页地址、一条转义过斜杠的地址。
// 转义那条专门用来证明走的是同一套挖掘 (还原转义在 MineNonHTMLText 里), 不是另写了一份。
func rcJSONBody() string {
	bs := string(rune(92)) // 反斜杠, 用字符码拼, 不依赖任何一层的转义
	return `{"items":[{"detail":"/svc/detail?item_id=7&view_mode=full"}],` +
		`"next":"/svc/list-page-2?cursor=abc",` +
		`"esc":"` + bs + `/svc` + bs + `/escaped-link"}`
}

// rcServeAPI 起一个站点: 首页链到 /api/feed, /api/feed 用 contentType 发 body。
// 别的路径都回一个空白页面 (等着被记进请求日志)。
func rcServeAPI(t *testing.T, contentType, body string) (*httptest.Server, *rcHits) {
	t.Helper()
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><body><a href="/api/feed">feed</a></body></html>`)
		case "/api/feed":
			w.Header().Set("Content-Type", contentType)
			fmt.Fprint(w, body)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<html><body>leaf</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, hl
}

// rcSiteResult 是一次抓取的可比较产物: 请求过哪些地址、登记了哪些注入点。
type rcSiteResult struct {
	hits   []string
	points []string
}

func rcRunAPI(t *testing.T, contentType, body string) rcSiteResult {
	t.Helper()
	srv, hl := rcServeAPI(t, contentType, body)
	c := rcCrawl(t, []string{srv.URL + "/"}, nil)
	hits := hl.all()
	sort.Strings(hits)
	return rcSiteResult{hits: hits, points: rcPointKeys(c, srv.URL)}
}

// 同一份 JSON 用 text/html 和 application/json 发出来, 发现必须一模一样。
func TestJSONServedAsHTMLIsMinedLikeJSON(t *testing.T) {
	ref := rcRunAPI(t, "application/json", rcJSONBody())
	// 对照本身要先站得住: 真 JSON 路径读出了下一页地址和详情地址的参数
	for _, want := range []string{"/svc/list-page-2?cursor=abc", "/svc/escaped-link"} {
		found := false
		for _, h := range ref.hits {
			if h == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("对照组 (application/json) 都没跟到 %s, 夹具有问题: %v", want, ref.hits)
		}
	}
	joined := strings.Join(ref.points, "\n")
	for _, name := range []string{"item_id", "view_mode", "cursor"} {
		if !strings.Contains(joined, ":"+name) {
			t.Fatalf("对照组没登记参数 %s: %v", name, ref.points)
		}
	}

	for _, ct := range []string{
		"text/html",
		"text/html; charset=UTF-8",
		"application/xhtml+xml",
	} {
		got := rcRunAPI(t, ct, rcJSONBody())
		if !rcSameStrings(got.hits, ref.hits) {
			t.Errorf("Content-Type=%q 的请求集合与 application/json 不同:\n  html: %v\n  json: %v", ct, got.hits, ref.hits)
		}
		if !rcSameStrings(got.points, ref.points) {
			t.Errorf("Content-Type=%q 的注入点与 application/json 不同:\n  html: %v\n  json: %v", ct, got.points, ref.points)
		}
	}
}

// 带 BOM、前导空白、或者是数组的 JSON 同样要认出来。
func TestJSONServedAsHTMLShapes(t *testing.T) {
	obj := rcJSONBody()
	items := `[{"detail":"/svc/detail?item_id=7&view_mode=full"},{"next":"/svc/list-page-2?cursor=abc"},"/svc/escaped-link"]`
	for name, body := range map[string]string{
		"object":       obj,
		"array":        items,
		"leading-ws":   "\r\n\t  " + obj,
		"bom":          "\xef\xbb\xbf" + obj,
		"bom-then-ws":  "\xef\xbb\xbf\n  " + items,
		"trailing-nl":  obj + "\n",
		"array-inline": " " + items,
	} {
		t.Run(name, func(t *testing.T) {
			srv, hl := rcServeAPI(t, "text/html; charset=UTF-8", body)
			rcCrawl(t, []string{srv.URL + "/"}, nil)
			if !hl.has("/svc/list-page-2?cursor=abc") {
				t.Errorf("JSON 里的下一页地址没被跟进: %v", hl.all())
			}
		})
	}
}

// 对照: 真正的 HTML 页面 (不以 { 或 [ 开头) 一个字节都不受影响。
//
// 页面正文里恰好出现 JSON 形状的文字, 依旧只是文字 —— 只有整个响应体的第一个有效字符
// 是 { 或 [ 才会触发新增的那一路。这条在改动前后都必须成立。
func TestHTMLPageWithJSONTextIsNotMined(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			// doctype 开头; 正文里有一段 JSON 形状的文字, 里面的地址只是文字
			fmt.Fprint(w, "<!doctype html>\n<html><body><p>{\"next\":\"/svc/hidden-in-text\"}</p>"+
				`<a href="/svc/real-link">real</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>leaf</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)
	rcCrawl(t, []string{srv.URL + "/"}, nil)

	if hl.has("/svc/hidden-in-text") {
		t.Errorf("HTML 页面正文里的 JSON 形状文字被当成接口响应挖了: %v", hl.all())
	}
	if !hl.has("/svc/real-link") {
		t.Errorf("正常的 <a> 链接没跟到, 夹具有问题: %v", hl.all())
	}
}

// 对照: 靶场里所有声明为 HTML 的页面, 响应体都不会触发新增的那一路。
func TestRealHTMLPagesNeverLookLikeJSON(t *testing.T) {
	c, _, _ := runCrawler(t)
	pages := c.Pages()
	if len(pages) == 0 {
		t.Fatal("靶场一个页面都没抓到")
	}
	for _, p := range pages {
		resp, err := http.Get(p)
		if err != nil {
			t.Fatalf("取 %s 失败: %v", p, err)
		}
		buf := make([]byte, 4096)
		n, _ := resp.Body.Read(buf)
		resp.Body.Close()
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if !strings.Contains(ct, "html") {
			continue // 靶场里的 JSON 接口本来就走非 HTML 路径
		}
		if looksLikeJSONBody(buf[:n]) {
			t.Errorf("%s 是 HTML 页面, 却被认成了 JSON: %q", p, buf[:n])
		}
	}
}

func TestLooksLikeJSONBody(t *testing.T) {
	yes := []string{
		`{}`, `[]`, `{"a":1}`, `[1,2]`, " \t\r\n{", "\xef\xbb\xbf{", "\xef\xbb\xbf \n[", strings.Repeat(" ", 100) + "{",
	}
	no := []string{
		"", " ", "\n\n", "<html>", "<!doctype html>", "<?xml version=\"1.0\"?>", "<!-- c -->{",
		"var x = {", `"{"`, "hello {", "1", "null", "\xef\xbb\xbf<html>",
		// 前导空白多到不像接口输出: 不再往后看
		strings.Repeat(" ", maxJSONSniffBytes+1) + "{",
	}
	for _, s := range yes {
		if !looksLikeJSONBody([]byte(s)) {
			t.Errorf("%q 应当认成 JSON 形状", s)
		}
	}
	for _, s := range no {
		if looksLikeJSONBody([]byte(s)) {
			t.Errorf("%q 不该认成 JSON 形状", s)
		}
	}
}
