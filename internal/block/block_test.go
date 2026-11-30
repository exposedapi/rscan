package block

import (
	"strings"
	"testing"
)

// TestLargePageNeverBlocked 是这一层最重要的一条。
//
// 正常业务页面里出现 cloudflare、forbidden 这类词是很常见的事。
// 如果因此把页面判成拦截页, 扫描器会直接放弃一个本来能扫的站点,
// 而且会对着一个健康的目标输出"被防护拦截"的假结论。
func TestLargePageNeverBlocked(t *testing.T) {
	big := "<html><head><title>TV5MONDE - Recherche</title></head><body>" +
		strings.Repeat("正常的新闻正文内容。", 8000) +
		"<script src=\"https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js\"></script>" +
		"</body></html>"
	if len(big) < 100000 {
		t.Fatalf("测试数据应当足够大, 实际 %d", len(big))
	}
	if Looks(ExtractTitle(big), big, len(big)) {
		t.Error("大体积正常页面不应被判为拦截页")
	}
	if LooksHTTP(200, big) {
		t.Error("200 的大页面不应被判为拦截")
	}
	// 即使状态码可疑, 内容量足够大也说明是真实页面
	if LooksHTTP(403, big) {
		t.Error("大体积页面即使 403 也应当是真实内容, 不是拦截页")
	}
}

// TestForbiddenCityArticle 覆盖标题里含敏感词的正常文章。
func TestForbiddenCityArticle(t *testing.T) {
	body := "<html><head><title>The Forbidden City reopens</title></head><body>" +
		strings.Repeat("article text ", 3000) + "</body></html>"
	if Looks("The Forbidden City reopens", body, len(body)) {
		t.Error("标题含 forbidden 的正常文章不应被判为拦截页")
	}
}

func TestRealBlockPagesDetected(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"Akamai", 403, "<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>" +
			"You don't have permission to access this on this server. https://errors.edgesuite.net/18.af</BODY></HTML>"},
		{"Cloudflare 质询", 503, "<html><head><title>Just a moment...</title></head><body>cloudflare ray id</body></html>"},
		{"F5 ASM", 403, "<html><body>The requested URL was rejected. Please consult with your administrator.</body></html>"},
		{"无标题极短页", 403, "<html><body>denied</body></html>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !LooksHTTP(c.status, c.body) {
				t.Errorf("应当识别为拦截页 (状态 %d, %d bytes)", c.status, len(c.body))
			}
		})
	}
}

// TestNormalSmallResponses 覆盖体积小但正常的响应。
func TestNormalSmallResponses(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{"正常 404", 404, "<html><head><title>页面不存在</title></head><body>找不到该页面</body></html>"},
		{"正常权限拒绝", 403, "<html><head><title>无权访问</title></head><body>你没有权限查看该订单</body></html>"},
		{"短的业务页", 200, "<html><head><title>订单详情</title></head><body>订单号 12345</body></html>"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if LooksHTTP(c.status, c.body) {
				t.Errorf("正常响应不应被判为拦截页")
			}
		})
	}
}

func TestExtractTitle(t *testing.T) {
	cases := map[string]string{
		"<html><head><title>Hello</title></head></html>": "Hello",
		"<TITLE>  Spaced  </TITLE>":                      "Spaced",
		"<title lang=\"en\">With Attr</title>":           "With Attr",
		"<html><body>no title</body></html>":             "",
		"<title>unclosed":                                "",
	}
	for in, want := range cases {
		if got := ExtractTitle(in); got != want {
			t.Errorf("ExtractTitle(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// TestNotFoundPageIsNotBlocked 覆盖一次真实踩到的误判。
//
// Go 标准库的 404 页面只有一行纯文本, 既短又没有标题。
// 早先的判据是"短且无标题即视为被拦", 结果本地靶场上一个普通的 404
// 就让扫描器报出"被防护设备拦截", 还顺带停掉了查询串探测。
func TestNotFoundPageIsNotBlocked(t *testing.T) {
	body := "404 page not found" + string(rune(10))
	if Looks(ExtractTitle(body), body, len(body)) {
		t.Error("普通 404 页面不应被判为拦截页")
	}
	if LooksHTTP(404, body) {
		t.Error("404 状态不应被判为拦截")
	}
	// 同样的页面配上 403, 才有理由怀疑是防护设备
	if !LooksHTTP(403, body) {
		t.Error("403 且无标题的极短响应应当判为拦截")
	}
}
