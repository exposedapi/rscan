package crawler

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// 链接保真度: 浏览器怎么写这条链接, 我们就怎么发。
//
// 三处和浏览器不一样:
//   - href 里夹着 Tab / 换行 / 回车: 浏览器解析前把它们整个删掉; Go 的 url.Parse 直接报错, 整条链接丢了;
//   - 查询串里的裸空格 / 引号 / 尖括号 / 非 ASCII 字节: 浏览器编码成 %XX; 我们原样发出去, 是三段式的畸形请求行,
//     服务端回 400, 这一页永远抓不到 (它的参数倒登记了注入点, 却没有一次真请求);
//   - 主机名大小写: HTTP://EX.COM/a 与 ex.com/a 是同一个页面, 却是两个不同的判重键, 同一页抓两遍。
//
// normalizeURL 是所有来源 (抓取、起始目标、sitemap、被动归档……) 的判重键入口, 所以对照用例也覆盖到不该变的写法。

func TestNormalizeURLFoldsHostCaseOnly(t *testing.T) {
	if a, b := normalizeURL("HTTP://EX.COM/a"), normalizeURL("http://ex.com/a"); a != b {
		t.Errorf("主机名大小写不同应当是同一个判重键: %q vs %q", a, b)
	}
	cases := map[string]string{
		"http://EX.COM:8080/x?A=B": "http://ex.com:8080/x?A=B",
		"https://Ex.Com:443/P/Q":   "https://ex.com/P/Q",
		"http://ex.com:80/a#frag":  "http://ex.com/a",
		"http://EX.com":            "http://ex.com/",
	}
	for in, want := range cases {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, 期望 %q (只折叠主机名, 路径和查询串的大小写必须保留)", in, got, want)
		}
	}
}

func TestNormalizeURLEncodesRawQueryBytes(t *testing.T) {
	cases := map[string]string{
		"http://ex.com/z?q=a b":                      "http://ex.com/z?q=a%20b",
		"http://ex.com/s?kw=中文&b=1":                  "http://ex.com/s?kw=%E4%B8%AD%E6%96%87&b=1",
		"http://ex.com/q?x='a'&y=<b>":                "http://ex.com/q?x=%27a%27&y=%3Cb%3E",
		`http://ex.com/q?x="a"`:                      "http://ex.com/q?x=%22a%22",
		"http://ex.com/g?name=\xd6\xd0\xce\xc4":      "http://ex.com/g?name=%D6%D0%CE%C4", // GBK 页面里的原始字节
		"http://ex.com/m?a=%41 b":                    "http://ex.com/m?a=%41%20b",         // 已有的 %XX 不动, 其余照编
		"http://ex.com/e?x=%E4%B8%AD&r=a%20b&p=100%": "http://ex.com/e?x=%E4%B8%AD&r=a%20b&p=100%",
	}
	for in, want := range cases {
		if got := normalizeURL(in); got != want {
			t.Errorf("normalizeURL(%q) = %q, 期望 %q", in, got, want)
		}
	}
	// 对照: 已经合法的写法一个字节都不变 (包括 + ; ~ , : @ 这些浏览器也不编码的字符)
	for _, same := range []string{
		"http://ex.com/p?a=1&b=2",
		"http://ex.com/p?a=b+c;d=~e,f:g@h",
		"http://ex.com/p?q=%E4%B8%AD%E6%96%87",
		"http://ex.com/p?",
		"http://ex.com/p?a[]=1&a[]=2",
		"http://ex.com/a%20b/c?x=1",
	} {
		if got := normalizeURL(same); got != same {
			t.Errorf("合法写法不该变: %q -> %q", same, got)
		}
	}
}

// 没有要编码的字节时原样返回、不分配 (每条链接都过这里, 不能给热路径加开销)。
func TestEncodeRawQueryDoesNotAllocateWhenClean(t *testing.T) {
	q := "a=1&b=%E4%B8%AD&c=x+y"
	if n := testing.AllocsPerRun(100, func() { _ = encodeRawQuery(q) }); n != 0 {
		t.Errorf("干净的查询串不该分配, 实际 %.0f 次", n)
	}
}

func TestResolveDeletesTabAndNewlineLikeABrowser(t *testing.T) {
	base, _ := url.Parse("https://ex.com/dir/page.html")
	cases := map[string]string{
		"/se\tarch?q=1":            "https://ex.com/search?q=1",
		"/search?q=a&\n  page=2":   "https://ex.com/search?q=a&%20%20page=2", // 换行删掉, 其后的空格是真空格, 编码
		"/a\r\n/b":                 "https://ex.com/a/b",
		"\n  /lead?x=1  \n":        "https://ex.com/lead?x=1",
		"java\nscript:alert(1)":    "",
		"jav\tascript:alert(1)":    "",
		"ma\nilto:a@b.c":           "",
		"/plain?x=1&y=2":           "https://ex.com/plain?x=1&y=2",
		"rel/a?x=1":                "https://ex.com/dir/rel/a?x=1",
		"\t\n":                     "",
		"HTTPS://OTHER.COM/Up?A=1": "https://other.com/Up?A=1",
	}
	for in, want := range cases {
		if got := resolve(base, in); got != want {
			t.Errorf("resolve(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// rawHTTPSite 是一个在原始 TCP 上收请求的小站点: 记下每个请求行的原文 (net/http 的服务端会替我们改写或拒绝畸形请求行,
// 看不到客户端到底发了什么)。页面内容按路径查表, 没有的路径回一个空页面。
type rawHTTPSite struct {
	ln    net.Listener
	mu    sync.Mutex
	lines []string
	pages map[string]string
}

func newRawHTTPSite(t *testing.T, pages map[string]string) *rawHTTPSite {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rawHTTPSite{ln: ln, pages: pages}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *rawHTTPSite) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimRight(line, "\r\n")
	for { // 吃掉请求头
		h, err := r.ReadString('\n')
		if err != nil || strings.TrimRight(h, "\r\n") == "" {
			break
		}
	}
	s.mu.Lock()
	s.lines = append(s.lines, line)
	s.mu.Unlock()
	path := ""
	if f := strings.Fields(line); len(f) >= 2 {
		path = f[1]
	}
	body := s.pages[path]
	if body == "" {
		body = "<html><body>empty</body></html>"
	}
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func (s *rawHTTPSite) url(path string) string { return "http://" + s.ln.Addr().String() + path }

func (s *rawHTTPSite) requestLines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

// 抽出来的链接真正发到线上时是编码过的、请求行是合法的三段式; 夹着换行的链接要抓得到;
// 抓到的页面能继续往下走 (改动之前裸空格那一页 400, 它后面的链接全断)。
func TestExtractedLinkHitsTheWireEncoded(t *testing.T) {
	site := newRawHTTPSite(t, map[string]string{
		"/": "<html><body>" +
			"<a href=\"/z?q=a b\">space</a>" +
			"<a href=\"/s?kw=中文&b=1\">utf8</a>" +
			"<a href=\"/q?x='a'&y=<b>\">quote</a>" +
			"<a href=\"/nl\n?x=1\">newline</a>" +
			"<a href=\"/e?x=%E4%B8%AD&r=a%20b\">encoded</a>" +
			"</body></html>",
		"/z?q=a%20b": `<html><body><a href="/after/space">next</a></body></html>`,
	})
	c := c2Crawl(t, []string{site.url("/")}, nil)

	lines := site.requestLines()
	have := func(want string) bool {
		for _, l := range lines {
			if l == want {
				return true
			}
		}
		return false
	}
	for _, want := range []string{
		"GET /z?q=a%20b HTTP/1.1",
		"GET /s?kw=%E4%B8%AD%E6%96%87&b=1 HTTP/1.1",
		"GET /q?x=%27a%27&y=%3Cb%3E HTTP/1.1",
		"GET /nl?x=1 HTTP/1.1",
		"GET /e?x=%E4%B8%AD&r=a%20b HTTP/1.1", // 已经编码的不能二次编码
		"GET /after/space HTTP/1.1",           // 裸空格那一页抓到了, 它后面的链接才走得下去
	} {
		if !have(want) {
			t.Errorf("线上缺少请求行 %q\n实际: %q", want, lines)
		}
	}
	for _, l := range lines {
		if n := len(strings.Fields(l)); n != 3 {
			t.Errorf("请求行必须是 方法 地址 协议 三段, 实际 %d 段: %q", n, l)
		}
	}
	for _, p := range c.Pages() {
		if strings.ContainsAny(p, " <>\"'") {
			t.Errorf("登记的页面地址里不该有裸的空格 / 引号 / 尖括号: %q", p)
		}
	}
}

// 主机名大小写不同的两个写法是同一个页面: 只抓一次。
func TestHostCaseVariantsAreFetchedOnce(t *testing.T) {
	site := newRawHTTPSite(t, map[string]string{})
	_, port, _ := net.SplitHostPort(site.ln.Addr().String())
	site.pages["/"] = fmt.Sprintf(`<html><body><a href="HTTP://LocalHost:%s/same">a</a><a href="http://localhost:%s/same">b</a></body></html>`, port, port)
	c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	n := 0
	for _, l := range site.requestLines() {
		if strings.HasPrefix(l, "GET /same ") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("/same 应当只抓 1 次, 实际 %d 次: %q", n, site.requestLines())
	}
}

// 对照 (differential): normalizeURL 和改动之前的实现只在两种输入上不同 ——
// 主机名里有大写, 或查询串里有浏览器会编码的字节; 其余任何输入逐字节相同。
// 覆盖所有来源共用的判重键入口 (目标、sitemap、归档、会话令牌地址……), 所以拿两份现成的语料加一批刁钻写法来比。
func TestNormalizeURLDiffersFromBeforeOnlyWhereIntended(t *testing.T) {
	old := func(raw string) string { // 改动前 normalizeURL 的原样拷贝
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		u.Fragment = ""
		if u.Path == "" {
			u.Path = "/"
		}
		if (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
			u.Host = u.Hostname()
		}
		return u.String()
	}
	extra := []string{
		"http://a.com/p?x=1#frag", "http://a.com", "HTTP://A.COM/P", "http://a.com/p?x=a b", "http://a.com/p?x=中文",
		"http://a.com/p?x=%zz", "http://a.com/p?x=%", "http://a.com/a b", "http://a.com/中文?x=1", "http://[::1]:8080/p?x=1",
		"http://[FE80::1]/p", "http://user:pw@A.com/p?x='1'", "mailto:a@b.c", "/relative?x=a b", "relative", "", "http://a.com/p?x=1&y=2;z=3",
		"http://a.com/p?q=%E4%B8%AD", "http://a.com/p?a=b#c d", "ftp://A.com/x", "http://a.com/p?a=1\x7f",
	}
	// 预期内的差异, 逐条写死期望值 (不能用 encodeRawQuery 现算: 用被测的编码器算期望, 编码器错了测试照样过)。
	// 语料里其余的地址必须和改动前逐字节相同。
	intended := map[string]string{
		"HTTP://A.COM/P":               "http://a.com/P",
		"http://a.com/p?x=a b":         "http://a.com/p?x=a%20b",
		"http://a.com/p?x=中文":          "http://a.com/p?x=%E4%B8%AD%E6%96%87",
		"http://[FE80::1]/p":           "http://[fe80::1]/p",
		"http://user:pw@A.com/p?x='1'": "http://user:pw@a.com/p?x=%271%27",
		"/relative?x=a b":              "/relative?x=a%20b",
		"ftp://A.com/x":                "ftp://a.com/x",
	}
	corpus := append(append(c2TokenlessCorpus(), c2TokenisedCorpus()...), extra...)
	changed := 0
	for _, in := range corpus {
		got, was := normalizeURL(in), old(in)
		want, isIntended := intended[in]
		if !isIntended {
			if got != was {
				t.Errorf("normalizeURL(%q) = %q, 与改动前 %q 的差异不在预期之内", in, got, was)
			}
			continue
		}
		changed++
		if got != want {
			t.Errorf("normalizeURL(%q) = %q, 期望 %q", in, got, want)
		}
		if was == want {
			t.Errorf("预期内的差异 %q 其实和改动前相同, 这条用例没有意义", in)
		}
	}
	if changed != len(intended) {
		t.Errorf("预期内的差异有 %d 条, 语料里只遇到 %d 条", len(intended), changed)
	}
	t.Logf("对照 %d 条地址, 其中 %d 条有预期内的差异", len(corpus), changed)
}
