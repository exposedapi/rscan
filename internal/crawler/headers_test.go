package crawler

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func hdr(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

func mustBase(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("基准地址解析失败: %v", err)
	}
	return u
}

// github.com 的真实 CSP, 原样搬过来。
//
// 一个响应就报出五个主机, 其中 api / uploads / collector 三个是实打实的
// 接口主机。通配符扫描下它们全在授权范围内 —— 而且这份清单是应用
// 自己写的, 比任何被动数据源都权威。
const githubCSP = `default-src 'none'; base-uri 'self'; ` +
	`child-src github.githubassets.com github.com/assets-cdn/worker/ gist.github.com/assets-cdn/worker/; ` +
	`connect-src 'self' uploads.github.com www.githubstatus.com collector.github.com api.github.com; ` +
	`script-src github.githubassets.com; ` +
	`require-trusted-types-for 'script'; trusted-types default dompurify`

func TestCSPRevealsHosts(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://github.com/"), hdr("Content-Security-Policy", githubCSP))
	for _, want := range []string{
		"https://uploads.github.com/",
		"https://collector.github.com/",
		"https://api.github.com/",
		"https://gist.github.com/assets-cdn/worker/",
	} {
		if !hasStr(got, want) {
			t.Errorf("CSP 里的 %s 没被采纳, 实际 %v", want, got)
		}
	}
}

// CSP 里混着关键字、协议名和策略名, 它们都不是主机。
//
// 不挡住的话, 每个响应都会往队列里塞一堆 'self'、data:、dompurify 这样的
// 垃圾地址 —— 挖到的不是情报, 是浪费的请求。
func TestCSPKeywordsAreNotHosts(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://github.com/"), hdr("Content-Security-Policy", githubCSP))
	for _, bad := range got {
		for _, frag := range []string{"self", "none", "dompurify", "data:", "script'"} {
			if u, _ := url.Parse(bad); u != nil && u.Hostname() == frag {
				t.Errorf("把 %s 当成主机了: %s", frag, bad)
			}
		}
	}
	// 策略名没有点, 不该变成地址
	if hasStr(got, "https://dompurify/") || hasStr(got, "https://default/") {
		t.Errorf("trusted-types 的策略名被当成主机: %v", got)
	}
}

// 通配符来源取它的顶级域 —— 具体子域猜不出来, 但顶级那个通常是真的。
func TestCSPWildcardTakesApex(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://x.example.net/"),
		hdr("Content-Security-Policy", "connect-src *.api.example.net"))
	if !hasStr(got, "https://api.example.net/") {
		t.Errorf("通配符来源没取到顶级域, 实际 %v", got)
	}
}

// Link 头里的静态资源不是入口, 但 alternate / next 指向真页面。
func TestLinkHeaderSkipsStaticKeepsPages(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://a.example.net/"), hdr("Link",
		`</app/main.css>; rel=preload; as=style, </list?page=2>; rel=next`))
	if hasStr(got, "https://a.example.net/app/main.css") {
		t.Errorf("样式表不该进队列: %v", got)
	}
	if !hasStr(got, "https://a.example.net/list?page=2") {
		t.Errorf("下一页没采纳: %v", got)
	}
}

// 服务端下发的跳转。前端跟着走, 爬虫不跟就整条路断掉。
func TestRefreshHeaderIsFollowed(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://a.example.net/"), hdr("Refresh", "0;url=/portal/home"))
	if !hasStr(got, "https://a.example.net/portal/home") {
		t.Errorf("Refresh 头没跟, 实际 %v", got)
	}
}

// WordPress 把 xmlrpc 入口直接写在头里, 那是个实打实的端点。
func TestPingbackIsAnEndpoint(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://blog.example.net/"),
		hdr("X-Pingback", "https://blog.example.net/xmlrpc.php"))
	if !hasStr(got, "https://blog.example.net/xmlrpc.php") {
		t.Errorf("X-Pingback 没采纳, 实际 %v", got)
	}
}

// 放行 * 没有信息量, 放行一个具体来源才是线索。
func TestCORSStarIsIgnored(t *testing.T) {
	if got := MineHeaders(mustBase(t, "https://a.example.net/"),
		hdr("Access-Control-Allow-Origin", "*")); len(got) != 0 {
		t.Errorf("* 不该产生地址, 实际 %v", got)
	}
	got := MineHeaders(mustBase(t, "https://a.example.net/"),
		hdr("Access-Control-Allow-Origin", "https://partner.example.net"))
	if !hasStr(got, "https://partner.example.net/") {
		t.Errorf("具体来源没采纳, 实际 %v", got)
	}
}

func TestHeadersEmptyIsSafe(t *testing.T) {
	if got := MineHeaders(mustBase(t, "https://a.example.net/"), http.Header{}); len(got) != 0 {
		t.Errorf("空头部应返回空, 实际 %v", got)
	}
	if got := MineHeaders(nil, hdr("Content-Security-Policy", githubCSP)); len(got) != 0 {
		t.Errorf("没有基准地址时应返回空")
	}
}

// 带协议的通配符来源不能造出假主机名。
//
// https://*.example.net 只剥开头的星号是剥不掉的, 结果是一个解析不了的
// "*.example.net" —— 白费一次请求, 而且在日志里看着像个真发现。
func TestWildcardWithSchemeIsHandled(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://a.example.net/"),
		hdr("Content-Security-Policy", "connect-src https://*.api.example.net http://*.cdn.example.net"))
	for _, u := range got {
		if strings.Contains(u, "*") {
			t.Errorf("造出了带星号的假主机: %s", u)
		}
	}
	if !hasStr(got, "https://api.example.net/") {
		t.Errorf("没取到顶级域, 实际 %v", got)
	}
}

// 星号在中间的拼不出具体主机, 直接放弃。
func TestMidWildcardIsDropped(t *testing.T) {
	got := MineHeaders(mustBase(t, "https://a.example.net/"),
		hdr("Content-Security-Policy", "connect-src a.*.example.net"))
	for _, u := range got {
		if strings.Contains(u, "*") {
			t.Errorf("造出了带星号的假主机: %s", u)
		}
	}
}
