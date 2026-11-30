package crawler

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/r1s1226/rscan/internal/config"
)

// 这个文件守的是 HTML 加固包 (H2) 复审证明过的几处问题的修复:
//   1. 跳转落点主机名带大写 -> 同源判断 / 注入点登记要和 normalizeURL 折小写的链接一致;
//   2. 用户的 --exclude / --include 正则要对"人读得懂的写法"生效 (config 包里另有单元测试);
//   3. 事件处理器里不带斜杠的相对字面量 (confirm 之后的 delUser.do?id=3) 一个请求都不发;
//      javascript: 脚本体和处理器里的完整地址两个读取面整体撤掉, 读取面与 BASE 完全一致 (extract_jsliteral_test.go);
//   4. 后备解析器的孤立结束标签不能把整个栈扫一遍;
//   5. 子文档 (noscript / 注释 / noframes / iframe) 里触发的后备旗标要并进页面级结果。

// htmlFixServer 起一个本地服务, 记录收到的每个请求 (路径 + 查询串); pages 以路径为键给出 HTML 页面,
// /app.js 回 JS, 其余回空页面。
func htmlFixServer(t *testing.T, pages map[string]string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, pages["/app.js"])
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if b, ok := pages[r.URL.Path]; ok {
			fmt.Fprint(w, b)
			return
		}
		fmt.Fprint(w, "<html><body>empty</body></html>")
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), hits...)
		sort.Strings(out)
		return out
	}
}

func htmlFixHas(hits []string, sub string) bool {
	for _, h := range hits {
		if strings.Contains(h, sub) {
			return true
		}
	}
	return false
}

// ---------------- 1. 跳转落点主机名带大写 ----------------

// 302 到 http://LOCALHOST:port/page (IIS / NetBIOS 的企业环境常见写法)。落点页里的链接过了 normalizeURL, 主机名是小写;
// base 不折小写的话, mineScripts 的同源判断 (u.Host != base.Host) 把自己的脚本当成外站的, 整批不抓,
// 脚本里写明的接口和参数就丢了。
func TestRedirectToUpperCaseHostStillMinesSameOriginScripts(t *testing.T) {
	var srv *httptest.Server
	var mu sync.Mutex
	var hits []string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/page", port), 302)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/other">o</a><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/search?q=1&secretparam=2");`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	mu.Lock()
	h := strings.Join(hits, " ")
	mu.Unlock()
	if !strings.Contains(h, "/app.js") {
		t.Fatalf("落点主机名带大写时, 同源脚本没有被抓去挖: %s", h)
	}
	found := false
	for _, p := range c.Points() {
		if p.Name == "secretparam" {
			found = true
			// 脚本里挖出来的端点登记成注入点时, 地址里的主机名是小写 (和页面里的链接同一个写法),
			// 不能是跳转落点的大写 —— 否则同一个站按大小写各登记一份。
			if !strings.HasPrefix(p.Base.URL, "http://localhost:") {
				t.Errorf("挖出来的注入点地址应当是小写主机: %s", p.Base.URL)
			}
		}
	}
	if !found {
		t.Errorf("脚本里写明的参数 secretparam 没有登记成注入点")
	}
	// 登记顺序里的第一个注入点 (落点页自己的查询参数之前就登记的那批) 也不该带大写主机
	for i, p := range c.Points() {
		if strings.Contains(p.Base.URL, "LOCALHOST") {
			t.Errorf("第 %d 个注入点带着大写主机: %s", i, p.Base.URL)
		}
	}
}

// 同一个落点页的注入点不能按大小写各登记一份: 落点 URL (大写主机) 与页面里的链接 (小写主机) 是同一个站。
func TestRedirectToUpperCaseHostDoesNotDuplicatePoints(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/page?x=1", port), 302)
		case "/page":
			fmt.Fprint(w, `<html><body><a href="/page?x=1&y=2">self</a><a href="/other?q=1">o</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)

	seen := map[string]string{}
	for _, p := range c.Points() {
		if strings.Contains(p.Base.URL, "LOCALHOST") {
			t.Errorf("注入点的地址里不该留着大写主机: %s %s %s", p.Location, p.Name, p.Base.URL)
		}
		u, err := url.Parse(p.Base.URL)
		if err != nil {
			continue
		}
		// 同一个"方法 + 主机(不分大小写) + 路径 + 位置 + 参数名"只能有一个注入点
		key := strings.ToUpper(p.Base.Method) + " " + strings.ToLower(u.Host) + digitsToPlaceholder(u.Path) + " " + string(p.Location) + ":" + p.Name
		if prev, dup := seen[key]; dup {
			t.Errorf("注入点重复登记: %s (%s 与 %s)", key, prev, p.Base.URL)
		}
		seen[key] = p.Base.URL
	}
	if len(seen) == 0 {
		t.Fatal("一个注入点都没有, 用例本身失效了")
	}
}

// 落点页上挖出的脚本线索 (参数 / message 处理器 / gadget) 的键和页面清单同一个写法 (小写主机)。
// 键里留着大写的话, 页面里指回自己的小写链接和落点会拆成两份, 扫描器 DOM 阶段多一次浏览器访问
// (scanner 包里的 TestUpperCaseRedirectLandingIsOneDOMTarget 从目标数这一头守同一件事; 参数的键在那边守,
// message / gadget 的键只能在这里直接看, 它们不进 BuildDOMTargets)。
func TestRedirectToUpperCaseHostScriptHintKeysAreLowerCase(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/page?x=1", port), 302)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/page?x=1">self</a><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var p=new URLSearchParams(location.search); var a=p.get("minedname");
window.addEventListener('message', function(e){ document.getElementById('out').innerHTML = e.data; });
`+underscoreTemplateSnippet)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c := c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	want := "http://localhost:" + port + "/page?x=1"
	check := func(name string, keys []string) {
		if len(keys) == 0 {
			t.Errorf("%s: 用例失效, 落点页上没挖出任何线索", name)
		}
		for _, k := range keys {
			if k != want {
				t.Errorf("%s 的键应当是小写主机的落点 %s, 实际 %s", name, want, k)
			}
		}
	}
	var pk, mk, gk []string
	for k := range c.ScriptParams() {
		pk = append(pk, k)
	}
	for k := range c.MessageHandlers() {
		mk = append(mk, k)
	}
	for k := range c.GadgetReads() {
		gk = append(gk, k)
	}
	check("参数线索", pk)
	check("message 处理器", mk)
	check("gadget", gk)
}

// 头部里的同源判断 (headerURL) 不分主机大小写: base 带大写主机、头部写小写的同源路径, 照样算同源,
// 而不是掉进"换了主机"那条路被 hostLooksReal 毙掉 (localhost 没有顶级域)。
func TestHeaderURLSameOriginIgnoresHostCase(t *testing.T) {
	base, _ := url.Parse("http://LOCALHOST:8080/page")
	got := headerURL(base, "http://localhost:8080/csp-report")
	if got != "http://localhost:8080/csp-report" {
		t.Errorf("大小写不同的同源地址应当通过, 实际 %q", got)
	}
	// 对照: 真正不同的主机仍然走"像不像主机名"那一关
	if got := headerURL(base, "http://otherhost:8080/csp-report"); got != "" {
		t.Errorf("没有顶级域的别的主机不该通过, 实际 %q", got)
	}
}

// 反方向: base 是小写主机、头部里写的是大写主机 (CSP 里的 http://LOCALHOST:8080/x), 照样算同源。
// 注意: resolve 末尾的 normalizeURL 本来就把链接主机折成小写, 所以 headerURL 里对 u.Host 的再折一次是纵深防御,
// 去掉它输出不变 (等价变异); 这条测试守的是整体行为, 不是那一个调用。
func TestHeaderURLUpperCaseHostInHeaderLowerBase(t *testing.T) {
	base, _ := url.Parse("http://localhost:8080/page")
	for _, raw := range []string{"http://LOCALHOST:8080/csp-report", "http://LocalHost:8080/csp-report", "//LOCALHOST:8080/csp-report"} {
		if got := headerURL(base, raw); got != "http://localhost:8080/csp-report" {
			t.Errorf("%q: 大写主机写法的同源地址应当通过并折成小写, 实际 %q", raw, got)
		}
	}
	// 对照: 另一个没有顶级域的主机 (大写也一样) 不通过
	if got := headerURL(base, "http://OTHERHOST:8080/csp-report"); got != "" {
		t.Errorf("没有顶级域的别的主机不该通过, 实际 %q", got)
	}
}

// 对照: 落点就是小写主机 (绝大多数站点) 时, 行为没有任何变化, 脚本照挖。
func TestRedirectToLowerCaseHostStillMinesScripts(t *testing.T) {
	var srv *httptest.Server
	var mu sync.Mutex
	var hits []string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://localhost:%s/page", port), 302)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/search?q=1&secretparam=2");`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>x</body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	c2Crawl(t, []string{"http://localhost:" + port + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(strings.Join(hits, " "), "/app.js") {
		t.Errorf("小写落点的脚本应当照常抓取: %v", hits)
	}
}

// ---------------- 2. --exclude / --include 对可读写法生效 (抓取层) ----------------

// 页面里的链接带中文 / 引号, normalizeURL 会把它们编码成 %XX; 用户照可读写法写的 --exclude 照样要排除它们。
// (config 包里 TestInScopeRegexMatchesReadableAndEncodedForm 是单元测试, 这里验证整条抓取链路。)
func TestExcludeRegexStillExcludesEncodedLinks(t *testing.T) {
	srv, hits := htmlFixServer(t, map[string]string{
		"/": `<html><body>
<a href="/admin?op=删除&id=3">del-cn</a>
<a href="/admin?op=ok&id=4">ok</a>
<a href="/q?name='x'">quote</a>
</body></html>`,
	})
	c2Crawl(t, []string{srv.URL + "/"}, func(c *config.Config) {
		c.ExcludeRe = []string{"删除", `name='x'`}
	})
	h := hits()
	if !htmlFixHas(h, "op=ok") {
		t.Errorf("对照: 没被排除的链接应当照常抓取: %v", h)
	}
	if htmlFixHas(h, "id=3") || htmlFixHas(h, "%E5%88%A0") {
		t.Errorf("--exclude 删除 的链接不该被请求: %v", h)
	}
	if htmlFixHas(h, "/q?") {
		t.Errorf("--exclude name='x' 的链接不该被请求: %v", h)
	}
}

// ---------------- 3. 事件处理器里不带斜杠的相对字面量不读 ----------------

// confirm() 之后的 location.href='delUser.do?id=3' 是老站点最典型的删除写法。名字千奇百怪 (delUser / rm_item /
// disableAccount), IsDangerous 只有十几个英文关键词, 拦不住 —— 所以不带斜杠的相对字面量一个请求都不发。
func TestConfirmGuardedRelativeLiteralSendsNoRequest(t *testing.T) {
	srv, hits := htmlFixServer(t, map[string]string{
		"/": `<html><body>
<a href="#" onclick="if(confirm('Really delete?')){location.href='delUser.do?id=3'}">x</a>
<a href="#" onclick="if(confirm('sure?')) window.location='disableAccount.php?id=3'">y</a>
<a href="javascript:if(confirm('sure?'))location.href='rm_item.asp?id=3'">z</a>
<div onclick="location.href='clearCache.action'">c</div>
<div onclick="go('detail.php?id=3')">d</div>
<a href="/ok-link?x=1">ok</a>
</body></html>`,
	})
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	h := hits()
	for _, bad := range []string{"delUser.do", "disableAccount.php", "rm_item.asp", "clearCache.action", "detail.php"} {
		if htmlFixHas(h, bad) {
			t.Errorf("不带斜杠的相对字面量不该被请求: %s, 实际 %v", bad, h)
		}
	}
	if !htmlFixHas(h, "/ok-link") {
		t.Errorf("对照: 普通链接应当照常抓取: %v", h)
	}
}

// 提取层: 不带斜杠的相对写法 (含 ./ 开头、跳转动作齐全的) 一条都不产出; 以 / 开头的站内路径和原来一字不差。
func TestRelativeHandlerLiteralsAreNotRead(t *testing.T) {
	body := `<html><body>
<div onclick="location.href='list.asp?cat=1'">a</div>
<div onclick="window.location='./sub/page.jsp?a=1'">b</div>
<div onclick="window.open('detail.php?id=1')">c</div>
<div onclick="go('x.do')">d</div>
<a href="javascript:location.href='rel.aspx?id=3'">e</a>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/dir/page.html", body) {
		t.Errorf("不带斜杠的相对字面量不该产出: %s", l)
	}
}

// 对照: 以 / 开头的站内路径照原样读 —— 包括 confirm 之后的 (原来的行为一个字节没变, 不收紧也不放宽)。
func TestRootedHandlerLiteralsUnchanged(t *testing.T) {
	body := `<html><body>
<div onclick="location.href='/rooted/a?x=1'">a</div>
<div onclick="window.open('/rooted/b?x=2')">b</div>
<div onclick="if(confirm('sure?')){location.href='/rooted/c?x=3'}">c</div>
</body></html>`
	links := linksOf(t, "https://ex.com/dir/page.html", body)
	for _, want := range []string{"https://ex.com/rooted/a?x=1", "https://ex.com/rooted/b?x=2", "https://ex.com/rooted/c?x=3"} {
		if !hasLink(links, want) {
			t.Errorf("缺少 %s (以 / 开头的站内路径应当和改动前一样), Links=%v", want, links)
		}
	}
	if len(links) != 3 {
		t.Errorf("恰好 3 条, 实际 %v", links)
	}
}

// 没有斜杠的处理器值走早返回: 一个正则都不跑、不分配 (复审实测去掉早返回后 15000 个处理器 46ms -> 247ms)。
func TestHandlerPathsWithoutSlashIsFree(t *testing.T) {
	vals := []string{
		"this.className='hover on'",
		"return trk('click','nav',5); window.open(this.href)",
		"MM_swapImage('Image1','','images/a_over.gif',1)", // 有斜杠
		"if(confirm('sure?')){document.forms[0].submit()}",
		"showMenu(event, 'menu3'); return false;",
		"location.href='delUser.do?id=3'",
	}
	for _, v := range vals {
		if strings.Contains(v, "/") {
			continue
		}
		if got := handlerPaths(v); got != nil {
			t.Errorf("没有斜杠的值不该产出: %q -> %v", v, got)
		}
		if n := testing.AllocsPerRun(50, func() { handlerPaths(v) }); n != 0 {
			t.Errorf("没有斜杠的值不该分配: %q 每次 %v 次", v, n)
		}
	}
}

// 基准: 与改动前 (只有早返回 + jsPathRe) 的实现对比; 新实现对没有斜杠的值应当和旧实现一样便宜。
func oldHandlerPaths(val string) []string {
	if len(val) < 3 || !strings.Contains(val, "/") {
		return nil
	}
	var out []string
	for _, m := range jsPathRe.FindAllStringSubmatch(val, 8) {
		out = append(out, m[1])
	}
	return out
}

var handlerBenchVals = []string{
	"this.className='hover on'",
	"return trk('click','nav',5); window.open(this.href)",
	"MM_swapImage('Image1','','images/a_over.gif',1)",
	"if(confirm('sure?')){document.forms[0].submit()}",
	"showMenu(event, 'menu3'); return false;",
	"window.location.href='/a/b?x=1'",
}

func BenchmarkHandlerPathsBase(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, v := range handlerBenchVals {
			oldHandlerPaths(v)
		}
	}
}

func BenchmarkHandlerPathsNow(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, v := range handlerBenchVals {
			handlerPaths(v)
		}
	}
}

// handlerEqVals 是对照语料: 站内路径、协议相对、完整地址、confirm 之后的、javascript: 脚本体 ……
// 凡是旧版 (BASE) handlerPaths 怎么读的, 现在必须逐条一模一样 —— 完整地址 / confirm 都不再有任何特殊处理。
var handlerEqVals = append([]string{
	"window.open('https://ex.com/abs/p?z=1')",
	"location.href='http://ex.com/a/b?x=1';location.href='https://ex.com/c/d?y=2'",
	"if(confirm('sure?')) location.href='https://ex.com/abs/del?id=1'",
	"if(confirm('sure?')) location.href='/rooted/del?id=1'",
	"CONFIRM('x');go('/js/del2?id=2')",
	"window.open('//ex.com/pr/p?z=1')",
	"openDetail('/detail.jsp?id=5')",
	"location.href='%s/admin/users/disable3?id=5'",
	"a('/1','/2','/3','/4','/5','/6','/7','/8','/9','/10')", // 8 条封顶
	"track({u:'http://stats.example.com/c',v:1})",
}, handlerBenchVals...)

// 读取结果对照: 对整份语料, 现在的实现与改动前 (BASE) 逐条相同。
func TestHandlerPathsEqualsBase(t *testing.T) {
	for _, v := range handlerEqVals {
		a, b := oldHandlerPaths(v), handlerPaths(v)
		if strings.Join(a, "|") != strings.Join(b, "|") {
			t.Errorf("%q: 改动前 %v 现在 %v", v, a, b)
		}
	}
	if got := handlerPaths("a('/1','/2','/3','/4','/5','/6','/7','/8','/9','/10')"); len(got) != 8 {
		t.Errorf("站内路径应当 8 条封顶, 实际 %d", len(got))
	}
	// 完整地址曾经由 MineAbsURLs 读出来; 现在 jsPathRe 要求引号后面直接是 /, 'https://…' 读不到
	if got := handlerPaths("window.open('https://ex.com/abs/p?z=1')"); len(got) != 0 {
		t.Errorf("完整地址不该再被读: %v", got)
	}
}

// 成本对照: 带完整地址的处理器 (曾经每个要多花一次 MineAbsURLs, 十万个处理器的页面 4 倍 CPU) 现在和 BASE 同价。
// 两边是同一份算法, 比值应当 ~1; 判据取 2 倍加一个固定余量, 重新引入 MineAbsURLs 一类的读取面会远超它 (实测 ~4 倍)。
func TestHandlerPathsCostEqualsBaseOnAbsoluteURLHandlers(t *testing.T) {
	vals := []string{
		"window.open('https://same.host/a/b/c?x=1&y=2')",
		"location.href='http://stats.example.com/collect?id=7'; return false",
		"go('/p/1?x=1')",
	}
	run := func(f func(string) []string) time.Duration {
		best := time.Hour
		for r := 0; r < 3; r++ {
			start := time.Now()
			for i := 0; i < 100000; i++ {
				f(vals[i%len(vals)])
			}
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	base, now := run(oldHandlerPaths), run(handlerPaths)
	t.Logf("十万个处理器: BASE %v 现在 %v", base, now)
	if now > 2*base+50*time.Millisecond {
		t.Errorf("处理器字面量读取比 BASE 慢了: BASE %v 现在 %v", base, now)
	}
}

// 早返回的结构性测试: 没有斜杠的值不会进正则。jsPathRe 要求值里有 /, 所以输出看不出差别, 只能看成本 ——
// 1 MB 不含斜杠的值, 正则要逐字节扫一遍 (毫秒级), 早返回只是一次 IndexByte (微秒级)。取两边各自的最小值比较,
// 相差两个数量级, 余量充足; 去掉早返回会让比值掉到 ~1。
func TestHandlerPathsEarlyReturnSkipsTheRegexp(t *testing.T) {
	v := strings.Repeat("this.className='on';", 52000) // ~1 MB, 没有 /
	if strings.Contains(v, "/") {
		t.Fatal("用例失效: 值里不该有斜杠")
	}
	best := func(f func()) time.Duration {
		m := time.Hour
		for i := 0; i < 5; i++ {
			start := time.Now()
			f()
			if d := time.Since(start); d < m {
				m = d
			}
		}
		return m
	}
	withRe := best(func() { jsPathRe.FindAllStringSubmatch(v, 8) })
	early := best(func() { handlerPaths(v) })
	t.Logf("正则扫描 %v, 早返回 %v", withRe, early)
	if early*10 > withRe {
		t.Errorf("没有斜杠的值应当走早返回: 正则 %v, handlerPaths %v", withRe, early)
	}
}

// ---------------- 4. 后备解析器: 孤立结束标签 ----------------

// 恶意页面: 520 层没闭合的 div (逼 html.Parse 报错进后备) + 两百万个根本没打开过的 </x>。
// 原来每个孤立结束标签都从栈顶扫到栈底 (最多 432 层): 7.6 MB 的页面 1.7 秒。现在按标签名记着打开的个数, O(1) 忽略。
// 判据用"相对词法分析器本身的耗时"而不是绝对秒数: 后备解析至少要把整页词法分析一遍, 这是它的下限,
// 允许比下限慢几倍 (建树、分配), 但不能再多出一个栈深倍数。
func TestFallbackStrayEndTagsDoNotScanTheStack(t *testing.T) {
	deep := "<html><body>" + strings.Repeat("<div>", 520)
	pages := map[string][]byte{
		// 孤立结束标签: 名字从没打开过
		"never-opened": []byte(deep + strings.Repeat("</x>", 2000000)),
		// 打开过又全部关掉的名字: 计数必须随弹栈归零, 否则之后的孤立 </b> 还是要扫整个栈
		"opened-then-closed": []byte(deep + strings.Repeat("<b></b>", 20000) + strings.Repeat("</b>", 1500000)),
	}
	for name, page := range pages {
		t.Run(name, func(t *testing.T) {
			tokenizeOnly := func() time.Duration {
				start := time.Now()
				z := html.NewTokenizer(bytes.NewReader(page))
				for z.Next() != html.ErrorToken {
				}
				return time.Since(start)
			}
			parse := func() time.Duration {
				start := time.Now()
				doc, res := parseBounded(page)
				d := time.Since(start)
				if doc == nil || res.truncated {
					t.Fatalf("用例失效: doc=%v truncated=%v", doc != nil, res.truncated)
				}
				return d
			}
			best := func(f func() time.Duration) time.Duration {
				m := f()
				for i := 0; i < 2; i++ {
					if d := f(); d < m {
						m = d
					}
				}
				return m
			}
			floor, got := best(tokenizeOnly), best(parse)
			t.Logf("词法分析下限 %v, 后备解析 %v", floor, got)
			if got > 8*floor+200*time.Millisecond {
				t.Errorf("孤立结束标签拖慢了后备解析: %v (词法分析下限 %v)", got, floor)
			}
		})
	}
}

// 按标签名记数不能改变树的形状: 几种结束标签的写法 (孤立的、跨层的、大小写不同的、重复打开的同名元素)
// 与"结束标签往上找最近的同名元素, 找到就把中间没闭合的一并弹出"的语义一致。
func TestFallbackEndTagSemanticsUnchanged(t *testing.T) {
	cases := []struct{ in, want string }{
		{`<div><a href=/1>x</div></span><b>y</b>`, `div(a[href=/1](x)) b(y)`}, // 孤立 </span> 忽略
		{`<div><span><b>t</div><i>z</i>`, `div(span(b(t))) i(z)`},             // </div> 把没闭合的 span / b 一并弹出
		{`<div><div>a</div>b</div>c`, `div(div(a) b) ` + "c"},                 // 同名嵌套按最近匹配
		{`<DIV><P>a</p></DIV></Div>b`, `div(p(a)) b`},                         // 大小写
		{`<ul><li>a</ul><li>b`, `ul(li(a)) li(b)`},                            // 多余的开标签
		{`</div></div><a href=/z>q</a>`, `a[href=/z](q)`},                     // 栈空时的结束标签
		{`<div><b>1</div></b></b><i>2</i>`, `div(b(1)) i(2)`},                 // 弹出后同名计数归零, 再来的 </b> 是孤立的
	}
	for _, c := range cases {
		doc, _ := parseBounded([]byte(c.in))
		got := strings.TrimSpace(dumpTree(doc))
		if got != c.want {
			t.Errorf("%q\n  得到 %s\n  期望 %s", c.in, got, c.want)
		}
	}
}

// dumpTree 把后备树序列化成一行: 元素 name[attr=val](子节点...), 文字原样, 兄弟之间空格分隔。
func dumpTree(n *html.Node) string {
	var parts []string
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		switch c.Type {
		case html.TextNode:
			parts = append(parts, strings.TrimSpace(c.Data))
		case html.ElementNode:
			s := c.Data
			for _, a := range c.Attr {
				s += "[" + a.Key + "=" + a.Val + "]"
			}
			if c.FirstChild != nil {
				s += "(" + dumpTree(c) + ")"
			}
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

// ---------------- 5. 子文档里触发的后备旗标并进页面级结果 ----------------

func deepFragment(n int, tail string) string {
	return strings.Repeat("<div>", n) + tail
}

func TestSubDocumentFallbackFlagsReachPageInfo(t *testing.T) {
	deep := deepFragment(600, `<a href="/sub/link">s</a>`)
	cases := []struct{ name, html string }{
		{"noscript", `<noscript>` + deep + `</noscript>`},
		{"comment", `<!-- ` + deep + ` -->`},
		{"noframes", `<noframes>` + deep + `</noframes>`},
		{"iframe-fallback", `<iframe src="/f">` + deep + `</iframe>`},
		{"iframe-srcdoc", `<iframe srcdoc="` + strings.ReplaceAll(deep, `"`, "&quot;") + `"></iframe>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info := extractDeep(t, []byte("<html><body>"+c.html+"</body></html>"))
			if !hasLink(info.Links, "https://ex.com/sub/link") {
				t.Fatalf("子文档里的链接没读出来: %v", info.Links)
			}
			if !info.ParsedFallback {
				t.Error("子文档走了限深后备, PageInfo.ParsedFallback 应当为真")
			}
			if info.FallbackTruncated {
				t.Error("远没到节点数上限, 不该标截断")
			}
		})
	}
}

// 子文档里的后备树撞到节点数上限也要标出来 (原来静默)。
func TestSubDocumentFallbackTruncationReachesPageInfo(t *testing.T) {
	tail := strings.Repeat("<i>a</i>", maxFallbackNodes/2+10) // 每个 <i>a</i> 两个节点
	info := extractDeep(t, []byte("<html><body><noscript>"+deepFragment(520, tail)+"</noscript></body></html>"))
	if !info.ParsedFallback || !info.FallbackTruncated {
		t.Errorf("ParsedFallback=%v FallbackTruncated=%v, 期望都为真", info.ParsedFallback, info.FallbackTruncated)
	}
}

// 对照: 子文档能正常解析时旗标不亮 (行为一个字节没变)。
func TestSubDocumentFlagsStayOffForOrdinaryPages(t *testing.T) {
	body := `<html><body><noscript><a href="/ns">n</a></noscript><!-- <a href="/c">c</a> -->
<noframes><a href="/nf">f</a></noframes><iframe srcdoc="&lt;a href=/sd&gt;s&lt;/a&gt;"></iframe></body></html>`
	info := extractDeep(t, []byte(body))
	for _, p := range []string{"/ns", "/c", "/nf", "/sd"} {
		if !hasLink(info.Links, "https://ex.com"+p) {
			t.Errorf("缺少 %s: %v", p, info.Links)
		}
	}
	if info.ParsedFallback || info.FallbackTruncated {
		t.Errorf("普通页面不该亮旗标: %v %v", info.ParsedFallback, info.FallbackTruncated)
	}
}

// 注入点去重键里的主机名不分大小写: 别处 (跳转落点、脚本里的绝对地址) 传进来的大写写法不会另起一份。
func TestTakeParamHostCaseInsensitive(t *testing.T) {
	c := c2NewCrawler(t, "http://localhost/")
	if !c.takeParam("GET", "http://LOCALHOST:8080/page?x=1", "query", "x") {
		t.Fatal("第一次应当认领成功")
	}
	if c.takeParam("GET", "http://localhost:8080/page?x=2", "query", "x") {
		t.Error("同一站点同一路径同一参数, 大小写不同的主机名不该再登记一份")
	}
	if !c.takeParam("GET", "http://localhost:8080/other?x=2", "query", "x") {
		t.Error("对照: 不同路径是另一个注入点")
	}
}
