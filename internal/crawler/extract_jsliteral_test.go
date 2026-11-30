package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

// 内联事件处理器和 javascript: 地址里的字面地址。
//
// 这一组是整体撤掉两个读取面之后的口径 (负责人的决定): 读取面只有 BASE 原有的一个 ——
// on* 处理器里以 / 开头的站内字面路径, 最多 8 条。下面两类曾经加过, 复审证明它们会 GET 带删除 / 禁用 / 关闭
// 语义的端点 (/admin/users/disable?id=5、/account/close?id=1), 而 IsDangerous 只有十几个英文关键词拦不住:
//
//	(a) href / action / formaction="javascript:..." 脚本体里的字面地址
//	(b) on* 处理器里写完整地址 (https://host/p) 的写法
//
// 老 ASP / PHP / JSP 站点不带斜杠的相对写法 (location.href='list.asp?cat=1') 同样不读,
// 见 TestRelativeHandlerLiteralsAreNotRead。

// (a)(b) 两类和不带斜杠的写法一条链接都不产出。
func TestRemovedSurfacesYieldNoLinks(t *testing.T) {
	cases := []struct{ name, html string }{
		{"javascript-href-rooted", `<a href="javascript:openDetail('/detail.jsp?id=5')">x</a>`},
		{"javascript-location", `<a href="javascript:location.href='/jl?x=1'">x</a>`},
		{"javascript-href-absolute", `<a href="javascript:openDetail('https://ex.com/jh/p?a=1')">x</a>`},
		{"form-action-javascript", `<form action="javascript:post('/f/act.do')"><input name=q></form>`},
		{"formaction-javascript", `<form action="/f-ok"><button formaction="javascript:go('/f/alt.action')">x</button></form>`},
		{"obfuscated-scheme", "<a href=\"java&#10;script:openDetail('/obf/x?a=1')\">x</a>"},
		{"uppercase-scheme", `<a href="JavaScript:openDetail('/up/x?a=1')">x</a>`},
		{"handler-absolute", `<div onclick="window.open('https://ex.com/abs/p?z=1')">x</div>`},
		{"handler-absolute-location", `<div onclick="location.href='https://ex.com/abs/admin/users/disable3?id=5'">x</div>`},
		{"handler-absolute-many", `<div onclick="a('https://ex.com/m/1?x=1','http://ex.com/m/2?x=1','https://ex.com/m/3?x=1')">x</div>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			links := linksOf(t, "https://ex.com/dir/page.html", "<html><body>"+c.html+"</body></html>")
			for _, l := range links {
				// /f-ok 是 formaction 用例里那个普通表单自己的 action, 不是被撤掉的读取面产出的
				if strings.HasSuffix(l, "/f-ok") {
					continue
				}
				t.Errorf("已撤掉的读取面不该产出 %s", l)
			}
		})
	}
}

// 对照: BASE 原有的读取面 (on* 处理器里以 / 开头的站内路径, 含 // 开头的协议相对写法被同一条正则吃进来) 不受影响。
func TestRootedHandlerLiteralsStillReadAfterRemoval(t *testing.T) {
	cases := []struct{ name, html, want string }{
		{"handler-rooted", `<div onclick="window.open('/rooted/p?z=1')">x</div>`, "https://ex.com/rooted/p?z=1"},
		{"handler-rooted-location", `<div onclick="location='/sub/page.jsp?a=1'">x</div>`, "https://ex.com/sub/page.jsp?a=1"},
		// 协议相对写法在 BASE 里就是被 jsPathRe 当成 /ex.com/pr/p 读进来的 (斜杠在字符集里), 一字不差地保持
		{"handler-protocol-relative", `<div onclick="window.open('//ex.com/pr/p?z=1')">x</div>`, "https://ex.com/pr/p?z=1"},
		// confirm 之后的 rooted 字面量 BASE 也读 —— 不收紧也不放宽
		{"handler-rooted-after-confirm", `<a href="#" onclick="if(confirm('sure')){location.href='/admin/users/disable4?id=5'}">x</a>`, "https://ex.com/admin/users/disable4?id=5"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			links := linksOf(t, "https://ex.com/dir/page.html", "<html><body>"+c.html+"</body></html>")
			if !hasLink(links, c.want) {
				t.Errorf("缺少 %s, Links=%v", c.want, links)
			}
			for _, l := range links {
				if strings.Contains(l, "javascript") || strings.Contains(l, "%20") && strings.Contains(l, "(") {
					t.Errorf("伪协议或脚本片段被当成了地址: %s", l)
				}
			}
		})
	}
}

func linksOfBase(t *testing.T, base, body string) []string {
	t.Helper()
	return linksOf(t, base, body)
}

// 不该产出的: 没有跳转动作的调用 (showTab('tab1.html'))、静态资源扩展名、纯 void/分号、
// 没有扩展名的字面量、不是字面量的拼接。
func TestJavascriptLiteralNegatives(t *testing.T) {
	body := `<html><body>
<a href="javascript:void(0)" onclick="showTab('tab1.html')">t</a>
<a href="javascript:;">x</a>
<a href="javascript:__doPostBack('ctl00$Link','')">p</a>
<div onclick="showTab('tab2.php')"></div>
<div onclick="location.href='img/pic.png'"></div>
<div onclick="location.href='app.js'"></div>
<div onclick="location.href='plainword'"></div>
<div onclick="document.title='readme.html is here'"></div>
<div onclick="x=a+'.php'"></div>
<div onclick="alert('list.asp?cat=1')"></div>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/dir/page.html", body) {
		t.Errorf("不该收却收了: %s", l)
	}
}

// 每个属性的产出有上限: 站内路径 8 条 (BASE 原样); 完整写法的地址不再读, 一条也没有。
func TestJavascriptLiteralCapsPerAttribute(t *testing.T) {
	var abs, root []string
	for i := 0; i < 12; i++ {
		abs = append(abs, fmt.Sprintf("'https://ex.com/abs/p%d?z=1'", i))
		root = append(root, fmt.Sprintf("'/root/p%d?z=1'", i))
	}
	count := func(links []string, prefix string) int {
		n := 0
		for _, l := range links {
			if strings.HasPrefix(l, prefix) {
				n++
			}
		}
		return n
	}
	for name, v := range map[string][]string{"abs": abs, "root": root} {
		body := fmt.Sprintf(`<html><body><div onclick="window.open(%s)">x</div></body></html>`, strings.Join(v, ","))
		links := linksOf(t, "https://ex.com/", body)
		prefix, want := "https://ex.com/root/", 8
		if name == "abs" {
			prefix, want = "https://ex.com/abs/", 0
		}
		if n := count(links, prefix); n != want {
			t.Errorf("%s: 单个属性应当恰好产出 %d 条, 实际 %d: %v", name, want, n, links)
		}
	}
}

// 抓取层 (复审的夹具): 已撤掉的读取面产出的端点一个请求都不发; BASE 原有的 rooted 字面量照 BASE 请求。
//
// 页面: javascript: href / action 里的 disable? 与 close?, on* 里的完整地址 disable3, 以及两个 rooted 字面量
// (disable2 普通、disable4 在 confirm 之后 —— BASE 对 rooted 字面量不看 confirm, 这里一字不差地保持)。
func TestRemovedSurfacesAreNeverRequested(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprintf(w, `<html><body>
<a href="javascript:disableUser('/admin/users/disable?id=5')">js-href</a>
<a href="#" onclick="disableUser('/admin/users/disable2?id=5')">onclick-rooted</a>
<div onclick="location.href='%s/admin/users/disable3?id=5'">onclick-abs</div>
<form action="javascript:closeAccount('/account/close?id=1')"><input name=q></form>
<a href="#" onclick="if(confirm('sure')){location.href='/admin/users/disable4?id=5'}">confirm-rooted</a>
<a href="/ok-link?x=1">ok</a>
</body></html>`, srv.URL)
			return
		}
		fmt.Fprint(w, "<html><body>x</body></html>")
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	sort.Strings(hits)
	has := func(uri string) bool {
		for _, h := range hits {
			if h == uri {
				return true
			}
		}
		return false
	}
	for _, bad := range []string{"/admin/users/disable?id=5", "/admin/users/disable3?id=5", "/account/close?id=1"} {
		if has(bad) {
			t.Errorf("已撤掉的读取面产出的端点不该被请求: %s, 实际 %v", bad, hits)
		}
	}
	for _, want := range []string{"/admin/users/disable2?id=5", "/admin/users/disable4?id=5", "/ok-link?x=1"} {
		if !has(want) {
			t.Errorf("对照: BASE 原有读取面 / 普通链接应当照常请求 %s, 实际 %v", want, hits)
		}
	}
}

// 抓取层: javascript: 地址一个都不请求 (也就没有"危险词放行"的问题); rooted 的 on* 字面量照常。
func TestJavascriptLiteralsGoThroughTheSameGates(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>
<a href="javascript:openDetail('/js/detail.jsp?id=5')">x</a>
<a href="javascript:del('/js/delete-all.jsp?id=5')">x</a>
<a href="javascript:out('/js/logout.jsp')">x</a>
<div onclick="location.href='go/list.asp?cat=1'">x</div>
<div onclick="location.href='/rooted/list.asp?cat=1'">x</div>
<div onclick="location.href='/rooted/logout.asp'">x</div>
</body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	sort.Strings(paths)
	got := strings.Join(paths, " ")
	if !strings.Contains(got, "/rooted/list.asp") {
		t.Errorf("对照: rooted 的处理器字面量应当请求 /rooted/list.asp, 实际 %s", got)
	}
	for _, bad := range []string{"/js/detail.jsp", "delete", "/js/logout", "/go/list.asp", "/rooted/logout.asp"} {
		if strings.Contains(got, bad) {
			t.Errorf("不该被请求的地址 (%s): %s", bad, got)
		}
	}
}
