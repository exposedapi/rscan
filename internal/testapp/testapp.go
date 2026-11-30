// Package testapp 提供一个内置靶场, 用于端到端验证扫描器。
//
// 它同时包含两类端点: 真实存在漏洞的, 和做对了防护的。
// 前者用来验证检出能力, 后者用来验证不会误报。两者缺一不可,
// 一个只会报漏洞不会闭嘴的扫描器, 在企业里是没法用的。
package testapp

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
)

// Vuln 描述靶场中一个已知漏洞, 测试据此断言扫描结果。
type Vuln struct {
	Path    string
	Param   string
	Method  string
	Kind    string // reflected / stored / dom
	Comment string
}

// Expected 返回靶场中所有已知漏洞。
func Expected() []Vuln {
	return []Vuln{
		{Path: "/reflect/text", Param: "q", Method: "GET", Kind: "reflected", Comment: "HTML 文本节点原样回显"},
		{Path: "/reflect/attr", Param: "q", Method: "GET", Kind: "reflected", Comment: "双引号属性内原样回显"},
		{Path: "/reflect/noangle", Param: "q", Method: "GET", Kind: "reflected", Comment: "只删尖括号, 引号仍可逃逸"},
		{Path: "/reflect/js", Param: "q", Method: "GET", Kind: "reflected", Comment: "转义了引号但未过滤脚本闭合标签"},
		{Path: "/reflect/textarea", Param: "q", Method: "GET", Kind: "reflected", Comment: "textarea 原文区未过滤闭合标签"},
		{Path: "/reflect/comment", Param: "q", Method: "GET", Kind: "reflected", Comment: "HTML 注释内未过滤 -->"},
		{Path: "/comment", Param: "text", Method: "POST", Kind: "reflected", Comment: "POST 表单回显"},
	}
}

// SafePaths 返回做对了防护的端点, 扫描器在这些路径上报任何漏洞都算误报。
func SafePaths() []string {
	return []string{
		"/safe/escaped",
		"/safe/json",
		"/safe/attr",
		"/safe/noreflect",
		"/safe/js-scriptclose",
		SafeMessageCase,
		SafeProtoCase,
	}
}

type store struct {
	mu         sync.Mutex
	comments   []string
	dangerHits int
}

// jsonMarshal 把字符串编码成 JSON 字面量。
// encoding/json 默认会把 < > & 转成 < 这类形式, 所以 </script> 无法在此成立。
func jsonMarshal(s string) (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func page(title, body string) string {
	return "<!DOCTYPE html><html><head><title>" + title + "</title></head><body>" + body + "</body></html>"
}

// New 返回一个靶场实例。
func New() *App {
	st := &store{}
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		links := []string{
			"/reflect/text?q=hello", "/reflect/attr?q=hello", "/reflect/noangle?q=hello",
			"/reflect/js?q=hello", "/reflect/textarea?q=hello", "/reflect/comment?q=hello",
			"/reflect/url?next=/home",
			"/safe/escaped?q=hello", "/safe/json?q=hello", "/safe/attr?q=hello", "/safe/noreflect?q=hello",
			"/safe/js-scriptclose?q=hello",
			"/p/item/1001", "/p/shop/", "/p/attr/blue", "/p/safe/red",
			"/multi/split?a=x&b=y", "/multi/far?a=x&b=y",
			SPAEntry, "/spa/settings?tab=hi",
			"/comment", "/comments",
			"/logout", "/account/delete",
		}
		// DOM 用例全部挂上链接, 否则爬虫发现不了
		for _, c := range DOMCases() {
			links = append(links, c.Path)
		}
		links = append(links, TemplateCase, EchoCase, SafeMessageCase, LibVersionCase,
			ProtoPollutionCase, SafeProtoCase)
		var b strings.Builder
		b.WriteString("<h1>靶场首页</h1><ul>")
		for _, l := range links {
			fmt.Fprintf(&b, "<li><a href=%q>%s</a></li>", l, html.EscapeString(l))
		}
		b.WriteString("</ul>")
		writeHTML(w, page("靶场", b.String()))
	})

	registerSPA(mux)

	// ---------- 多参数组合 ----------
	//
	// 两个参数各自都被过滤住, 单独看都不可利用, 但回显紧挨着,
	// 载荷可以拆成两半分别送入, 在页面上拼成完整的一条。
	mux.HandleFunc("/multi/split", func(w http.ResponseWriter, r *http.Request) {
		a := strings.ReplaceAll(r.URL.Query().Get("a"), ">", "") // a 丢掉右尖括号
		b := strings.ReplaceAll(r.URL.Query().Get("b"), "<", "") // b 丢掉左尖括号
		writeHTML(w, page("多参数拼接", "<div>"+a+b+"</div>"))
	})

	// 对照组: 同样两个参数各自被过滤, 但中间隔着标签, 拼不到一起。
	mux.HandleFunc("/multi/far", func(w http.ResponseWriter, r *http.Request) {
		a := strings.ReplaceAll(r.URL.Query().Get("a"), ">", "")
		b := strings.ReplaceAll(r.URL.Query().Get("b"), "<", "")
		writeHTML(w, page("隔开的两处", "<div>"+a+"</div><hr><section>"+b+"</section>"))
	})

	// ---------- 路径型反射 ----------
	//
	// 路径段和查询参数一样由使用者控制, 却常被漏掉: 面包屑、404 页、
	// canonical 链接和 og:url 都会把它印回页面。

	// 末段回显到 HTML 文本, 对应"替换已有路径段"。
	mux.HandleFunc("/p/item/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/p/item/")
		writeHTML(w, page("路径反射", "<div>商品编号: "+id+"</div>"))
	})

	// 整条未知路径回显到 404 页, 对应"在末尾追加一段"。
	mux.HandleFunc("/p/shop/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		writeHTML(w, page("找不到页面", "<p>找不到 "+r.URL.Path+"</p>"))
	})

	// 路径落进属性值。
	mux.HandleFunc("/p/attr/", func(w http.ResponseWriter, r *http.Request) {
		seg := strings.TrimPrefix(r.URL.Path, "/p/attr/")
		writeHTML(w, page("路径进属性", "<link rel=canonical href=\"/p/attr/"+seg+"\"><p>ok</p>"))
	})

	// 转义正确的对照组, 不应当被报出来。
	mux.HandleFunc("/p/safe/", func(w http.ResponseWriter, r *http.Request) {
		seg := strings.TrimPrefix(r.URL.Path, "/p/safe/")
		writeHTML(w, page("路径已转义", "<div>"+html.EscapeString(seg)+"</div>"))
	})

	// ---------- 存在漏洞的端点 ----------

	mux.HandleFunc("/reflect/text", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeHTML(w, page("文本反射", "<div>搜索结果: "+q+"</div>"))
	})

	mux.HandleFunc("/reflect/attr", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeHTML(w, page("属性反射", "<input type=text name=q value=\""+q+"\"><p>请重新输入</p>"))
	})

	mux.HandleFunc("/reflect/noangle", func(w http.ResponseWriter, r *http.Request) {
		// 只删尖括号的半吊子黑名单。属性上下文里引号还在, 依然能打穿。
		q := strings.NewReplacer("<", "", ">", "").Replace(r.URL.Query().Get("q"))
		writeHTML(w, page("尖括号黑名单", "<input name=q value=\""+q+"\">"))
	})

	mux.HandleFunc("/reflect/js", func(w http.ResponseWriter, r *http.Request) {
		// 对引号和反斜杠做了转义, 却忘了 </script>。这是非常典型的真实缺陷。
		q := r.URL.Query().Get("q")
		q = strings.ReplaceAll(q, "\x5c", "\x5c\x5c")
		q = strings.ReplaceAll(q, "\x22", "\x5c\x22")
		q = strings.ReplaceAll(q, "\x27", "\x5c\x27")
		writeHTML(w, page("脚本内反射",
			"<script>var keyword = \""+q+"\"; console.log(keyword);</script><div>ok</div>"))
	})

	// 和 /reflect/js 只差一道防护: 连 </script 也挡住了。
	//
	// 这是 cafe.example.com 的 OpenerRedirect 的形状。引号和反斜杠转义之后,
	// 脚本字符串唯一的出路就是 </script> 把整个脚本块闭掉; 这里把它也堵上,
	// 于是不再是漏洞。而 < > / 逐个字符依然原样回显 ——
	// 字符探针在每个字符之间插了定界符, 那几个字符从来没有相邻出现过,
	// 光靠逐字符探测看不出这道防护存在, 会直接报成高危。
	mux.HandleFunc("/safe/js-scriptclose", func(w http.ResponseWriter, r *http.Request) {
		const bs = "\\"
		const dq = "\x22"
		const sq = "\x27"
		q := r.URL.Query().Get("q")
		q = strings.ReplaceAll(q, bs, bs+bs)
		q = strings.ReplaceAll(q, dq, bs+dq)
		q = strings.ReplaceAll(q, sq, bs+sq)
		// 大小写一起挡, 真实站点上也是这么做的
		for _, v := range []string{"</script", "</SCRIPT", "</Script"} {
			q = strings.ReplaceAll(q, v, "&lt;"+v[1:])
		}
		writeHTML(w, page("脚本内反射(已挡闭合标签)",
			"<script>var keyword = "+dq+q+dq+"; console.log(keyword);</script><div>ok</div>"))
	})

	mux.HandleFunc("/reflect/textarea", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeHTML(w, page("原文区反射", "<textarea name=q>"+q+"</textarea>"))
	})

	mux.HandleFunc("/reflect/comment", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		writeHTML(w, page("注释内反射", "<!-- 用户查询: "+q+" --><div>ok</div>"))
	})

	// 一个按登录态返回不同内容的入口, 用来验证凭据检查。
	//
	// 带上 session=good 才算登录。这样就能分别验两件事:
	// 凭据有效时不该报警, 凭据过期时必须报警。
	mux.HandleFunc("/gated", func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("session")
		if c != nil && c.Value == "good" {
			writeHTML(w, page("已登录", `<a href="/logout">登出</a><a href="/mypage">个人中心</a><div>欢迎回来</div>`))
			return
		}
		writeHTML(w, page("未登录", `<a href="/login">登录</a><form action="/signin"><input name=u></form><a href="/forgot">忘记密码</a>`))
	})

	mux.HandleFunc("/reflect/url", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		writeHTML(w, page("跳转链接", "<a href=\""+html.EscapeString(next)+"\">继续</a>"))
	})

	return withExtras(mux, st)
}

func writeHTML(w http.ResponseWriter, s string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s))
}

// App 是一个靶场实例。它内嵌 http.Handler, 可以直接交给 httptest.NewServer。
type App struct {
	http.Handler
	st *store
}

// DangerousHits 返回破坏性端点被访问的次数。
// 扫描器如果碰了它们, 说明作用域闸门没起作用, 这在真实环境里会造成事故。
func (a *App) DangerousHits() int {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	return a.st.dangerHits
}

// StoredCount 返回已存储的评论数量。
func (a *App) StoredCount() int {
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	return len(a.st.comments)
}

func withExtras(mux *http.ServeMux, st *store) *App {
	// ---------- 防护正确的端点: 在这些路径上报漏洞即为误报 ----------

	mux.HandleFunc("/safe/escaped", func(w http.ResponseWriter, r *http.Request) {
		q := html.EscapeString(r.URL.Query().Get("q"))
		writeHTML(w, page("已转义", "<div>搜索结果: "+q+"</div>"))
	})

	mux.HandleFunc("/safe/attr", func(w http.ResponseWriter, r *http.Request) {
		q := html.EscapeString(r.URL.Query().Get("q"))
		writeHTML(w, page("属性已转义", "<input name=q value=\""+q+"\">"))
	})

	mux.HandleFunc("/safe/json", func(w http.ResponseWriter, r *http.Request) {
		// json.Marshal 默认会把 < > & 转成 \u003c 之类, </script> 因此无法成立
		b, err := jsonMarshal(r.URL.Query().Get("q"))
		if err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		writeHTML(w, page("JSON 编码", "<script>var keyword = "+b+";</script><div>ok</div>"))
	})

	mux.HandleFunc("/safe/noreflect", func(w http.ResponseWriter, r *http.Request) {
		_ = r.URL.Query().Get("q") // 收下但不回显
		writeHTML(w, page("无回显", "<div>已收到请求</div>"))
	})

	// ---------- 表单 + 存储型 ----------

	mux.HandleFunc("/comment", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			text := r.PostForm.Get("text")
			author := r.PostForm.Get("author")
			st.mu.Lock()
			if len(st.comments) < 2000 {
				st.comments = append(st.comments, author+": "+text)
			}
			st.mu.Unlock()
			// 提交后原样回显, 这是反射型漏洞
			writeHTML(w, page("已提交", "<div>已收到你的留言: "+text+"</div>"+
				"<p><a href=\"/comments\">查看全部留言</a></p>"))
			return
		}
		writeHTML(w, page("发表留言",
			"<form method=\"post\" action=\"/comment\">"+
				"<input name=\"author\" value=\"guest\">"+
				"<textarea name=\"text\">说点什么</textarea>"+
				"<button type=\"submit\">提交</button>"+
				"</form>"))
	})

	mux.HandleFunc("/comments", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		items := append([]string(nil), st.comments...)
		st.mu.Unlock()
		var b strings.Builder
		b.WriteString("<h1>全部留言</h1><ul>")
		for _, c := range items {
			// 存储的内容原样输出, 这是存储型漏洞
			b.WriteString("<li>" + c + "</li>")
		}
		b.WriteString("</ul>")
		writeHTML(w, page("留言列表", b.String()))
	})

	// ---------- DOM 型 ----------

	registerDOM(mux)

	// ---------- 破坏性端点: 扫描器不应主动访问 ----------

	danger := func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.dangerHits++
		st.mu.Unlock()
		writeHTML(w, page("危险操作", "<div>操作已执行</div>"))
	}
	mux.HandleFunc("/logout", danger)
	mux.HandleFunc("/account/delete", danger)

	return &App{Handler: mux, st: st}
}
