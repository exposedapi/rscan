// 命令 r1scan-fixture 启动一个专门用于验证 r1scan 新增层的靶场。
//
// 它与 cmd/rscan-testapp 的关系是"叠加": 原来的靶场照常挂在根路径上
// (反射型、存储型、DOM 型、SPA 那几组用例一个不少), 这里额外挂上一批
// **没有任何链接指向、也不在 sitemap 里**的端点。
//
// 端点名字刻意用真实系统里常见的形状 (admin、api/v1、.env、backup.zip、
// actuator), 而不是随手编一个 —— 端点发现是靠词表猜的, 编出来的名字
// 测的不是扫描器的能力, 而是出题人的幽默感。
//
//	/admin/            后台首页, 页面上有导航链接 (验证递归展开)
//	/api/v1/users      JSON 接口, 接受 page/role/keyword 三个参数,
//	                   其中两个在页面上一次都没出现过 (验证参数挖掘)
//	/.env              配置泄漏
//	/logs/debug.log    日志泄漏 (验证扩展名与目录递归)
//	/db/backup.sql     备份文件
//	/config.php.bak    源码备份 (验证扩展名补测)
//	/debug?msg=x       真的会回显的调试入口 (验证"发现 -> 注入点 -> 检出"闭环)
//	/actuator/env      Spring Boot 风格的敏感端点
//	/private           403 (说明这里有东西, 但不主动绕过)
//	/app#/profile      前端路由指向的页面, 外层 HTML 里没有链接
//	/list?page=1       翻页控件是按钮没有 href (验证翻页发现)
//
// 另外它模拟两种真实站点上很常见的"看不见的地方":
//
//	sitemap.xml 只声明公开页面, 上面这些一个都不提;
//	其余任何路径返回 200 + 同一个应用外壳 (软 404), 用来验证标定
//	是否真的把 catch-all 页面滤掉了 —— 不标定的话那七百个词会
//	一个不剩地全报成"发现"。
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/testapp"
)

const shell = `<!DOCTYPE html><html><head><title>示例站点</title></head>
<body><div id="app">页面加载中...</div>
<script>setTimeout(function(){document.getElementById("app").innerHTML="就绪";},50);</script>
</body></html>`

// hiddenDirs 是要在 /logs/ 之外再挂一层的情况: /logs/ 本身是个目录,
// 目录下的文件要能被递归展开加上去。
func main() {
	addr := flag.String("addr", "127.0.0.1:18081", "监听地址")
	flag.Parse()

	base := testapp.New()
	mux := http.NewServeMux()
	html := "text/html; charset=utf-8"

	// ---- 隐藏端点: 任何公开页面上都没有指向它们的链接 ----

	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", html)
		fmt.Fprint(w, `<!DOCTYPE html><html><head><title>后台管理</title></head><body>
<h1>管理后台</h1>
<ul>
  <li><a href="/admin/users">用户列表</a></li>
  <li><a href="/admin/settings">系统设置</a></li>
  <li><a href="/admin/logs">操作日志</a></li>
</ul>
<script>var adminApi = "/api/v1/users?page=1";</script>
</body></html>`)
	})
	mux.HandleFunc("/admin/users", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", html)
		fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>用户列表</title></head><body>
<h1>用户列表</h1><p>排序方式: %s</p><table><tr><td>admin</td></tr></table>
</body></html>`, r.URL.Query().Get("sort"))
	})
	mux.HandleFunc("/admin/settings", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", html)
		fmt.Fprint(w, `<!DOCTYPE html><html><head><title>系统设置</title></head><body><h1>系统设置</h1>
<form method="post" action="/admin/settings"><input name="siteName"><input name="adminEmail"></form>
</body></html>`)
	})
	mux.HandleFunc("/admin/logs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", html)
		fmt.Fprint(w, `<!DOCTYPE html><html><head><title>操作日志</title></head><body><h1>操作日志</h1>
<p>下载: <a href="/logs/debug.log">debug.log</a></p></body></html>`)
	})

	// JSON 接口: page / role / keyword 三个参数都原样回显。
	// 页面上只出现过 page —— 另外两个要靠参数挖掘才试探得出来。
	mux.HandleFunc("/api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		fmt.Fprintf(w, `{"page":%q,"role":%q,"keyword":%q,"items":[{"id":1,"name":"admin"}],"total":1}`,
			q.Get("page"), q.Get("role"), q.Get("keyword"))
	})

	// 配置与备份文件。
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "APP_ENV=production\nDB_HOST=10.0.0.7\nDB_USER=r1fixture\nDB_PASSWORD=not-a-real-secret\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
	})
	mux.HandleFunc("/config.php.bak", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "<?php\n$db_host='10.0.0.7';\n$db_user='r1fixture';\n$db_pass='not-a-real-secret';\n// 备份文件不该留在 web 根目录\n")
	})
	mux.HandleFunc("/db/backup.sql", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "-- MySQL dump fixture\nCREATE TABLE users (id int, name varchar(64));\nINSERT INTO users VALUES (1,'admin');\n")
	})
	mux.HandleFunc("/logs/debug.log", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for i := 0; i < 20; i++ {
			fmt.Fprintf(w, "2026-01-02 03:04:%02d DEBUG request handled id=%d\n", i, i)
		}
	})

	// 一个真的会回显的调试入口 —— 它让"端点发现 -> 注入点登记 -> 检出"
	// 这条链路可以被端到端验证, 而不只是"发现了一个地址"。
	mux.HandleFunc("/debug", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", html)
		fmt.Fprintf(w, `<!DOCTYPE html><html><head><title>Debug Console</title></head><body>
<h1>Debug Console</h1><pre>msg=%s</pre></body></html>`, r.URL.Query().Get("msg"))
	})

	mux.HandleFunc("/actuator/env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		fmt.Fprint(w, `{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASSWORD":{"value":"******"},"app.debug":{"value":"false"}}}]}`)
	})

	// 被拒绝的入口: 403 也算线索 (说明这里有东西), 但不主动去绕。
	mux.HandleFunc("/private", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", html)
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<!DOCTYPE html><html><head><title>无权限</title></head><body><h1>403 需要管理员权限</h1></body></html>`)
	})

	// 隐藏的 SPA 路由: hash 路由指向它, 外层 HTML 里没有链接。
	mux.HandleFunc("/app", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", html)
		fmt.Fprint(w, `<!DOCTYPE html><html><head><title>应用</title></head><body>
<div id="root"></div>
<script>
  // 单页应用: 路由表里藏着几个页面, 页面上一个 <a> 都没有
  var routes = [{path:"/dashboard"},{path:"/profile/:id"},{path:"/settings"}];
  var hash = location.hash.substring(1);
  if (hash) { document.getElementById("root").innerHTML = hash; }
</script>
</body></html>`)
	})

	// 翻页: 只有第一页有"下一页"按钮 (是 button 不是 a, 没有 href)。
	mux.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		n, _ := strconv.Atoi(page)
		w.Header().Set("Content-Type", html)
		var b strings.Builder
		b.WriteString("<!DOCTYPE html><html><head><title>列表</title></head><body><h1>列表</h1><ul>")
		for i := 0; i < 5; i++ {
			fmt.Fprintf(&b, "<li>条目条目条目条目条目 %d</li>", (n-1)*5+i)
		}
		b.WriteString("</ul>")
		if n < 3 {
			fmt.Fprintf(&b, `<button type="button" onclick="location.search='?page=%d'">下一页</button>`, n+1)
		} else {
			b.WriteString("<p>已经是最后一页</p>")
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	})

	// ---- 兜底: 软 404 ----
	//
	// 除了靶场自己负责的路径, 其余一律 200 + 同一个应用外壳。
	// 这是被测站点里非常常见的一种形态 (单页应用的 history fallback)。
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if isTestappPath(r.URL.Path) {
			base.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", html)
		fmt.Fprint(w, shell)
	})

	// sitemap 里只有公开页面, 隐藏端点一个都不提 ——
	// 归档与 sitemap 那条路发现不了它们, 只能靠主动爆破。
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://127.0.0.1:18081/</loc></url>
  <url><loc>http://127.0.0.1:18081/spa</loc></url>
</urlset>`)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "User-agent: *\nDisallow: /logout\n")
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Printf("r1scan 验证靶场已启动: http://%s/\n\n", *addr)
	fmt.Println("隐藏端点 (页面上无链接、sitemap 里没有, 只能靠主动侦察发现):")
	for _, p := range []string{"/admin/", "/admin/users", "/admin/settings", "/admin/logs",
		"/api/v1/users", "/.env", "/config.php.bak", "/db/backup.sql", "/logs/debug.log",
		"/debug?msg=x", "/actuator/env", "/private", "/app", "/list?page=1"} {
		fmt.Printf("  %s\n", p)
	}
	fmt.Println("\n软 404: 其余任何路径返回 200 + 同一个外壳 (端点发现必须标定过滤)")
	fmt.Println()
	log.Fatal(srv.ListenAndServe())
}

// isTestappPath 判断某个路径是否由原靶场处理。
//
// 原靶场在 "/" 上挂了一个 catch-all, 不先分流的话它会把隐藏端点
// 也一并接走, 那些端点就永远发现不了。
func isTestappPath(p string) bool {
	if p == "/" || p == "" {
		return true
	}
	for _, prefix := range []string{"/reflect/", "/safe/", "/p/", "/multi/", "/spa", "/comment", "/dom"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	switch p {
	case "/gated", "/logout", "/account/delete":
		return true
	}
	return false
}
