package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// TestReconNeverPostsDestructiveFormDefaults 守的是: 侦察阶段不能把"默认值说删除"的表单发出去。
//
// 破坏性端点的禁令原来只看 action 的地址。Rails/Laravel 的删除按钮是
// <form method=post action=/posts/5> + _method=delete + 合法的 CSRF 令牌, 隐藏字段 action=remove_all 的批量操作也一样,
// 地址里一个危险词都没有。登录态扫描 (--cookie) 下, 侦察会把它们和其余字段的默认值一起 POST 出去。
// 改前: 6 个 POST 里 3 个是破坏性的 (/posts/5 带 _method=delete, /admin/items 带 action=remove_all 两次);
// 同一个页面上正常的评论表单必须照旧被探测。
func TestReconNeverPostsDestructiveFormDefaults(t *testing.T) {
	const index = `<html><body>
<form method="post" action="/posts/5">
  <input type="hidden" name="_method" value="delete">
  <input type="hidden" name="authenticity_token" value="tok123">
  <input name="reason" value="x">
  <input type="submit" value="Destroy">
</form>
<form method="post" action="/admin/items">
  <input type="hidden" name="action" value="remove_all">
  <input name="confirm" value="yes">
  <input name="note" value="n">
</form>
<form method="post" action="/comment">
  <input name="body" value="hello">
  <input name="author" value="me">
  <input type="submit" value="Post">
</form>
<form method="post" action="/session"><button>Sign out</button></form>
</body></html>`

	var (
		mu    sync.Mutex
		posts []string // 方法 + 路径 + 请求体
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, index)
			return
		}
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			mu.Lock()
			posts = append(posts, r.URL.Path+" "+r.PostForm.Encode())
			mu.Unlock()
			// 把 body / reason 回显出来, 让评论表单的探测有东西可读
			fmt.Fprintf(w, "<html><body><p>%s</p></body></html>", r.PostForm.Get("body")+r.PostForm.Get("reason")+r.PostForm.Get("note"))
			return
		}
		fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	cfg.MaxDepth = 2
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	New(cfg, cli, nil).ScanRecon(ctx, cw.Points())

	mu.Lock()
	defer mu.Unlock()
	comment := 0
	for _, p := range posts {
		path, body, _ := strings.Cut(p, " ")
		vals, _ := url.ParseQuery(body)
		if strings.EqualFold(vals.Get("_method"), "delete") || vals.Get("action") == "remove_all" ||
			path == "/session" {
			t.Errorf("侦察阶段发出了破坏性表单的请求: POST %s", p)
		}
		if path == "/comment" {
			comment++
		}
	}
	if comment == 0 {
		t.Errorf("正常的评论表单必须照旧探测, 实际 POST 记录: %v", posts)
	}
}
