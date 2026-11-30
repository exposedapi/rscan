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

// reconRequests 起一个本机站点 (只有 "/" 返回 index, 其余路径回显 body / note / q 之类的参数), 抓取 + 侦察一遍,
// 返回服务端收到的所有请求 ("方法 路径 请求体或查询串")。
func reconRequests(t *testing.T, index string) []string {
	t.Helper()
	var (
		mu   sync.Mutex
		reqs []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, index)
			return
		}
		_ = r.ParseForm()
		mu.Lock()
		reqs = append(reqs, r.Method+" "+r.URL.Path+" "+r.Form.Encode())
		mu.Unlock()
		fmt.Fprintf(w, "<html><body><p>%s</p></body></html>", r.Form.Get("note")+r.Form.Get("q"))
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
	return append([]string(nil), reqs...)
}

// 复现 (审查者, 下拉框占位项): 动作字段名不在动词字段表里的下拉框 bulk_action, 占位项 value="" 后面是 delete。
// 改前 (H1 跳过占位项): 侦察 POST 出 bulk_action=delete。现在默认值和改动前一致 ("Choose an action"), 绝不发 delete。
// 同页的单选组 [delete, keep] 没人选中: 默认也和改动前一致 (取最后一个 keep), 不翻成 delete。
func TestReconNeverPostsDestructiveSelectOrRadioDefaults(t *testing.T) {
	const index = `<html><body>
<form method="post" action="/bulk">
  <select name="bulk_action"><option value="">Choose an action</option><option value="delete">Delete</option><option value="archive">Archive</option></select>
  <input name="note" value="n">
  <input type="submit" value="Apply">
</form>
<form method="post" action="/pick">
  <input type="radio" name="choice" value="delete"><input type="radio" name="choice" value="keep">
  <input name="note" value="n2">
  <input type="submit" value="Go">
</form>
</body></html>`
	reqs := reconRequests(t, index)
	// 被探测的那个字段会换成探针值, 只有"另一个字段被探测"的请求里它才带默认值: 至少要看到一次默认值原样发出
	bulk, pick := 0, 0
	for _, r := range reqs {
		parts := strings.SplitN(r, " ", 3)
		vals, _ := url.ParseQuery(parts[2])
		for k, vs := range vals {
			for _, v := range vs {
				if strings.EqualFold(v, "delete") {
					t.Errorf("侦察阶段发出了删除类默认值: %s (字段 %s)", r, k)
				}
			}
		}
		switch parts[1] {
		case "/bulk":
			if vals.Get("bulk_action") == "Choose an action" {
				bulk++ // 与改动前一致 (占位项文字)
			}
		case "/pick":
			if vals.Get("choice") == "keep" {
				pick++ // 与改动前一致 (没人选中取最后一个)
			}
		}
	}
	if bulk == 0 || pick == 0 {
		t.Errorf("默认值应与改动前一致 (bulk_action=Choose an action 的请求 %d 个, choice=keep 的请求 %d 个), 实际请求 %v", bulk, pick, reqs)
	}
}

// 复现 (审查者, 序号错位): 表格里的 Delete 表单加上被寄养出去的 <ul><form>, 词法顺序和 DOM 顺序互换。
// 改前: 良性的 /search 被当成删除表单丢掉, 删除表单 /posts/5/x 反而多出字段、被 POST 探测 (带着合法令牌的真实删除)。
// 现在 /posts/5/x 一个 POST 都不发, /search 照旧被探测。
func TestReconSwappedFormsNeverPostsDeleteEndpoint(t *testing.T) {
	const index = `<html><body><table><form action="/posts/5/x" method="post"><input type="hidden" name="authenticity_token" value="tok"><button type="submit">Delete</button></form><input name="hdr"><ul><form action="/search" method="get"><input name="q"><button>Search</button></form></ul></table></body></html>`
	reqs := reconRequests(t, index)
	search := 0
	for _, r := range reqs {
		if strings.HasPrefix(r, "POST /posts/5/x") {
			t.Errorf("Delete 表单不该被 POST 探测: %s", r)
		}
		if strings.HasPrefix(r, "GET /search") {
			search++
		}
	}
	if search == 0 {
		t.Errorf("良性的 /search 必须照旧被探测, 实际请求 %v", reqs)
	}
}
