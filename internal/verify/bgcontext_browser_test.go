package verify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// 真浏览器测试 (短模式跳过, 只在加锁的单独运行里跑): 并行 DOM 的后台访问开在独立的浏览器上下文里,
// 钩子往存储 / cookie 里种的污点不会被抓取渲染和默认流程的访问读到。

type taintSite struct {
	srv *httptest.Server
	mu  sync.Mutex
	// cookies 记下页面请求带的 Cookie 头
	cookies []string
}

func newTaintSite(t *testing.T) *taintSite {
	t.Helper()
	s := &taintSite{}
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.cookies = append(s.cookies, r.Header.Get("Cookie"))
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		// 页面读 localStorage / sessionStorage / cookie, 写进标题: 标题就是"这个访问看到了什么"
		fmt.Fprint(w, `<!doctype html><html><head><title>t</title></head><body>
<script>
var ls = ""; var ss = ""; var ck = "";
try { ls = localStorage.getItem("user") || ""; } catch (e) {}
try { ss = sessionStorage.getItem("user") || ""; } catch (e) {}
try { ck = document.cookie || ""; } catch (e) {}
document.title = "ls=" + ls + ";ss=" + ss + ";ck=" + ck;
</script></body></html>`)
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *taintSite) cookiesSince(n int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cookies[n:]...)
}

func (s *taintSite) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cookies)
}

func TestBackgroundVisitDoesNotContaminateDefaultContext(t *testing.T) {
	b, _, _ := newBrowser(t)
	site := newTaintSite(t)
	url := site.srv.URL + "/page"
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bg := WithBackground(ctx)

	const bgTaint = "BGTAINTxq11"
	const defTaint = "DEFTAINTxq22"

	// 对照: 默认上下文里带来源的访问, 钩子种下的东西留在配置目录里, 后面的访问读得到 ——
	// 这就是并行 DOM 需要隔离的原因 (抓取渲染会读到 DOM 检测种下的污点)。
	if _, err := b.VisitWithSources(ctx, url, "", SourceTaints{Storage: defTaint, Cookie: defTaint}); err != nil {
		t.Fatal(err)
	}
	res, err := b.Visit(ctx, url, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Title, defTaint) {
		t.Logf("对照没有观察到默认上下文里的残留 (标题 %q): 隔离的必要性这里没法直接演示, 但下面的断言依然成立", res.Title)
	} else {
		t.Logf("对照: 默认上下文里确实会残留 -> %s", res.Title)
	}

	// 后台访问: 页面自己的这次访问看得到污点 (钩子在独立上下文里照常工作) ...
	n0 := site.count()
	bres, err := b.VisitWithSources(bg, url, "", SourceTaints{Storage: bgTaint, Cookie: bgTaint})
	if err != nil {
		t.Fatalf("后台访问失败: %v", err)
	}
	if !strings.Contains(bres.Title, bgTaint) {
		t.Fatalf("后台访问里钩子应当照常种下来源: 标题 %q", bres.Title)
	}
	if !b.pool.cur.hasBackgroundContext() {
		t.Fatal("第一次后台访问之后应当有独立的浏览器上下文")
	}

	// ... 后台访问之间共用这个上下文 (和默认流程里 DOM 访问之间共享状态的方式一致)
	b2, err := b.Visit(bg, url, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b2.Title, bgTaint) {
		t.Errorf("后台访问之间应当共享状态: %q", b2.Title)
	}

	// ... 但抓取渲染和默认上下文的访问读不到。
	capt, err := b.CaptureNetwork(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(capt.Title, bgTaint) {
		t.Errorf("抓取渲染读到了后台访问种下的污点: %q", capt.Title)
	}
	plain, err := b.Visit(ctx, url, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.Title, bgTaint) {
		t.Errorf("默认上下文的访问读到了后台访问种下的污点: %q", plain.Title)
	}
	// 载荷确认走默认上下文时同样读不到 (ConfirmURL 继承调用方的 ctx: 不带标记就是默认上下文)
	if _, err := b.ConfirmURL(ctx, url, "x"); err != nil {
		t.Fatal(err)
	}
	for _, c := range site.cookiesSince(n0 + 2) { // 前两次是后台访问自己的请求
		if strings.Contains(c, bgTaint) {
			t.Errorf("服务端在默认上下文的请求里看到了后台访问的 cookie: %q", c)
		}
	}

	// 释放: 上下文被销毁, 之后不允许再建
	b.ReleaseBackgroundContext()
	if b.pool.cur.hasBackgroundContext() {
		t.Error("释放之后不该再持有上下文")
	}
	if _, err := b.Visit(bg, url, ""); !IsNoBackgroundContext(err) {
		t.Errorf("释放之后的后台访问应当失败并能被识别: %v", err)
	}
	// 默认上下文不受影响
	if _, err := b.Visit(ctx, url, ""); err != nil {
		t.Errorf("释放之后默认访问应当照常: %v", err)
	}
}
