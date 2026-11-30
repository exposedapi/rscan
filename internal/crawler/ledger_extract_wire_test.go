package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 提取阶段的两种降级 (危险表单被丢弃、超深嵌套页改用后备树读取) 要进"为什么没抓/少了"的账:
// 否则使用者看到的只是"这页的表单比预期少", 不知道是扫描器有意丢掉的。
// 这里只验证接线: 计数从 PageInfo 到账本; 抓取结果本身不受影响。
func TestLedgerCountsDroppedFormsAndFallbackParses(t *testing.T) {
	deep := strings.Repeat("<div>", 600) + `<a href="/deep-link">x</a>` + strings.Repeat("</div>", 600)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body>
<a href="/deep">deep</a>
<form method="post" action="/posts/5">
  <input type="hidden" name="_method" value="delete">
  <input type="hidden" name="authenticity_token" value="tok">
  <input type="submit" value="Destroy">
</form>
<form method="get" action="/search"><input name="q"><input type="submit" value="Search"></form>
</body></html>`)
		case "/deep":
			fmt.Fprint(w, "<html><body>"+deep+"</body></html>")
		default:
			fmt.Fprint(w, "<html><body>ok</body></html>")
		}
	}))
	defer srv.Close()

	c := ldRun(t, srv.URL+"/", nil)
	d := c.Diagnostics(nil)
	if d == nil || d.Render == nil {
		t.Fatalf("账本里应当有提取阶段的记录, 实际 %+v", d)
	}
	if d.Render.DroppedForms != 1 {
		t.Errorf("被丢弃的危险表单数 = %d, 想要 1 (Rails 删除表单)", d.Render.DroppedForms)
	}
	if d.Render.FallbackParses != 1 {
		t.Errorf("改用后备树读取的页数 = %d, 想要 1 (/deep 嵌套 600 层)", d.Render.FallbackParses)
	}

	// 对照: 计数只是记账, 站点上真有的东西照抓 (搜索表单的点在, 超深页里的链接被读出)。
	foundSearch := false
	for _, p := range c.Points() {
		if strings.Contains(p.Base.URL, "/search") {
			foundSearch = true
		}
	}
	if !foundSearch {
		t.Error("无害的搜索表单应当照常登记为注入点")
	}
	deepLinkSeen := false
	for _, p := range c.Pages() {
		if strings.HasSuffix(p, "/deep-link") {
			deepLinkSeen = true
		}
	}
	if !deepLinkSeen {
		t.Error("超深嵌套页里的链接应当被后备树读出并抓取")
	}
}
