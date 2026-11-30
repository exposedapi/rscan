package verify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

const tok = "748392615"

// pctEncode 对除字母数字外的全部字节做百分号编码, 保证片段传输过程不被改写。
func pctEncode(s string) string {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, len(s)*3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			out = append(out, c)
			continue
		}
		out = append(out, '%', hex[c>>4], hex[c&0x0f])
	}
	return string(out)
}

func newBrowser(t *testing.T) (*Browser, string, *testapp.App) {
	t.Helper()
	if testing.Short() {
		t.Skip("需要启动 Chrome, 跳过短模式")
	}
	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.BrowserPool = 2
	cfg.Timeout = 20 * time.Second
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	b, err := NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("无头浏览器不可用, 跳过: %v", err)
	}
	t.Cleanup(b.Close)
	return b, srv.URL, app
}

// TestConfirmsRealExecution 验证浏览器能确认 payload 真的执行了。
func TestConfirmsRealExecution(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	target := base + "/reflect/text?q=" + pctEncode("<svg onload=alert("+tok+")>")
	ok, err := b.ConfirmURL(ctx, target, tok)
	if err != nil {
		t.Fatalf("验证出错: %v", err)
	}
	if !ok {
		t.Error("payload 在真实浏览器里应当执行, 却未被确认")
	}
}

// TestDoesNotConfirmOnEscapedPage 验证做对了转义的页面不会被确认。
// 浏览器这一层如果也会误报, 整条置信度链路就失去意义了。
func TestDoesNotConfirmOnEscapedPage(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	target := base + "/safe/escaped?q=" + pctEncode("<svg onload=alert("+tok+")>")
	ok, err := b.ConfirmURL(ctx, target, tok)
	if err != nil {
		t.Fatalf("验证出错: %v", err)
	}
	if ok {
		t.Error("页面已正确转义, 不应确认为执行")
	}
}

// TestTokenMismatchNotConfirmed 验证页面自己弹的对话框不会被当成 payload 生效。
func TestTokenMismatchNotConfirmed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body><script>alert(111111111)</script></body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if testing.Short() {
		t.Skip("需要启动 Chrome, 跳过短模式")
	}
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b, err := NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("无头浏览器不可用: %v", err)
	}
	defer b.Close()

	ok, err := b.ConfirmURL(ctx, srv.URL+"/", tok)
	if err != nil {
		t.Fatalf("验证出错: %v", err)
	}
	if ok {
		t.Error("页面自身的对话框令牌不匹配, 不应确认")
	}
}

// TestDOMSinkDetection 验证运行时污点追踪能抓到 DOM 型漏洞。
// 这类漏洞服务端响应里完全看不出来, 只能在浏览器里抓。
func TestDOMSinkDetection(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	taint := "rscantaint77"
	res, err := b.Visit(ctx, base+"/dom#"+pctEncode(taint), taint)
	if err != nil {
		t.Fatalf("访问出错: %v", err)
	}
	if res.Blocked {
		t.Fatalf("本地靶场不应被判为拦截页: 标题=%q 长度=%d", res.Title, res.BodyLen)
	}
	sinks := res.Sinks()
	if len(sinks) == 0 {
		t.Fatalf("污点应当流入 innerHTML, 实际捕获事件: %+v", res.Hits)
	}
	found := false
	for _, s := range sinks {
		if s.SinkName() == "innerHTML" {
			found = true
		}
	}
	if !found {
		t.Errorf("未捕获到 innerHTML sink, 实际 %+v", sinks)
	}
}

// TestDOMExecutionConfirmed 验证 DOM 型漏洞能被确认为真实执行。
func TestDOMExecutionConfirmed(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// innerHTML 不会执行 <script>, 但会执行 img 的 onerror。
	// payload 模板把 svg/img 排在 script 前面, 正是为了覆盖这种场景。
	p := "<img src=x onerror=alert(" + tok + ")>"
	ok, err := b.ConfirmURL(ctx, base+"/dom#"+pctEncode(p), tok)
	if err != nil {
		t.Fatalf("验证出错: %v", err)
	}
	if !ok {
		t.Error("innerHTML 注入的 img onerror 应当执行")
	}
}

// TestConfirmPostRequest 验证带请求体的请求也能在浏览器里重放。
func TestConfirmPostRequest(t *testing.T) {
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	req := &model.Request{
		Method:   http.MethodPost,
		URL:      base + "/comment",
		Headers:  http.Header{},
		BodyKind: model.BodyForm,
		Params: map[string][]string{
			"author": {"guest"},
			"text":   {"<svg onload=alert(" + tok + ")>"},
		},
	}
	ok, err := b.ConfirmRequest(ctx, req, tok)
	if err != nil {
		t.Fatalf("验证出错: %v", err)
	}
	if !ok {
		t.Error("POST 表单提交后的响应里 payload 应当执行")
	}
}

// TestUnsupportedBodyKind 验证 JSON 请求体会诚实地报告无法重放, 而不是假装确认。
func TestUnsupportedBodyKind(t *testing.T) {
	_, err := navigationFor(&model.Request{
		Method:   http.MethodPost,
		URL:      "https://example.com/api",
		BodyKind: model.BodyJSON,
		JSONBody: `{"a":1}`,
	})
	if err == nil {
		t.Error("JSON 请求体应当返回不支持导航的错误")
	}
}

// TestBlockDetection 验证防护设备的拦截页能被识别出来。
//
// 这一条很重要: 被拦之后扫描器什么都发现不了, 如果此时安静地输出
// "未发现漏洞", 使用者会据此认为目标是安全的, 而这个结论是假的。
func TestBlockDetection(t *testing.T) {
	cases := []struct {
		name    string
		title   string
		body    string
		bodyLen int
		want    bool
	}{
		{"Akamai 拦截页", "Access Denied", "You don't have permission to access ... errors.edgesuite.net", 300, true},
		{"Cloudflare 质询页", "Just a moment...", "<div>cloudflare</div>", 900, true},
		{"通用 403", "403 Forbidden", "nginx", 200, true},
		// 仅凭"短且无标题"不足以判定被拦: 正常的 404 页面也长这样。
		// 这条规则只在能拿到 HTTP 状态码时才成立, 见 block.LooksHTTP。
		{"无标题的极短页面", "", "<div>x</div>", 60, false},
		{"中文拦截页", "访问被拒绝", "您的请求已被拦截", 400, true},
		{"正常业务页面", "TV5MONDE - Recherche", "<div>很长的正文</div>", 240000, false},
		{"正常的短页面但有标题", "订单详情", "<div>ok</div>", 900, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := LooksBlocked(c.title, c.body, c.bodyLen); got != c.want {
				t.Errorf("LooksBlocked(%q, len=%d) = %v, 期望 %v", c.title, c.bodyLen, got, c.want)
			}
		})
	}
}

// 真实浏览器 + 回收: 把回收阈值调到很小, 连续做一批访问。每一次访问都得成功
// (回收不能掐断任何一次), 期间确实换过代, 关闭之后所有代的浏览器进程和临时目录都不留。
func TestRecycleWithRealBrowserLeavesNothingBehind(t *testing.T) {
	oldTabs := recycleAfterTabs
	recycleAfterTabs = 3
	t.Cleanup(func() { recycleAfterTabs = oldTabs })

	b, base, _ := newBrowser(t)
	var mu sync.Mutex
	var gens []*gen
	gens = append(gens, b.pool.cur)
	inner := b.pool.start
	b.pool.start = func(c context.Context) (*gen, error) {
		g, err := inner(c)
		if g != nil {
			mu.Lock()
			gens = append(gens, g)
			mu.Unlock()
		}
		return g, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	target := base + "/reflect/text?q=" + pctEncode("<svg onload=alert("+tok+")>")
	for i := 0; i < 10; i++ {
		ok, err := b.ConfirmURL(ctx, target, tok)
		if err != nil || !ok {
			t.Fatalf("第 %d 次访问失败 (回收不能掐断访问): ok=%v err=%v", i, ok, err)
		}
	}

	mu.Lock()
	n := len(gens)
	snapshot := append([]*gen(nil), gens...)
	mu.Unlock()
	if n < 2 {
		t.Fatalf("开了 10 个标签页、阈值 3, 应当换过代, 实际只有 %d 代", n)
	}

	b.Close()
	for i, g := range snapshot {
		if g.pid > 0 && pidAlive(g.pid) {
			t.Errorf("第 %d 代关闭之后浏览器进程 %d 还活着", i, g.pid)
		}
		if _, err := os.Stat(g.dir); err == nil {
			t.Errorf("第 %d 代关闭之后临时目录 %s 还在", i, g.dir)
		}
	}
}
