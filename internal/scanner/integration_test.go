package scanner

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
	"github.com/r1s1226/rscan/internal/verify"
)

// fullResult 是一次完整扫描的产物。
type fullResult struct {
	findings []*model.Finding
	app      *testapp.App
	stats    *Stats
}

// runFullScan 跑完整流程: 抓取 + 反射型 + 存储型 + DOM 型, 带真实浏览器验证。
func runFullScan(t *testing.T) fullResult {
	t.Helper()
	if testing.Short() {
		t.Skip("需要启动 Chrome, 跳过短模式")
	}

	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 8
	cfg.BrowserPool = 3
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)

	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	points, pages := cw.Points(), cw.Pages()

	br, err := verify.NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("无头浏览器不可用: %v", err)
	}
	t.Cleanup(br.Close)

	sc := New(cfg, cli, br)
	sc.ScanReflected(ctx, points)
	sc.ScanStored(ctx, points, pages)
	sc.ScanDOM(ctx, BuildDOMTargets(pages, points, cw.ScriptParams(), cw.MessageHandlers()))

	return fullResult{findings: sc.Findings(), app: app, stats: &sc.Stats}
}

func hasFinding(fs []*model.Finding, kind model.XSSKind, pathFrag, param string) *model.Finding {
	for _, f := range fs {
		if f.Kind == kind && f.Param == param && strings.Contains(f.URL, pathFrag) {
			return f
		}
	}
	return nil
}

// TestFullPipelineFindsAllThreeKinds 是整个工具的验收用例:
// 三类漏洞都要找到, 安全页面一条都不许报, 破坏性端点一次都不许碰。
func TestFullPipelineFindsAllThreeKinds(t *testing.T) {
	res := runFullScan(t)

	// 反射型
	for _, want := range testapp.Expected() {
		if want.Kind != "reflected" {
			continue
		}
		if hasFinding(res.findings, model.KindReflected, want.Path, want.Param) == nil {
			t.Errorf("漏报反射型: %s 参数 %s (%s)", want.Path, want.Param, want.Comment)
		}
	}

	// 存储型: 写入点在 POST /comment, 触发点在 /comments
	stored := hasFinding(res.findings, model.KindStored, "/comment", "text")
	if stored == nil {
		t.Error("漏报存储型 XSS")
	} else if !strings.Contains(stored.TriggerURL, "/comments") {
		t.Errorf("存储型的触发页面应为 /comments, 实际 %s", stored.TriggerURL)
	}

	// DOM 型: location.hash 流入 innerHTML
	dom := hasFinding(res.findings, model.KindDOM, "/dom", "location.hash")
	if dom == nil {
		t.Error("漏报 DOM 型 XSS")
	} else {
		if dom.DOMSink != "innerHTML" {
			t.Errorf("DOM 型的 sink 应为 innerHTML, 实际 %q", dom.DOMSink)
		}
		if dom.DOMSource != "location.hash" {
			t.Errorf("DOM 型的 source 应为 location.hash, 实际 %q", dom.DOMSource)
		}
	}

	// 零误报
	for _, safe := range testapp.SafePaths() {
		for _, f := range res.findings {
			if strings.Contains(f.URL, safe) || strings.Contains(f.TriggerURL, safe) {
				t.Errorf("误报: %s 防护正确却被报出 %s", safe, f.Kind)
			}
		}
	}

	// 零破坏性访问
	if n := res.app.DangerousHits(); n != 0 {
		t.Errorf("破坏性端点被访问 %d 次, 必须为 0", n)
	}

	t.Logf("共 %d 条: 反射型 %d, 存储型 %d, DOM 型 %d; 浏览器验证 %d 次, 确认 %d 次",
		len(res.findings),
		countKind(res.findings, model.KindReflected),
		countKind(res.findings, model.KindStored),
		countKind(res.findings, model.KindDOM),
		res.stats.BrowserChecks.Load(), res.stats.BrowserConfirm.Load())
}

// TestBrowserRaisesConfidence 验证浏览器验证确实把置信度提上去了。
// 如果这条不成立, 说明验证链路是空转的。
func TestBrowserRaisesConfidence(t *testing.T) {
	res := runFullScan(t)
	if len(res.findings) == 0 {
		t.Fatal("应当报出漏洞")
	}
	confirmed := 0
	for _, f := range res.findings {
		if f.Confidence == model.ConfConfirmed {
			confirmed++
		}
	}
	if confirmed == 0 {
		t.Fatal("启用浏览器后没有任何一条被确认执行, 验证链路可能没真正工作")
	}
	if confirmed*2 < len(res.findings) {
		t.Errorf("确认率过低: %d/%d", confirmed, len(res.findings))
	}
	if res.stats.BrowserConfirm.Load() == 0 {
		t.Error("浏览器确认计数为 0")
	}
}

// TestSeverityReflectsKind 验证存储型比反射型更严重。
func TestSeverityReflectsKind(t *testing.T) {
	res := runFullScan(t)
	for _, f := range res.findings {
		if f.Kind == model.KindStored && f.Confidence == model.ConfConfirmed && f.Severity != model.SevCritical {
			t.Errorf("已确认的存储型应为严重级别, 实际 %s", f.Severity)
		}
	}
}

// TestStoredSeedsAreTagged 验证写入目标的测试数据带可识别前缀, 便于事后清理。
func TestStoredSeedsAreTagged(t *testing.T) {
	if seedTag == "" {
		t.Fatal("播种数据必须带可识别前缀")
	}
	if !strings.Contains(seedTag, "rscan") {
		t.Errorf("前缀应当能一眼看出来源, 实际 %q", seedTag)
	}
}

func countKind(fs []*model.Finding, k model.XSSKind) int {
	n := 0
	for _, f := range fs {
		if f.Kind == k {
			n++
		}
	}
	return n
}
