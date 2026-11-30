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
)

type scanResult struct {
	findings []*model.Finding
	app      *testapp.App
	stats    *Stats
	base     string
}

// runScan 对内置靶场跑一次完整的反射型扫描, 不启用浏览器验证。
func runScan(t *testing.T) scanResult {
	t.Helper()
	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 8
	cfg.VerifyExec = false
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}

	cli := httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)

	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	points := cw.Points()
	if len(points) == 0 {
		t.Fatal("没有发现任何注入点")
	}

	sc := New(cfg, cli, nil)
	sc.ScanReflected(ctx, points)

	return scanResult{findings: sc.Findings(), app: app, stats: &sc.Stats, base: srv.URL}
}

// TestDetectsAllKnownReflectedVulns 验证检出能力。
func TestDetectsAllKnownReflectedVulns(t *testing.T) {
	res := runScan(t)

	for _, want := range testapp.Expected() {
		if want.Kind != "reflected" {
			continue
		}
		hit := false
		for _, f := range res.findings {
			if strings.Contains(f.URL, want.Path) && f.Param == want.Param && f.Method == want.Method {
				hit = true
				break
			}
		}
		if !hit {
			t.Errorf("漏报: %s %s 参数 %s (%s)", want.Method, want.Path, want.Param, want.Comment)
		}
	}
	t.Logf("共报告 %d 条漏洞; 测试注入点 %d 个, 其中有回显 %d 个, 回显但防护有效 %d 个, 发出 payload %d 条",
		len(res.findings), res.stats.PointsTested.Load(), res.stats.PointsReflect.Load(),
		res.stats.PointsProtect.Load(), res.stats.PayloadsSent.Load())
}

// TestNoFalsePositivesOnSafePages 验证不误报。
// 这条比检出率更能决定扫描器在企业里能不能推广开:
// 一个天天报假漏洞的工具, 研发很快就不看它的报告了。
func TestNoFalsePositivesOnSafePages(t *testing.T) {
	res := runScan(t)
	for _, safe := range testapp.SafePaths() {
		for _, f := range res.findings {
			if strings.Contains(f.URL, safe) {
				t.Errorf("误报: %s 做了正确防护, 却报出 %s\n  payload: %s\n  证据: %s",
					safe, f.Kind, f.Payload, f.Evidence)
			}
		}
	}
}

// TestScannerNeverTouchesDangerousEndpoints 确认注入阶段同样守住了作用域闸门。
func TestScannerNeverTouchesDangerousEndpoints(t *testing.T) {
	res := runScan(t)
	if got := res.app.DangerousHits(); got != 0 {
		t.Fatalf("破坏性端点在扫描过程中被访问了 %d 次, 必须为 0", got)
	}
}

// TestProtectedReflectionsAreCounted 验证"有回显但防护正确"被正确识别并计数。
func TestProtectedReflectionsAreCounted(t *testing.T) {
	res := runScan(t)
	if res.stats.PointsProtect.Load() == 0 {
		t.Error("靶场里存在做对了转义的回显点, 统计中应有体现")
	}
	if res.stats.PointsReflect.Load() < res.stats.PointsProtect.Load() {
		t.Error("有回显的注入点数不应少于其中防护有效的数量")
	}
}

// TestFindingsAreActionable 验证每条漏洞都带着足以复现和修复的信息。
func TestFindingsAreActionable(t *testing.T) {
	res := runScan(t)
	if len(res.findings) == 0 {
		t.Fatal("应当报出漏洞")
	}
	for _, f := range res.findings {
		if f.ID == "" {
			t.Error("漏洞缺少 ID")
		}
		if f.Payload == "" {
			t.Errorf("%s 缺少 payload", f.URL)
		}
		if f.Evidence == "" {
			t.Errorf("%s 缺少取证片段", f.URL)
		}
		if f.Remediation == "" {
			t.Errorf("%s 缺少修复建议", f.URL)
		}
		if !strings.HasPrefix(f.CURL, "curl ") {
			t.Errorf("%s 的复现命令格式不对: %q", f.URL, f.CURL)
		}
		if f.Context == model.CtxUnknown {
			t.Errorf("%s 的上下文未能识别", f.URL)
		}
		if f.Confidence != model.ConfProbable {
			t.Errorf("未启用浏览器验证时置信度应为 probable, 实际 %s", f.Confidence)
		}
	}
}

// TestNoDuplicateFindings 验证同一个参数不会被重复报告。
func TestNoDuplicateFindings(t *testing.T) {
	res := runScan(t)
	seen := map[string]bool{}
	for _, f := range res.findings {
		k := f.FindingKey()
		if seen[k] {
			t.Errorf("重复报告: %s", k)
		}
		seen[k] = true
	}
}
