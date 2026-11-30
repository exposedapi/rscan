package deepdom

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// TestLiveDOM 对正在运行的靶场跑一次 DOM 专项。靶场没起来时自动跳过。
//
// R1_TARGET 指向靶场根地址 (例如 http://127.0.0.1:18081/),
// R1_DOM_PAGE 是要检测的页面。
func TestLiveDOM(t *testing.T) {
	target := os.Getenv("R1_TARGET")
	if target == "" {
		t.Skip("未设置 R1_TARGET, 跳过")
	}
	page := os.Getenv("R1_DOM_PAGE")
	if page == "" {
		page = target + "dom"
	}
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.MaxRequests = 100000
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	br, err := NewBrowser(ctx, cfg)
	if err != nil {
		t.Fatalf("浏览器启动失败: %v", err)
	}
	defer br.Close()

	res := Run(ctx, cfg, cli, br, ScanOptions{
		Pages:             []string{page},
		MaxPages:          1,
		MaxScriptsPerPage: 4,
		Verify:            true,
		Visits:            30,
		Concurrency:       2,
		Static:            true,
		MaxFindings:       20,
	}, func(f string, a ...any) { t.Logf(f, a...) })

	t.Logf("页面 %d, 脚本 %d, 访问 %d 次, 失败 %d, 被拦 %d",
		res.PagesScanned, res.ScriptsScanned, res.Visits, res.Failed, res.Blocked)
	t.Logf("静态线索 %d 条, 确认数据流 %d 条, 实际执行 %d 条, 折叠 %d 条",
		len(res.Leads), res.Verified, res.Executed, res.Folded)
	for _, l := range res.Leads {
		t.Logf("LEAD  %s -> %s [%s]", l.Source, l.Sink, l.Kind)
	}
	for _, f := range res.Findings {
		t.Logf("FIND  [%s/%s] %s -> %s  url=%s", f.Confidence, f.Severity,
			f.DOMSource, f.DOMSink, f.URL)
		if f.ProbeURL != "" {
			t.Logf("      poc=%s", f.ProbeURL)
		}
	}
}
