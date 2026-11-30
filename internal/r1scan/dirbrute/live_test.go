package dirbrute

import (
	"context"
	"net/url"
	"os"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// TestLiveFixture 对正在运行的验证靶场跑一次真实的端点发现, 用来回答
// "到底哪些路径被试过了、为什么有些没被发现"。
// 靶场没起来时自动跳过。
func TestLiveFixture(t *testing.T) {
	target := os.Getenv("R1_FIXTURE")
	if target == "" {
		t.Skip("未设置 R1_FIXTURE, 跳过")
	}
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.MaxRequests = 100000
	cfg.RateLimit = 0
	cfg.AllowHosts = []string{u.Hostname()}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)

	// 只试我们关心的那几个词, 看清楚到底发生了什么。
	words := []string{"r1/admin/", "admin/", "/r1/admin/", "r1/api/v1/users", "r1/.env",
		"r1/backup.zip", "r1/debug", "r1/list", "r1/private", "env", "backup.zip", "debug"}
	res := Run(context.Background(), cfg, cli, Options{
		Seeds:       []string{target},
		Words:       words,
		Budget:      200,
		Concurrency: 2,
		Depth:       1,
	}, func(f string, a ...any) { t.Logf(f, a...) })

	t.Logf("probed=%d soft404=%d calibrated=%d budgetHit=%v", res.Probed, res.Soft404, res.Calibrated, res.BudgetHit)
	for _, h := range res.Hits {
		t.Logf("HIT kind=%-8s status=%d %s", h.Kind, h.Status, h.URL)
	}
	t.Logf("outlinks=%v", res.Outlinks)
	if len(res.Hits) == 0 && res.Soft404 > 0 {
		t.Logf("全部被软 404 滤掉了 —— 检查标定是否把真实页面也滤了")
	}
}
