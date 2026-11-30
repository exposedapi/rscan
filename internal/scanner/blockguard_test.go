package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// 目标整体拦截时必须止损, 不能一直对着防火墙空转。
//
// 这条守的是一次真实失败: 扫 franceinfo 时被拦六千七百多次, 扫描器全程
// 在撞墙, 最后给出"未发现漏洞"。既白花几十分钟, 又可能让对方收紧策略。
func TestBlockGuardStopsProbingBlockedHost(t *testing.T) {
	var served atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		// 模拟防护设备: 一律返回带厂商特征的拦截页
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `<html><head><title>Attention Required! | Cloudflare</title></head>`+
			`<body>Sorry, you have been blocked. Cloudflare Ray ID: 8a1b2c3d</body></html>`)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Retries = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, httpx.New(cfg), nil)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 喂进去远多于阈值的注入点
	const total = 300
	for i := 0; i < total; i++ {
		p := &model.InjectionPoint{
			Base: &model.Request{Method: "GET", URL: fmt.Sprintf("%s/p%d", srv.URL, i),
				Params: map[string][]string{"q": {"x"}}},
			Location: model.LocQuery, Name: "q",
		}
		sc.probePoint(ctx, p)
	}

	got := served.Load()
	if got >= total {
		t.Fatalf("被拦 %d 次仍在继续发请求 (共发出 %d 个, 注入点 %d 个), 止损没生效",
			got, got, total)
	}
	// 止损后应当很快停下, 给一点余量容纳并发下的竞争
	if got > blockTripThreshold*3 {
		t.Errorf("止损太晚: 发了 %d 个请求才停, 阈值是 %d", got, blockTripThreshold)
	}
	t.Logf("%d 个注入点, 实际只发了 %d 个请求就止损了", total, got)

	if len(sc.guard.downHosts()) == 0 {
		t.Error("应当记录下被放弃的主机, 报告里要交代")
	}
}

// 偶发的拦截不该触发止损 —— 正常返回一次就把连续计数清零。
func TestBlockGuardResetsOnSuccess(t *testing.T) {
	g := newBlockGuard()
	const u = "https://a.example.com/x"
	for i := 0; i < blockTripThreshold*3; i++ {
		if g.blocked(u) {
			t.Fatalf("第 %d 次: 中间一直有正常返回, 不该触发止损", i)
		}
		g.ok(u)
	}
	if g.isDown(u) {
		t.Error("偶发拦截不该让主机被放弃")
	}
}

// 一台主机被拦不该连累其他主机 —— 通配符扫描下几十个主机共用一个扫描器。
func TestBlockGuardIsPerHost(t *testing.T) {
	g := newBlockGuard()
	for i := 0; i < blockTripThreshold; i++ {
		g.blocked("https://blocked.example.com/x")
	}
	if !g.isDown("https://blocked.example.com/y") {
		t.Error("被拦的主机应当已放弃")
	}
	if g.isDown("https://other.example.com/x") {
		t.Error("别的主机不该被连累")
	}
}
