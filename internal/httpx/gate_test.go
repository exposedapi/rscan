package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// 同时在途的请求数不能超过 --concurrency, 不管有几个阶段在并行发请求。
//
// 这条守的是"抓取和侦察并行"这个改动: 两个阶段各自还有自己的工作协程池,
// 没有这道全局闸门的话, 目标侧看到的并发就是两者之和 —— 用户设的并发数
// 被悄悄翻倍, 属于典型的负优化。
func TestClientCapsInFlightRequests(t *testing.T) {
	const limit = 4

	var inFlight, peak atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		// 停一会儿, 让并发真的有机会叠起来
		time.Sleep(20 * time.Millisecond)
		inFlight.Add(-1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.Concurrency = limit
	cfg.RateLimit = 0 // 限速关掉, 这样上限只可能来自闸门
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg)

	// 模拟两个阶段同时发请求, 每个阶段自己就放了 limit 个协程
	var wg sync.WaitGroup
	for phase := 0; phase < 2; phase++ {
		for i := 0; i < limit*3; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = c.Do(context.Background(), &model.Request{
					Method: http.MethodGet, URL: srv.URL + "/",
				})
			}()
		}
	}
	wg.Wait()

	if got := peak.Load(); got > limit {
		t.Errorf("同时在途请求峰值 %d, 超过了设定的并发上限 %d", got, limit)
	}
	if peak.Load() < 2 {
		t.Skip("这台机器上请求跑得太快, 没能叠出并发, 这条断言说明不了问题")
	}
}

// 没设并发上限时不该卡住。
func TestClientWithoutGateStillWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.Concurrency = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg)
	if _, err := c.Do(context.Background(), &model.Request{
		Method: http.MethodGet, URL: srv.URL + "/",
	}); err != nil {
		t.Fatalf("并发上限为 0 时请求失败: %v", err)
	}
}
