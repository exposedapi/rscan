package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

func rlClient(t *testing.T, srv *httptest.Server, tune func(*config.Config)) *Client {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if tune != nil {
		tune(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg)
}

func rlGet(t *testing.T, c *Client, u string) *Response {
	t.Helper()
	r, err := c.Do(context.Background(), &model.Request{Method: http.MethodGet, URL: u})
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	return r
}

// 响应上的限速标记: 429、带 Retry-After 的 503 算; 无头的 503、别的状态码上的 Retry-After 不算。
// Blocked 的判定不受影响 (又短又没标题的 429 照旧是 Blocked, 同时 RateLimited 也为真)。
func TestResponseRateLimitedFlags(t *testing.T) {
	long := "<html><head><title>x</title></head><body>" + strings.Repeat("z", 1600) + "</body></html>"
	mux := http.NewServeMux()
	reply := func(path string, status int, ra, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if ra != "" {
				w.Header().Set("Retry-After", ra)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	}
	reply("/429-short", 429, "", "<html><body>slow down</body></html>") // 又短又没标题: 同时是 Blocked
	reply("/429-long", 429, "12", long)                                 // 带标题的大页面: 不是 Blocked
	reply("/429-date", 429, time.Now().Add(90*time.Second).UTC().Format(http.TimeFormat), long)
	reply("/429-garbage", 429, "soon", long)
	reply("/503-plain", 503, "", long)
	reply("/503-ra", 503, "30", long)
	reply("/503-ra-garbage", 503, "later", long)
	reply("/200-ra", 200, "30", long)
	reply("/404", 404, "", long)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := rlClient(t, srv, nil)

	cases := []struct {
		path        string
		limited     bool
		blocked     bool
		retryMin    time.Duration
		retryMax    time.Duration
		description string
	}{
		{"/429-short", true, true, 0, 0, "又短又没标题的 429: 两个标记都为真"},
		{"/429-long", true, false, 12 * time.Second, 12 * time.Second, "带标题的 429: 只是限速"},
		{"/429-date", true, false, 80 * time.Second, 90 * time.Second, "HTTP 日期"},
		{"/429-garbage", true, false, 0, 0, "取值写坏: 仍是限速, RetryAfter 为 0"},
		{"/503-plain", false, false, 0, 0, "无头的 503 是普通故障"},
		{"/503-ra", true, false, 30 * time.Second, 30 * time.Second, "带 Retry-After 的 503"},
		{"/503-ra-garbage", true, false, 0, 0, "503 + 写坏的 Retry-After"},
		{"/200-ra", false, false, 0, 0, "200 上的 Retry-After 不算限速"},
		{"/404", false, false, 0, 0, "404"},
	}
	for _, tc := range cases {
		r := rlGet(t, c, srv.URL+tc.path)
		if r.RateLimited != tc.limited || r.Blocked != tc.blocked {
			t.Errorf("%s (%s): RateLimited=%v Blocked=%v, 应为 %v %v", tc.path, tc.description, r.RateLimited, r.Blocked, tc.limited, tc.blocked)
		}
		if tc.limited && (r.RetryAfter < tc.retryMin || r.RetryAfter > tc.retryMax) {
			t.Errorf("%s: RetryAfter = %v, 应在 [%v, %v]", tc.path, r.RetryAfter, tc.retryMin, tc.retryMax)
		}
		if !tc.limited && r.RetryAfter != 0 {
			t.Errorf("%s: 没限速时 RetryAfter 应为 0, 实际 %v", tc.path, r.RetryAfter)
		}
	}
	// 被拦的计数照旧只数 Blocked 的那一个。
	if c.Blocked() != 1 {
		t.Errorf("Blocked() = %d, 应为 1 (只有 /429-short)", c.Blocked())
	}
}

// 限速不改变任何请求: 429 不重试、不等待 (一次 Do 恰好一次传输), 预算只扣一个, 失败计数不动。
func TestRateLimitedResponseIsNotRetriedOrWaited(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(429)
		_, _ = w.Write([]byte("<html><head><title>429</title></head><body>no</body></html>"))
	}))
	defer srv.Close()
	c := rlClient(t, srv, func(cfg *config.Config) { cfg.Retries = 3; cfg.MaxRequests = 100 })
	c.sleep = func(ctx context.Context, d time.Duration) error {
		t.Errorf("限速的应答不该引起任何等待, 却等了 %v", d)
		return nil
	}
	start := time.Now()
	r := rlGet(t, c, srv.URL+"/x")
	if !r.RateLimited || r.Status != 429 {
		t.Fatalf("应当拿到限速响应: %+v", r)
	}
	if hits.Load() != 1 || c.Sent() != 1 || c.Failures() != 0 {
		t.Errorf("一次 Do 应恰好一次传输、一个预算、零失败: hits=%d sent=%d failures=%d", hits.Load(), c.Sent(), c.Failures())
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("不该等 Retry-After 的 5 秒")
	}
}

// 逐主机计数: 主机名转小写、不含端口; 总数、逐主机数、Retry-After 最大值都对; 没有限速时全是零。
func TestRateStatsPerHost(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := n.Add(1)
		if i%3 == 0 {
			w.Header().Set("Retry-After", fmt.Sprint(i))
			w.WriteHeader(429)
		}
		_, _ = w.Write([]byte("<html><head><title>t</title></head><body>ok</body></html>"))
	}))
	defer srv.Close()
	c := rlClient(t, srv, nil)

	if s := c.RateStats(); s.Requests != 0 || s.RateLimited != 0 || len(s.Hosts) != 0 {
		t.Fatalf("没发请求时快照应全空: %+v", s)
	}
	host := strings.TrimPrefix(srv.URL, "http://") // 127.0.0.1:port
	for i := 0; i < 9; i++ {
		rlGet(t, c, srv.URL+"/p")
	}
	s := c.RateStats()
	if s.Requests != 9 || s.RateLimited != 3 || s.Tracked != 1 {
		t.Fatalf("总数不对: %+v", s)
	}
	if len(s.Hosts) != 1 || s.Hosts[0].Host != "127.0.0.1" || s.Hosts[0].Requests != 9 || s.Hosts[0].RateLimited != 3 {
		t.Fatalf("逐主机明细不对 (主机名应不含端口 %q): %+v", host, s.Hosts)
	}
	if s.Hosts[0].RetryAfterMax != 9*time.Second {
		t.Errorf("RetryAfterMax = %v, 应为 9s", s.Hosts[0].RetryAfterMax)
	}

	// 对照: 不限速的服务, 快照里没有任何主机条目。
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html></html>")) }))
	defer ok.Close()
	c2 := rlClient(t, ok, nil)
	for i := 0; i < 5; i++ {
		rlGet(t, c2, ok.URL+"/")
	}
	if s := c2.RateStats(); s.Requests != 5 || s.RateLimited != 0 || len(s.Hosts) != 0 {
		t.Errorf("没有限速时不该有主机条目: %+v", s)
	}
}

// 主机名大小写不同的请求算同一个主机。
func TestRateStatsHostNameIsLowerCased(t *testing.T) {
	var c Client
	c.rate.note("a.example.com", true, 0)
	c.rate.note(strings.ToLower("A.Example.COM"), true, 0)
	s := c.RateStats()
	if len(s.Hosts) != 1 || s.Hosts[0].RateLimited != 2 {
		t.Fatalf("%+v", s)
	}
}

// 计数有界: 超过 1024 个主机后并进"其余主机"桶, 总数仍然准确, 快照不会无限长。
func TestRateCountersBounded(t *testing.T) {
	var r rateCounters
	const hosts = 5000
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < hosts; i += 8 {
				r.note(fmt.Sprintf("h%d.example.com", i), true, time.Duration(i)*time.Millisecond)
				r.note(fmt.Sprintf("h%d.example.com", i), false, 0)
			}
		}(g)
	}
	wg.Wait()
	s := r.snapshot()
	if s.Requests != 2*hosts || s.RateLimited != hosts {
		t.Fatalf("总数必须准确: %+v", struct{ R, L int64 }{s.Requests, s.RateLimited})
	}
	if s.Tracked > maxRateHosts-1 {
		t.Errorf("逐个跟踪的主机数 %d 超过上限 %d", s.Tracked, maxRateHosts-1)
	}
	if len(s.Hosts) > maxRateHosts {
		t.Errorf("快照里的主机条目 %d 超过 %d", len(s.Hosts), maxRateHosts)
	}
	var sumL, sumR int64
	var overflow *HostRate
	for i := range s.Hosts {
		sumL += s.Hosts[i].RateLimited
		sumR += s.Hosts[i].Requests
		if s.Hosts[i].Host == RateOverflowHost {
			overflow = &s.Hosts[i]
		}
	}
	if sumL != hosts || sumR != 2*hosts {
		t.Errorf("各主机条目 (含其余主机桶) 之和应等于总数: %d/%d", sumL, sumR)
	}
	if overflow == nil || overflow.RateLimited != int64(hosts-(maxRateHosts-1)) {
		t.Errorf("其余主机桶应收下超出的 %d 个主机: %+v", hosts-(maxRateHosts-1), overflow)
	}
	// 排序: 被拒多的在前, 同数按主机名。
	for i := 1; i < len(s.Hosts); i++ {
		a, b := s.Hosts[i-1], s.Hosts[i]
		if a.RateLimited < b.RateLimited || (a.RateLimited == b.RateLimited && a.Host > b.Host) {
			t.Fatalf("快照应按被拒数降序、同数按主机名: %v 在 %v 前", a.Host, b.Host)
		}
	}
}

// 每个应答多出来的开销: 一次叶子锁下的 map 更新 (记在这里是为了让"不比以前慢"有数字可看)。
func BenchmarkRateNoteParallel(b *testing.B) {
	var r rateCounters
	hosts := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			r.note(hosts[i&3], i%50 == 0, 0)
			i++
		}
	})
}

// 对照: 每个请求本来就要花的一次本机往返 (限速计数在它面前可以忽略)。
func BenchmarkDoLocalRoundTrip(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html></html>")) }))
	defer srv.Close()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		b.Fatal(err)
	}
	c := New(cfg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.Do(context.Background(), &model.Request{Method: http.MethodGet, URL: srv.URL + "/"}); err != nil {
			b.Fatal(err)
		}
	}
}
