package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// 归档 / 被动情报源被限速 (HTTP 429, 或带 Retry-After 的 503) 时: 行为一点不变 (照旧报 statusError、照旧可重试),
// 只是数一数。无头的 503、别的状态码、没接计数器的收集器都不计。
func TestCollectorCountsRateLimitedArchiveReplies(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/429":
			w.WriteHeader(429)
		case "/503ra":
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(503)
		case "/503":
			w.WriteHeader(503)
		case "/200ra":
			w.Header().Set("Retry-After", "5")
			_, _ = w.Write([]byte("ok"))
		default:
			w.WriteHeader(404)
		}
		n.Add(1)
	}))
	defer srv.Close()

	c := New()
	var tally RateTally
	c.CountRateLimits(&tally)
	c.CountRateLimits(&tally) // 重复调用不会叠加包装, 不会重复计数
	for _, p := range []string{"/429", "/429", "/503ra", "/503", "/200ra", "/404"} {
		_, err := getText(context.Background(), c.Client(), srv.URL+p)
		switch p {
		case "/429":
			se, ok := err.(statusError)
			if !ok || se.Code != 429 || !se.Transient() {
				t.Errorf("%s: 行为应不变 (statusError 429, 可重试): %v", p, err)
			}
		case "/200ra":
			if err != nil {
				t.Errorf("%s: %v", p, err)
			}
		}
	}
	if got := tally.Count(); got != 3 {
		t.Errorf("计数 = %d, 应为 3 (两个 429 + 一个带 Retry-After 的 503)", got)
	}
	if n.Load() != 6 {
		t.Errorf("请求数应不变: %d", n.Load())
	}

	// 没接计数器的收集器: 什么都不计, 传输层也没被换掉。
	plain := New()
	before := plain.Client().Transport
	_, _ = getText(context.Background(), plain.Client(), srv.URL+"/429")
	if plain.Client().Transport != before {
		t.Error("没调用 CountRateLimits 时不该动传输层")
	}
	var nilTally *RateTally
	if nilTally.Count() != 0 {
		t.Error("nil 的计数器应读出 0")
	}
}

// 包装后的传输层仍把关闭空闲连接转给底层。
func TestCountingTransportForwardsCloseIdle(t *testing.T) {
	c := New()
	c.CountRateLimits(&RateTally{})
	ct, ok := c.Client().Transport.(*rateCountingTransport)
	if !ok {
		t.Fatal("传输层应是计数包装")
	}
	c.Client().CloseIdleConnections() // 不崩即可: 转给底层 *http.Transport
	if _, ok := ct.base.(*http.Transport); !ok {
		t.Errorf("底层应仍是 *http.Transport: %T", ct.base)
	}
}
