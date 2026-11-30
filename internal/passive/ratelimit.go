package passive

import (
	"net/http"
	"sync/atomic"

	"github.com/r1s1226/rscan/internal/block"
)

// 归档 / 被动情报源的限速计数 (RL1L)。
//
// 实测 (2026-10-01 某物流站 通配符扫描): Wayback 对逐主机的 35 次查询全部答 429。
// 这里的行为一点没变 —— 原有的重试、退避、失败记账都照旧 —— 只是把"被限速了几次"数下来,
// 让覆盖说明里能交代「归档地址可能没取全」。

// RateTally 数被限速的应答 (HTTP 429, 或带 Retry-After 的 503)。零值可用, 并发安全。
type RateTally struct{ n atomic.Int64 }

// Count 返回已数到的次数; nil 安全。
func (t *RateTally) Count() int64 {
	if t == nil {
		return 0
	}
	return t.n.Load()
}

// CountRateLimits 让这个收集器 (及 Client() 交出去的客户端) 的每个应答都过一遍计数。
// 不改变请求、不改变应答、不重试 —— 只是在传输层数一数。重复调用只换计数器, 不会叠加包装。
func (c *Collector) CountRateLimits(t *RateTally) {
	if ct, ok := c.client.Transport.(*rateCountingTransport); ok {
		ct.tally.Store(t)
		return
	}
	base := c.client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	ct := &rateCountingTransport{base: base}
	ct.tally.Store(t)
	c.client.Transport = ct
}

// rateCountingTransport 在应答返回时数限速的那些。
type rateCountingTransport struct {
	base  http.RoundTripper
	tally atomic.Pointer[RateTally]
}

func (t *rateCountingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err == nil && resp != nil && block.RateLimited(resp.StatusCode, resp.Header) {
		if rt := t.tally.Load(); rt != nil {
			rt.n.Add(1)
		}
	}
	return resp, err
}

// CloseIdleConnections 转给底层传输 (http.Client.CloseIdleConnections 靠它找到连接池)。
func (t *rateCountingTransport) CloseIdleConnections() {
	if ci, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}
