package httpx

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// 限速只读计数 (RL1L)。
//
// 这一层只"看见": 数每个主机收到了多少应答、其中多少是限速 (HTTP 429, 或带 Retry-After 的 503)。
// 它不参与任何决定 —— 不等待、不重试、不改速率、不改预算、不改 Blocked 的判定。
// 发出去的请求序列与没有这层计数时逐字节相同。

// maxRateHosts 是最多逐个跟踪几个主机的计数。
//
// 通配符扫描的主机数由 --max-hosts 限定 (默认 40), 几百个已绰绰有余; 1024 只为给 map 一个确定的上界,
// 防止异常输入 (无穷多个主机名, 例如重定向链上的随机子域) 让它无界增长。
// 超出的主机合并到同一个"其余主机"桶 (键 RateOverflowHost), 合计仍然准确。
const maxRateHosts = 1024

// RateOverflowHost 是"其余主机"桶的名字。它不是合法的主机名, 不会和真实主机撞上。
const RateOverflowHost = "*"

// hostRate 是一个主机 (或其余主机桶) 的计数。
type hostRate struct {
	requests int64         // 拿到应答的请求数 (含限速的)
	limited  int64         // 其中限速的应答数
	retryMax time.Duration // 目标要求等待的最长时间 (Retry-After, 已夹在 10 分钟内)
}

// rateCounters 是逐主机计数。零值可用; 只有一把叶子锁, 持锁期间不调用任何别的东西。
type rateCounters struct {
	mu       sync.Mutex
	hosts    map[string]*hostRate
	overflow hostRate
	requests int64
	limited  int64
}

// note 记一次应答。host 须已转成小写、不含端口。
func (r *rateCounters) note(host string, limited bool, retry time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests++
	h := r.slot(host)
	h.requests++
	if limited {
		r.limited++
		h.limited++
		if retry > h.retryMax {
			h.retryMax = retry
		}
	}
}

// slot 找出 host 对应的桶; 调用方须持有 r.mu。
// 留一格给"其余主机"桶, 这样整张表 (含它) 不会超过 maxRateHosts。
func (r *rateCounters) slot(host string) *hostRate {
	if h, ok := r.hosts[host]; ok {
		return h
	}
	if len(r.hosts) >= maxRateHosts-1 {
		return &r.overflow
	}
	if r.hosts == nil {
		r.hosts = map[string]*hostRate{}
	}
	h := &hostRate{}
	r.hosts[strings.Clone(host)] = h
	return h
}

// HostRate 是一个主机的限速汇总。
type HostRate struct {
	Host string
	// Requests 是发往它并拿到应答的请求数 (含被限速的); RateLimited 是其中被限速的。
	Requests    int64
	RateLimited int64
	// RetryAfterMax 是目标在限速响应里要求等待的最长时间 (只是信息, 扫描器不会因此等待)。
	RetryAfterMax time.Duration
}

// RateSnapshot 是限速计数的一份快照。
type RateSnapshot struct {
	// Requests 是拿到应答的请求总数, RateLimited 是其中被限速的总数 (含其余主机桶)。
	Requests    int64
	RateLimited int64
	// Hosts 是有过限速应答的主机, 被拒最多的在前 (同数按主机名)。其余主机桶若有限速, 以 RateOverflowHost 列在其中。
	Hosts []HostRate
	// Tracked 是正在逐个跟踪的主机数 (不含其余主机桶)。
	Tracked int
}

// snapshot 取一份快照。
func (r *rateCounters) snapshot() RateSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := RateSnapshot{Requests: r.requests, RateLimited: r.limited, Tracked: len(r.hosts)}
	for name, h := range r.hosts {
		if h.limited > 0 {
			s.Hosts = append(s.Hosts, HostRate{Host: name, Requests: h.requests, RateLimited: h.limited, RetryAfterMax: h.retryMax})
		}
	}
	if r.overflow.limited > 0 {
		s.Hosts = append(s.Hosts, HostRate{Host: RateOverflowHost, Requests: r.overflow.requests,
			RateLimited: r.overflow.limited, RetryAfterMax: r.overflow.retryMax})
	}
	sort.Slice(s.Hosts, func(i, j int) bool {
		if s.Hosts[i].RateLimited != s.Hosts[j].RateLimited {
			return s.Hosts[i].RateLimited > s.Hosts[j].RateLimited
		}
		return s.Hosts[i].Host < s.Hosts[j].Host
	})
	return s
}

// RateStats 返回限速计数的快照: 每个主机收到多少应答、其中多少被限速 (HTTP 429, 或带 Retry-After 的 503)。
// 只读, 不发请求, 不影响任何后续请求。
func (c *Client) RateStats() RateSnapshot { return c.rate.snapshot() }
