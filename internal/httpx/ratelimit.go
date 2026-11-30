package httpx

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// Read-only rate limit counting (RL1L).
//
// This layer only "sees": it counts how many answers each host returned, and how many of those were
// rate limited (HTTP 429, or a 503 carrying Retry-After).
// It takes part in no decision -- it does not wait, does not retry, does not change the rate, does not
// change the budget, does not change the Blocked verdict.
// The sequence of requests sent out is byte-for-byte the same as it is without this counting layer.

// maxRateHosts is how many hosts are counted individually at most.
//
// The number of hosts in a wildcard scan is limited by --max-hosts (default 40), so a few hundred is
// already more than enough; 1024 is only there to give the map a definite upper bound, so that
// abnormal input (infinitely many hostnames, random subdomains on a redirect chain for instance)
// cannot make it grow without bound.
// Hosts beyond that are merged into the one "the other hosts" bucket (key RateOverflowHost), and the
// totals are still accurate.
const maxRateHosts = 1024

// RateOverflowHost is the name of the "the other hosts" bucket. It is not a valid hostname, so it
// cannot collide with a real host.
const RateOverflowHost = "*"

// hostRate is the count for one host (or for the other-hosts bucket).
type hostRate struct {
	requests int64         // requests that got an answer (rate limited ones included)
	limited  int64         // how many of those answers were rate limited
	retryMax time.Duration // the longest wait the target asked for (Retry-After, already clamped to 10 minutes)
}

// rateCounters is the per-host counting. The zero value is usable; there is only one leaf lock, and
// nothing else at all is called while it is held.
type rateCounters struct {
	mu       sync.Mutex
	hosts    map[string]*hostRate
	overflow hostRate
	requests int64
	limited  int64
}

// note records one answer. host must already be lowercased and carry no port.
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

// slot finds the bucket host belongs to; the caller must hold r.mu.
// One place is kept for the "the other hosts" bucket, so the whole table (it included) never exceeds
// maxRateHosts.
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

// HostRate is the rate limit summary for one host.
type HostRate struct {
	Host string
	// Requests is how many requests were sent to it and got an answer (rate limited ones included);
	// RateLimited is how many of those were rate limited.
	Requests    int64
	RateLimited int64
	// RetryAfterMax is the longest wait the target asked for in its rate limited responses (information
	// only, the scanner never waits because of it).
	RetryAfterMax time.Duration
}

// RateSnapshot is one snapshot of the rate limit counters.
type RateSnapshot struct {
	// Requests is the total number of requests that got an answer, RateLimited is how many of those
	// were rate limited in total (the other-hosts bucket included).
	Requests    int64
	RateLimited int64
	// Hosts are the hosts that had rate limited answers, the most refused first (ties by hostname). If
	// the other-hosts bucket had any rate limiting, it is listed among them as RateOverflowHost.
	Hosts []HostRate
	// Tracked is how many hosts are being counted individually (the other-hosts bucket not included).
	Tracked int
}

// snapshot takes one snapshot.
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

// RateStats returns a snapshot of the rate limit counters: how many answers each host returned, and
// how many of those were rate limited (HTTP 429, or a 503 carrying Retry-After).
// Read-only: it sends no request and affects no later request.
func (c *Client) RateStats() RateSnapshot { return c.rate.snapshot() }
