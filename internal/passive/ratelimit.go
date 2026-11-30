package passive

import (
	"net/http"
	"sync/atomic"

	"github.com/r1s1226/rscan/internal/block"
)

// Rate-limit counting for the archive / passive intelligence sources (RL1L).
//
// Measured (2026-10-01, wildcard scan of a logistics site): Wayback answered 429 to all 35 of the per-host queries.
// The behaviour here has not changed one bit -- the existing retries, backoff and failure bookkeeping all stay as they were -- it only counts "how many times we were rate limited",
// so that the coverage notice can account for "the archive URLs may not have been fetched in full".

// RateTally counts the rate-limited responses (HTTP 429, or a 503 with Retry-After). The zero value is usable, and it is concurrency-safe.
type RateTally struct{ n atomic.Int64 }

// Count returns the number counted so far; nil-safe.
func (t *RateTally) Count() int64 {
	if t == nil {
		return 0
	}
	return t.n.Load()
}

// CountRateLimits makes every response of this collector (and of the client Client() hands out) pass through the counter once.
// It does not change the request, does not change the response and does not retry -- it only counts at the transport layer. Calling it again only swaps the counter, it does not stack another wrapper.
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

// rateCountingTransport counts the rate-limited ones as the responses come back.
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

// CloseIdleConnections forwards to the underlying transport (http.Client.CloseIdleConnections relies on it to find the connection pool).
func (t *rateCountingTransport) CloseIdleConnections() {
	if ci, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}
