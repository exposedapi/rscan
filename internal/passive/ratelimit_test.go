package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// When the archive / passive intelligence sources are rate limited (HTTP 429, or a 503 with Retry-After): the behaviour does not change one bit (statusError is still reported, it is still retryable),
// it only counts. A 503 without the header, any other status code, and a collector with no counter attached are all not counted.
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
	c.CountRateLimits(&tally) // calling it again does not stack another wrapper and does not double-count
	for _, p := range []string{"/429", "/429", "/503ra", "/503", "/200ra", "/404"} {
		_, err := getText(context.Background(), c.Client(), srv.URL+p)
		switch p {
		case "/429":
			se, ok := err.(statusError)
			if !ok || se.Code != 429 || !se.Transient() {
				t.Errorf("%s: the behaviour should not change (statusError 429, retryable): %v", p, err)
			}
		case "/200ra":
			if err != nil {
				t.Errorf("%s: %v", p, err)
			}
		}
	}
	if got := tally.Count(); got != 3 {
		t.Errorf("count = %d, should be 3 (two 429s + one 503 with Retry-After)", got)
	}
	if n.Load() != 6 {
		t.Errorf("the request count should not change: %d", n.Load())
	}

	// A collector with no counter attached: nothing is counted, and the transport layer is not swapped out either.
	plain := New()
	before := plain.Client().Transport
	_, _ = getText(context.Background(), plain.Client(), srv.URL+"/429")
	if plain.Client().Transport != before {
		t.Error("without calling CountRateLimits the transport layer must not be touched")
	}
	var nilTally *RateTally
	if nilTally.Count() != 0 {
		t.Error("a nil counter should read 0")
	}
}

// The wrapped transport layer still forwards closing idle connections to the underlying one.
func TestCountingTransportForwardsCloseIdle(t *testing.T) {
	c := New()
	c.CountRateLimits(&RateTally{})
	ct, ok := c.Client().Transport.(*rateCountingTransport)
	if !ok {
		t.Fatal("the transport layer should be the counting wrapper")
	}
	c.Client().CloseIdleConnections() // just must not crash: it forwards to the underlying *http.Transport
	if _, ok := ct.base.(*http.Transport); !ok {
		t.Errorf("the underlying one should still be *http.Transport: %T", ct.base)
	}
}
